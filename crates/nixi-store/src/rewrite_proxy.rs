//! Authenticated local HTTP/1.1 substituter proxy for Linux `rewrite` mode (`specs/01` §5, `03` §4).
//!
//! Binds strictly to `127.0.0.1:0` with a 256-bit CSPRNG URL-path bearer token validated in
//! constant time. Fetches upstream `.narinfo` + compressed NARs over strict TLS, verifies
//! upstream Ed25519 signatures and `NarHash` SHA-256 digests BEFORE serving, rewrites
//! `/nix/store` -> `/tmp/nXXXX` in a streaming pass, re-signs with an ephemeral session Ed25519
//! key, serves `Compression: none` over loopback, and evicts staged NAR files immediately.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use lzma_rust2::XzReader;
use nixi_core::error::{NixiError, Result};
use nixi_core::nixbase32::hex_encode;
use nixi_platform::fs::is_pid_alive;
use nixi_platform::network::{
    HttpsGetError, PROXY_CONNECT_TIMEOUT, PROXY_IDLE_TIMEOUT, https_get_bytes, https_get_stream,
};
use ring::rand::{SecureRandom, SystemRandom};
use ruzstd::decoding::StreamingDecoder;

use crate::nar::rewrite_nar_stream;
use crate::narinfo::{SessionSigningKey, constant_time_eq, parse_narinfo};

const MAX_CONCURRENT_CONNS: usize = 16;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_NARINFO_BYTES: usize = 256 * 1024;
/// Default decompression-bomb / maximum rewritten NAR size ceiling (2 GiB).
pub const DEFAULT_MAX_NAR_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const SOCKET_POLL_SLICE: Duration = Duration::from_millis(250);
const STAGED_PREFIX: &str = ".rewrite-nar-";

/// Configuration for starting [`RewriteProxy`].
#[derive(Debug, Clone)]
pub struct RewriteProxyConfig {
    pub target_prefix: [u8; 10],
    pub staging_dir: PathBuf,
    pub upstreams: Vec<String>,
    pub trusted_public_keys: Vec<String>,
    pub ca_bundle: Option<PathBuf>,
    pub max_nar_bytes: u64,
}

struct SharedState {
    token: String,
    target_prefix: [u8; 10],
    staging_dir: PathBuf,
    upstreams: Vec<String>,
    trusted_public_keys: Vec<String>,
    ca_bundle: Option<PathBuf>,
    max_nar_bytes: u64,
    signer: SessionSigningKey,
    shutdown: AtomicBool,
    seq: AtomicU64,
    staged_nars: Mutex<HashMap<String, PathBuf>>,
    active_conns: (Mutex<usize>, Condvar),
}

/// Running local authenticated HTTP/1.1 rewrite proxy with RAII shutdown and temp cleanup.
pub struct RewriteProxy {
    addr: SocketAddr,
    shared: Arc<SharedState>,
    accept_thread: Option<JoinHandle<()>>,
}

impl RewriteProxy {
    /// Starts the local authenticated substituter proxy on `127.0.0.1:0`.
    pub fn start(config: RewriteProxyConfig) -> Result<Self> {
        fs::create_dir_all(&config.staging_dir).map_err(|e| {
            NixiError::general(format!(
                "failed to create rewrite staging dir '{}': {e}",
                config.staging_dir.display()
            ))
        })?;
        sweep_dead_staged_nars(&config.staging_dir);

        let rng = SystemRandom::new();
        let mut token_bytes = [0u8; 32];
        rng.fill(&mut token_bytes)
            .map_err(|_| NixiError::general("OS CSPRNG failed for rewrite proxy token"))?;
        let token = hex_encode(&token_bytes);

        let signer = SessionSigningKey::generate()?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| NixiError::general(format!("failed to bind local rewrite proxy: {e}")))?;
        let addr = listener.local_addr().map_err(|e| {
            NixiError::general(format!("failed to query rewrite proxy address: {e}"))
        })?;

        let shared = Arc::new(SharedState {
            token,
            target_prefix: config.target_prefix,
            staging_dir: config.staging_dir,
            upstreams: config.upstreams,
            trusted_public_keys: config.trusted_public_keys,
            ca_bundle: config.ca_bundle,
            max_nar_bytes: config.max_nar_bytes,
            signer,
            shutdown: AtomicBool::new(false),
            seq: AtomicU64::new(0),
            staged_nars: Mutex::new(HashMap::new()),
            active_conns: (Mutex::new(0), Condvar::new()),
        });

        let accept_shared = Arc::clone(&shared);
        let accept_thread = thread::Builder::new()
            .name("nixi-rewrite-accept".to_string())
            .spawn(move || accept_loop(listener, accept_shared))
            .map_err(|e| {
                NixiError::general(format!("failed to spawn rewrite proxy thread: {e}"))
            })?;

        Ok(Self {
            addr,
            shared,
            accept_thread: Some(accept_thread),
        })
    }

    /// Returns the authenticated loopback substituter URL (`http://127.0.0.1:<port>/<token>`).
    #[must_use]
    pub fn substituter_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/{}",
            self.addr.port(),
            self.shared.token
        )
    }

    /// Returns the loopback bind port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Returns the ephemeral Nix `trusted-public-keys` entry (`nixi-rewrite-1:<base64>`).
    #[must_use]
    pub fn trusted_public_key(&self) -> &str {
        self.shared.signer.trusted_public_key()
    }

    /// Shuts down the proxy cleanly and removes any remaining staged NAR files.
    pub fn shutdown(&mut self) {
        if self.shared.shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        self.shared.active_conns.1.notify_all();
        // Wake blocking `accept()` via loopback connect.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        if let Ok(mut map) = self.shared.staged_nars.lock() {
            for (_, path) in map.drain() {
                let _ = fs::remove_file(path);
            }
        }
    }
}

impl Drop for RewriteProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Removes stale `.rewrite-nar-<pid>-*` files whose owning PID is no longer alive.
pub fn sweep_dead_staged_nars(staging_dir: &Path) {
    let Ok(entries) = fs::read_dir(staging_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str.strip_prefix(STAGED_PREFIX) else {
            continue;
        };
        let Some((pid_str, _)) = rest.split_once('-') else {
            continue;
        };
        if let Ok(pid) = pid_str.parse::<i32>()
            && !is_pid_alive(pid)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<SharedState>) {
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    for incoming in listener.incoming() {
        if shared.shutdown.load(Ordering::Acquire) {
            break;
        }
        let Ok(stream) = incoming else {
            continue;
        };
        if !acquire_conn_permit(&shared) {
            break;
        }
        // Reap finished worker handles opportunistically.
        workers.retain(|h| !h.is_finished());

        let worker_shared = Arc::clone(&shared);
        if let Ok(handle) = thread::Builder::new()
            .name("nixi-rewrite-worker".to_string())
            .spawn(move || {
                handle_connection(stream, &worker_shared);
                release_conn_permit(&worker_shared);
            })
        {
            workers.push(handle);
        } else {
            release_conn_permit(&shared);
        }
    }

    for handle in workers {
        let _ = handle.join();
    }
}

fn acquire_conn_permit(shared: &SharedState) -> bool {
    let (lock, cv) = &shared.active_conns;
    let Ok(mut count) = lock.lock() else {
        return false;
    };
    while *count >= MAX_CONCURRENT_CONNS && !shared.shutdown.load(Ordering::Acquire) {
        let Ok(guard) = cv.wait_timeout(count, SOCKET_POLL_SLICE) else {
            return false;
        };
        count = guard.0;
    }
    if shared.shutdown.load(Ordering::Acquire) {
        return false;
    }
    *count += 1;
    true
}

fn release_conn_permit(shared: &SharedState) {
    let (lock, cv) = &shared.active_conns;
    if let Ok(mut count) = lock.lock() {
        *count = count.saturating_sub(1);
        cv.notify_one();
    }
}

fn handle_connection(mut stream: TcpStream, shared: &SharedState) {
    let _ = stream.set_read_timeout(Some(SOCKET_POLL_SLICE));
    let _ = stream.set_write_timeout(Some(PROXY_IDLE_TIMEOUT));

    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_clone);

    loop {
        if shared.shutdown.load(Ordering::Acquire) {
            return;
        }
        let Some((method, target, client_close)) = read_http_request(&mut reader, shared) else {
            return;
        };
        let keep_alive = dispatch_request(&method, &target, &mut stream, shared);
        if !keep_alive || client_close {
            return;
        }
    }
}

fn read_http_request(
    reader: &mut BufReader<TcpStream>,
    shared: &SharedState,
) -> Option<(String, String, bool)> {
    let deadline = Instant::now() + PROXY_IDLE_TIMEOUT;
    let mut total_bytes = 0usize;
    let mut request_line = String::new();
    let mut client_close = false;

    loop {
        if shared.shutdown.load(Ordering::Acquire) || Instant::now() >= deadline {
            return None;
        }
        match reader.read_line(&mut request_line) {
            Ok(0) => return None,
            Ok(n) => {
                total_bytes += n;
                if total_bytes > MAX_HTTP_HEADER_BYTES {
                    return None;
                }
                if request_line.ends_with('\n') {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return None,
        }
    }

    // Drain remaining request headers up to empty line.
    loop {
        if shared.shutdown.load(Ordering::Acquire) || Instant::now() >= deadline {
            return None;
        }
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(n) => {
                total_bytes += n;
                if total_bytes > MAX_HTTP_HEADER_BYTES {
                    return None;
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("connection")
                    && v.to_ascii_lowercase().contains("close")
                {
                    client_close = true;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return None,
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    Some((method, target, client_close))
}

fn dispatch_request(
    method: &str,
    target: &str,
    stream: &mut TcpStream,
    shared: &SharedState,
) -> bool {
    let is_head = method == "HEAD";
    if method != "GET" && !is_head {
        let _ = write_simple_response(
            stream,
            405,
            "Method Not Allowed",
            b"method not allowed\n",
            false,
        );
        return false;
    }

    // Path must be `/<64-hex-token>/<rest>`.
    let path = target.split('?').next().unwrap_or(target);
    let stripped = path.strip_prefix('/').unwrap_or("");
    let Some((provided_token, route)) = stripped.split_once('/') else {
        let _ = write_simple_response(stream, 403, "Forbidden", b"forbidden\n", is_head);
        return false;
    };

    if !constant_time_eq(provided_token.as_bytes(), shared.token.as_bytes()) {
        let _ = write_simple_response(stream, 403, "Forbidden", b"forbidden\n", is_head);
        return false;
    }

    if route == "nix-cache-info" {
        let body = b"StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 10\n";
        return write_simple_response(stream, 200, "OK", body, is_head).is_ok();
    }

    if let Some(hash) = route.strip_suffix(".narinfo")
        && is_valid_store_hash(hash)
    {
        return handle_narinfo(hash, is_head, stream, shared);
    }

    if let Some(rest) = route.strip_prefix("nar/")
        && let Some(hash) = rest.strip_suffix(".nar")
        && is_valid_store_hash(hash)
    {
        return handle_staged_nar(hash, is_head, stream, shared);
    }

    let _ = write_simple_response(stream, 404, "Not Found", b"not found\n", is_head);
    true
}

fn handle_narinfo(hash: &str, is_head: bool, stream: &mut TcpStream, shared: &SharedState) -> bool {
    let mut saw_timeout = false;
    let mut saw_upstream_error = false;

    for upstream in &shared.upstreams {
        let base = upstream.trim_end_matches('/');
        if !base.starts_with("https://") {
            saw_upstream_error = true;
            continue;
        }
        let narinfo_url = format!("{base}/{hash}.narinfo");
        let raw_bytes = match https_get_bytes(
            &narinfo_url,
            shared.ca_bundle.as_deref(),
            PROXY_CONNECT_TIMEOUT,
            PROXY_IDLE_TIMEOUT,
            MAX_NARINFO_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(HttpsGetError::HttpStatus(404)) => continue,
            Err(HttpsGetError::Timeout(_)) => {
                saw_timeout = true;
                continue;
            }
            Err(_) => {
                saw_upstream_error = true;
                continue;
            }
        };

        let Ok(raw_text) = String::from_utf8(raw_bytes) else {
            let _ = write_simple_response(
                stream,
                502,
                "Bad Gateway",
                b"invalid utf8 narinfo\n",
                is_head,
            );
            return false;
        };
        let Ok(info) = parse_narinfo(&raw_text) else {
            let _ =
                write_simple_response(stream, 502, "Bad Gateway", b"invalid narinfo\n", is_head);
            return false;
        };

        // 1. Verify upstream Ed25519 signature BEFORE fetching/rewriting NAR.
        if info.verify_signature(&shared.trusted_public_keys).is_err() {
            let _ = write_simple_response(
                stream,
                502,
                "Bad Gateway",
                b"upstream narinfo signature verification failed\n",
                is_head,
            );
            return false;
        }

        // 2. Fetch, decompress, rewrite, and hash upstream NAR into a staged temp file.
        let nar_url = if info.url.starts_with("https://") {
            info.url.clone()
        } else {
            format!("{base}/{}", info.url.trim_start_matches('/'))
        };

        let resp_stream = match https_get_stream(
            &nar_url,
            shared.ca_bundle.as_deref(),
            PROXY_CONNECT_TIMEOUT,
            PROXY_IDLE_TIMEOUT,
        ) {
            Ok(s) => s,
            Err(HttpsGetError::Timeout(_)) => {
                let _ = write_simple_response(
                    stream,
                    504,
                    "Gateway Timeout",
                    b"upstream NAR timed out\n",
                    is_head,
                );
                return false;
            }
            Err(_) => {
                let _ = write_simple_response(
                    stream,
                    502,
                    "Bad Gateway",
                    b"upstream NAR fetch failed\n",
                    is_head,
                );
                return false;
            }
        };

        let seq = shared.seq.fetch_add(1, Ordering::Relaxed);
        let staged_path = shared
            .staging_dir
            .join(format!("{STAGED_PREFIX}{}-{seq}", std::process::id()));

        let staged_file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged_path)
        {
            Ok(f) => f,
            Err(_) => {
                let _ = write_simple_response(
                    stream,
                    502,
                    "Bad Gateway",
                    b"failed to stage rewritten NAR\n",
                    is_head,
                );
                return false;
            }
        };

        let writer = BufWriter::new(staged_file);
        let rewrite_res = decompress_and_rewrite(
            resp_stream,
            &info.compression,
            writer,
            &shared.target_prefix,
            shared.max_nar_bytes,
        );

        let stats = match rewrite_res {
            Ok(s) => s,
            Err(_) => {
                let _ = fs::remove_file(&staged_path);
                let _ = write_simple_response(
                    stream,
                    502,
                    "Bad Gateway",
                    b"NAR decompression or rewrite failed\n",
                    is_head,
                );
                return false;
            }
        };

        // 3. Verify pre-rewrite NarHash & NarSize against the signed upstream narinfo.
        if info
            .verify_nar_hash(&stats.orig_sha256, stats.orig_size)
            .is_err()
        {
            let _ = fs::remove_file(&staged_path);
            let _ = write_simple_response(
                stream,
                502,
                "Bad Gateway",
                b"upstream NAR hash mismatch\n",
                is_head,
            );
            return false;
        }

        // 4. Register staged NAR and return freshly signed rewritten narinfo.
        if let Ok(mut map) = shared.staged_nars.lock()
            && let Some(prev) = map.insert(hash.to_string(), staged_path)
        {
            let _ = fs::remove_file(prev);
        }

        let rewritten = info.render_rewritten(
            hash,
            &stats.rewritten_sha256,
            stats.rewritten_size,
            &shared.signer,
        );
        return write_simple_response(stream, 200, "OK", rewritten.as_bytes(), is_head).is_ok();
    }

    if saw_timeout {
        let _ = write_simple_response(
            stream,
            504,
            "Gateway Timeout",
            b"upstream timed out\n",
            is_head,
        );
        false
    } else if saw_upstream_error {
        let _ = write_simple_response(
            stream,
            502,
            "Bad Gateway",
            b"upstream cache error\n",
            is_head,
        );
        false
    } else {
        let _ = write_simple_response(stream, 404, "Not Found", b"not found\n", is_head);
        true
    }
}

fn decompress_and_rewrite<R: Read, W: Write>(
    reader: R,
    compression: &str,
    writer: W,
    target_prefix: &[u8; 10],
    max_nar_bytes: u64,
) -> Result<crate::nar::NarRewriteStats> {
    match compression.trim().to_ascii_lowercase().as_str() {
        "" | "none" => rewrite_nar_stream(reader, writer, target_prefix, max_nar_bytes),
        "xz" => {
            let decoder = XzReader::new(reader, false);
            rewrite_nar_stream(decoder, writer, target_prefix, max_nar_bytes)
        }
        "zstd" | "zst" => {
            let decoder = StreamingDecoder::new(reader)
                .map_err(|e| NixiError::general(format!("zstd decoder init failed: {e}")))?;
            rewrite_nar_stream(decoder, writer, target_prefix, max_nar_bytes)
        }
        "gzip" | "gz" => {
            let decoder = GzDecoder::new(reader);
            rewrite_nar_stream(decoder, writer, target_prefix, max_nar_bytes)
        }
        other => Err(NixiError::general(format!(
            "unsupported upstream NAR compression '{other}'"
        ))),
    }
}

fn handle_staged_nar(
    hash: &str,
    is_head: bool,
    stream: &mut TcpStream,
    shared: &SharedState,
) -> bool {
    let staged_path = {
        let Ok(mut map) = shared.staged_nars.lock() else {
            return false;
        };
        if is_head {
            map.get(hash).cloned()
        } else {
            map.remove(hash)
        }
    };

    let Some(path) = staged_path else {
        let _ = write_simple_response(stream, 404, "Not Found", b"staged NAR not found\n", is_head);
        return true;
    };

    let res = (|| -> std::io::Result<()> {
        let mut file = File::open(&path)?;
        let len = file.metadata()?.len();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-nix-archive\r\nContent-Length: {len}\r\nConnection: keep-alive\r\n\r\n"
        );
        stream.write_all(header.as_bytes())?;
        if !is_head {
            std::io::copy(&mut file, stream)?;
        }
        stream.flush()
    })();

    // Evict immediately after serving GET (specs/01 §5).
    if !is_head {
        let _ = fs::remove_file(&path);
    }

    res.is_ok()
}

fn write_simple_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
    is_head: bool,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    if !is_head {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn is_valid_store_hash(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'z'))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nixi_core::nixbase32::encode_nixbase32;
    use rcgen::{CertificateParams, DnType, KeyPair, SanType};
    use rustls::ServerConfig;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::nar::NarBuilder;

    struct MockHttpsCache {
        port: u16,
        ca_path: PathBuf,
        _dir: tempfile::TempDir,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockHttpsCache {
        fn start(routes: HashMap<String, Vec<u8>>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut params = CertificateParams::default();
            params
                .distinguished_name
                .push(DnType::CommonName, "127.0.0.1");
            params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
            let key = KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            let ca_path = dir.path().join("ca.pem");
            fs::write(&ca_path, cert.pem()).unwrap();

            let cert_der = CertificateDer::from(cert.der().to_vec());
            let key_der = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let server_cfg = Arc::new(
                ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert_der], key_der)
                    .unwrap(),
            );

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let handle = thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(conn) = rustls::ServerConnection::new(Arc::clone(&server_cfg)) else {
                        continue;
                    };
                    let mut tls = rustls::StreamOwned::new(conn, stream);
                    let mut buf = [0u8; 4096];
                    let Ok(n) = tls.read(&mut buf) else {
                        continue;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if let Some(body) = routes.get(path) {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = tls.write_all(resp.as_bytes());
                        let _ = tls.write_all(body);
                    } else {
                        let _ = tls.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    let _ = tls.flush();
                }
            });

            Self {
                port,
                ca_path,
                _dir: dir,
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for MockHttpsCache {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn http_get_local(port: u16, path: &str) -> (u16, Vec<u8>) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&raw[..sep]);
        let status = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, raw[sep + 4..].to_vec())
    }

    #[test]
    fn rewrites_valid_package_and_rejects_bad_token_sig_and_hash() {
        let upstream_key = SessionSigningKey::generate().unwrap();
        let hash = "00000000000000000000000000000000";
        let bad_sig_hash = "11111111111111111111111111111111";
        let bad_nar_hash = "22222222222222222222222222222222";

        let nar =
            NarBuilder::single_regular(true, b"#!/nix/store/00000000000000000000000000000000-sh\n");
        let digest: [u8; 32] = Sha256::digest(&nar).into();
        let nar_hash_str = format!("sha256:{}", encode_nixbase32(&digest));
        let store_path = format!("/nix/store/{hash}-hello");
        let fp = format!("1;{store_path};{nar_hash_str};{};", nar.len());
        let valid_sig = upstream_key.sign_fingerprint(&fp);

        let valid_narinfo = format!(
            "StorePath: {store_path}\n\
             URL: nar/{hash}.nar\n\
             Compression: none\n\
             NarHash: {nar_hash_str}\n\
             NarSize: {}\n\
             Sig: {valid_sig}\n",
            nar.len()
        );

        let bad_sig_narinfo = format!(
            "StorePath: /nix/store/{bad_sig_hash}-evil\n\
             URL: nar/{bad_sig_hash}.nar\n\
             Compression: none\n\
             NarHash: {nar_hash_str}\n\
             NarSize: {}\n\
             Sig: nixi-rewrite-1:{}\n",
            nar.len(),
            nixi_core::nixbase32::base64_encode(&[0u8; 64])
        );

        let bad_nar_fp = format!(
            "1;/nix/store/{bad_nar_hash}-tampered;{nar_hash_str};{};",
            nar.len()
        );
        let bad_nar_sig = upstream_key.sign_fingerprint(&bad_nar_fp);
        let bad_nar_narinfo = format!(
            "StorePath: /nix/store/{bad_nar_hash}-tampered\n\
             URL: nar/{bad_nar_hash}.nar\n\
             Compression: none\n\
             NarHash: {nar_hash_str}\n\
             NarSize: {}\n\
             Sig: {bad_nar_sig}\n",
            nar.len()
        );
        let mut tampered_nar = nar.clone();
        if let Some(last) = tampered_nar.last_mut() {
            *last ^= 0xFF;
        }

        let mut routes = HashMap::new();
        routes.insert(format!("/{hash}.narinfo"), valid_narinfo.into_bytes());
        routes.insert(format!("/nar/{hash}.nar"), nar);
        routes.insert(
            format!("/{bad_sig_hash}.narinfo"),
            bad_sig_narinfo.into_bytes(),
        );
        routes.insert(
            format!("/{bad_nar_hash}.narinfo"),
            bad_nar_narinfo.into_bytes(),
        );
        routes.insert(format!("/nar/{bad_nar_hash}.nar"), tampered_nar);

        let cache = MockHttpsCache::start(routes);
        let stage = tempfile::tempdir().unwrap();
        let proxy = RewriteProxy::start(RewriteProxyConfig {
            target_prefix: *b"/tmp/nAbCd",
            staging_dir: stage.path().to_path_buf(),
            upstreams: vec![format!("https://127.0.0.1:{}", cache.port)],
            trusted_public_keys: vec![upstream_key.trusted_public_key().to_string()],
            ca_bundle: Some(cache.ca_path.clone()),
            max_nar_bytes: DEFAULT_MAX_NAR_BYTES,
        })
        .unwrap();

        let token = proxy
            .substituter_url()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();

        // Wrong token -> 403
        let (st, _) = http_get_local(proxy.port(), "/wrongtoken/nix-cache-info");
        assert_eq!(st, 403);

        // Valid nix-cache-info -> 200
        let (st, body) = http_get_local(proxy.port(), &format!("/{token}/nix-cache-info"));
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains("StoreDir: /nix/store"));

        // Valid narinfo -> 200, signed by session key, rewritten NAR served and immediately evicted.
        let (st, info_body) = http_get_local(proxy.port(), &format!("/{token}/{hash}.narinfo"));
        assert_eq!(st, 200);
        let reparsed = parse_narinfo(&String::from_utf8(info_body).unwrap()).unwrap();
        reparsed
            .verify_signature(&[proxy.trusted_public_key().to_string()])
            .unwrap();

        let (st, nar_body) = http_get_local(proxy.port(), &format!("/{token}/nar/{hash}.nar"));
        assert_eq!(st, 200);
        assert!(nar_body.windows(10).any(|w| w == b"/tmp/nAbCd"));
        assert!(nar_body.windows(10).all(|w| w != b"/nix/store"));
        // Staged file evicted immediately after GET:
        let (st_again, _) = http_get_local(proxy.port(), &format!("/{token}/nar/{hash}.nar"));
        assert_eq!(st_again, 404);

        // Bad signature -> 502
        let (st, _) = http_get_local(proxy.port(), &format!("/{token}/{bad_sig_hash}.narinfo"));
        assert_eq!(st, 502);

        // Tampered NAR body -> 502
        let (st, _) = http_get_local(proxy.port(), &format!("/{token}/{bad_nar_hash}.narinfo"));
        assert_eq!(st, 502);
    }
}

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
    HttpsClient, HttpsGetError, PROXY_CONNECT_TIMEOUT, PROXY_IDLE_TIMEOUT,
};
use ring::rand::{SecureRandom, SystemRandom};
use ruzstd::decoding::StreamingDecoder;

use crate::nar::rewrite_nar_stream;
use crate::narinfo::{NarInfo, SessionSigningKey, constant_time_eq, parse_narinfo};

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

#[derive(Clone)]
struct StagedNar {
    path: PathBuf,
    rewritten_narinfo: Vec<u8>,
}

#[derive(Clone)]
struct NarinfoResponse {
    status: u16,
    reason: &'static str,
    body: Vec<u8>,
    keep_alive: bool,
}

impl NarinfoResponse {
    fn error(status: u16, reason: &'static str, body: &'static [u8], keep_alive: bool) -> Self {
        Self {
            status,
            reason,
            body: body.to_vec(),
            keep_alive,
        }
    }
}

struct InFlightSlot {
    outcome: Mutex<Option<NarinfoResponse>>,
    #[cfg(test)]
    waiters: std::sync::atomic::AtomicUsize,
}

impl InFlightSlot {
    const fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
            #[cfg(test)]
            waiters: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

/// Ensures an in-flight per-hash marker is always removed and waiters are notified,
/// even on early return or panic.
struct InFlightGuard<'a> {
    shared: &'a SharedState,
    hash: String,
    slot: Arc<InFlightSlot>,
    finished: bool,
}

impl<'a> InFlightGuard<'a> {
    fn finish(mut self, response: NarinfoResponse) {
        if let Ok(mut outcome) = self.slot.outcome.lock() {
            *outcome = Some(response);
        }
        self.clear_and_notify();
        self.finished = true;
    }

    fn clear_and_notify(&self) {
        let (lock, cv) = &self.shared.in_flight_nars;
        if let Ok(mut map) = lock.lock() {
            if map
                .get(&self.hash)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.slot))
            {
                map.remove(&self.hash);
            }
            cv.notify_all();
        }
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.clear_and_notify();
        }
    }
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
    https_client: HttpsClient,
    shutdown: AtomicBool,
    seq: AtomicU64,
    staged_nars: Mutex<HashMap<String, StagedNar>>,
    // Lock order whenever both are held: `in_flight_nars.0` before `staged_nars`.
    in_flight_nars: (Mutex<HashMap<String, Arc<InFlightSlot>>>, Condvar),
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
            https_client: HttpsClient::new(),
            shutdown: AtomicBool::new(false),
            seq: AtomicU64::new(0),
            staged_nars: Mutex::new(HashMap::new()),
            in_flight_nars: (Mutex::new(HashMap::new()), Condvar::new()),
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
        self.shared.in_flight_nars.1.notify_all();
        // Wake blocking `accept()` via loopback connect.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        if let Ok(mut map) = self.shared.staged_nars.lock() {
            for (_, staged) in map.drain() {
                let _ = fs::remove_file(staged.path);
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
    if is_head {
        return handle_narinfo_head(hash, stream, shared);
    }

    // Single-flight lookup/coordination for GET: return cached rewritten metadata immediately
    // if already staged, or wait on an active fetch for the same hash.
    let guard = {
        let (lock, cv) = &shared.in_flight_nars;
        let Ok(mut in_flight) = lock.lock() else {
            let _ = write_simple_response(
                stream,
                502,
                "Bad Gateway",
                b"internal proxy lock error\n",
                false,
            );
            return false;
        };

        let cached_narinfo = shared
            .staged_nars
            .lock()
            .ok()
            .and_then(|map| map.get(hash).map(|entry| entry.rewritten_narinfo.clone()));
        if let Some(cached) = cached_narinfo {
            drop(in_flight);
            return write_simple_response(stream, 200, "OK", &cached, false).is_ok();
        }

        if let Some(existing_slot) = in_flight.get(hash).cloned() {
            #[cfg(test)]
            existing_slot.waiters.fetch_add(1, Ordering::Release);
            while in_flight
                .get(hash)
                .is_some_and(|s| Arc::ptr_eq(s, &existing_slot))
                && !shared.shutdown.load(Ordering::Acquire)
            {
                let Ok(wait_res) = cv.wait_timeout(in_flight, SOCKET_POLL_SLICE) else {
                    return false;
                };
                in_flight = wait_res.0;
            }
            drop(in_flight);

            if shared.shutdown.load(Ordering::Acquire) {
                return false;
            }

            let outcome = existing_slot
                .outcome
                .lock()
                .ok()
                .and_then(|guard| guard.clone());
            return match outcome {
                Some(resp) => write_narinfo_response(stream, &resp, false),
                None => {
                    let _ = write_simple_response(
                        stream,
                        502,
                        "Bad Gateway",
                        b"upstream NAR staging failed\n",
                        false,
                    );
                    false
                }
            };
        }

        let slot = Arc::new(InFlightSlot::new());
        in_flight.insert(hash.to_string(), Arc::clone(&slot));
        drop(in_flight);
        InFlightGuard {
            shared,
            hash: hash.to_string(),
            slot,
            finished: false,
        }
    };

    let resp = fetch_and_stage_nar(hash, shared);
    guard.finish(resp.clone());
    write_narinfo_response(stream, &resp, false)
}

fn handle_narinfo_head(hash: &str, stream: &mut TcpStream, shared: &SharedState) -> bool {
    // Fast path: if already staged, return cached rewritten .narinfo length without hitting upstream.
    let cached_len = shared
        .staged_nars
        .lock()
        .ok()
        .and_then(|map| map.get(hash).map(|entry| entry.rewritten_narinfo.len()));
    if let Some(len) = cached_len {
        return write_response_headers(stream, 200, "OK", len)
            .and_then(|()| stream.flush())
            .is_ok();
    }

    // Otherwise fetch and cryptographically verify only the upstream .narinfo (no NAR download).
    match fetch_and_verify_upstream_narinfo(hash, shared) {
        Ok((_, raw_text, _)) => write_response_headers(stream, 200, "OK", raw_text.len())
            .and_then(|()| stream.flush())
            .is_ok(),
        Err(err_resp) => write_narinfo_response(stream, &err_resp, true),
    }
}

fn fetch_and_verify_upstream_narinfo(
    hash: &str,
    shared: &SharedState,
) -> std::result::Result<(String, String, NarInfo), NarinfoResponse> {
    let mut saw_timeout = false;
    let mut saw_upstream_error = false;

    for upstream in &shared.upstreams {
        let base = upstream.trim_end_matches('/');
        if !base.starts_with("https://") {
            saw_upstream_error = true;
            continue;
        }
        let narinfo_url = format!("{base}/{hash}.narinfo");
        let raw_bytes = match shared.https_client.get_bytes(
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
            return Err(NarinfoResponse::error(
                502,
                "Bad Gateway",
                b"invalid utf8 narinfo\n",
                false,
            ));
        };
        let Ok(info) = parse_narinfo(&raw_text) else {
            return Err(NarinfoResponse::error(
                502,
                "Bad Gateway",
                b"invalid narinfo\n",
                false,
            ));
        };

        // 1. Verify upstream Ed25519 signature BEFORE fetching/rewriting NAR or returning 200.
        if info.verify_signature(&shared.trusted_public_keys).is_err() {
            return Err(NarinfoResponse::error(
                502,
                "Bad Gateway",
                b"upstream narinfo signature verification failed\n",
                false,
            ));
        }

        return Ok((base.to_string(), raw_text, info));
    }

    if saw_timeout {
        Err(NarinfoResponse::error(
            504,
            "Gateway Timeout",
            b"upstream timed out\n",
            false,
        ))
    } else if saw_upstream_error {
        Err(NarinfoResponse::error(
            502,
            "Bad Gateway",
            b"upstream cache error\n",
            false,
        ))
    } else {
        Err(NarinfoResponse::error(
            404,
            "Not Found",
            b"not found\n",
            true,
        ))
    }
}

fn fetch_and_stage_nar(hash: &str, shared: &SharedState) -> NarinfoResponse {
    let (base, _, info) = match fetch_and_verify_upstream_narinfo(hash, shared) {
        Ok(verified) => verified,
        Err(err_resp) => return err_resp,
    };

    // 2. Fetch, decompress, rewrite, and hash upstream NAR into a staged temp file.
    let nar_url = if info.url.starts_with("https://") {
        info.url.clone()
    } else {
        format!("{base}/{}", info.url.trim_start_matches('/'))
    };

    let resp_stream = match shared.https_client.get_stream(
        &nar_url,
        shared.ca_bundle.as_deref(),
        PROXY_CONNECT_TIMEOUT,
        PROXY_IDLE_TIMEOUT,
    ) {
        Ok(s) => s,
        Err(HttpsGetError::Timeout(_)) => {
            return NarinfoResponse::error(
                504,
                "Gateway Timeout",
                b"upstream NAR timed out\n",
                false,
            );
        }
        Err(_) => {
            return NarinfoResponse::error(
                502,
                "Bad Gateway",
                b"upstream NAR fetch failed\n",
                false,
            );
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
            return NarinfoResponse::error(
                502,
                "Bad Gateway",
                b"failed to stage rewritten NAR\n",
                false,
            );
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
            return NarinfoResponse::error(
                502,
                "Bad Gateway",
                b"NAR decompression or rewrite failed\n",
                false,
            );
        }
    };

    // 3. Verify pre-rewrite NarHash & NarSize against the signed upstream narinfo.
    if info
        .verify_nar_hash(&stats.orig_sha256, stats.orig_size)
        .is_err()
    {
        let _ = fs::remove_file(&staged_path);
        return NarinfoResponse::error(502, "Bad Gateway", b"upstream NAR hash mismatch\n", false);
    }

    // 4. Render freshly signed rewritten narinfo and register staged NAR + metadata.
    let rewritten = info
        .render_rewritten(
            hash,
            &stats.rewritten_sha256,
            stats.rewritten_size,
            &shared.signer,
        )
        .into_bytes();

    let staged_entry = StagedNar {
        path: staged_path,
        rewritten_narinfo: rewritten.clone(),
    };
    if let Ok(mut map) = shared.staged_nars.lock()
        && let Some(prev) = map.insert(hash.to_string(), staged_entry)
    {
        let _ = fs::remove_file(prev.path);
    }

    NarinfoResponse {
        status: 200,
        reason: "OK",
        body: rewritten,
        keep_alive: true,
    }
}

fn write_narinfo_response(stream: &mut TcpStream, resp: &NarinfoResponse, is_head: bool) -> bool {
    let ok = write_simple_response(stream, resp.status, resp.reason, &resp.body, is_head).is_ok();
    ok && resp.keep_alive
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
            map.get(hash).map(|entry| entry.path.clone())
        } else {
            map.remove(hash).map(|entry| entry.path)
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

fn write_response_headers(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_length: usize,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {content_length}\r\nConnection: keep-alive\r\n\r\n"
    );
    stream.write_all(header.as_bytes())
}

fn write_simple_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
    is_head: bool,
) -> std::io::Result<()> {
    write_response_headers(stream, status, reason, body.len())?;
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
    use std::sync::atomic::AtomicUsize;

    use nixi_core::nixbase32::encode_nixbase32;
    use rcgen::{CertificateParams, DnType, KeyPair, SanType};
    use rustls::ServerConfig;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::nar::NarBuilder;

    type NarRequestHook = Arc<dyn Fn(&str) + Send + Sync>;

    struct MockHttpsCache {
        port: u16,
        ca_path: PathBuf,
        _dir: tempfile::TempDir,
        stop: Arc<AtomicBool>,
        narinfo_requests: Arc<AtomicUsize>,
        nar_requests: Arc<AtomicUsize>,
        bytes_sent: Arc<AtomicU64>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockHttpsCache {
        fn start(routes: HashMap<String, Vec<u8>>) -> Self {
            Self::start_with_hook(routes, None)
        }

        fn start_with_hook(
            routes: HashMap<String, Vec<u8>>,
            on_nar_request: Option<NarRequestHook>,
        ) -> Self {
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
            let narinfo_requests = Arc::new(AtomicUsize::new(0));
            let nar_requests = Arc::new(AtomicUsize::new(0));
            let bytes_sent = Arc::new(AtomicU64::new(0));
            let narinfo_bg = Arc::clone(&narinfo_requests);
            let nar_bg = Arc::clone(&nar_requests);
            let bytes_bg = Arc::clone(&bytes_sent);
            let routes = Arc::new(routes);

            let handle = thread::spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                for stream in listener.incoming().flatten() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    workers.retain(|h| !h.is_finished());
                    let server_cfg = Arc::clone(&server_cfg);
                    let routes = Arc::clone(&routes);
                    let narinfo_bg = Arc::clone(&narinfo_bg);
                    let nar_bg = Arc::clone(&nar_bg);
                    let bytes_bg = Arc::clone(&bytes_bg);
                    let hook = on_nar_request.clone();
                    workers.push(thread::spawn(move || {
                        let Ok(conn) = rustls::ServerConnection::new(server_cfg) else {
                            return;
                        };
                        let mut tls = rustls::StreamOwned::new(conn, stream);
                        let mut buf = [0u8; 4096];
                        let Ok(n) = tls.read(&mut buf) else {
                            return;
                        };
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/")
                            .to_string();
                        if path.ends_with(".narinfo") {
                            narinfo_bg.fetch_add(1, Ordering::Relaxed);
                        } else if path.starts_with("/nar/") {
                            nar_bg.fetch_add(1, Ordering::Relaxed);
                            if let Some(ref h) = hook {
                                h(&path);
                            }
                        }
                        if let Some(body) = routes.get(&path) {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = tls.write_all(resp.as_bytes());
                            let _ = tls.write_all(body);
                            bytes_bg.fetch_add(
                                (resp.len() + body.len()) as u64,
                                Ordering::Relaxed,
                            );
                        } else {
                            let resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = tls.write_all(resp);
                            bytes_bg.fetch_add(resp.len() as u64, Ordering::Relaxed);
                        }
                        let _ = tls.flush();
                    }));
                }
                for w in workers {
                    let _ = w.join();
                }
            });

            Self {
                port,
                ca_path,
                _dir: dir,
                stop,
                narinfo_requests,
                nar_requests,
                bytes_sent,
                handle: Some(handle),
            }
        }

        fn narinfo_requests(&self) -> usize {
            self.narinfo_requests.load(Ordering::Relaxed)
        }

        fn nar_requests(&self) -> usize {
            self.nar_requests.load(Ordering::Relaxed)
        }

        fn bytes_sent(&self) -> u64 {
            self.bytes_sent.load(Ordering::Relaxed)
        }

        fn reset_metrics(&self) {
            self.narinfo_requests.store(0, Ordering::Relaxed);
            self.nar_requests.store(0, Ordering::Relaxed);
            self.bytes_sent.store(0, Ordering::Relaxed);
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

    fn http_request_local(method: &str, port: u16, path: &str) -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&raw[..sep]).to_string();
        let status = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, head, raw[sep + 4..].to_vec())
    }

    fn http_get_local(port: u16, path: &str) -> (u16, Vec<u8>) {
        let (status, _, body) = http_request_local("GET", port, path);
        (status, body)
    }

    fn http_head_local(port: u16, path: &str) -> (u16, String, Vec<u8>) {
        http_request_local("HEAD", port, path)
    }

    fn parse_content_length(headers: &str) -> Option<usize> {
        headers.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
    }

    fn list_staging_files(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect()
    }

    fn build_signed_package(
        upstream_key: &SessionSigningKey,
        hash: &str,
        name: &str,
        payload: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let nar = NarBuilder::single_regular(true, payload);
        let digest: [u8; 32] = Sha256::digest(&nar).into();
        let nar_hash_str = format!("sha256:{}", encode_nixbase32(&digest));
        let store_path = format!("/nix/store/{hash}-{name}");
        let fp = format!("1;{store_path};{nar_hash_str};{};", nar.len());
        let sig = upstream_key.sign_fingerprint(&fp);
        let narinfo = format!(
            "StorePath: {store_path}\n\
             URL: nar/{hash}.nar\n\
             Compression: none\n\
             NarHash: {nar_hash_str}\n\
             NarSize: {}\n\
             Sig: {sig}\n",
            nar.len()
        );
        (narinfo.into_bytes(), nar)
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

    struct CountingMockHttpsCache {
        port: u16,
        ca_path: PathBuf,
        _dir: tempfile::TempDir,
        handshakes: Arc<std::sync::atomic::AtomicUsize>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl CountingMockHttpsCache {
        fn start(routes: HashMap<String, Vec<u8>>, keep_alive: bool) -> Self {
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
            let handshakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let hs_bg = Arc::clone(&handshakes);
            let stop_bg = Arc::clone(&stop);
            let routes = Arc::new(routes);

            let handle = thread::spawn(move || {
                let mut workers = Vec::new();
                for stream in listener.incoming().flatten() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    hs_bg.fetch_add(1, Ordering::AcqRel);
                    let cfg = Arc::clone(&server_cfg);
                    let r = Arc::clone(&routes);
                    let s_bg = Arc::clone(&stop_bg);
                    workers.push(thread::spawn(move || {
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                            return;
                        };
                        let mut tls = rustls::StreamOwned::new(conn, stream);
                        loop {
                            if s_bg.load(Ordering::Acquire) {
                                break;
                            }
                            let mut raw = Vec::new();
                            let mut b = [0u8; 1];
                            let mut got_headers = false;
                            loop {
                                if s_bg.load(Ordering::Acquire) {
                                    break;
                                }
                                match tls.read(&mut b) {
                                    Ok(0) => break,
                                    Ok(_) => {
                                        raw.push(b[0]);
                                        if raw.ends_with(b"\r\n\r\n") {
                                            got_headers = true;
                                            break;
                                        }
                                    }
                                    Err(e)
                                        if e.kind() == std::io::ErrorKind::WouldBlock
                                            || e.kind() == std::io::ErrorKind::TimedOut =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                            }
                            if !got_headers {
                                break;
                            }
                            let req = String::from_utf8_lossy(&raw);
                            let path = req
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/");
                            let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
                            if let Some(body) = r.get(path) {
                                let mut resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
                                    body.len()
                                )
                                .into_bytes();
                                resp.extend_from_slice(body);
                                let _ = tls.write_all(&resp);
                            } else {
                                let resp = format!(
                                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                                );
                                let _ = tls.write_all(resp.as_bytes());
                            }
                            let _ = tls.flush();
                            if !keep_alive {
                                break;
                            }
                        }
                    }));
                }
                for w in workers {
                    let _ = w.join();
                }
            });

            Self {
                port,
                ca_path,
                _dir: dir,
                handshakes,
                stop,
                handle: Some(handle),
            }
        }

        fn handshake_count(&self) -> usize {
            self.handshakes.load(Ordering::Acquire)
        }
    }

    impl Drop for CountingMockHttpsCache {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    #[test]
    fn multi_path_rewrite_substitution_reuses_pooled_tls_connections() {
        const NUM_PATHS: usize = 24;
        const WORKERS: usize = 4;

        let upstream_key = SessionSigningKey::generate().unwrap();
        let mut routes = HashMap::new();
        let mut hashes = Vec::with_capacity(NUM_PATHS);

        for i in 0..NUM_PATHS {
            let hash = format!("{i:032x}");
            let payload = format!("#!/nix/store/{hash}-tool-{i}\n");
            let nar = NarBuilder::single_regular(true, payload.as_bytes());
            let digest: [u8; 32] = Sha256::digest(&nar).into();
            let nar_hash_str = format!("sha256:{}", encode_nixbase32(&digest));
            let store_path = format!("/nix/store/{hash}-tool-{i}");
            let fp = format!("1;{store_path};{nar_hash_str};{};", nar.len());
            let sig = upstream_key.sign_fingerprint(&fp);
            let narinfo = format!(
                "StorePath: {store_path}\n\
                 URL: nar/{hash}.nar\n\
                 Compression: none\n\
                 NarHash: {nar_hash_str}\n\
                 NarSize: {}\n\
                 Sig: {sig}\n",
                nar.len()
            );
            routes.insert(format!("/{hash}.narinfo"), narinfo.into_bytes());
            routes.insert(format!("/nar/{hash}.nar"), nar);
            hashes.push(hash);
        }

        let run_workload = |keep_alive: bool| -> (usize, Duration) {
            let cache = CountingMockHttpsCache::start(routes.clone(), keep_alive);
            let stage = tempfile::tempdir().unwrap();
            let proxy = RewriteProxy::start(RewriteProxyConfig {
                target_prefix: *b"/tmp/nPool",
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
            let proxy_port = proxy.port();
            let start = Instant::now();

            let chunk_size = NUM_PATHS / WORKERS;
            let mut handles = Vec::with_capacity(WORKERS);
            for w in 0..WORKERS {
                let slice = hashes[w * chunk_size..(w + 1) * chunk_size].to_vec();
                let tok = token.clone();
                handles.push(thread::spawn(move || {
                    for h in slice {
                        let (st, _) = http_get_local(proxy_port, &format!("/{tok}/{h}.narinfo"));
                        assert_eq!(st, 200);
                        let (st, nar_body) =
                            http_get_local(proxy_port, &format!("/{tok}/nar/{h}.nar"));
                        assert_eq!(st, 200);
                        assert!(nar_body.windows(10).any(|win| win == b"/tmp/nPool"));
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }

            let elapsed = start.elapsed();
            let hs = cache.handshake_count();
            (hs, elapsed)
        };

        let (unpooled_hs, unpooled_elapsed) = run_workload(false);
        let (pooled_hs, pooled_elapsed) = run_workload(true);

        eprintln!(
            "rewrite substitution ({NUM_PATHS} paths, {WORKERS} workers): \
             unpooled={unpooled_hs} handshakes in {unpooled_elapsed:?}, \
             pooled={pooled_hs} handshakes in {pooled_elapsed:?}"
        );

        assert_eq!(
            unpooled_hs,
            NUM_PATHS * 2,
            "unpooled Connection: close baseline should perform 2N handshakes"
        );
        assert!(
            pooled_hs <= WORKERS,
            "pooled keep-alive should perform at most active worker concurrency ({WORKERS} <= {MAX_CONCURRENT_CONNS}) handshakes, got {pooled_hs}"
        );
    }

    #[test]
    fn head_narinfo_short_circuits_without_nar_download_or_staging() {
        let upstream_key = SessionSigningKey::generate().unwrap();
        let hash = "33333333333333333333333333333333";
        let bad_sig_hash = "44444444444444444444444444444444";
        let missing_hash = "55555555555555555555555555555555";

        let (valid_narinfo, valid_nar) = build_signed_package(
            &upstream_key,
            hash,
            "head-pkg",
            b"#!/nix/store/33333333333333333333333333333333-sh\n",
        );
        let bad_sig_narinfo = format!(
            "StorePath: /nix/store/{bad_sig_hash}-evil\n\
             URL: nar/{bad_sig_hash}.nar\n\
             Compression: none\n\
             NarHash: sha256:{}\n\
             NarSize: {}\n\
             Sig: nixi-rewrite-1:{}\n",
            encode_nixbase32(&[0u8; 32]),
            valid_nar.len(),
            nixi_core::nixbase32::base64_encode(&[0u8; 64])
        );

        let mut routes = HashMap::new();
        routes.insert(format!("/{hash}.narinfo"), valid_narinfo);
        routes.insert(format!("/nar/{hash}.nar"), valid_nar);
        routes.insert(
            format!("/{bad_sig_hash}.narinfo"),
            bad_sig_narinfo.into_bytes(),
        );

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

        // Validly signed upstream .narinfo -> HEAD returns 200 with no body, 0 NAR fetches, empty staging_dir.
        let (st, _, body) = http_head_local(proxy.port(), &format!("/{token}/{hash}.narinfo"));
        assert_eq!(st, 200);
        assert!(body.is_empty());
        assert_eq!(cache.narinfo_requests(), 1);
        assert_eq!(cache.nar_requests(), 0);
        assert!(list_staging_files(stage.path()).is_empty());

        // Bad signature -> HEAD returns 502 with 0 NAR fetches and empty staging_dir.
        let (st, _, body) =
            http_head_local(proxy.port(), &format!("/{token}/{bad_sig_hash}.narinfo"));
        assert_eq!(st, 502);
        assert!(body.is_empty());
        assert_eq!(cache.nar_requests(), 0);
        assert!(list_staging_files(stage.path()).is_empty());

        // Missing hash -> HEAD returns 404 with 0 NAR fetches and empty staging_dir.
        let (st, _, body) =
            http_head_local(proxy.port(), &format!("/{token}/{missing_hash}.narinfo"));
        assert_eq!(st, 404);
        assert!(body.is_empty());
        assert_eq!(cache.nar_requests(), 0);
        assert!(list_staging_files(stage.path()).is_empty());

        // Now stage via GET, then issue HEAD again: must hit staged_nars cache (0 new upstream requests)
        // and return the cached rewritten .narinfo length.
        let (st, get_body) = http_get_local(proxy.port(), &format!("/{token}/{hash}.narinfo"));
        assert_eq!(st, 200);
        let narinfo_reqs_after_get = cache.narinfo_requests();
        let nar_reqs_after_get = cache.nar_requests();
        assert_eq!(nar_reqs_after_get, 1);

        let (st, head_headers, head_body) =
            http_head_local(proxy.port(), &format!("/{token}/{hash}.narinfo"));
        assert_eq!(st, 200);
        assert!(head_body.is_empty());
        assert_eq!(parse_content_length(&head_headers), Some(get_body.len()));
        assert_eq!(cache.narinfo_requests(), narinfo_reqs_after_get);
        assert_eq!(cache.nar_requests(), nar_reqs_after_get);
    }

    #[test]
    fn repeat_get_narinfo_serves_cached_metadata_without_refetching_or_overwriting() {
        let upstream_key = SessionSigningKey::generate().unwrap();
        let hash = "66666666666666666666666666666666";
        let (narinfo, nar) = build_signed_package(
            &upstream_key,
            hash,
            "repeat-pkg",
            b"#!/nix/store/66666666666666666666666666666666-sh\n",
        );

        let mut routes = HashMap::new();
        routes.insert(format!("/{hash}.narinfo"), narinfo);
        routes.insert(format!("/nar/{hash}.nar"), nar);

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

        let (st1, body1) = http_get_local(proxy.port(), &format!("/{token}/{hash}.narinfo"));
        assert_eq!(st1, 200);
        let staged_after_first = list_staging_files(stage.path());
        assert_eq!(staged_after_first.len(), 1);
        let first_path = staged_after_first[0].clone();

        let (st2, body2) = http_get_local(proxy.port(), &format!("/{token}/{hash}.narinfo"));
        assert_eq!(st2, 200);
        assert_eq!(body1, body2);
        assert_eq!(cache.narinfo_requests(), 1);
        assert_eq!(cache.nar_requests(), 1);

        // Staged file must not have been overwritten or replaced with a new sequence path.
        let staged_after_second = list_staging_files(stage.path());
        assert_eq!(staged_after_second, vec![first_path]);

        // HEAD /nar/<hash>.nar must return 200 headers without evicting the staged file.
        let (head_nar_st, _, head_nar_body) =
            http_head_local(proxy.port(), &format!("/{token}/nar/{hash}.nar"));
        assert_eq!(head_nar_st, 200);
        assert!(head_nar_body.is_empty());
        assert_eq!(list_staging_files(stage.path()).len(), 1);

        // GET /nar/<hash>.nar serves the rewritten NAR and evicts it immediately.
        let (nar_st, nar_body) = http_get_local(proxy.port(), &format!("/{token}/nar/{hash}.nar"));
        assert_eq!(nar_st, 200);
        assert!(nar_body.windows(10).any(|w| w == b"/tmp/nAbCd"));
        assert!(nar_body.windows(10).all(|w| w != b"/nix/store"));
        assert!(list_staging_files(stage.path()).is_empty());

        let (evicted_st, _) = http_get_local(proxy.port(), &format!("/{token}/nar/{hash}.nar"));
        assert_eq!(evicted_st, 404);
    }

    #[test]
    fn concurrent_get_narinfo_single_flights_upstream_fetch() {
        let upstream_key = SessionSigningKey::generate().unwrap();
        let hash = "77777777777777777777777777777777";
        let (narinfo, nar) = build_signed_package(
            &upstream_key,
            hash,
            "concurrent-pkg",
            b"#!/nix/store/77777777777777777777777777777777-sh\n",
        );

        let mut routes = HashMap::new();
        routes.insert(format!("/{hash}.narinfo"), narinfo);
        routes.insert(format!("/nar/{hash}.nar"), nar);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let hook: NarRequestHook = Arc::new(move |_| {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
        });

        let cache = MockHttpsCache::start_with_hook(routes, Some(hook));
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
        let port = proxy.port();
        let req_path = format!("/{token}/{hash}.narinfo");

        let path_a = req_path.clone();
        let t_a = thread::spawn(move || http_get_local(port, &path_a));

        // Wait until request A is actively downloading the upstream NAR.
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("leader should reach upstream NAR fetch");

        let path_b = req_path;
        let t_b = thread::spawn(move || http_get_local(port, &path_b));

        // Wait deterministically until request B registers as a waiter on the in-flight slot.
        let wait_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let has_waiter = proxy
                .shared
                .in_flight_nars
                .0
                .lock()
                .unwrap()
                .get(hash)
                .is_some_and(|slot| slot.waiters.load(Ordering::Acquire) >= 1);
            if has_waiter {
                break;
            }
            assert!(
                Instant::now() < wait_deadline,
                "follower request did not join in-flight slot in time"
            );
            thread::yield_now();
        }

        // Release the upstream NAR download; both requests must complete with identical payloads.
        release_tx.send(()).unwrap();
        let (st_a, body_a) = t_a.join().unwrap();
        let (st_b, body_b) = t_b.join().unwrap();

        assert_eq!(st_a, 200);
        assert_eq!(st_b, 200);
        assert_eq!(body_a, body_b);
        assert_eq!(cache.narinfo_requests(), 1);
        assert_eq!(cache.nar_requests(), 1);
        assert_eq!(list_staging_files(stage.path()).len(), 1);

        // Consume staged NAR and verify zero orphaned temp files remain.
        let (nar_st, _) = http_get_local(port, &format!("/{token}/nar/{hash}.nar"));
        assert_eq!(nar_st, 200);
        assert!(list_staging_files(stage.path()).is_empty());
    }

    #[test]
    fn concurrent_get_narinfo_propagates_failure_cleanly() {
        let upstream_key = SessionSigningKey::generate().unwrap();
        let hash = "88888888888888888888888888888888";
        let (narinfo, mut tampered_nar) = build_signed_package(
            &upstream_key,
            hash,
            "tampered-concurrent",
            b"#!/nix/store/88888888888888888888888888888888-sh\n",
        );
        if let Some(last) = tampered_nar.last_mut() {
            *last ^= 0xFF;
        }

        let mut routes = HashMap::new();
        routes.insert(format!("/{hash}.narinfo"), narinfo);
        routes.insert(format!("/nar/{hash}.nar"), tampered_nar);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let hook: NarRequestHook = Arc::new(move |_| {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
        });

        let cache = MockHttpsCache::start_with_hook(routes, Some(hook));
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
        let port = proxy.port();
        let req_path = format!("/{token}/{hash}.narinfo");

        let path_a = req_path.clone();
        let t_a = thread::spawn(move || http_get_local(port, &path_a));

        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("leader should reach upstream NAR fetch");

        let path_b = req_path;
        let t_b = thread::spawn(move || http_get_local(port, &path_b));

        let wait_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let has_waiter = proxy
                .shared
                .in_flight_nars
                .0
                .lock()
                .unwrap()
                .get(hash)
                .is_some_and(|slot| slot.waiters.load(Ordering::Acquire) >= 1);
            if has_waiter {
                break;
            }
            assert!(
                Instant::now() < wait_deadline,
                "follower request did not join in-flight slot in time"
            );
            thread::yield_now();
        }

        release_tx.send(()).unwrap();
        let (st_a, _) = t_a.join().unwrap();
        let (st_b, _) = t_b.join().unwrap();

        assert_eq!(st_a, 502);
        assert_eq!(st_b, 502);
        assert_eq!(cache.nar_requests(), 1);
        assert!(list_staging_files(stage.path()).is_empty());
        assert!(proxy.shared.in_flight_nars.0.lock().unwrap().is_empty());
    }

    #[test]
    fn benchmark_head_and_repeat_get_workloads() {
        let upstream_key = SessionSigningKey::generate().unwrap();
        let hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut payload = vec![b'X'; 512 * 1024];
        payload[..43].copy_from_slice(b"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let (narinfo, nar) = build_signed_package(&upstream_key, hash, "bench-pkg", &payload);

        let mut routes = HashMap::new();
        routes.insert(format!("/{hash}.narinfo"), narinfo);
        routes.insert(format!("/nar/{hash}.nar"), nar);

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

        const ITERATIONS: usize = 5;

        // Workload 1: N HEAD probes for an uncached hash.
        cache.reset_metrics();
        let head_start = Instant::now();
        for _ in 0..ITERATIONS {
            let (st, _, body) = http_head_local(proxy.port(), &format!("/{token}/{hash}.narinfo"));
            assert_eq!(st, 200);
            assert!(body.is_empty());
        }
        let head_elapsed = head_start.elapsed();
        let head_nar_reqs = cache.nar_requests();
        let head_bytes = cache.bytes_sent();
        let head_staged = list_staging_files(stage.path()).len();
        eprintln!(
            "[BENCH HEAD x{ITERATIONS}] nar_requests={head_nar_reqs} bytes_sent={head_bytes} staged_files={head_staged} elapsed_ms={:.2}",
            head_elapsed.as_secs_f64() * 1000.0
        );

        // Workload 2: N repeat GET lookups for the same hash.
        cache.reset_metrics();
        let get_start = Instant::now();
        for _ in 0..ITERATIONS {
            let (st, body) = http_get_local(proxy.port(), &format!("/{token}/{hash}.narinfo"));
            assert_eq!(st, 200);
            assert!(!body.is_empty());
        }
        let get_elapsed = get_start.elapsed();
        let get_nar_reqs = cache.nar_requests();
        let get_bytes = cache.bytes_sent();
        let get_staged = list_staging_files(stage.path()).len();
        eprintln!(
            "[BENCH REPEAT GET x{ITERATIONS}] nar_requests={get_nar_reqs} bytes_sent={get_bytes} staged_files={get_staged} elapsed_ms={:.2}",
            get_elapsed.as_secs_f64() * 1000.0
        );

        assert_eq!(head_nar_reqs, 0, "HEAD probes must not fetch upstream NARs");
        assert_eq!(head_staged, 0, "HEAD probes must leave staging_dir empty");
        assert_eq!(
            get_nar_reqs, 1,
            "repeat GET lookups must fetch upstream NAR only once"
        );
        assert_eq!(get_staged, 1, "repeat GET lookups must stage one file");
    }
}

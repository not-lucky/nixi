//! Proxy discovery, CA bundle resolution, and direct strict-TLS HTTPS client (`specs/01` §2, `02` §9).
//!
//! Uses `rustls` (`ring` provider) directly over `std::net::TcpStream` rather than pulling in a
//! full HTTP client stack, enforcing full certificate-chain and hostname verification on every
//! connection and redirect hop.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, Once, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use nixi_core::nixbase32::base64_encode;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};

/// Default timeout for `nixi doctor` `cache.nixos.org` HTTPS `HEAD` probe (`specs/01` §8).
pub const DOCTOR_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// Default connect timeout for upstream `rewrite` substituter proxy fetches (`specs/01` §8).
pub const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default idle read timeout for upstream `rewrite` substituter proxy fetches (`specs/01` §8).
pub const PROXY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default manifest fetch timeout for `nixi update` (`specs/01` §8).
pub const UPDATE_MANIFEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Default idle read timeout for `nixi update` binary downloads (`specs/01` §8).
pub const UPDATE_DOWNLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_REDIRECT_HOPS: usize = 5;
const MAX_TRAILER_BYTES: usize = 16 * 1024;
const MAX_CA_CACHE_ENTRIES: usize = 64;
const DEFAULT_MAX_IDLE_PER_ORIGIN: usize = 16;
const DEFAULT_MAX_IDLE_TOTAL: usize = 64;
const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(60);

/// Canonical host Linux CA trust store locations probed when `NIX_SSL_CERT_FILE`/`SSL_CERT_FILE` are unset.
const HOST_CA_CANDIDATES: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

#[allow(unsafe_code)] // Scoped strictly to getifaddrs(3)/freeifaddrs(3) interface enumeration.
mod sys {
    struct IfAddrsGuard(*mut libc::ifaddrs);

    impl Drop for IfAddrsGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `libc::getifaddrs` and is freed exactly once.
                unsafe {
                    libc::freeifaddrs(self.0);
                }
            }
        }
    }

    pub fn has_non_loopback_network_interface() -> bool {
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `&raw mut addrs` is a valid aligned out-pointer for `libc::getifaddrs`.
        if unsafe { libc::getifaddrs(&raw mut addrs) } != 0 {
            return true;
        }
        let _guard = IfAddrsGuard(addrs);

        let mut cur = addrs;
        while !cur.is_null() {
            // SAFETY: `cur` is a non-null node in the linked list returned by `getifaddrs`.
            let ifa = unsafe { &*cur };
            if !ifa.ifa_addr.is_null() {
                // SAFETY: `ifa.ifa_addr` is a valid `sockaddr` pointer for this interface entry.
                let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
                if family == libc::AF_INET {
                    // SAFETY: `family == AF_INET` guarantees `ifa_addr` points to a `sockaddr_in`.
                    let sin = unsafe {
                        std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>())
                    };
                    if u32::from_be(sin.sin_addr.s_addr) != libc::INADDR_LOOPBACK {
                        return true;
                    }
                } else if family == libc::AF_INET6 {
                    // SAFETY: `family == AF_INET6` guarantees `ifa_addr` points to a `sockaddr_in6`.
                    let sin6 = unsafe {
                        std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in6>())
                    };
                    let segs = sin6.sin6_addr.s6_addr;
                    let is_loopback = segs == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
                    let is_link_local = segs[0] == 0xfe && (segs[1] & 0xc0) == 0x80;
                    if !is_loopback && !is_link_local {
                        return true;
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        false
    }
}

/// Returns `true` if the host exposes at least one non-loopback IPv4 or non-loopback/non-link-local
/// IPv6 address via `getifaddrs(3)` (mirroring Nix 2.36.0's `haveInternet()` check).
///
/// Returns `true` if `getifaddrs(3)` fails, matching Nix's fail-open behavior.
#[must_use]
pub fn has_non_loopback_network_interface() -> bool {
    sys::has_non_loopback_network_interface()
}

static CRYPTO_PROVIDER_INIT: Once = Once::new();

#[allow(deprecated)] // rustls 0.23.48 deprecates ring in favor of aws-lc-rs, which requires cmake/C++ on musl.
pub fn ensure_ring_provider() {
    CRYPTO_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Discovered proxy configuration from standard environment variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyEnv {
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub all_proxy: Option<String>,
    pub no_proxy: Option<String>,
}

impl ProxyEnv {
    /// Reads proxy environment variables (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY` and lowercase).
    #[must_use]
    pub fn from_env() -> Self {
        let first = |upper: &str, lower: &str| {
            std::env::var(upper)
                .ok()
                .filter(|v| !v.is_empty())
                .or_else(|| std::env::var(lower).ok().filter(|v| !v.is_empty()))
        };
        Self {
            http_proxy: first("HTTP_PROXY", "http_proxy"),
            https_proxy: first("HTTPS_PROXY", "https_proxy"),
            all_proxy: first("ALL_PROXY", "all_proxy"),
            no_proxy: first("NO_PROXY", "no_proxy"),
        }
    }

    /// Returns `true` if `host` is matched by `NO_PROXY`.
    #[must_use]
    pub fn bypasses_host(&self, host: &str) -> bool {
        let Some(no_proxy) = &self.no_proxy else {
            return false;
        };
        let host_lower = host.to_ascii_lowercase();
        for entry in no_proxy.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if entry == "*" {
                return true;
            }
            let pat = entry.trim_start_matches('.').to_ascii_lowercase();
            let pat_host = pat.split(':').next().unwrap_or(&pat);
            if host_lower == pat_host || host_lower.ends_with(&format!(".{pat_host}")) {
                return true;
            }
        }
        false
    }
}

/// Resolves the effective CA bundle path in strict priority order (`specs/02-architecture.md` §9):
/// `NIX_SSL_CERT_FILE` -> `SSL_CERT_FILE` -> host trust store -> `fallback_ca_bundle`.
#[must_use]
pub fn resolve_ca_bundle(fallback_ca_bundle: Option<&Path>) -> Option<PathBuf> {
    for var in ["NIX_SSL_CERT_FILE", "SSL_CERT_FILE"] {
        if let Some(val) = std::env::var_os(var)
            && !val.is_empty()
        {
            return Some(PathBuf::from(val));
        }
    }
    discover_host_ca_bundle(fallback_ca_bundle)
}

/// Discovers the auto-detected host CA bundle or falls back to the embedded `ca-bundle.crt`.
#[must_use]
pub fn discover_host_ca_bundle(fallback_ca_bundle: Option<&Path>) -> Option<PathBuf> {
    for candidate in HOST_CA_CANDIDATES {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    fallback_ca_bundle
        .filter(|p| p.is_file())
        .map(Path::to_path_buf)
}

/// Classification of the strict-TLS HTTPS `HEAD` probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpsProbeOutcome {
    /// Server responded over a verified TLS connection.
    Reachable { status: u16 },
    /// Host appears offline, DNS failed, or connection timed out.
    OfflineOrDns(String),
    /// Strict TLS certificate chain or hostname verification failed (e.g., corporate MITM without CA).
    TlsVerificationFailed(String),
}

/// Error returned by streaming strict-TLS HTTPS GET requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpsGetError {
    /// Strict TLS certificate/hostname verification failed (maps to exit code `4`).
    TlsVerificationFailed(String),
    /// Connection or idle read timed out (maps to HTTP `504` in proxy).
    Timeout(String),
    /// Non-2xx HTTP status code.
    HttpStatus(u16),
    /// DNS, connection refused, or protocol error.
    Network(String),
}

/// Streaming HTTPS response body that owns its `BufReader<StreamOwned<...>>` so zero buffered
/// bytes are discarded after header parsing.
///
/// For keep-alive responses framed with `Content-Length` or `Transfer-Encoding: chunked`, the
/// underlying TLS socket is returned to the originating [`HttpsClient`] pool only when the body is
/// read cleanly to EOF with zero buffered trailing bytes. Dropping the stream early, encountering
/// an I/O error, or reading an `UntilEof` body closes and discards the socket.
pub struct HttpsResponseStream {
    pub status: u16,
    pub content_length: Option<u64>,
    body: HttpsBodyKind,
    pool_return: Option<PoolReturn>,
}

struct PoolReturn {
    pool: Arc<ConnectionPool>,
    key: PoolKey,
}

enum HttpsBodyKind {
    ContentLength {
        reader: BufReader<StreamOwned<ClientConnection, TcpStream>>,
        remaining: u64,
    },
    Chunked {
        reader: BufReader<StreamOwned<ClientConnection, TcpStream>>,
        chunk_remaining: usize,
    },
    UntilEof {
        reader: BufReader<StreamOwned<ClientConnection, TcpStream>>,
    },
    Done,
}

impl HttpsResponseStream {
    fn finish_and_maybe_return(&mut self) {
        let prev = std::mem::replace(&mut self.body, HttpsBodyKind::Done);
        let Some(ret) = self.pool_return.take() else {
            return;
        };
        let reader = match prev {
            HttpsBodyKind::ContentLength { reader, .. } | HttpsBodyKind::Chunked { reader, .. } => {
                reader
            }
            HttpsBodyKind::UntilEof { .. } | HttpsBodyKind::Done => return,
        };
        // Only pool sockets with zero unexpected trailing bytes left in the read buffer.
        if reader.buffer().is_empty() {
            ret.pool.put(ret.key, reader.into_inner());
        }
    }

    fn discard_pool_return(&mut self) {
        self.pool_return = None;
    }
}

impl Read for HttpsResponseStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match &mut self.body {
            HttpsBodyKind::Done => Ok(0),
            HttpsBodyKind::ContentLength { reader, remaining } => {
                if *remaining == 0 {
                    self.finish_and_maybe_return();
                    return Ok(0);
                }
                let max_read = (buf.len() as u64).min(*remaining) as usize;
                let n = match reader.read(&mut buf[..max_read]) {
                    Ok(n) => n,
                    Err(e) => {
                        self.discard_pool_return();
                        return Err(e);
                    }
                };
                if n == 0 {
                    // Premature EOF before declared Content-Length: never reuse this socket.
                    self.discard_pool_return();
                    self.body = HttpsBodyKind::Done;
                    return Ok(0);
                }
                *remaining = remaining.saturating_sub(n as u64);
                if *remaining == 0 {
                    self.finish_and_maybe_return();
                }
                Ok(n)
            }
            HttpsBodyKind::UntilEof { reader } => reader.read(buf),
            HttpsBodyKind::Chunked {
                reader,
                chunk_remaining,
            } => {
                if *chunk_remaining == 0 {
                    let mut size_line = String::new();
                    let n = match reader.read_line(&mut size_line) {
                        Ok(n) => n,
                        Err(e) => {
                            self.discard_pool_return();
                            return Err(e);
                        }
                    };
                    if n == 0 {
                        // Premature EOF before terminating 0-length chunk.
                        self.discard_pool_return();
                        self.body = HttpsBodyKind::Done;
                        return Ok(0);
                    }
                    let hex_part = size_line.split(';').next().unwrap_or("").trim();
                    let Ok(size) = usize::from_str_radix(hex_part, 16) else {
                        self.discard_pool_return();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid HTTP chunk size",
                        ));
                    };
                    if size == 0 {
                        // Drain optional chunked trailer headers up to the final empty line so
                        // the socket is cleanly positioned for a subsequent HTTP/1.1 request.
                        let mut trailer = String::new();
                        let mut trailer_bytes = 0usize;
                        let mut clean_end = false;
                        loop {
                            trailer.clear();
                            let tn = match reader.read_line(&mut trailer) {
                                Ok(tn) => tn,
                                Err(e) => {
                                    self.discard_pool_return();
                                    return Err(e);
                                }
                            };
                            trailer_bytes += tn;
                            if tn == 0 || trailer_bytes > MAX_TRAILER_BYTES {
                                break;
                            }
                            if trailer == "\r\n" || trailer == "\n" {
                                clean_end = true;
                                break;
                            }
                        }
                        if clean_end {
                            self.finish_and_maybe_return();
                        } else {
                            self.discard_pool_return();
                            self.body = HttpsBodyKind::Done;
                        }
                        return Ok(0);
                    }
                    *chunk_remaining = size;
                }
                let max_read = buf.len().min(*chunk_remaining);
                let n = match reader.read(&mut buf[..max_read]) {
                    Ok(n) => n,
                    Err(e) => {
                        self.discard_pool_return();
                        return Err(e);
                    }
                };
                if n == 0 {
                    // Premature EOF mid-chunk.
                    self.discard_pool_return();
                    self.body = HttpsBodyKind::Done;
                    return Ok(0);
                }
                *chunk_remaining = chunk_remaining.saturating_sub(n);
                if *chunk_remaining == 0 {
                    // Consume trailing CRLF after chunk body.
                    let mut crlf = String::new();
                    match reader.read_line(&mut crlf) {
                        Ok(rn) if rn > 0 && (crlf == "\r\n" || crlf == "\n") => {}
                        _ => {
                            self.discard_pool_return();
                        }
                    }
                }
                Ok(n)
            }
        }
    }
}

struct ParsedHttpsUrl<'a> {
    host: &'a str,
    port: u16,
    path: &'a str,
}

fn parse_https_url(url: &str) -> Result<ParsedHttpsUrl<'_>, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("URL must use https:// scheme: '{url}'"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(bracket_end) = authority.find(']') {
        let h = authority
            .strip_prefix('[')
            .and_then(|s| s.get(..bracket_end - 1))
            .ok_or_else(|| format!("invalid IPv6 host in '{url}'"))?;
        let p = authority
            .get(bracket_end + 1..)
            .and_then(|s| s.strip_prefix(':'))
            .map(|p| {
                p.parse::<u16>()
                    .map_err(|_| format!("invalid port in '{url}'"))
            })
            .transpose()?
            .unwrap_or(443);
        (h, p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in '{url}'"))?;
        (h, p)
    } else {
        (authority, 443)
    };
    if host.is_empty() {
        return Err(format!("empty host in '{url}'"));
    }
    Ok(ParsedHttpsUrl { host, port, path })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CaBundleFingerprint {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl CaBundleFingerprint {
    fn from_path(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("cannot open CA bundle '{}': {e}", path.display()))?;
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
            #[cfg(unix)]
            ctime: meta.ctime(),
            #[cfg(unix)]
            ctime_nsec: meta.ctime_nsec(),
        })
    }
}

type CaConfigCacheMap = HashMap<PathBuf, (CaBundleFingerprint, Arc<ClientConfig>)>;

static CLIENT_CONFIG_CACHE: OnceLock<Mutex<CaConfigCacheMap>> = OnceLock::new();

#[cfg(test)]
static CA_BUNDLE_PARSE_COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn load_cached_client_config(
    ca_bundle_path: &Path,
) -> Result<(Arc<ClientConfig>, CaBundleFingerprint), String> {
    ensure_ring_provider();
    let fingerprint = CaBundleFingerprint::from_path(ca_bundle_path)?;
    let cache = CLIENT_CONFIG_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = lock_unpoisoned(cache);
        if let Some((cached_fp, cfg)) = guard.get(ca_bundle_path)
            && *cached_fp == fingerprint
        {
            return Ok((Arc::clone(cfg), fingerprint));
        }
    }

    let root_store = load_root_store(ca_bundle_path)?;
    #[cfg(test)]
    {
        let counts = CA_BUNDLE_PARSE_COUNTS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = lock_unpoisoned(counts);
        *guard.entry(ca_bundle_path.to_path_buf()).or_insert(0) += 1;
    }

    let cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );

    let mut guard = lock_unpoisoned(cache);
    if guard.len() >= MAX_CA_CACHE_ENTRIES && !guard.contains_key(ca_bundle_path) {
        guard.clear();
    }
    guard.insert(
        ca_bundle_path.to_path_buf(),
        (fingerprint.clone(), Arc::clone(&cfg)),
    );
    Ok((cfg, fingerprint))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ProxyMode {
    Direct,
    HttpProxy(String),
}

impl ProxyMode {
    fn from_env_for_host(proxy_env: &ProxyEnv, host: &str) -> Self {
        if !proxy_env.bypasses_host(host)
            && let Some(proxy_url) = proxy_env
                .https_proxy
                .as_deref()
                .or(proxy_env.http_proxy.as_deref())
        {
            Self::HttpProxy(proxy_url.to_string())
        } else {
            Self::Direct
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    host: String,
    port: u16,
    proxy_mode: ProxyMode,
    ca_bundle_path: PathBuf,
    ca_fingerprint: CaBundleFingerprint,
}

struct PooledStream {
    stream: StreamOwned<ClientConnection, TcpStream>,
    idle_since: Instant,
}

struct ConnectionPool {
    max_idle_per_origin: usize,
    max_idle_total: usize,
    idle_ttl: Duration,
    entries: Mutex<HashMap<PoolKey, VecDeque<PooledStream>>>,
}

impl ConnectionPool {
    fn new(max_idle_per_origin: usize, max_idle_total: usize, idle_ttl: Duration) -> Self {
        Self {
            max_idle_per_origin,
            max_idle_total,
            idle_ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn take(&self, key: &PoolKey) -> Option<StreamOwned<ClientConnection, TcpStream>> {
        if self.max_idle_per_origin == 0 {
            return None;
        }
        let now = Instant::now();
        let mut map = lock_unpoisoned(&self.entries);
        let queue = map.get_mut(key)?;
        while let Some(front) = queue.front() {
            if now.saturating_duration_since(front.idle_since) > self.idle_ttl {
                queue.pop_front();
            } else {
                break;
            }
        }
        // Pop LIFO so the warmest socket is reused first while older sockets age out.
        let picked = queue.pop_back().map(|p| p.stream);
        if queue.is_empty() {
            map.remove(key);
        }
        picked
    }

    fn put(&self, key: PoolKey, stream: StreamOwned<ClientConnection, TcpStream>) {
        if self.max_idle_per_origin == 0 || self.max_idle_total == 0 {
            return;
        }
        let now = Instant::now();
        let mut map = lock_unpoisoned(&self.entries);

        // Prune expired entries for this origin first.
        if let Some(queue) = map.get_mut(&key) {
            while let Some(front) = queue.front() {
                if now.saturating_duration_since(front.idle_since) > self.idle_ttl {
                    queue.pop_front();
                } else {
                    break;
                }
            }
        }

        let queue = map.entry(key).or_default();
        while queue.len() >= self.max_idle_per_origin {
            queue.pop_front();
        }
        queue.push_back(PooledStream {
            stream,
            idle_since: now,
        });

        let mut total: usize = map.values().map(VecDeque::len).sum();
        if total > self.max_idle_total {
            // Evict expired entries globally before evicting the oldest live idle socket.
            map.retain(|_, q| {
                while let Some(front) = q.front() {
                    if now.saturating_duration_since(front.idle_since) > self.idle_ttl {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            total = map.values().map(VecDeque::len).sum();
            while total > self.max_idle_total {
                let oldest_key = map
                    .iter()
                    .filter_map(|(k, q)| q.front().map(|p| (k.clone(), p.idle_since)))
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k);
                let Some(evict_key) = oldest_key else {
                    break;
                };
                if let Some(q) = map.get_mut(&evict_key) {
                    q.pop_front();
                    total = total.saturating_sub(1);
                    if q.is_empty() {
                        map.remove(&evict_key);
                    }
                }
            }
        }
    }
}

/// Thread-safe strict-TLS HTTP/1.1 client with cached `rustls::ClientConfig` loading and
/// bounded per-origin keep-alive connection pooling.
#[derive(Clone)]
pub struct HttpsClient {
    pool: Arc<ConnectionPool>,
}

impl std::fmt::Debug for HttpsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsClient")
            .field("max_idle_per_origin", &self.pool.max_idle_per_origin)
            .field("idle_ttl", &self.pool.idle_ttl)
            .finish()
    }
}

impl Default for HttpsClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpsClient {
    /// Creates a new [`HttpsClient`] with default per-origin pool limits (16 idle sockets per
    /// origin, 60 s idle TTL).
    #[must_use]
    pub fn new() -> Self {
        Self::with_pool_config(DEFAULT_MAX_IDLE_PER_ORIGIN, DEFAULT_IDLE_TTL)
    }

    /// Creates a new [`HttpsClient`] with explicit per-origin idle socket capacity and idle TTL.
    #[must_use]
    pub fn with_pool_config(max_idle_per_origin: usize, idle_ttl: Duration) -> Self {
        let max_idle_total = DEFAULT_MAX_IDLE_TOTAL.max(max_idle_per_origin);
        Self {
            pool: Arc::new(ConnectionPool::new(
                max_idle_per_origin,
                max_idle_total,
                idle_ttl,
            )),
        }
    }

    /// Performs a strict-TLS HTTP/1.1 `GET` using pooled keep-alive connections and cached
    /// `ClientConfig` verification, following up to 5 HTTPS-only redirects.
    pub fn get_stream(
        &self,
        url: &str,
        ca_bundle_path: Option<&Path>,
        connect_timeout: Duration,
        idle_read_timeout: Duration,
    ) -> Result<HttpsResponseStream, HttpsGetError> {
        ensure_ring_provider();

        let Some(ca_path) = ca_bundle_path else {
            return Err(HttpsGetError::TlsVerificationFailed(
                "no CA certificate bundle found; set SSL_CERT_FILE or NIX_SSL_CERT_FILE"
                    .to_string(),
            ));
        };
        let (client_cfg, ca_fingerprint) =
            load_cached_client_config(ca_path).map_err(HttpsGetError::TlsVerificationFailed)?;

        let mut current_url = url.to_string();
        let proxy_env = ProxyEnv::from_env();

        for _hop in 0..=MAX_REDIRECT_HOPS {
            let parsed =
                parse_https_url(&current_url).map_err(HttpsGetError::TlsVerificationFailed)?;
            let proxy_mode = ProxyMode::from_env_for_host(&proxy_env, parsed.host);
            let pool_key = PoolKey {
                host: parsed.host.to_ascii_lowercase(),
                port: parsed.port,
                proxy_mode: proxy_mode.clone(),
                ca_bundle_path: ca_path.to_path_buf(),
                ca_fingerprint: ca_fingerprint.clone(),
            };

            let req = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: nixi/{}\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n\r\n",
                parsed.path,
                parsed.host,
                env!("CARGO_PKG_VERSION")
            );

            let (mut reader, status_line) = send_get_and_read_status_line(
                &self.pool,
                &pool_key,
                &client_cfg,
                parsed.host,
                parsed.port,
                &proxy_mode,
                connect_timeout,
                idle_read_timeout,
                req.as_bytes(),
            )?;

            let status = parse_http_status(&status_line).ok_or_else(|| {
                HttpsGetError::Network(format!(
                    "unexpected HTTP response: '{}'",
                    status_line.trim()
                ))
            })?;
            let is_http_1_1 = status_line.starts_with("HTTP/1.1");

            let mut content_length: Option<u64> = None;
            let mut chunked = false;
            let mut location: Option<String> = None;
            let mut saw_connection_close = false;
            let mut saw_connection_keep_alive = false;
            let mut hdr_bytes = 0usize;
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader
                    .read_line(&mut line)
                    .map_err(|e| classify_io_get_error(&e))?;
                hdr_bytes += n;
                if hdr_bytes > 32 * 1024 {
                    return Err(HttpsGetError::Network(
                        "HTTP response headers exceeded 32 KiB limit".to_string(),
                    ));
                }
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    let k_low = k.trim().to_ascii_lowercase();
                    let v_trim = v.trim();
                    match k_low.as_str() {
                        "content-length" => {
                            content_length = v_trim.parse::<u64>().ok();
                        }
                        "transfer-encoding" => {
                            if v_trim.to_ascii_lowercase().contains("chunked") {
                                chunked = true;
                            }
                        }
                        "location" => {
                            location = Some(v_trim.to_string());
                        }
                        "connection" => {
                            for token in v_trim.split(',').map(|t| t.trim().to_ascii_lowercase()) {
                                if token == "close" {
                                    saw_connection_close = true;
                                } else if token == "keep-alive" {
                                    saw_connection_keep_alive = true;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }

            let can_keep_alive = if saw_connection_close {
                false
            } else if is_http_1_1 {
                true
            } else {
                saw_connection_keep_alive
            };

            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if can_keep_alive
                    && !chunked
                    && content_length == Some(0)
                    && reader.buffer().is_empty()
                {
                    self.pool.put(pool_key, reader.into_inner());
                }
                let Some(loc) = location else {
                    return Err(HttpsGetError::HttpStatus(status));
                };
                if !loc.starts_with("https://") {
                    return Err(HttpsGetError::TlsVerificationFailed(format!(
                        "refusing non-HTTPS redirect to '{loc}'"
                    )));
                }
                current_url = loc;
                continue;
            }

            if !(200..300).contains(&status) {
                if can_keep_alive
                    && !chunked
                    && content_length == Some(0)
                    && reader.buffer().is_empty()
                {
                    self.pool.put(pool_key, reader.into_inner());
                }
                return Err(HttpsGetError::HttpStatus(status));
            }

            let (body, pool_return) = if chunked {
                let pr = can_keep_alive.then(|| PoolReturn {
                    pool: Arc::clone(&self.pool),
                    key: pool_key,
                });
                (
                    HttpsBodyKind::Chunked {
                        reader,
                        chunk_remaining: 0,
                    },
                    pr,
                )
            } else if let Some(len) = content_length {
                if len == 0 {
                    if can_keep_alive && reader.buffer().is_empty() {
                        self.pool.put(pool_key, reader.into_inner());
                    }
                    (HttpsBodyKind::Done, None)
                } else {
                    let pr = can_keep_alive.then(|| PoolReturn {
                        pool: Arc::clone(&self.pool),
                        key: pool_key,
                    });
                    (
                        HttpsBodyKind::ContentLength {
                            reader,
                            remaining: len,
                        },
                        pr,
                    )
                }
            } else {
                (HttpsBodyKind::UntilEof { reader }, None)
            };

            return Ok(HttpsResponseStream {
                status,
                content_length,
                body,
                pool_return,
            });
        }

        Err(HttpsGetError::Network(
            "too many HTTPS redirects (max 5)".to_string(),
        ))
    }

    /// Fetches a bounded strict-TLS HTTPS response body into memory using this client's pool.
    pub fn get_bytes(
        &self,
        url: &str,
        ca_bundle_path: Option<&Path>,
        connect_timeout: Duration,
        idle_read_timeout: Duration,
        max_bytes: usize,
    ) -> Result<Vec<u8>, HttpsGetError> {
        let mut stream =
            self.get_stream(url, ca_bundle_path, connect_timeout, idle_read_timeout)?;
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = stream
                .read(&mut buf)
                .map_err(|e| classify_io_get_error(&e))?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_bytes {
                return Err(HttpsGetError::Network(format!(
                    "HTTPS response exceeded maximum allowed size ({max_bytes} bytes)"
                )));
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }
}

static DEFAULT_HTTPS_CLIENT: OnceLock<HttpsClient> = OnceLock::new();

fn default_https_client() -> &'static HttpsClient {
    DEFAULT_HTTPS_CLIENT.get_or_init(HttpsClient::new)
}

fn is_retryable_stale_error(err: &io::Error) -> bool {
    !matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn dial_tls_stream(
    client_cfg: &Arc<ClientConfig>,
    host: &str,
    port: u16,
    proxy_mode: &ProxyMode,
    connect_timeout: Duration,
    idle_read_timeout: Duration,
) -> Result<StreamOwned<ClientConnection, TcpStream>, HttpsGetError> {
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| HttpsGetError::TlsVerificationFailed(format!("invalid TLS host: {e}")))?;

    let connect_deadline = Instant::now() + connect_timeout;
    let tcp = match proxy_mode {
        ProxyMode::HttpProxy(proxy_url) => {
            connect_via_http_proxy(proxy_url, host, port, connect_deadline)?
        }
        ProxyMode::Direct => connect_tcp_bounded(host, port, connect_deadline)?,
    };

    // Reset socket timeouts to the full idle read timeout for TLS handshake + body reads.
    let _ = tcp.set_read_timeout(Some(idle_read_timeout));
    let _ = tcp.set_write_timeout(Some(idle_read_timeout));

    let conn = ClientConnection::new(Arc::clone(client_cfg), server_name)
        .map_err(|e| HttpsGetError::TlsVerificationFailed(e.to_string()))?;
    Ok(StreamOwned::new(conn, tcp))
}

#[allow(clippy::too_many_arguments)]
fn send_get_and_read_status_line(
    pool: &ConnectionPool,
    pool_key: &PoolKey,
    client_cfg: &Arc<ClientConfig>,
    host: &str,
    port: u16,
    proxy_mode: &ProxyMode,
    connect_timeout: Duration,
    idle_read_timeout: Duration,
    request_bytes: &[u8],
) -> Result<(BufReader<StreamOwned<ClientConnection, TcpStream>>, String), HttpsGetError> {
    let mut attempt_reused = pool.take(pool_key);
    for _attempt in 0..2 {
        let (mut tls, reused) = if let Some(pooled) = attempt_reused.take() {
            // Reset socket timeouts to idle_read_timeout before every request on pooled sockets.
            let _ = pooled.sock.set_read_timeout(Some(idle_read_timeout));
            let _ = pooled.sock.set_write_timeout(Some(idle_read_timeout));
            (pooled, true)
        } else {
            let fresh = dial_tls_stream(
                client_cfg,
                host,
                port,
                proxy_mode,
                connect_timeout,
                idle_read_timeout,
            )?;
            (fresh, false)
        };

        if let Err(e) = tls.write_all(request_bytes).and_then(|()| tls.flush()) {
            if reused && is_retryable_stale_error(&e) {
                continue;
            }
            return Err(classify_io_get_error(&e));
        }

        let mut reader = BufReader::new(tls);
        let mut status_line = String::new();
        match reader.read_line(&mut status_line) {
            Ok(0) if reused => {
                // Server closed the idle socket before sending any status byte; retry once.
                continue;
            }
            Ok(_) => return Ok((reader, status_line)),
            Err(e) if reused && status_line.is_empty() && is_retryable_stale_error(&e) => {
                continue;
            }
            Err(e) => return Err(classify_io_get_error(&e)),
        }
    }

    Err(HttpsGetError::Network(
        "failed to send HTTPS request after stale socket retry".to_string(),
    ))
}

fn load_root_store(ca_bundle_path: &Path) -> Result<RootCertStore, String> {
    let file = File::open(ca_bundle_path)
        .map_err(|e| format!("cannot open CA bundle '{}': {e}", ca_bundle_path.display()))?;
    let mut reader = BufReader::new(file);
    let mut store = RootCertStore::empty();
    let mut added = 0usize;
    for item in CertificateDer::pem_reader_iter(&mut reader) {
        let der = item.map_err(|e| {
            format!(
                "invalid PEM certificate in '{}': {e}",
                ca_bundle_path.display()
            )
        })?;
        if store.add(der).is_ok() {
            added += 1;
        }
    }
    if added == 0 {
        return Err(format!(
            "CA bundle '{}' contains zero valid certificates",
            ca_bundle_path.display()
        ));
    }
    Ok(store)
}

fn connect_tcp_bounded(
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<TcpStream, HttpsGetError> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| HttpsGetError::Network(format!("DNS resolution failed for {host}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(HttpsGetError::Network(format!(
            "no addresses resolved for {host}"
        )));
    }
    let mut last_err = HttpsGetError::Network("connection failed".to_string());
    for addr in addrs {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(HttpsGetError::Timeout("connection timed out".to_string()));
        };
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(remaining));
                let _ = stream.set_write_timeout(Some(remaining));
                return Ok(stream);
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                last_err = HttpsGetError::Timeout(e.to_string());
            }
            Err(e) => last_err = HttpsGetError::Network(e.to_string()),
        }
    }
    Err(last_err)
}

fn connect_via_http_proxy(
    proxy_url: &str,
    target_host: &str,
    target_port: u16,
    deadline: Instant,
) -> Result<TcpStream, HttpsGetError> {
    let stripped = proxy_url
        .strip_prefix("http://")
        .or_else(|| proxy_url.strip_prefix("https://"))
        .unwrap_or(proxy_url);
    let authority = stripped.split('/').next().unwrap_or(stripped);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    let (proxy_host, proxy_port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(8080)),
        None => (hostport, 8080),
    };

    let mut stream = connect_tcp_bounded(proxy_host, proxy_port, deadline)?;
    let mut req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
    );
    if let Some(creds) = userinfo {
        req.push_str("Proxy-Authorization: Basic ");
        req.push_str(&base64_encode(creds.as_bytes()));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| HttpsGetError::Network(format!("proxy CONNECT write failed: {e}")))?;

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| HttpsGetError::Network(e.to_string()))?,
    );
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| HttpsGetError::Network(format!("proxy CONNECT read failed: {e}")))?;
    let status_code = parse_http_status(&status_line).ok_or_else(|| {
        HttpsGetError::Network(format!(
            "invalid proxy CONNECT response: {}",
            status_line.trim()
        ))
    })?;
    if !(200..300).contains(&status_code) {
        return Err(HttpsGetError::Network(format!(
            "proxy CONNECT rejected with HTTP {status_code}"
        )));
    }
    let mut hdr = String::new();
    loop {
        hdr.clear();
        let n = reader
            .read_line(&mut hdr)
            .map_err(|e| HttpsGetError::Network(format!("proxy header read failed: {e}")))?;
        if n == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }
    Ok(stream)
}

/// Performs a strict-TLS HTTPS `GET` returning an owning streaming reader (preserving all buffered
/// bytes after header parsing, following up to 5 HTTPS-only redirects, and resetting socket
/// timeouts to `idle_read_timeout` after connect).
pub fn https_get_stream(
    url: &str,
    ca_bundle_path: Option<&Path>,
    connect_timeout: Duration,
    idle_read_timeout: Duration,
) -> Result<HttpsResponseStream, HttpsGetError> {
    default_https_client().get_stream(url, ca_bundle_path, connect_timeout, idle_read_timeout)
}

/// Fetches a bounded strict-TLS HTTPS response body into memory (e.g., manifests, signatures, narinfos).
pub fn https_get_bytes(
    url: &str,
    ca_bundle_path: Option<&Path>,
    connect_timeout: Duration,
    idle_read_timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, HttpsGetError> {
    default_https_client().get_bytes(
        url,
        ca_bundle_path,
        connect_timeout,
        idle_read_timeout,
        max_bytes,
    )
}

/// Performs a strict-TLS HTTPS `HEAD` request to `url` bounded by `timeout`.
///
/// Certificate and hostname verification are always enforced; disabling TLS verification is prohibited.
#[must_use]
pub fn probe_https_head(
    url: &str,
    ca_bundle_path: Option<&Path>,
    timeout: Duration,
) -> HttpsProbeOutcome {
    ensure_ring_provider();

    let parsed = match parse_https_url(url) {
        Ok(p) => p,
        Err(msg) => return HttpsProbeOutcome::OfflineOrDns(msg),
    };

    let Some(ca_path) = ca_bundle_path else {
        return HttpsProbeOutcome::TlsVerificationFailed(
            "no CA certificate bundle found; set SSL_CERT_FILE or NIX_SSL_CERT_FILE".to_string(),
        );
    };

    let (client_cfg, _) = match load_cached_client_config(ca_path) {
        Ok(cfg) => cfg,
        Err(msg) => return HttpsProbeOutcome::TlsVerificationFailed(msg),
    };

    let server_name = match ServerName::try_from(parsed.host.to_string()) {
        Ok(sn) => sn,
        Err(e) => {
            return HttpsProbeOutcome::TlsVerificationFailed(format!("invalid TLS host: {e}"));
        }
    };

    let deadline = Instant::now() + timeout;
    let proxy_env = ProxyEnv::from_env();
    let tcp_res = if !proxy_env.bypasses_host(parsed.host)
        && let Some(proxy_url) = proxy_env
            .https_proxy
            .as_deref()
            .or(proxy_env.http_proxy.as_deref())
    {
        connect_via_http_proxy(proxy_url, parsed.host, parsed.port, deadline)
    } else {
        connect_tcp_bounded(parsed.host, parsed.port, deadline)
    };
    let tcp = match tcp_res {
        Ok(s) => s,
        Err(HttpsGetError::TlsVerificationFailed(m)) => {
            return HttpsProbeOutcome::TlsVerificationFailed(m);
        }
        Err(HttpsGetError::Timeout(m) | HttpsGetError::Network(m)) => {
            return HttpsProbeOutcome::OfflineOrDns(m);
        }
        Err(HttpsGetError::HttpStatus(c)) => {
            return HttpsProbeOutcome::OfflineOrDns(format!("HTTP {c}"));
        }
    };

    let conn = match ClientConnection::new(client_cfg, server_name) {
        Ok(c) => c,
        Err(e) => return HttpsProbeOutcome::TlsVerificationFailed(e.to_string()),
    };

    let mut tls = StreamOwned::new(conn, tcp);
    let req = format!(
        "HEAD {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: nixi/{}\r\nConnection: close\r\n\r\n",
        parsed.path,
        parsed.host,
        env!("CARGO_PKG_VERSION")
    );

    if let Err(e) = tls.write_all(req.as_bytes()).and_then(|()| tls.flush()) {
        return classify_io_tls_error(&e);
    }

    let mut buf = [0u8; 512];
    let n = match tls.read(&mut buf) {
        Ok(n) => n,
        Err(e) => return classify_io_tls_error(&e),
    };
    let first_line = String::from_utf8_lossy(&buf[..n]);
    let line = first_line.lines().next().unwrap_or("");
    match parse_http_status(line) {
        Some(status) => HttpsProbeOutcome::Reachable { status },
        None => HttpsProbeOutcome::OfflineOrDns(format!("unexpected HTTP response: '{line}'")),
    }
}

fn parse_http_status(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn classify_io_tls_error(err: &io::Error) -> HttpsProbeOutcome {
    match classify_io_get_error(err) {
        HttpsGetError::TlsVerificationFailed(m) => HttpsProbeOutcome::TlsVerificationFailed(m),
        HttpsGetError::Timeout(m) | HttpsGetError::Network(m) => HttpsProbeOutcome::OfflineOrDns(m),
        HttpsGetError::HttpStatus(c) => HttpsProbeOutcome::OfflineOrDns(format!("HTTP {c}")),
    }
}

fn classify_io_get_error(err: &io::Error) -> HttpsGetError {
    if err
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<rustls::Error>().is_some())
    {
        return HttpsGetError::TlsVerificationFailed(err.to_string());
    }
    if matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        return HttpsGetError::Timeout(err.to_string());
    }
    let text = err.to_string();
    let lower = text.to_ascii_lowercase();
    if lower.contains("certificate")
        || lower.contains("unknownissuer")
        || lower.contains("invalid peer")
        || lower.contains("tls")
        || lower.contains("badcertificate")
    {
        HttpsGetError::TlsVerificationFailed(text)
    } else {
        HttpsGetError::Network(text)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls::ServerConfig;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

    use super::*;

    fn spawn_local_https_server() -> (u16, String, String, thread::JoinHandle<()>) {
        ensure_ring_provider();

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        let leaf_params =
            CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let cert_chain = vec![CertificateDer::from(leaf_cert.der().to_vec())];
        let key_der = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap();

        let server_cfg = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(cert_chain, key_der)
                .unwrap(),
        );

        let mut untrusted_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        untrusted_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let untrusted_key = KeyPair::generate().unwrap();
        let untrusted_ca_pem = untrusted_params.self_signed(&untrusted_key).unwrap().pem();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let handle = thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut tcp, _)) = listener.accept() {
                    let mut conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                    let mut req_buf = [0u8; 512];
                    if let Ok(n) = tls.read(&mut req_buf) {
                        let req_str = String::from_utf8_lossy(&req_buf[..n]);
                        if req_str.starts_with("GET /body") {
                            let _ = tls.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello-body!",
                            );
                        } else {
                            let _ = tls.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                        let _ = tls.flush();
                    }
                }
            }
        });

        (port, ca_pem, untrusted_ca_pem, handle)
    }

    #[test]
    fn strict_tls_head_and_streaming_get_preserve_body() {
        let (port, trusted_ca_pem, untrusted_ca_pem, handle) = spawn_local_https_server();
        let tmp = tempfile::tempdir().unwrap();
        let trusted_path = tmp.path().join("trusted-ca.pem");
        let untrusted_path = tmp.path().join("untrusted-ca.pem");
        std::fs::write(&trusted_path, trusted_ca_pem).unwrap();
        std::fs::write(&untrusted_path, untrusted_ca_pem).unwrap();

        let url = format!("https://127.0.0.1:{port}/nix-cache-info");
        let rejected = probe_https_head(&url, Some(&untrusted_path), Duration::from_secs(3));
        assert!(matches!(
            rejected,
            HttpsProbeOutcome::TlsVerificationFailed(_)
        ));

        let accepted = probe_https_head(&url, Some(&trusted_path), Duration::from_secs(3));
        assert_eq!(accepted, HttpsProbeOutcome::Reachable { status: 200 });

        let body_url = format!("https://127.0.0.1:{port}/body");
        let bytes = https_get_bytes(
            &body_url,
            Some(&trusted_path),
            Duration::from_secs(3),
            Duration::from_secs(3),
            1024,
        )
        .unwrap();
        assert_eq!(bytes, b"hello-body!");

        handle.join().unwrap();
    }

    fn ca_parse_count(path: &Path) -> usize {
        let counts = CA_BUNDLE_PARSE_COUNTS.get_or_init(|| Mutex::new(HashMap::new()));
        lock_unpoisoned(counts).get(path).copied().unwrap_or(0)
    }

    struct KeepAliveTestServer {
        port: u16,
        ca_path: PathBuf,
        _dir: tempfile::TempDir,
        handshakes: Arc<std::sync::atomic::AtomicUsize>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl KeepAliveTestServer {
        fn start<F>(handler: F) -> Self
        where
            F: Fn(
                    &str,
                    usize,
                    &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
                ) -> bool
                + Send
                + Sync
                + 'static,
        {
            ensure_ring_provider();
            let dir = tempfile::tempdir().unwrap();
            let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_key = KeyPair::generate().unwrap();
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let ca_path = dir.path().join("ca.pem");
            std::fs::write(&ca_path, ca_cert.pem()).unwrap();

            let leaf_params =
                CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                    .unwrap();
            let leaf_key = KeyPair::generate().unwrap();
            let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
            let cert_chain = vec![CertificateDer::from(leaf_cert.der().to_vec())];
            let key_der =
                PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap();

            let server_cfg = Arc::new(
                ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(cert_chain, key_der)
                    .unwrap(),
            );

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let handshakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let hs_bg = Arc::clone(&handshakes);
            let stop_bg = Arc::clone(&stop);
            let handler = Arc::new(handler);

            let handle = thread::spawn(move || {
                let mut workers = Vec::new();
                for incoming in listener.incoming() {
                    if stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    let Ok(tcp) = incoming else {
                        continue;
                    };
                    let conn_id = hs_bg.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
                    let cfg = Arc::clone(&server_cfg);
                    let h = Arc::clone(&handler);
                    let stop_w = Arc::clone(&stop_bg);
                    workers.push(thread::spawn(move || {
                        let _ = tcp.set_nodelay(true);
                        let _ = tcp.set_read_timeout(Some(Duration::from_millis(50)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
                        let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                            return;
                        };
                        let mut tls = rustls::StreamOwned::new(conn, tcp);
                        loop {
                            if stop_w.load(std::sync::atomic::Ordering::Acquire) {
                                break;
                            }
                            let mut raw = Vec::new();
                            let mut byte = [0u8; 1];
                            let mut got_headers = false;
                            loop {
                                if stop_w.load(std::sync::atomic::Ordering::Acquire) {
                                    break;
                                }
                                match tls.read(&mut byte) {
                                    Ok(0) => break,
                                    Ok(_) => {
                                        raw.push(byte[0]);
                                        if raw.ends_with(b"\r\n\r\n") {
                                            got_headers = true;
                                            break;
                                        }
                                    }
                                    Err(e)
                                        if e.kind() == io::ErrorKind::WouldBlock
                                            || e.kind() == io::ErrorKind::TimedOut =>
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
                            if !h(&req, conn_id, &mut tls) {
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
            self.handshakes.load(std::sync::atomic::Ordering::Acquire)
        }
    }

    impl Drop for KeepAliveTestServer {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    #[test]
    fn consecutive_get_bytes_and_get_stream_reuse_one_tls_conn_and_parse_ca_once() {
        let server = KeepAliveTestServer::start(|req, _conn_id, tls| {
            if req.starts_with("GET ") {
                assert!(
                    req.to_ascii_lowercase().contains("connection: keep-alive"),
                    "expected Connection: keep-alive header, got: {req}"
                );
            }
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            if path == "/fixed" {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: keep-alive\r\n\r\nfixed-body",
                );
            } else if path == "/chunked" {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nchunk\r\n6\r\n-bytes\r\n0\r\nX-Trailer: ok\r\n\r\n",
                );
            } else if path == "/empty" {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                );
            } else {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\ndone",
                );
            }
            let _ = tls.flush();
            true
        });

        let base = format!("https://127.0.0.1:{}", server.port);

        // 1. Free function https_get_bytes (Content-Length)
        let b1 = https_get_bytes(
            &format!("{base}/fixed"),
            Some(&server.ca_path),
            Duration::from_secs(3),
            Duration::from_secs(3),
            1024,
        )
        .unwrap();
        assert_eq!(b1, b"fixed-body");

        // 2. Free function https_get_stream (Chunked with trailer)
        let mut s2 = https_get_stream(
            &format!("{base}/chunked"),
            Some(&server.ca_path),
            Duration::from_secs(3),
            Duration::from_secs(3),
        )
        .unwrap();
        let mut b2 = Vec::new();
        s2.read_to_end(&mut b2).unwrap();
        assert_eq!(b2, b"chunk-bytes");

        // 3. Free function https_get_bytes (Content-Length: 0)
        let b3 = https_get_bytes(
            &format!("{base}/empty"),
            Some(&server.ca_path),
            Duration::from_secs(3),
            Duration::from_secs(3),
            1024,
        )
        .unwrap();
        assert!(b3.is_empty());

        // 4. Another https_get_bytes reusing the exact same socket
        let b4 = https_get_bytes(
            &format!("{base}/final"),
            Some(&server.ca_path),
            Duration::from_secs(3),
            Duration::from_secs(3),
            1024,
        )
        .unwrap();
        assert_eq!(b4, b"done");

        assert_eq!(
            server.handshake_count(),
            1,
            "expected all 4 consecutive requests to reuse 1 TCP+TLS connection"
        );
        assert_eq!(
            ca_parse_count(&server.ca_path),
            1,
            "expected CA bundle to be parsed exactly once"
        );

        // 5. probe_https_head shares the cached ClientConfig loader without re-parsing.
        let probe = probe_https_head(
            &format!("{base}/empty"),
            Some(&server.ca_path),
            Duration::from_secs(3),
        );
        assert_eq!(probe, HttpsProbeOutcome::Reachable { status: 200 });
        assert_eq!(
            ca_parse_count(&server.ca_path),
            1,
            "probe_https_head should share cached ClientConfig"
        );

        // 6. Modifying the CA bundle file metadata invalidates the cache and triggers a re-parse.
        let mut updated = std::fs::read_to_string(&server.ca_path).unwrap();
        updated.push('\n');
        std::fs::write(&server.ca_path, updated).unwrap();
        let b5 = https_get_bytes(
            &format!("{base}/final"),
            Some(&server.ca_path),
            Duration::from_secs(3),
            Duration::from_secs(3),
            1024,
        )
        .unwrap();
        assert_eq!(b5, b"done");
        assert_eq!(
            ca_parse_count(&server.ca_path),
            2,
            "modified CA bundle should invalidate cached ClientConfig"
        );
    }

    #[test]
    fn stale_pooled_socket_closed_by_server_triggers_single_reconnect() {
        let (closed_tx, closed_rx) = std::sync::mpsc::channel::<()>();
        let closed_tx = Mutex::new(Some(closed_tx));

        let server = KeepAliveTestServer::start(move |_req, conn_id, tls| {
            if conn_id == 1 {
                // Advertise keep-alive so the client pools the socket, then close it cleanly.
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nfirst",
                );
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
                let _ = tls.sock.shutdown(std::net::Shutdown::Both);
                if let Some(tx) = lock_unpoisoned(&closed_tx).take() {
                    let _ = tx.send(());
                }
                false
            } else {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\nsecond",
                );
                let _ = tls.flush();
                true
            }
        });

        let client = HttpsClient::new();
        let url = format!("https://127.0.0.1:{}/item", server.port);

        let r1 = client
            .get_bytes(
                &url,
                Some(&server.ca_path),
                Duration::from_secs(3),
                Duration::from_secs(3),
                1024,
            )
            .unwrap();
        assert_eq!(r1, b"first");
        assert_eq!(server.handshake_count(), 1);

        // Wait deterministically until server has closed connection 1.
        closed_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        let r2 = client
            .get_bytes(
                &url,
                Some(&server.ca_path),
                Duration::from_secs(3),
                Duration::from_secs(3),
                1024,
            )
            .unwrap();
        assert_eq!(r2, b"second");
        assert_eq!(
            server.handshake_count(),
            2,
            "expected exactly one automatic reconnect on stale socket"
        );
    }

    #[test]
    fn dropping_unread_response_stream_closes_socket_instead_of_pooling_dirty_stream() {
        let server = KeepAliveTestServer::start(|req, _conn_id, tls| {
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            if path == "/large" {
                let body = vec![b'X'; 4096];
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(hdr.as_bytes());
                let _ = tls.write_all(&body);
                let _ = tls.flush();
                true
            } else {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nclean",
                );
                let _ = tls.flush();
                true
            }
        });

        let client = HttpsClient::new();
        let base = format!("https://127.0.0.1:{}", server.port);

        // Open stream for 4 KiB body and drop it without reading to EOF.
        {
            let mut stream = client
                .get_stream(
                    &format!("{base}/large"),
                    Some(&server.ca_path),
                    Duration::from_secs(3),
                    Duration::from_secs(3),
                )
                .unwrap();
            let mut partial = [0u8; 8];
            let n = stream.read(&mut partial).unwrap();
            assert_eq!(n, 8);
            assert_eq!(&partial, b"XXXXXXXX");
            // Drop `stream` with 4088 unread bytes remaining.
        }

        // Subsequent request must dial a fresh socket and get clean data.
        let clean = client
            .get_bytes(
                &format!("{base}/clean"),
                Some(&server.ca_path),
                Duration::from_secs(3),
                Duration::from_secs(3),
                1024,
            )
            .unwrap();
        assert_eq!(clean, b"clean");
        assert_eq!(
            server.handshake_count(),
            2,
            "unread stream must not be returned to the pool"
        );
    }

    #[test]
    fn connection_close_until_eof_and_ttl_eviction_do_not_reuse_sockets() {
        let server = KeepAliveTestServer::start(|req, _conn_id, tls| {
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            if path == "/close" {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nclose",
                );
                let _ = tls.flush();
                false
            } else if path == "/eof" {
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\n\r\nuntil-eof");
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
                false
            } else {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                );
                let _ = tls.flush();
                true
            }
        });

        let base = format!("https://127.0.0.1:{}", server.port);
        let client = HttpsClient::with_pool_config(4, Duration::from_millis(25));

        let b1 = client
            .get_bytes(
                &format!("{base}/close"),
                Some(&server.ca_path),
                Duration::from_secs(3),
                Duration::from_secs(3),
                1024,
            )
            .unwrap();
        assert_eq!(b1, b"close");

        let b2 = client
            .get_bytes(
                &format!("{base}/eof"),
                Some(&server.ca_path),
                Duration::from_secs(3),
                Duration::from_secs(3),
                1024,
            )
            .unwrap();
        assert_eq!(b2, b"until-eof");

        let b3 = client
            .get_bytes(
                &format!("{base}/ok"),
                Some(&server.ca_path),
                Duration::from_secs(3),
                Duration::from_secs(3),
                1024,
            )
            .unwrap();
        assert_eq!(b3, b"ok");
        assert_eq!(server.handshake_count(), 3);

        // Wait past idle_ttl (25ms) so the pooled socket is evicted.
        thread::sleep(Duration::from_millis(40));

        let b4 = client
            .get_bytes(
                &format!("{base}/ok"),
                Some(&server.ca_path),
                Duration::from_secs(3),
                Duration::from_secs(3),
                1024,
            )
            .unwrap();
        assert_eq!(b4, b"ok");
        assert_eq!(
            server.handshake_count(),
            4,
            "expired idle socket should have been evicted"
        );
    }

    #[test]
    fn redirects_enforce_https_only_and_preserve_pooling() {
        let port_cell = Arc::new(std::sync::atomic::AtomicU16::new(0));
        let port_bg = Arc::clone(&port_cell);
        let server = KeepAliveTestServer::start(move |req, _conn_id, tls| {
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let p = port_bg.load(std::sync::atomic::Ordering::Acquire);
            if path == "/redir-https" {
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:{p}/target\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                );
                let _ = tls.write_all(resp.as_bytes());
            } else if path == "/redir-http" {
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{p}/target\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                );
                let _ = tls.write_all(resp.as_bytes());
            } else {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\ntarget",
                );
            }
            let _ = tls.flush();
            true
        });
        port_cell.store(server.port, std::sync::atomic::Ordering::Release);

        let client = HttpsClient::new();
        let base = format!("https://127.0.0.1:{}", server.port);

        let ok = client
            .get_bytes(
                &format!("{base}/redir-https"),
                Some(&server.ca_path),
                Duration::from_secs(3),
                Duration::from_secs(3),
                1024,
            )
            .unwrap();
        assert_eq!(ok, b"target");
        assert_eq!(
            server.handshake_count(),
            1,
            "302 Content-Length: 0 redirect to same origin should reuse socket"
        );

        let err = client
            .get_bytes(
                &format!("{base}/redir-http"),
                Some(&server.ca_path),
                Duration::from_secs(3),
                Duration::from_secs(3),
                1024,
            )
            .unwrap_err();
        assert!(matches!(err, HttpsGetError::TlsVerificationFailed(_)));
    }
}

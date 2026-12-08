//! Proxy discovery, CA bundle resolution, and direct strict-TLS HTTPS client (`specs/01` §2, `02` §9).
//!
//! Uses `rustls` (`ring` provider) directly over `std::net::TcpStream` rather than pulling in a
//! full HTTP client stack, enforcing full certificate-chain and hostname verification on every
//! connection and redirect hop.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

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
pub struct HttpsResponseStream {
    pub status: u16,
    pub content_length: Option<u64>,
    body: HttpsBodyKind,
}

enum HttpsBodyKind {
    ContentLength {
        reader: BufReader<StreamOwned<ClientConnection, TcpStream>>,
        remaining: u64,
    },
    Chunked {
        reader: BufReader<StreamOwned<ClientConnection, TcpStream>>,
        chunk_remaining: usize,
        done: bool,
    },
    UntilEof {
        reader: BufReader<StreamOwned<ClientConnection, TcpStream>>,
    },
}

impl Read for HttpsResponseStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match &mut self.body {
            HttpsBodyKind::ContentLength { reader, remaining } => {
                if *remaining == 0 {
                    return Ok(0);
                }
                let max_read = (buf.len() as u64).min(*remaining) as usize;
                let n = reader.read(&mut buf[..max_read])?;
                *remaining = remaining.saturating_sub(n as u64);
                Ok(n)
            }
            HttpsBodyKind::UntilEof { reader } => reader.read(buf),
            HttpsBodyKind::Chunked {
                reader,
                chunk_remaining,
                done,
            } => {
                if *done {
                    return Ok(0);
                }
                if *chunk_remaining == 0 {
                    let mut size_line = String::new();
                    let n = reader.read_line(&mut size_line)?;
                    if n == 0 {
                        *done = true;
                        return Ok(0);
                    }
                    let hex_part = size_line.split(';').next().unwrap_or("").trim();
                    let size = usize::from_str_radix(hex_part, 16).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP chunk size")
                    })?;
                    if size == 0 {
                        *done = true;
                        return Ok(0);
                    }
                    *chunk_remaining = size;
                }
                let max_read = buf.len().min(*chunk_remaining);
                let n = reader.read(&mut buf[..max_read])?;
                *chunk_remaining = chunk_remaining.saturating_sub(n);
                if *chunk_remaining == 0 {
                    // Consume trailing CRLF after chunk body.
                    let mut crlf = String::new();
                    let _ = reader.read_line(&mut crlf);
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
    ensure_ring_provider();

    let Some(ca_path) = ca_bundle_path else {
        return Err(HttpsGetError::TlsVerificationFailed(
            "no CA certificate bundle found; set SSL_CERT_FILE or NIX_SSL_CERT_FILE".to_string(),
        ));
    };
    let root_store = load_root_store(ca_path).map_err(HttpsGetError::TlsVerificationFailed)?;
    let client_cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );

    let mut current_url = url.to_string();
    let proxy_env = ProxyEnv::from_env();

    for _hop in 0..=MAX_REDIRECT_HOPS {
        let parsed = parse_https_url(&current_url).map_err(HttpsGetError::TlsVerificationFailed)?;
        let server_name = ServerName::try_from(parsed.host.to_string())
            .map_err(|e| HttpsGetError::TlsVerificationFailed(format!("invalid TLS host: {e}")))?;

        let connect_deadline = Instant::now() + connect_timeout;
        let tcp = if !proxy_env.bypasses_host(parsed.host)
            && let Some(proxy_url) = proxy_env
                .https_proxy
                .as_deref()
                .or(proxy_env.http_proxy.as_deref())
        {
            connect_via_http_proxy(proxy_url, parsed.host, parsed.port, connect_deadline)?
        } else {
            connect_tcp_bounded(parsed.host, parsed.port, connect_deadline)?
        };

        // Reset socket timeouts to the full idle read timeout for TLS handshake + body reads.
        let _ = tcp.set_read_timeout(Some(idle_read_timeout));
        let _ = tcp.set_write_timeout(Some(idle_read_timeout));

        let conn = ClientConnection::new(Arc::clone(&client_cfg), server_name)
            .map_err(|e| HttpsGetError::TlsVerificationFailed(e.to_string()))?;
        let mut tls = StreamOwned::new(conn, tcp);

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: nixi/{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            parsed.path,
            parsed.host,
            env!("CARGO_PKG_VERSION")
        );
        tls.write_all(req.as_bytes())
            .and_then(|()| tls.flush())
            .map_err(|e| classify_io_get_error(&e))?;

        let mut reader = BufReader::new(tls);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .map_err(|e| classify_io_get_error(&e))?;
        let status = parse_http_status(&status_line).ok_or_else(|| {
            HttpsGetError::Network(format!(
                "unexpected HTTP response: '{}'",
                status_line.trim()
            ))
        })?;

        let mut content_length: Option<u64> = None;
        let mut chunked = false;
        let mut location: Option<String> = None;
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
                    _ => {}
                }
            }
        }

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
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
            return Err(HttpsGetError::HttpStatus(status));
        }

        let body = if chunked {
            HttpsBodyKind::Chunked {
                reader,
                chunk_remaining: 0,
                done: false,
            }
        } else if let Some(len) = content_length {
            HttpsBodyKind::ContentLength {
                reader,
                remaining: len,
            }
        } else {
            HttpsBodyKind::UntilEof { reader }
        };

        return Ok(HttpsResponseStream {
            status,
            content_length,
            body,
        });
    }

    Err(HttpsGetError::Network(
        "too many HTTPS redirects (max 5)".to_string(),
    ))
}

/// Fetches a bounded strict-TLS HTTPS response body into memory (e.g., manifests, signatures, narinfos).
pub fn https_get_bytes(
    url: &str,
    ca_bundle_path: Option<&Path>,
    connect_timeout: Duration,
    idle_read_timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, HttpsGetError> {
    let mut stream = https_get_stream(url, ca_bundle_path, connect_timeout, idle_read_timeout)?;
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

    let root_store = match load_root_store(ca_path) {
        Ok(s) => s,
        Err(msg) => return HttpsProbeOutcome::TlsVerificationFailed(msg),
    };

    let client_cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );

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
}

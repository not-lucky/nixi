# 01 — Security & Cross-Cutting Invariants

This specification is the foundational layer of the `nixi` specification DAG. It has zero upward dependencies; every other specification inherits these invariants without exception.

## 1. Threat Model & Trust Boundaries

`nixi` runs as an unprivileged user process across single-user laptops, shared multi-user Linux/macOS/HPC hosts, CI runners, and locked-down enterprise workstations.

### Trust Boundaries
1. **Network boundary (Untrusted):** Remote binary caches (`cache.nixos.org` or user-configured substituters), `nixi update` release servers, and remote SSH hosts (`NIXI_REMOTE`).
2. **Local multi-user host boundary (Partially Untrusted):** Shared `/tmp`, loopback `127.0.0.1` ports, host process table, and other local UIDs on multi-user Linux/macOS/HPC or Windows systems.
3. **Host-to-guest IPC boundary (Authenticated Local):** Host `nixi` CLI communicating with guest `nixi-agent` (macOS `vsock`, Windows Named Pipe / `wslrelay` loopback) and local `rewrite` substituter proxy.
4. **User input boundary (Untrusted for injection):** Environment variables (`NIXI_HOME`, `NIXI_ENGINE`, `NIXI_REMOTE`, `NIXI_DEBUG`), CLI `argv`, project workspace files (`.gitignore`, flakes, scripts), and downloaded archives/manifests.

### Assets Protected
- Integrity of the `nixi` binary, embedded runtime payload, and local Nix store (`$NIXI_HOME/store`).
- User secrets in environment variables, `~/.netrc`, `~/.config/nix/nix.conf`, SSH private keys, and project `.env*` files.
- Host user account against privilege/execution hijacking by other local users (symlink squatting, IPC hijacking, archive path traversal).

## 2. Cryptographic & Transport Invariants

### Mandatory Strict TLS
- Every HTTPS client in `nixi` (`nixi update`, `nixi doctor` cache probe, local substituter proxy upstream fetches, and embedded Nix configuration) **must** enforce full TLS certificate chain and hostname verification using system or user-configured CA bundles (`SSL_CERT_FILE`, `NIX_SSL_CERT_FILE`).
- Disabling TLS verification (`insecure`, `danger_accept_invalid_certs`, `ssl-cert-file = ""` bypasses, or `--insecure` flags) is strictly prohibited in production code and default configurations.

### Release & Update Verification (`nixi update`)
- Release manifests and binary/payload downloads must be verified with **both** SHA-256 content digests and Ed25519 signatures against release public keys pinned directly in the `nixi` binary.
- **Anti-downgrade protection:** The signed release manifest must carry a monotonic semantic version and UTC release timestamp. `nixi update` must reject any manifest whose version is lower than the currently running `nixi` version (preventing replay/downgrade attacks).
- Never download and pipe remote scripts to a shell (`curl | sh` or equivalent).

### Binary Cache & `rewrite` Signature Integrity
- Before the `rewrite` engine mutates any bytes of a downloaded NAR, `nixi` must fetch and verify the upstream `narinfo` Ed25519 signature (against Nix's configured `trusted-public-keys`) and verify the unmodified NAR's SHA-256 `NarHash`.
- The local `rewrite` substituter proxy must sign rewritten `narinfo` records with an ephemeral, in-memory per-session Ed25519 key pair whose public key is injected into Nix's `trusted-public-keys` for that invocation. `nixi` must **never** disable Nix signature verification (`require-sigs = false`).

## 3. Archive Extraction Hardening

Applies to all archive extractions (cold bootstrap payload extraction, `nixi update` staging, and `nix bundle` CAS extraction):

1. **Staging directory isolation:** Create staging directories inside `$NIXI_HOME` (never `/tmp`) with permissions `0700` on Unix or user-only DACL on Windows, on the same filesystem as the final target directory so `rename(2)` is atomic.
2. **Path traversal rejection:** Reject any archive entry whose normalized path contains `..` components, NUL bytes, or begins with `/` (or a Windows drive prefix `C:\` / UNC `\\`).
3. **Link escape prevention:** Reject any symlink or hardlink whose resolved target escapes the extraction root directory (for `nixi` bootstrap/runtime archives; Nix store NARs may contain internal `/nix/store/...` symlinks which are validated to point exclusively under `/nix/store/` or the active 10-byte rewrite prefix).
4. **Special file & permission stripping:** Strip `setuid` (`04000`), `setgid` (`02000`), and sticky (`01000`) bits on extracted files; reject character devices, block devices, FIFOs, and sockets.
5. **Decompression bomb limits:** Enforce strict streaming byte-count and file-count ceilings during decompression (default: 4 GiB uncompressed per bootstrap archive, 16 GiB per bundle extraction, 500,000 entries max). Abort and remove the staging directory immediately if exceeded.

## 4. Safe Process Execution & Zero Shell Interpolation

- **Direct `argv` execution only:** Every subprocess invocation (`bwrap`, `proot`, `nix`, `wsl.exe`, `ssh`, `rsync`, `tar`, `squashfuse_ll`) must use OS-level `execve` / `CreateProcess` with explicit argument arrays. Raw shell interpolation (`sh -c "<user_input>"`, `cmd.exe /c`, `eval`) is prohibited.
- **Option termination:** Always insert `--` before user-supplied paths, hostnames, or arguments whenever invoking external tools (`ssh`, `rsync`, `bwrap`).
- **Remote SSH `argv` framing:** Because OpenSSH always concatenates remote command strings and evaluates them through the remote user's login shell (`$SHELL -c`, which may be `bash`, `zsh`, `fish`, `csh`, or `tcsh`), `nixi` must never pass raw or POSIX-single-quoted user arguments to `ssh`. Instead, `nixi` must encode NUL-delimited `argv` as pure-ASCII base64 (`[A-Za-z0-9+/=]`) and pass only that shell-inert ASCII token to a fixed `/bin/sh` trampoline. Untrusted bytes never enter the remote login shell parser.

## 5. Local IPC Authentication

Applies to **all** local IPC channels: macOS `Virtualization.framework` `vsock` / host sockets, Windows WSL2 `wslrelay` loopback, Windows WHPX Named Pipe / loopback, and the local `rewrite` substituter proxy.

- **Unix domain sockets:** Must reside inside `$NIXI_HOME/run/` created with mode `0700` (verified via `lstat` before binding). Servers must verify peer credentials (`SO_PEERCRED` on Linux, `getpeereid` on macOS/BSD) match `geteuid()` before processing any request.
- **Windows Named Pipes:** Must be created with an explicit `SECURITY_ATTRIBUTES` DACL granting `GENERIC_READ | GENERIC_WRITE` exclusively to the current user SID (`TOKEN_USER`) and `PIPE_REJECT_REMOTE_CLIENTS`.
- **Loopback TCP (`127.0.0.1` only):** Permitted only where Unix sockets or Named Pipes are unavailable (e.g., unprivileged WSL2 `wslrelay` or Nix's HTTP substituter protocol when Unix sockets are unsupported). Must bind strictly to `127.0.0.1` (never `0.0.0.0`) and require a per-session 256-bit cryptographically random bearer token (`Authorization: Bearer <token>` or URL-path secret token) generated from OS CSPRNG, compared in constant time, and stored (if persisted for a running agent) only in a `0600` / user-only DACL file.
- **Message framing & size bounds:** All custom IPC protocols (`nixi-agent`) must use length-prefixed frames with a hard maximum frame size (16 MiB) and reject malformed frames immediately by closing the connection.

## 6. Secret Hygiene & Redaction

- **Debug & diagnostic redaction:** Whenever `NIXI_DEBUG=1`, `NIXI_DEBUG=2`, or `nixi doctor` logs environment variables, HTTP headers, `nix.conf` entries, or command lines, `nixi` must redact:
  - Environment variables matching `*_TOKEN*`, `*_SECRET*`, `*_KEY*`, `*_PASSWORD*`, `*_PASS*`, `*CREDENTIAL*`, `AWS_*`, `GITHUB_*`, `GITLAB_*`, `NPM_TOKEN`, `CARGO_REGISTRY_TOKEN`, `NETRC`.
  - Userinfo credentials in URLs (`https://user:pass@host` → `https://<redacted>@host`, including `HTTP_PROXY`/`HTTPS_PROXY`).
  - `access-tokens` and `netrc-file` contents in `nix.conf`.
  - Local IPC bearer tokens and ephemeral signing private keys.
- **Remote workspace sync exclusions:** `NIXI_REMOTE` workspace synchronization must exclude `.env`, `.env.*`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, and `.netrc` by default so host secrets are never silently uploaded to a remote build host.

## 7. Boundary Validation & Fail-Fast Internal Rules

### External Input Validation
| Input Surface | Validation Rules |
| :--- | :--- |
| `NIXI_HOME` | Reject empty string, NUL bytes, or relative paths (must be absolute after `~` expansion); canonicalize parent and verify writable/not `noexec` where required. |
| `NIXI_ENGINE` | Exact case-sensitive match against `{namespace, bwrap, rewrite, proot, vm, wsl, remote}`. Any other value fails immediately with exit code `2` and lists valid values. |
| `NIXI_REMOTE` | Strict grammar `[ssh://][<user>@]<host>[:<port>]`. Reject leading `-` on user or host (prevents `ssh` option injection), whitespace, control chars, NUL bytes, or invalid ports (`1..=65535`). |
| `NIXI_DEBUG` | Exact match against `{0, 1, 2}` (unset defaults to `0`). Any other value emits a `stderr` warning and fails with exit code `2`. |
| Update / Bundle Manifests | Strict schema parsing with unknown-field rejection for security-critical structs, bounded string lengths, and exact hex digest lengths (64 hex chars for SHA-256). |

### Fail-Fast & Event-Driven Readiness
- Validate all external inputs at process entry or IPC read boundaries. Internal domain functions trust validated types and fail loudly on invariant violations rather than inserting defensive silent fallbacks.
- **No `sleep`/retry polling hacks:** VM boot/wake readiness, `nixi-agent` startup, FUSE mount readiness, and lock acquisition must use event-driven synchronization (blocking `connect`/pipe wait with deadline, `epoll`/`kqueue`/WaitForSingleObject, or ready-pipe FD signaling)—never `sleep(100ms)` retry loops.
- **Safe diagnostics:** Normal user-facing errors must print a concise plain-English cause and actionable tip to `stderr` without dumping raw Rust panic backtraces, internal source paths, or raw SQLite error codes (internal details appear only when `NIXI_DEBUG=2`).

## 8. Bounded I/O Timeouts & Resource Cleanup

Every external I/O operation must carry an explicit deadline:

| Operation | Default Timeout | Behavior on Timeout |
| :--- | :--- | :--- |
| Local engine capability probe (`unshare`, `bwrap`, `proot`) | 3 s | Mark backend unavailable; proceed to next ladder tier |
| `nixi doctor` `cache.nixos.org` HTTPS `HEAD` probe | 5 s | Report unreachable/proxy/TLS diagnosis cleanly |
| `nixi update` manifest fetch | 15 s | Abort update; leave current installation untouched |
| `nixi update` binary/payload download (idle read timeout) | 30 s | Abort, delete staging file, preserve current binary |
| Local `rewrite` substituter proxy upstream fetch (connect / idle) | 10 s / 60 s | Return HTTP 504 to Nix; abort substitution cleanly |
| Micro-VM wake (`resume`) & `nixi-agent` handshake | 3 s (target `<500ms`) | Log error; restart VM once on hung wake, else fail cleanly |
| Micro-VM cold boot & `nixi-agent` ready signal | 20 s | Terminate VM process, release `engine.lock`, fail cleanly |
| Remote SSH `ControlMaster` connect / liveness check | 10 s / 3 s | Unlink stale socket on failed check; fail cleanly on connect timeout |
| Remote workspace sync (`rsync`/`tar` idle timeout) | 60 s | Abort remote command; preserve local workspace untouched |

### Signal-Safe Resource Cleanup
- Register `SIGINT`/`SIGTERM` (Unix) and `SetConsoleCtrlHandler` (Windows) handlers so interrupted bootstrap staging dirs, temporary FUSE mounts, and child processes are cleaned up deterministically.
- On `SIGKILL` or power loss, OS kernel automatically releases `flock(2)`/`LockFileEx` locks and tears down private mount namespaces; subsequent `nixi` invocations sweep dead `.staging-<pid>-*` directories whose PID is no longer alive.

## 9. `unsafe` & Lint-Suppressor Policy

- All `nixi` Rust crates must default to `#![deny(unsafe_code)]` at the crate root, permitting `#[allow(unsafe_code)]` exclusively in dedicated low-level platform FFI/syscall modules (`linux_ns`, `macos_vz`, `win_api`, `locks`).
- Every `unsafe` block must carry an inline `// SAFETY:` comment documenting the exact kernel/ABI invariant upheld by the caller.
- Compiler and linter suppressors (`#[allow(...)]`) are restricted to proven FFI or platform-conditional boundaries with a brief inline explanation of why.

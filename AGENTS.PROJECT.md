# AGENTS.PROJECT.md — `nixi` Engineering Guide

Project-specific architecture, invariants, crate layout, Nix 2.36.0 quirks, and verification workflows for `nixi`. This file layers on top of [`AGENTS.md`](AGENTS.md); follow `AGENTS.md` §1 precedence rules.

---

## 1. Project Overview & Authoritative Specs

`nixi` is a single-binary, rootless, zero-install Nix launcher written in Rust (edition `2024`, MSRV `1.100`). On Linux it ships as a static musl PIE executable embedding a pinned static Nix binary (`2.36.0`), static `proot` (`v5.3.0`), default `flake-registry.json`, embedded `nix bundle` flake, and fallback CA bundle.

- **Authoritative Specifications:** [`specs/README.md`](specs/README.md) (`specs/01-security-and-invariants.md` through `specs/10-testing-and-verification.md`).
- **Phased Roadmap:** [`ROADMAP.md`](ROADMAP.md).
  - **Milestone 1 (`v0.1` — Better `nix-portable`):** Complete on Linux (`x86_64`, `aarch64` cross-checked).
  - **Milestone 2 (`v0.5` — Real Everyday Nix):** Complete on Linux (`x86_64`, `aarch64` cross-checked) — profile shim sync + `argv[0]` dispatch, Linux Tier 3 `rewrite` engine + authenticated local substituter proxy (verified live against `cache.nixos.org`), and cryptographically verified atomic `nixi update`.
  - **Milestone 3 (`v1.0` — Any Desktop OS & Upgraded `nix bundle`):** **In progress** (74 workspace tests passing on Linux `x86_64`).
    - *Implemented & Linux-tested:* Drop-in `nix bundle` default `--bundler` injection, standalone single-file `App` & `mkShell` (`DevShell`) bundle format + shared CAS deduplication + SHA-256 verification, pure-Rust Mach-O 64/Fat `CS_ADHOC` signer/verifier (synthetic Mach-O tests), authenticated framed `nixi-agent` IPC server/client, macOS/Windows tier selectors & lifecycle state machines, and in-process Windows ↔ Linux path translation.
    - *Not yet implemented:*
      1. `nix bundle` Tier 1 zero-extract SquashFS-zstd FUSE mount (`squashfuse_ll`), `proot` bundle fallback, and full `BUNDLER_FLAKE_NIX` + `--__nixi-internal-bundle-build` closure/dev-env orchestration (currently `flake.nix` is a minimal `drv: drv` pass-through).
      2. `#[cfg(unix)]` / `#[cfg(windows)]` platform gating in `nixi-core`, `nixi-platform`, and `nixi-store` (workspace does not compile for `windows-msvc` yet).
      3. macOS native wiring: hooking `macho_sign` into Darwin NAR rewriting + `ladder.rs`, Objective-C/C FFI bridge to `Virtualization.framework` (`VZVirtualMachine`), guest kernel/initrd + `ext4` image provisioning, and universal binary entitlement signing.
      4. Windows native Win32 wiring: `wsl.exe` import/exec, user-only DACLs for `wsl-agent.token` and `\.\pipe
ixi-...`, ConPTY (`CreatePseudoConsole`), `SetConsoleCtrlHandler`, `HKCU\Environment\Path` (`REG_EXPAND_SZ` + `WM_SETTINGCHANGE`), `WinHvPlatform.dll` WHPX VMM, QEMU TCG launcher, and `.exe` shim generator / `.old` update execution.
      5. Production offline Ed25519 release signing key (`PINNED_RELEASE_PUBKEY` in `update.rs` is currently a placeholder constant).
    - *Not yet tested on real targets:* `aarch64-linux` runtime execution (cross-compile checked only), Linux multi-distro CI matrix (Ubuntu 24.04 AppArmor `userns=1`, Fedora SELinux, Alpine, NixOS, rootless Podman), `mksquashfs`/`unsquashfs` archive path, real Apple Silicon AMFI + `codesign --verify`, real macOS `Virtualization.framework`, real Windows WSL2/WHPX/ConPTY, and live GitHub Releases `nixi update`.
  - **Milestone 4 (`v1.5` — Remote SSH, Termux, BSD):** Planned; do not add speculative scaffolding ahead of milestone scope.

---

## 2. Hard Project Invariants

1. **Never pollute host `/nix`:** Never create host `/nix` or install system Nix (and never run `spiegel nix ensure`). All isolated tests and benchmarks must run against temporary `NIXI_HOME` directories on an executable filesystem.
2. **Strict `unsafe` discipline:**
   - Every crate root (`lib.rs` / `main.rs`) must declare `#![deny(unsafe_code)]`.
   - Workspace lints enforce `unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"`.
   - Any required POSIX/Linux syscall wrapper must be isolated in a small `#[allow(unsafe_code)] mod sys` inside `nixi-platform` or `nixi-engines` with a `// SAFETY:` comment on every `unsafe` block. `nixi-core`, `nixi-store`, and `nixi-cli` must remain 100% safe Rust.
   - Enforced automatically by `static_source_gate_enforces_deny_unsafe_and_safety_comments` in `crates/nixi-cli/tests/cli_integration.rs`.
3. **Zero stubs, zero secret leaks, zero unrequested env knobs:**
   - Never commit `TODO`, `FIXME`, `unimplemented!`, or stubbed handlers.
   - Never expose credentials, proxy passwords, `nix.conf` `access-tokens`, or local `127.0.0.1:<port>/<64-hex>` rewrite proxy bearer tokens in `stderr` diagnostics (`nixi_core::redact`).
   - Hidden internal CLI flags live in a single source of truth (`nixi_core::internal`): `--__nixi-internal-probe-ns`, `--__nixi-internal-exec-direct`, `--__nixi-internal-abi-check`, `--__nixi-internal-bootstrap`, `--__nixi-internal-agent`, `--__nixi-internal-bundle-build`. Never expose them in `--help` or replace them with undocumented environment variables.
4. **Strict cryptography & TLS:**
   - Never disable TLS certificate or hostname verification (`rustls` with `ring` crypto provider and host/fallback CA bundle).
   - Upstream binary cache `.narinfo` Ed25519 signatures and pre-rewrite `NarHash` SHA-256 digests must be verified *before* serving rewritten NARs (HTTP `502` on mismatch).
   - `nixi update` must verify manifest Ed25519 signature *before* JSON parsing, reject unknown JSON fields, enforce monotonic semver + UTC timestamp anti-downgrade, verify binary SHA-256 + Ed25519 before `chmod 0755`, run `--__nixi-internal-abi-check` before swap, and roll back both binary and `runtime/current` if `--__nixi-internal-bootstrap` fails.
   - Single-file bundle CAS extraction verifies every store path's deterministic tree SHA-256 against the embedded manifest before atomic `rename(2)`.
   - `nixi-agent` requires a constant-time 256-bit `AuthToken` handshake before accepting any `ExecRequest` frame (max 16 MiB).
5. **Minimal dependencies & fast musl compiles:**
   - Keep zero CMake/C++ build dependencies (use `rustls` with `ring`, not `aws-lc-rs`; keep `nixi-cli/build.rs` dependency-free).
   - Reuse `ring` (already in the graph via `rustls`) for Ed25519 sign/verify and OS CSPRNG.
   - Keep pure-Rust in-tree BLAKE3 (`nixi_core::blake3`), `nixbase32`/base64/hex/percent-encoding (`nixi_core::nixbase32`), Mach-O `CS_ADHOC` signer (`nixi_store::macho_sign`), and strict manifest JSON parsers rather than pulling in `serde`/`serde_json`/`ureq`.
   - Use pure-Rust `lzma-rust2`, `ruzstd`, and `flate2` (`rust_backend`) for NAR/tarball decompression to preserve clean `x86_64`/`aarch64` musl cross-compilation.

---

## 3. Workspace Architecture (Unidirectional Crate DAG)

Dependencies flow strictly downward with zero cycles:

```text
nixi-cli  ──►  nixi-engines  ──►  nixi-store  ──►  nixi-platform  ──►  nixi-core
```

### `crates/nixi-core` (100% safe, zero external deps)
- `env.rs` — `EnvConfig`, `DebugLevel`, `EngineKind` (`Namespace = 1`, `Bwrap = 2`, `Rewrite = 3`, `Proot = 4`, `Vm = 5`, `Wsl = 6`).
- `paths.rs` — Canonical `$NIXI_HOME` layout (`store/`, `var/nix/`, `var/log/nix/`, `etc/`, `runtime/current/`, `runtime/current/bundler/`, `cache/bundles/store/`, `vm/`, `distro/`, `run/`, `locks/`, `state/`).
- `nix_cmds.rs` — The 8 managed `nix*` shim names and internal helper names.
- `internal.rs` — Hidden `--__nixi-internal-*` CLI hook constants.
- `exit_code.rs` — Exit code contract (`0` OK, `1` General, `2` Usage, `3` EngineUnavailable, `4` Security/TLS, `128 + sig`).
- `error.rs` & `diag.rs` — Structured `NixiError`, pipe-safe `writeln_pipe_safe`, 3-part fallback notices.
- `blake3.rs` — Pure-Rust single- & multi-chunk BLAKE3 (verified against official BLAKE3 test vectors).
- `nixbase32.rs` — Nix base32, RFC 4648 base64, hex, and URI query percent-encoding.
- `redact.rs` — Secret redaction for env vars, URLs, `nix.conf`, `argv`, and local rewrite proxy tokens.
- `winpath.rs` — In-process Windows ↔ Linux path translation (`C:\repo` ↔ `/mnt/c/repo`, `\\wsl.localhost\nixi\...`, network UNC warnings, `/etc/wsl.conf` `[automount] root`, case-insensitive `.exe` stripping).
- `agent_proto.rs` — Bounded (16 MiB max) length-prefixed binary IPC framing shared by `nixi-agent` across `vsock`, `wslrelay`, and Named Pipes.

### `crates/nixi-platform` (OS syscalls, locking, signals, strict-TLS networking)
- `fs.rs` — `statvfs` (`is_noexec`, `disk_free_bytes`), `is_pid_alive`, `geteuid`, `verify_sticky_tmp_dir`, `atomic_write_file` (dotfile-symlink preserving), `atomic_symlink`, `canonicalize_with_ancestor`.
- `locks.rs` — Exclusive `flock(2)` with automatic NFS `O_CREAT|O_EXCL` fallback and stale dead-PID reclamation (`DEFAULT_LOCK_TIMEOUT = 120s`).
- `signals.rs` — `SIGINT`/`SIGTERM`/`SIGHUP` forwarding to `ACTIVE_CHILD_PID` (TTY-safe positive PID) and `ACTIVE_CHILD_PGID` (non-TTY probe PGID).
- `process.rs` — In-place `exec_replace`, bounded `run_command_with_timeout`, TTY-preserving `run_supervised_child`, concurrent-stderr-pumping `run_supervised_child_with_stderr_scan`, `strip_ansi_escapes`.
- `network.rs` — Direct `rustls` + `TcpStream` strict-TLS client with `HTTP_PROXY`/`HTTPS_PROXY` `CONNECT` + `NO_PROXY`, `probe_https_head`, `https_get_stream` (post-connect idle timeout reset, `Content-Length` + chunked, HTTPS-only redirects max 5 hops), `https_get_bytes`.

### `crates/nixi-store` (100% safe — bootstrap, config, rewrite proxy, profiles, update, Mach-O, bundler)
- `archive.rs` & `bootstrap.rs` — Hardened `.tar.gz` extraction (zip-slip, escaping symlinks, setuid strip, decompression bomb ceilings), lock-free `.ready-<build-id>` warm check, atomic `staging.<pid>` + `rename(2)`, dead staging sweep, embedded `bundler/flake.nix` materialization.
- `config.rs` — `render_nix_conf`, `build_nix_env`, `load_upstream_cache_config`, `apply_rewrite_env_overrides` (appended at END of `NIX_CONFIG`), `scrub_rewrite_env_for_user_exec`.
- `nar.rs` — Single-pass streaming NAR parser/rewriter/serializer (`/nix/store` → `/tmp/nXXXX` with 9-byte sliding overlap across 64 KiB chunks; separate relative & absolute symlink escape checks).
- `narinfo.rs` — `.narinfo` parser, Nix Ed25519 fingerprint builder (`1;<StorePath>;<NarHash>;<NarSize>;<Refs>`), `ring` Ed25519 verifier, `NarHash` verifier, ephemeral `SessionSigningKey` (`nixi-rewrite-1:<b64>`).
- `rewrite_proxy.rs` — Authenticated `127.0.0.1:0` HTTP/1.1 substituter proxy (256-bit CSPRNG URL-path token, constant-time verify, max 16 workers, 16 KiB header cap, `xz`/`zstd`/`gzip`/`none`, immediate NAR temp-file eviction + dead `.rewrite-nar-<pid>-*` sweep, `<300ms` `Drop` shutdown).
- `profile.rs` — Mutating profile command detection, component-by-component host `/nix/{store,var}` symlink resolver, `locks/profile-sync.lock` shim synchronizer preserving user collisions, `uninstall` cleanup, `doctor` drift report.
- `update.rs` — Strict-JSON + Ed25519 + SHA-256 atomic `nixi update` transaction with anti-downgrade, pre-swap ABI check, zero-gap `hard_link` backup, post-swap bootstrap, and automatic rollback.
- `macho_sign.rs` — Pure-Rust in-process Mach-O 64-bit & Fat/Universal `CS_ADHOC` code signer (`CS_SUPERBLOB` + `CS_CODEDIRECTORY` `0x20400`, 4 KiB SHA-256 page hashes), page-hash verifier, and atomic sibling-temp `rename(2)` writer for XNU `vnode` cache invalidation.
- `bundler.rs` — Default `--bundler` injection (preserving explicit overrides), `mkShell` `dev-env.sh` host-variable sanitizer & `/nix/store` closure scanner, single-file bundle builder/reader (`[stub][SquashFS-zstd or tar-gzip][JSON manifest][32-byte NIXIBND1 trailer]`), and shared content-addressed CAS deduplication with per-path `flock(2)` + SHA-256 verification.

### `crates/nixi-engines` (Execution engines & standalone bundle launcher)
- `host_nix.rs` — Host `/nix` & NixOS clean passthrough detection (loop-safe self-symlink skipping).
- `probe_cache.rs` — `state/engine.bin` cache invalidated by boot ID, UID, cgroup, kernel release, and `build_id`.
- `linux_ns.rs` — Tier 1 native `unshare(CLONE_NEWUSER|CLONE_NEWNS)` + `pivot_root` + identity UID/GID map + `nscd` socket masking.
- `linux_bwrap.rs` — Tier 2 host `/usr/bin/bwrap` (handles Ubuntu 24.04+ AppArmor `userns=1`).
- `linux_rewrite.rs` — Tier 3 `/tmp/nXXXX` BLAKE3+base62 slot (`ensure_rewrite_slot_locked` compile-time lock witness), `<5ms` direct profile binary exec, proxy-backed Nix execution, `./result*` & `nix run`/`shell` bridging.
- `linux_proot.rs` — Tier 4 bundled static `proot` with `PROOT_NO_SECCOMP` auto-probe and `PROOT_TMP_DIR=$NIXI_HOME/run`.
- `agent.rs` — Authenticated framed `nixi-agent` server & client with 256-bit constant-time token verification and active-stream idle tracking (60 s pause / 30 min shutdown).
- `bundle_launch.rs` — Standalone single-file bundle launch ladder (shared CAS + userns mount, `App` and dual-mode `DevShell` interactive/`-- <cmd>` execution).
- `macos.rs` — macOS Tier 1 `rewrite` → Tier 2 `Virtualization.framework` `vm` selector, idle pause/shutdown state machine, Darwin-only target mismatch diagnostic, host APFS `/nix` detection.
- `windows.rs` — Windows Tier 1 `wsl` / Tier 2 WHPX `vm` / Tier 3 QEMU TCG `vm` selector, `WSL_UTF8=1` `wsl --list --verbose` parser, `/etc/wsl.conf`, user-only DACL Named Pipe path, `.old` update swap helpers.
- `ladder.rs` — `try_nested_short_circuit` (`NIXI_MOUNT_ID`), `exec_nix_command`, `exec_profile_binary`, `NIXI_ENGINE` hard-fail (exit `3`), and `rewrite` → `proot` automatic fallback.

### `crates/nixi-cli` (100% safe — binary entry point & CLI)
- `build.rs` & `payload.rs` — Embeds `PAYLOAD_BYTES` as `pub static` (zero build-dependencies) + `PAYLOAD_SHA256` + `BUILD_ID` + `EMBEDDED_NIX_VERSION`.
- `dispatch.rs` — Pure `parse_argv` (with `.exe` stripping) + `parse_cli_args` (`NixCommand`, `ProfileOrCli`, `Init`, `Uninstall`, `Doctor`, `Update`, `Version`, `Help`, hidden internal hooks).
- `lib.rs` — Top-level runner: checks `NIXIBND1` standalone bundle trailer first (skipping `--__nixi-internal-probe-ns`), checks `is_mutating_profile_command` *before* `try_nested_short_circuit`, injects default `--bundler` for `nix bundle`, dispatches managed profile binaries via `state/profile-manifest`, and handles `--__nixi-internal-*`.
- `init.rs` — `nixi init` / `nixi uninstall` (zero-RC-edit priority, Fish `conf.d`, fenced POSIX RC blocks, profile shim cleanup).
- `doctor.rs` — Plain-English diagnostics: runtime, disk/`noexec`, locks, Tiers 1–4, profile shim drift, proxy/CA, and 5 s strict-TLS `cache.nixos.org` HEAD probe.

---

## 4. Empirically Verified Nix 2.36.0 & Linux Quirks

Preserve these invariants when modifying engines or store code:
- **`NIX_REMOTE` `real=` must be a canonical directory, never a symlink:** Nix 2.36.0 rejects `/tmp/nXXXX` in `real=` with `the path "/tmp/nXXXX" is a symlink; this is not allowed for the Nix store and its parent directories`. Always pass canonical `$NIXI_HOME/store` to `real=` while rewriting ELF binaries/scripts to `/tmp/nXXXX`.
- **Empty `References:` in `.narinfo`:** Nix 2.36.0's C++ `NarInfo` parser fails on `References:\n` (no trailing space) by parsing the next line (`Deriver:`) as a store path basename. Omit `References:` entirely when empty.
- **Nix offline heuristic (`substitute = true`):** On containers/VMs without a standard default route, Nix 2.36.0 prints `you don't have Internet access; disabling some network-dependent features` and disables substituters. `render_nix_conf` sets `substitute = true`, `fallback = true`, and `connect-timeout = 15` in `$NIXI_HOME/etc/nix.conf` for all engines, and `rewrite` mode also sets `substitute = true` in `NIX_CONFIG` so the local `127.0.0.1` proxy is always queried.
- **`/tmp` mounted `noexec`:** Never stage executables or `proot` temp files under `/tmp`; set `PROOT_TMP_DIR=$NIXI_HOME/run`. Check `ST_NOEXEC` via `libc::ST_NOEXEC` (`8`), not `0x0800`.
- **Nix 2.13+ `/nix/var/nix`:** `bootstrap.rs` must ensure `$NIXI_HOME/var/nix` and `$NIXI_HOME/var/log/nix` exist before mounting or invoking Nix.
- **`rustls` on static musl:** Keep `#[allow(deprecated)]` on `rustls::crypto::ring::default_provider()` with a comment explaining why `aws-lc-rs` is avoided on static musl.
- **Standalone bundle self-probe guard:** `nixi-cli/src/lib.rs` must bypass `read_bundle_manifest(&current_exe)` when `argv[1] == "--__nixi-internal-probe-ns"` so a standalone bundle probing `namespace` never recurses into bundle launch.

---

## 5. Build, Test & Release Commands

Always isolate build scratch space on executable storage and cap parallelism on 2-vCPU hosts:

```bash
export TMPDIR="$HOME/.cache/tmp"
export CARGO_TARGET_DIR="$HOME/.cache/cargo-target"
export CARGO_BUILD_JOBS=2
export CARGO_INCREMENTAL=0
```

### Standard Validation Gate (run after final edit)

```bash
timeout 180s cargo fmt --all --check
timeout 300s cargo check --workspace --all-targets --locked
CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc timeout 300s cargo check --workspace --target aarch64-unknown-linux-musl --locked
timeout 300s cargo test --workspace --all-targets --locked
timeout 300s cargo clippy --workspace --all-targets --locked -- -D warnings
```

### Building the Embedded Nix 2.36.0 Static Musl PIE Binary

```bash
# 1. Fetch & verify pinned Nix 2.36.0 + proot v5.3.0 payload archive into .cache/payload/
./scripts/build-payload.sh x86_64

# 2. Build stripped static-PIE release binary (~19 MiB)
CC_x86_64_unknown_linux_musl=musl-gcc \
  NIXI_PAYLOAD_PATH="$PWD/.cache/payload/nixi-payload-x86_64-linux.tar.gz" \
  NIXI_EMBEDDED_NIX_VERSION=2.36.0 \
  timeout 300s cargo build --release --target x86_64-unknown-linux-musl --locked
```

---

## 6. Git & Commit Hygiene

- Stage explicit file paths only (`git add <file1> <file2> ...`) — **never** `git add -A` or `git add .`.
- Keep commits small, cohesive, and green (`cargo test` + `cargo clippy -- -D warnings` passing before commit).
- When working in a Spiegel-synced VM (`git_sync=true`), run `spiegel push-commits` immediately after each commit and confirm `commits_ahead=0` via `spiegel status`.

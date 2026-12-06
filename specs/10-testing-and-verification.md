# 10 — Testing & Verification Matrix

*Depends on:* [`01-security-and-invariants.md`](01-security-and-invariants.md) through [`09-cli-and-lifecycle.md`](09-cli-and-lifecycle.md)

This specification defines `nixi`'s deterministic test suites, concurrency and fault-injection tests, performance benchmark gates, and automated cross-host verification matrix.

## 1. Deterministic Testing & Zero-Gaming Rules

All automated test suites must adhere to strict verification invariants:

- **Hermetic local fixtures:** Unit and integration tests must run against local mock HTTPS binary caches (with ephemeral Ed25519 signing keys), local mock update servers, and local loopback SSH daemons—never flaking on live `cache.nixos.org` or GitHub availability. Live `cache.nixos.org` smoke tests run only in dedicated release/nightly matrix jobs.
- **Zero `sleep`-flaky tests:** Concurrency, VM wake, FUSE readiness, and lock-contention tests must synchronize via OS primitives (pipes, barriers, sockets, `flock` state) rather than fixed `sleep()` delays.
- **Zero verification gaming:** Never delete or skip failing assertions, mock the unit under test, loosen `<20ms`/`<500ms` benchmark ceilings, or mask pipeline exit codes (`|| true`).
- **Mandatory non-zero test execution & timeouts:** Every CI matrix target must assert `tests_executed > 0` (preventing silent platform skips from reporting green), enforce per-test and per-job timeouts, and fail on any compiler warning or `unsafe` block lacking a `// SAFETY:` comment.

## 2. Core Test Suites

### Unit Tests (Fast, Cross-Platform)
- **Boundary validation (`01` §7):** Invalid `NIXI_HOME` (relative, NUL), invalid `NIXI_ENGINE`, malicious `NIXI_REMOTE` (`-oProxyCommand=...`, spaces, bad ports), invalid `NIXI_DEBUG`.
- **Secret redaction (`01` §6):** Verify `NIXI_DEBUG=2` scrubs `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `HTTPS_PROXY` userinfo, `nix.conf` `access-tokens`, and local IPC bearer tokens.
- **Archive hardening (`01` §3):** Zip-slip (`../`), absolute paths, escaping symlinks/hardlinks, `setuid` bit stripping, device node rejection, decompression bomb byte/entry ceiling aborts.
- **10-byte rewrite slot math (`03` §4):** Verify `/tmp/nXXXX` is strictly 10 bytes for UID `0`, `501`, `1000`, `204812`, and `4294967294`; verify sticky-bit parent check; verify deterministic slot probing on init and strict refusal to drift on post-reboot squat.
- **Windows path translation (`06` §5):** `C:\repo\sub` ↔ `/mnt/c/repo/sub`, mixed slashes, custom WSL automount root, `\\wsl.localhost\nixi\...`, and network UNC warning.
- **Shell-inert SSH framing (`07` §3):** Verify base64 NUL-delimited `argv` round-trips arguments containing `$(id)`, backticks, trailing `\`, `!`, single/double quotes, and newlines safely across `sh`, `bash`, `zsh`, `fish`, and `csh`.

### Integration Tests
- **All 8 Nix CLI shims (`03` §1):** `nix run`, `nix shell`, `nix develop`, `nix build`, `nix flake`, `nix store gc`, `nix-shell` (including `#!/usr/bin/env nix-shell` shebang script), `nix-build`, `nix-instantiate`, `nix-env`, `nix-channel`, `nix-store`, `nix-collect-garbage`.
- **Portable & manual symlink modes (`09` §1):** `./nixi nix eval --expr '1+1'` and manual `ln -s ./nixi /tmp/.../nix` without running `nixi init`.
- **Working profiles & host-callable binaries (`03` §3):** `nix profile install` → invoke binary directly from a fresh host shell (`PATH` only) → `nix profile remove` → verify shim removed and non-`nixi` user binaries untouched.
- **Upgraded `nix bundle` (`08`):** Standard `nix bundle` invokes `nixi` bundler automatically; explicit `--bundler` overrides cleanly; `mkShell` bundle runs both interactively and via `./dev-bundle -- <cmd>`; two bundles sharing `glibc` deduplicate in CAS store; SquashFS zero-extract mount unmounts automatically on exit.
- **Lifecycle (`09` §2–§4):** `nixi init` zero-RC-edit when `~/.local/bin` on `PATH`; fenced RC block add/remove idempotency; Windows `HKCU\Environment\Path` preserves `REG_EXPAND_SZ`; `nixi update` rejects bad Ed25519 sig, rejects version downgrade, performs atomic swap + shim re-sync, and rolls back cleanly on failed ABI smoke check.
- **Proxy, custom CA & offline (`02` §9):** Local MITM HTTPS proxy with custom CA succeeds when `SSL_CERT_FILE` is set and fails closed with exit code `4` when unset; offline `nix eval` / cached `nix run` succeeds with network disabled.

### Concurrency & Fault-Injection Tests
- **Parallel cold bootstrap:** Spawn 16 concurrent `nixi` processes against an empty `$NIXI_HOME`; assert zero corruption, single extraction, and exit code `0` for all 16.
- **`SIGKILL` mid-extraction:** Kill cold bootstrap mid-stream; assert next invocation sweeps `.staging-<pid>-*` and completes cleanly.
- **Concurrent store & GC:** Run parallel `nix build` and `nix-collect-garbage` across multiple terminals; assert zero SQLite corruption or broken outputs.
- **Rewrite proxy & `/tmp` squat:** Verify tampered upstream `narinfo` is rejected before rewrite; verify squatted persisted `/tmp/nXXXX` triggers fallback (`proot`/`vm`) or hard-fail (`NIXI_ENGINE=rewrite`), never silent slot drift.

## 3. Performance Benchmark Gates

Executed on dedicated non-contended runners per release:

| Metric | Target Platform(s) | Hard Gate | Measurement Method |
| :--- | :--- | :--- | :--- |
| Warm startup overhead | Linux (`namespace`, `rewrite`), native macOS (`rewrite`) | **`<20ms`** (p95 over 50 warm runs) | Median & p95 delta between direct `/bin/true` (or cached store binary) and `nixi`-launched equivalent |
| Nested-invocation short-circuit | Linux (`namespace`) | **`<1ms`** (p95 over 50 runs) | Shim invoked inside active `NIXI_MOUNT_ID` namespace |
| Micro-VM idle wake + dispatch | macOS (`Virtualization.framework`), Windows (WHPX) | **`<500ms`** (p95 over 20 pause/wake cycles) | Wall-clock time from `nixi` entry on paused VM to guest `/bin/true` exit |

## 4. Automated Cross-Host Verification Matrix

Every milestone in [`ROADMAP.md`](../ROADMAP.md) is gated on its target slice of this matrix; full matrix runs nightly and on every release tag.

| Host Environment | Provisioning / Runner | Milestone Gate | Mandatory Assertions |
| :--- | :--- | :--- | :--- |
| **Ubuntu 24.04 LTS** (AppArmor `userns=1`) | GitHub Actions `ubuntu-24.04` | `v0.1` | `namespace` blocked → host `bwrap` or `proot` fallback, `doctor` plain-English AppArmor tip, 8 shims |
| **Debian** (stable) | Container / VM | `v0.1` | Tier 1 `namespace` (`pivot_root`), nested build sandbox, `<20ms` warm start |
| **Fedora** (latest) | Container / VM | `v0.1` | Tier 1 `namespace`, SELinux-enforcing compatibility, CA bundle discovery |
| **Arch Linux** | Container / VM | `v0.1` | Tier 1 `namespace`, rolling glibc/kernel compatibility |
| **Alpine Linux** (musl) | `alpine:latest` container | `v0.1` | Static musl PIE runs with zero glibc present, CA bundle fallback |
| **NixOS** | NixOS QEMU VM | `v0.1` | Host `/nix` passthrough default (no `overlayfs`), explicit `NIXI_HOME` isolation without breaking host |
| **Locked-down no-userns Linux** | QEMU microVM (`user.max_user_namespaces=0`) & Docker default seccomp | `v0.1` / `v0.5` | Automatic fallback to `rewrite` (`v0.5`) / `proot` (`v0.1`), `nix build`, `stderr` notice |
| **Rootless Container / CI** | Rootless Podman | `v0.1` | Nested userns probe, locked mount flags preserved, concurrent locking |
| **macOS Apple Silicon (`arm64`)** | GitHub Actions `macos-14` / `macos-15` | `v1.0` | Tier 1 `rewrite` + `CS_ADHOC` + atomic `rename(2)` + reboot `/tmp` recovery (`<20ms`); Tier 2 `Virtualization.framework` `vm` (`<500ms` wake); `nix bundle` |
| **macOS Intel (`x86_64`)** | macOS `x86_64` runner | `v1.0` | Universal Mach-O execution, Tier 1 `rewrite` & Tier 2 `vm` parity |
| **Windows `x64` (with WSL2)** | Windows `x64` VM w/ WSL2 | `v1.0` | Dedicated `nixi` WSL2 distro, `wslrelay` authenticated agent, `.exe` shims, `C:\` ↔ `/mnt/c`, ConPTY/`Ctrl+C`, `REG_EXPAND_SZ` |
| **Windows `x64` (without WSL2)** | GitHub Actions `windows-latest` | `v1.0` | WHPX `vm` (`<500ms` wake, Named Pipe DACL) and user-space VM fallback w/ `stderr` notice, `nixi update` `.old` dance |
| **Windows `ARM64` (with & without WSL2)** | Windows `ARM64` runner / VM | `v1.0` | `ARM64` native `.exe` shims, WSL2 bridge, WHPX/user-space fallback parity |
| **FreeBSD** (`x86_64`) | `vmactions/freebsd-vm` (QEMU) | `v1.5` | Native binary build, `doctor` Linuxulator diagnostics, `NIXI_REMOTE` SSH execution & sync |
| **Android (Termux)** | Android emulator + `proot` job | `v1.5` | Bionic `proot --link2symlink`, `noexec` detection, `--max-jobs 2`, `remote` fallback |
| **Locked Enterprise (`NIXI_REMOTE`)** | Local-engines-blocked container → Linux SSH target (`bash` & `fish` login shells) | `v1.5` | Base64 NUL-framed `argv` safety on `fish`/`bash`, `rsync` + `.env*` secret exclusion, `./result` handling, PGID cleanup on disconnect |

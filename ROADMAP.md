# `nixi` Implementation Roadmap

This roadmap defines the phased delivery plan for `nixi`, aligned 1-to-1 with the engineering specifications in [`specs/`](specs/README.md). Each milestone ships a complete, verifiable release gated on its target platform verification matrix and non-functional budgets.

## Milestone Dependency Graph

```text
v0.1 — Better nix-portable (Linux x86_64, aarch64)
  │
  ▼
v0.5 — Real Everyday Nix (Linux profiles, rewrite, update)
  │
  ▼
v1.0 — Any Desktop OS (+ macOS arm64/x86_64, Windows x64/ARM64, nix bundle)
  │
  ▼
v1.5 — Literally Anywhere (+ Termux, FreeBSD/OpenBSD, Remote SSH Engine)
```

## Milestone 1: `v0.1` — Better `nix-portable`

**Target Platforms:** Linux (`x86_64`, `aarch64`) — Distros, containers, CI runners, HPC, NixOS.

### Deliverables
- **Core Runtime & Packaging** ([`01`](specs/01-security-and-invariants.md), [`02`](specs/02-architecture.md)):
  - Single static musl PIE Rust binary embedding static `nix`, static `proot`, default `flake-registry.json`, and fallback CA bundle.
  - Unified `$NIXI_HOME` (`~/.nixi`) layout, lock-free warm path (`.ready-<build-id>`), exclusive `flock(2)` (with NFS `O_CREAT|O_EXCL` fallback) cold atomic bootstrap staging + `rename(2)` + stale staging sweep.
  - Strict input validation, `stderr`-only diagnostics, proxy/custom CA/offline support, and `NIXI_DEBUG=0|1|2` secret redaction.
- **Minimal CLI & Shims** ([`03`](specs/03-nix-compatibility.md), [`09`](specs/09-cli-and-lifecycle.md)):
  - `nixi init` & `nixi uninstall` managing the 8 transparent `nix*` `PATH` symlinks (`nix`, `nix-shell`, `nix-build`, `nix-instantiate`, `nix-env`, `nix-channel`, `nix-store`, `nix-collect-garbage`) with zero-RC-edit priority and fenced RC blocks.
  - Portable invocation (`./nixi nix shell nixpkgs#git`) and manual `argv[0]` symlink dispatch.
  - Default `nix.conf` (`flakes` + `nix-command`), ready `nixpkgs` registry, and `NIX_PATH="nixpkgs=flake:nixpkgs"`.
  - `nixi doctor` plain-English Linux diagnostics & `cache.nixos.org` strict-TLS probe.
- **Linux Rootless Engines** ([`04`](specs/04-engine-linux.md)):
  - Auto-probing ladder: Tier 1 native `namespace` (`unshare` + `pivot_root` + identity UID/GID + `nscd` mask) → Tier 2 host `/usr/bin/bwrap` (Ubuntu 24.04 AppArmor / setuid) → Tier 4 bundled `proot` (`PROOT_NO_SECCOMP` auto-probe).
  - Host `/nix` & NixOS clean passthrough (plus explicit isolated `NIXI_HOME` mode).
  - Probe cache (`state/engine.bin`) with boot/cgroup/ns invalidation and `NIXI_MOUNT_ID` nested short-circuit.
- **Environment Controls:** `NIXI_HOME`, `NIXI_DEBUG`, `NIXI_ENGINE={namespace,bwrap,proot}` (hard-fail if unavailable).

### Exit Criteria
- All 8 Nix CLI shims pass integration tests on Ubuntu 24.04 (AppArmor `userns=1`), Debian, Fedora, Arch, Alpine (musl), NixOS, locked-down no-userns Linux, and rootless Podman ([`10-testing-and-verification.md` §4](specs/10-testing-and-verification.md#4-automated-cross-host-verification-matrix)).
- 16-way parallel cold bootstrap and `SIGKILL` mid-extraction recovery pass with zero corruption.
- Concurrent `nix build` + `nix-collect-garbage` passes cleanly.

---

## Milestone 2: `v0.5` — Real Everyday Nix

**Target Platforms:** Linux (`x86_64`, `aarch64`).

### Deliverables
- **Working Profiles & Host-Callable Binaries** ([`03`](specs/03-nix-compatibility.md)):
  - Full `nix profile` (`install`, `remove`, `upgrade`, `rollback`), `nix-env`, and `nix-channel` support.
  - Automatic post-execution profile shim synchronizer (`locks/profile-sync.lock`) exposing `~/.nix-profile/bin/*` directly on host `PATH` without overwriting user binaries.
- **Linux `rewrite` Engine** ([`03` §4](specs/03-nix-compatibility.md#4-shared-binary-path-rewriting-contract-rewrite-engine), [`04` §4](specs/04-engine-linux.md#4-tier-3-linux-binary-path-rewriting-rewrite)):
  - Authenticated local substituter proxy (pre-rewrite `narinfo` Ed25519 + `NarHash` verification, full-NAR rewriting of ELF/scripts/shebangs/symlinks, ephemeral Ed25519 `narinfo` signing).
  - Fixed-width 10-byte `/tmp/nXXXX` symlink algorithm with `/tmp` root+sticky-bit check, persisted `state/rewrite-slot`, and automatic fallback to `proot` on uncached builds or squatted slots.
  - Adds `NIXI_ENGINE=rewrite`.
- **Atomic Self-Update** ([`09` §4](specs/09-cli-and-lifecycle.md#4-nixi-update)):
  - `nixi update` with strict TLS, pinned Ed25519 + SHA-256 verification, anti-downgrade check, pre-swap ABI smoke check, atomic `rename(2)` (O(1) symlink shim update), and automatic rollback.

### Exit Criteria
- `nix profile install nixpkgs#ripgrep` exposes `rg` directly in a fresh host terminal, scripts, and IDEs; `nix profile remove` cleans it up cleanly.
- Warm startup overhead verified **`<20ms`** (p95) on Linux `namespace` and `rewrite`; nested short-circuit `<1ms`.
- `rewrite` engine runs cached packages on no-userns Linux without `proot` syscall overhead and cleanly falls back to `proot` for uncached local builds.
- `nixi update` passes signature-tamper, downgrade-rejection, and rollback fault-injection tests.

---

## Milestone 3: `v1.0` — Any Desktop OS

**Target Platforms:** Linux + macOS (`arm64`, `x86_64`) + Windows (`x64`, `ARM64`).

### Deliverables
- **macOS Rootless Engines** ([`05`](specs/05-engine-macos.md)):
  - Universal Mach-O binary (`arm64` + `x86_64`) with `com.apple.security.virtualization` entitlement.
  - Tier 1 native `rewrite` engine: shared 10-byte `/tmp/nXXXX` contract + in-process `CS_ADHOC` Mach-O signer + mandatory atomic `rename(2)` (XNU `vnode` CS cache safety) + post-reboot symlink recreation.
  - Tier 2 silent `Virtualization.framework` Linux micro-VM (`ext4` `/nix/store` disk image, VirtioFS workspace mount, peer-authenticated `vsock` `nixi-agent`, 60 s idle `pause()` + memory ballooning + `<500ms` `resume()`).
  - Host `/nix` APFS volume interoperability and Darwin-only target mismatch diagnostics.
- **Windows Rootless Engines** ([`06`](specs/06-engine-windows.md)):
  - Static MSVC `+crt-static` binary (`x64` & `ARM64`) and native compiled `.exe` shims in `%LOCALAPPDATA%\nixi\bin` (with `HKCU\Environment\Path` `REG_EXPAND_SZ` + `WM_SETTINGCHANGE`).
  - Tier 1 dedicated `nixi` WSL2 distro (`$NIXI_HOME\distro`), unprivileged authenticated `wslrelay` loopback / `wsl.exe` pipe `nixi-agent`, in-process `C:\repo` ↔ `/mnt/c/repo` translation, ConPTY + `SetConsoleCtrlHandler` signal forwarding.
  - Tier 2 WHPX (`WinHvPlatform.dll`) Linux micro-VM with user-only DACL Windows Named Pipe bridge and `<500ms` idle wake.
  - Tier 3 rootless user-space lightweight VM fallback (QEMU TCG) with clear `stderr` performance notice.
  - Windows `nixi update` `.old` rename dance + atomic `.exe` shim re-sync.
  - Adds `NIXI_ENGINE={vm,wsl}`.
- **Drop-In Upgraded `nix bundle`** ([`08`](specs/08-bundler.md)):
  - `nix` shim default `--bundler` injection (preserving explicit `--bundler` overrides).
  - `mkShell` dev environment bundling (interactive + `./dev-bundle -- <cmd>` dual mode).
  - Content-addressed shared CAS deduplication across bundles on disk.
  - Zero-extract per-invocation SquashFS-zstd (`squashfuse_ll`) FUSE+userns mounting with CAS extraction fallback.

### Exit Criteria
- Native macOS `rewrite` warm startup **`<20ms`** (p95); macOS `Virtualization.framework` and Windows WHPX micro-VM idle wake **`<500ms`** (p95).
- Full desktop verification matrix passes on macOS (`arm64` & `x86_64`) and Windows (`x64` & `ARM64`, both with and without WSL2).
- `nix bundle` passes `mkShell`, CAS deduplication, and SquashFS zero-extract integration tests on Linux and via Linux VM/WSL2 on macOS & Windows.

---

## Milestone 4: `v1.5` — Literally Anywhere

**Target Platforms:** + Android (Termux), FreeBSD, OpenBSD, and Locked-Down Enterprise hosts.

### Deliverables
- **Remote Nix Engine over SSH** ([`07` §3](specs/07-engine-remote-and-exotic.md#3-remote-nix-engine-over-ssh-remote)):
  - `NIXI_ENGINE=remote` and `NIXI_REMOTE` SSH target support using standard host `ssh` (Unix `ControlMaster` `%C`; Windows native `ssh.exe`).
  - Shell-inert pure-ASCII base64 NUL-delimited `argv` framing (safe across `sh`, `bash`, `zsh`, `fish`, `csh`, `tcsh` with full interactive TTY support).
  - Bidirectional workspace sync (`rsync` / `tar --zstd` fallback) respecting `.gitignore`, preserving `.git`, excluding host secrets (`.env*`, `*.key`, `*.pem`), handling `./result` pointers, and cleaning up remote PGIDs on disconnect.
- **Android (Termux) & BSD Polish** ([`07` §1–§2](specs/07-engine-remote-and-exotic.md#1-android-termux)):
  - Termux `$PREFIX` detection, W^X `noexec` probing, Bionic `proot --link2symlink`, `--max-jobs 2` Phantom Process Killer cap, automatic `remote` fallback.
  - FreeBSD native `/nix` passthrough, Linuxulator capability diagnostics in `nixi doctor`, and first-class `remote` client on unprivileged FreeBSD and OpenBSD.
- **Full Cross-Platform Verification Matrix** ([`10` §4](specs/10-testing-and-verification.md#4-automated-cross-host-verification-matrix)):
  - Automated nightly & release CI across all 16 host environments.

### Exit Criteria
- Locked-enterprise container (all local engines disabled) seamlessly runs `nix develop`, `nix build`, and `nix flake update` via `NIXI_REMOTE` against both `bash` and `fish` remote login shells with zero secret leakage.
- FreeBSD and Android/Termux matrix jobs pass with non-zero test execution counts.

---

## Top Technical Risk Register

| Risk | Affected Milestone | Impact | Concrete Mitigation |
| :--- | :--- | :--- | :--- |
| **Apple Silicon XNU `vnode` code-signature `SIGKILL`** | `v1.0` | Rewritten Mach-O binaries killed by AMFI | Mandatory in-process `CS_ADHOC` signing + sibling temp file + atomic `rename(2)` ([`05` §2](specs/05-engine-macos.md#2-tier-1-native-mach-o-rewriting-rewrite)) |
| **Multi-user `/tmp` symlink squatting in `rewrite` mode** | `v0.5`, `v1.0` | Local DoS or execution hijack | Parent `/tmp` root+sticky-bit verification, persisted `rewrite-slot` with zero post-reboot drift, automatic fallback to `proot`/`vm` ([`03` §4](specs/03-nix-compatibility.md#4-shared-binary-path-rewriting-contract-rewrite-engine)) |
| **Ubuntu 24.04+ AppArmor userns restrictions** | `v0.1` | Tier 1 `namespace` fails with `EPERM` | Automatic Tier 2 host `/usr/bin/bwrap` probe → Tier 4 `proot` fallback + exact `nixi doctor` AppArmor tip ([`04` §3](specs/04-engine-linux.md#3-tier-2-host-bwrap-bwrap)) |
| **Windows ARM64 WHPX VMM immaturity without WSL2** | `v1.0` | Tier 2 `vm` unavailable on non-WSL2 ARM64 | Explicit capability probe + graceful degradation to Tier 3 user-space VM with `stderr` notice recommending WSL2 or `NIXI_REMOTE` ([`06` §3–§4](specs/06-engine-windows.md#3-tier-2-embedded-linux-micro-vm-vm-via-whpx)) |
| **OpenSSH remote shell interpolation on `fish`/`csh`** | `v1.5` | Remote command injection or syntax errors | Pure-ASCII base64 NUL-delimited `argv` framing—zero untrusted bytes enter `$SHELL -c` ([`07` §3](specs/07-engine-remote-and-exotic.md#shell-inert-remote-argv-framing-zero-injection-across-all-login-shells)) |
| **Windows hardlinked `.exe` shim skew on `nixi update`** | `v1.0` | Stale shims run old binary inode after update | Atomic re-sync of all managed `.exe` shims during `nixi update` transaction ([`09` §4](specs/09-cli-and-lifecycle.md#4-nixi-update)) |

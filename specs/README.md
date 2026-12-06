# `nixi` Technical Specifications

`nixi` is a single, zero-install, rootless runtime that makes the real Nix package manager work natively on any system—Linux, macOS, Windows, containers, CI runners, HPC clusters, Android (Termux), BSD, and locked-down enterprise hosts.

This directory contains the authoritative engineering specifications for `nixi`. Phased delivery milestones, exit criteria, and technical risk mitigations live in [`ROADMAP.md`](../ROADMAP.md).

## Dependency DAG

Specifications follow a strict unidirectional dependency graph. Lower-numbered specifications never depend on higher-numbered specifications, and each contract, schema, or budget has exactly one canonical owner.

```text
01-security-and-invariants
        │
02-architecture
        │
03-nix-compatibility
  ┌─────┼─────┬─────┐
  04    05    06    07   (Platform & Remote Engines)
  └─────┼─────┘     │
    08-bundler      │
        └─────┬─────┘
   09-cli-and-lifecycle
              │
  10-testing-and-verification
```

## Specification Index

| Document | Scope | Depends On |
| :--- | :--- | :--- |
| [`01-security-and-invariants.md`](01-security-and-invariants.md) | Threat model, TLS/Ed25519 verification, archive hardening, shell-inert execution, local IPC auth, secret redaction, boundary validation, bounded I/O timeouts, fail-fast rules, `unsafe` policy | None |
| [`02-architecture.md`](02-architecture.md) | CUPID/KISS module DAG, single static binary packaging, unified `$NIXI_HOME` layout, environment variable contract, `stderr` diagnostics & exit codes, NFR latency budgets (`<20ms`, `<500ms`), locking & atomic bootstrap, shim dispatch & short-circuit, proxies/CA/offline mode | `01` |
| [`03-nix-compatibility.md`](03-nix-compatibility.md) | 8 `PATH` shims + internal Nix multicall entrypoints, default `nix.conf`/`nixpkgs` registry/`NIX_PATH`, cross-platform working profiles & host-callable binaries (`~/.nix-profile/bin`), shared `rewrite` contract (full-NAR rewriting, authenticated ephemeral-signed substituter proxy, `/tmp/nXXXX` 10-byte slot algorithm) | `01`, `02` |
| [`04-engine-linux.md`](04-engine-linux.md) | Linux rootless ladder (`namespace` via `pivot_root`, host `bwrap`, `rewrite`, `proot`), host `/nix` & NixOS interoperability, containers/CI/HPC, probe cache invalidation | `01`, `02`, `03` |
| [`05-engine-macos.md`](05-engine-macos.md) | macOS (`arm64` & `x86_64`) native `rewrite` (in-process `CS_ADHOC` signing, atomic `rename(2)`), exact fallback triggers, silent `Virtualization.framework` `vm` (`ext4` store, VirtioFS workspace, `vsock`, `<500ms` pause/wake), host `/nix` APFS interop | `01`, `02`, `03` |
| [`06-engine-windows.md`](06-engine-windows.md) | Windows (`x64` & `ARM64`) dedicated `wsl` distro + authenticated `nixi-agent` + `.exe` shims + path/ConPTY/signal forwarding, WHPX `vm` (Named Pipe bridge + `<500ms` wake), rootless user-space VM fallback | `01`, `02`, `03` |
| [`07-engine-remote-and-exotic.md`](07-engine-remote-and-exotic.md) | Android/Termux (`$PREFIX`, Bionic, W^X, `proot --link2symlink`, Phantom Process Killer cap), FreeBSD Linuxulator & OpenBSD, Remote Nix Engine over SSH (`NIXI_REMOTE`, base64 NUL-framed `argv`, workspace sync, `./result`, PGID cleanup) | `01`, `02`, `03` |
| [`08-bundler.md`](08-bundler.md) | Drop-in upgraded `nix bundle` (`nix` shim default injection, `mkShell` dev environments, content-addressed shared CAS deduplication, per-invocation SquashFS-zstd FUSE+userns mounting + CAS fallback) | `01`–`06` |
| [`09-cli-and-lifecycle.md`](09-cli-and-lifecycle.md) | Minimal `nixi` CLI (`init`, `uninstall`, `doctor`, `update`), portable `./nixi <nix-cmd>` & manual `argv[0]` symlink dispatch, `PATH`/RC/Registry management, atomic self-update & rollback | `01`–`08` |
| [`10-testing-and-verification.md`](10-testing-and-verification.md) | Deterministic hermetic test suites, concurrency & fault-injection tests, performance benchmarks (`<20ms`, `<500ms`), automated cross-host verification matrix | `01`–`09` |

## Single-Source-of-Truth Ownership Matrix

Every cross-cutting contract is defined in exactly one specification. All other specifications reference the owning section rather than duplicating rules.

| Contract / Schema | Canonical Owner |
| :--- | :--- |
| Threat model, TLS, Ed25519, archive hardening, IPC auth, secret redaction, I/O timeouts, `unsafe` policy | [`01-security-and-invariants.md`](01-security-and-invariants.md) |
| Module DAG, `$NIXI_HOME` layout, `NIXI_*` env vars, `stderr` diagnostics & exit codes, `<20ms`/`<500ms` budgets, locking & atomic bootstrap, shim dispatch, proxy/CA/offline | [`02-architecture.md`](02-architecture.md) |
| 8 `nix*` shims, default `nix.conf`/`nixpkgs`/`NIX_PATH`, profile host-binary sync, shared `rewrite` store/proxy/slot contract | [`03-nix-compatibility.md`](03-nix-compatibility.md) |
| Linux engine ladder (`namespace`, `bwrap`, `rewrite`, `proot`), NixOS `/nix` interop, probe cache | [`04-engine-linux.md`](04-engine-linux.md) |
| macOS `rewrite` (`CS_ADHOC`, `vnode` rename) & `Virtualization.framework` `vm` | [`05-engine-macos.md`](05-engine-macos.md) |
| Windows `wsl`, WHPX `vm`, user-space VM, `.exe` shims, path/ConPTY translation | [`06-engine-windows.md`](06-engine-windows.md) |
| Termux, FreeBSD/OpenBSD, `remote` SSH engine & workspace sync | [`07-engine-remote-and-exotic.md`](07-engine-remote-and-exotic.md) |
| Upgraded `nix bundle` (`mkShell`, CAS dedup, SquashFS-zstd) | [`08-bundler.md`](08-bundler.md) |
| `nixi init`, `nixi uninstall`, `nixi doctor`, `nixi update`, `argv[0]` & portable CLI dispatch | [`09-cli-and-lifecycle.md`](09-cli-and-lifecycle.md) |
| Test strategy, fault injection, benchmarks, cross-host CI matrix | [`10-testing-and-verification.md`](10-testing-and-verification.md) |

## Glossary

- **CAS (Content-Addressed Store):** Shared local cache storing extracted bundle store paths keyed by Nix store path name and verified by SHA-256.
- **Closure:** A Nix store path together with all store paths it transitively references.
- **Engine:** A concrete mechanism that exposes a working `/nix/store` (or equivalent rewritten/remote store) to Nix without root privileges. Valid `NIXI_ENGINE` identifiers: `namespace`, `bwrap`, `rewrite`, `proot`, `vm`, `wsl`, `remote`.
- **Host-callable binary:** A program installed via `nix profile install` or `nix-env -i` that can be invoked directly from the user's normal host terminal, scripts, or IDE without entering a special `nixi` subshell.
- **NAR (Nix Archive):** Deterministic archive format used by Nix and `cache.nixos.org` to serialize store paths and compute cryptographic `NarHash` digests.
- **`nixi-agent`:** Internal Linux guest daemon bundled inside macOS/Windows micro-VMs and the dedicated WSL2 distro to multiplex command execution, TTY, signals, and environment without SSH overhead. Never exposed as a user-facing CLI command.
- **Rewrite slot (`/tmp/nXXXX`):** A deterministic 10-byte symlink path matching the exact byte length of `/nix/store` used by the `rewrite` engine on Linux and macOS.
- **Shim:** A transparent executable entrypoint on the user's `PATH` (symlink to `nixi` on Unix; native `.exe` on Windows) that dispatches into `nixi` based on `argv[0]`.

## Baseline Requirement Coverage

All functional, non-functional, platform, and milestone requirements from the initial project baseline are mapped completely across `specs/01`–`10` and `ROADMAP.md`:

- **User Experience & Minimal Surface:** `nixi init`, `nixi uninstall`, `nixi doctor`, `nixi update`, portable `./nixi <nix-cmd>`, manual symlinks → [`09-cli-and-lifecycle.md`](09-cli-and-lifecycle.md).
- **Full Standard Nix Compatibility:** Modern & legacy CLIs, `flakes` & `nix-command` enabled by default, ready `nixpkgs`, working profiles & host-usable binaries from `~/.nix-profile/bin` → [`03-nix-compatibility.md`](03-nix-compatibility.md); drop-in upgraded `nix bundle` (`mkShell`, dedup, zero-extract) → [`08-bundler.md`](08-bundler.md).
- **Rootless Engine Ladder:** Linux (`namespace`/`bwrap`/`rewrite`/`proot`) → [`04-engine-linux.md`](04-engine-linux.md); macOS (`rewrite`/`vm`) → [`05-engine-macos.md`](05-engine-macos.md); Windows (`wsl`/`vm`/user-space) → [`06-engine-windows.md`](06-engine-windows.md); Termux/BSD/`remote` SSH → [`07-engine-remote-and-exotic.md`](07-engine-remote-and-exotic.md).
- **Runtime Controls & NFRs:** `NIXI_HOME`, `NIXI_ENGINE`, `NIXI_REMOTE`, `NIXI_DEBUG`, atomic bootstrap, concurrent locking, `<20ms` warm start, `<500ms` VM wake, plain-English diagnostics → [`02-architecture.md`](02-architecture.md) & [`01-security-and-invariants.md`](01-security-and-invariants.md); cross-host verification matrix → [`10-testing-and-verification.md`](10-testing-and-verification.md).
- **Phased Delivery (`v0.1`, `v0.5`, `v1.0`, `v1.5`):** [`ROADMAP.md`](../ROADMAP.md).

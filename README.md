# `nixi`

**Rootless, zero-install Nix in a single static binary.**

`nixi` runs real Nix (`2.36.0`) anywhere without `root`, without a background daemon, and without creating `/nix` on the host. Drop the single static binary onto a developer workstation, Ubuntu 24.04+ AppArmor host, container, CI runner, HPC cluster, or NixOS machine, run `nixi init` or invoke it portably, and use standard `nix`, `nix-shell`, `nix-build`, `nix-env`, `nix profile`, `nix bundle`, and `nix-channel` commands immediately.

---

## Key Features

- **Single Static Musl PIE Binary (~19 MiB):** Embeds pinned static Nix `2.36.0`, static `proot` `v5.3.0`, a ready-to-use `nixpkgs` flake registry, an embedded `nix bundle` flake, and a fallback CA bundle. Zero runtime shared-library dependencies.
- **Zero-Friction Nix Defaults:** Flakes and `nix-command` enabled out of the box, `NIX_PATH="nixpkgs=flake:nixpkgs"` configured automatically, and user overrides in `~/.config/nix/nix.conf` and `NIX_CONFIG` respected.
- **4-Tier Automatic Linux Engine Ladder:** Automatically probes and caches the fastest viable rootless backend on the host:
  1. **`namespace` (Tier 1):** Native Linux user + mount namespaces (`unshare` + `pivot_root` + identity UID/GID map + `nscd` mask) — native speed, zero extra dependencies.
  2. **`bwrap` (Tier 2):** Host `/usr/bin/bwrap` — native speed on Ubuntu 24.04+ hosts where AppArmor restricts unconfined unprivileged user namespaces.
  3. **`rewrite` (Tier 3):** Deterministic 10-byte `/tmp/nXXXX` symlink + authenticated local HTTP/1.1 NAR rewriting proxy — runs cached `cache.nixos.org` packages natively without namespaces or `proot` syscall overhead, automatically falling back to `proot` for uncached local builds.
  4. **`proot` (Tier 4):** Bundled static `proot` (with automatic `PROOT_NO_SECCOMP` probing) — universal fallback when namespaces, `bwrap`, and `/tmp` slots are unavailable.
  - **Host `/nix` & NixOS Passthrough:** Automatically passes through to an existing host `/nix` installation unless `NIXI_HOME` is explicitly set for isolation.
  - **`<1ms` Nested Short-Circuit:** Inner `nix*` invocations inside `nix develop` / `nix-shell` detect `NIXI_MOUNT_ID` and `execve` directly without re-entering namespaces or re-probing.
- **Host-Callable Profile Binaries:** `nix profile add/install/remove/upgrade/rollback` and `nix-env` automatically synchronize shims for `~/.nix-profile/bin/*` onto your host `PATH` without overwriting existing user binaries.
- **Drop-In Upgraded `nix bundle`:** Automatically injects `nixi`'s embedded bundler flake for `nix bundle` (preserving explicit `--bundler` overrides), supports both application binaries and dual-mode `mkShell` dev environments (interactive `./dev-bundle` and `./dev-bundle -- <cmd>`), and deduplicates shared store paths on disk via a SHA-256-verified content-addressed CAS (`~/.cache/nixi-bundles/store` or `$NIXI_HOME/cache/bundles/store`).
- **Cross-Platform Desktop Architecture (macOS & Windows Core):** Includes pure-Rust in-process Mach-O 64-bit & Fat/Universal `CS_ADHOC` code signing (`nixi-store::macho_sign`), bounded length-prefixed `nixi-agent` IPC framing & server (`nixi-core::agent_proto`, `nixi-engines::agent`), macOS Tier 1 `rewrite` / Tier 2 `Virtualization.framework` lifecycle (`nixi-engines::macos`), and Windows WSL2 / WHPX / TCG + in-process `C:\repo` ↔ `/mnt/c/repo` path translation (`nixi-core::winpath`, `nixi-engines::windows`).
- **Cryptographically Verified Atomic Self-Update (`nixi update`):** Strict TLS, pinned Ed25519 + SHA-256 verification, strict JSON manifest validation, monotonic semver + UTC timestamp anti-downgrade, pre-swap ABI smoke check, atomic `rename(2)` (O(1) shim switch), and automatic rollback on post-swap bootstrap failure.
- **Plain-English Diagnostics (`nixi doctor`):** Inspects kernel userns/AppArmor/seccomp settings, all 4 Linux engine tiers, disk/`noexec`, locks, profile shim drift, proxy/CA configuration, and strict-TLS `cache.nixos.org` reachability.

---

## Quick Start

### Transparent Installation (`nixi init`)

```bash
# Install nixi and transparent nix* shims into ~/.local/bin (or $XDG_BIN_HOME)
./nixi init

# Run standard Nix commands directly
nix --version
nix run nixpkgs#hello
nix shell nixpkgs#ripgrep -c rg --version

# Install tools into your profile and call them directly from your host PATH
nix profile add nixpkgs#ripgrep
rg --version
nix profile remove ripgrep

# Build self-contained bundles (uses nixi's upgraded bundler by default)
nix bundle nixpkgs#hello

# Diagnose engines, profile shims, TLS, and runtime health
nixi doctor

# Atomically self-update nixi and its bundled Nix runtime
nixi update

# Remove nixi-managed shims and shell PATH edits (preserves ~/.nixi store)
nixi uninstall
```

### Portable Mode (No Installation Required)

Invoke any of the 8 Nix commands directly without installing shims or touching shell RC files:

```bash
./nixi nix eval --expr '1 + 41'
./nixi nix run nixpkgs#hello
./nixi nix-shell -p jq --run 'jq --version'
```

---

## Architecture & `$NIXI_HOME` Layout

All state lives under `$NIXI_HOME` (default `~/.nixi`):

```text
~/.nixi/
├── store/                  # Rootless Nix store (mounted or symlinked via /tmp/nXXXX)
├── var/
│   ├── nix/                # Nix DB, profiles, GC roots
│   └── log/nix/            # Build logs
├── etc/
│   ├── nix.conf            # Managed defaults (flakes + nix-command)
│   └── flake-registry.json # Default nixpkgs -> nixpkgs-unstable registry
├── runtime/
│   ├── <payload-sha256>/   # Extracted static nix + proot + bundler/flake.nix + CA bundle
│   └── current -> <hash>   # Atomic symlink switched on bootstrap/update
├── cache/
│   └── bundles/store/      # Content-addressed shared CAS store for standalone bundles
├── vm/                     # macOS/Windows micro-VM ext4 store image (store.img)
├── distro/                 # Windows dedicated WSL2 `nixi` distro directory
├── run/                    # Runtime mount scratch, proot tmpdir, rewrite NAR staging
├── locks/                  # Exclusive flock(2) (with NFS O_CREAT|O_EXCL fallback)
│   ├── bootstrap.lock
│   ├── engine.lock
│   └── profile-sync.lock
└── state/
    ├── .ready-<build-id>   # Lock-free warm-path sentinel
    ├── engine.bin          # Fingerprinted engine probe cache
    ├── profile-manifest    # Managed ~/.nix-profile/bin shim manifest
    └── rewrite-slot        # Persisted 10-byte /tmp/nXXXX slot (zero post-reboot drift)
```

### Rust Workspace Crates

Dependencies form a strict unidirectional DAG (`nixi-cli` → `nixi-engines` → `nixi-store` → `nixi-platform` → `nixi-core`):

| Crate | Responsibility |
| :--- | :--- |
| `nixi-core` | Pure domain types, `$NIXI_HOME` paths, exit codes, secret redaction, pure-Rust BLAKE3, `nixbase32`/base64/hex, Windows path translation, `nixi-agent` IPC framing |
| `nixi-platform` | Scoped POSIX/Linux syscalls, `flock`/NFS locks, TTY-safe signal forwarding, strict-TLS `rustls` HTTPS client |
| `nixi-store` | Hardened archive extraction, atomic cold bootstrap, Nix config/env, streaming NAR rewriter, `narinfo` Ed25519 verifier/signer, authenticated rewrite proxy, profile shim synchronizer, atomic `nixi update`, in-process Mach-O `CS_ADHOC` signer, single-file `nix bundle` + shared CAS |
| `nixi-engines` | Host `/nix` passthrough, probe cache, Linux Tiers 1–4 (`namespace`, `bwrap`, `rewrite`, `proot`), nested short-circuit, `nixi-agent` server/client, standalone bundle launcher, macOS & Windows engine ladders |
| `nixi-cli` | Embedded payload wiring, standalone bundle self-launch, `argv[0]` & subcommand dispatch, `init`, `uninstall`, `doctor`, `update`, profile sync & default `--bundler` injection |

---

## Performance Benchmarks

Measured on Linux `x86_64` (Debian 12, kernel `6.12`, release static musl PIE binary with embedded Nix `2.36.0`, 50 warm runs after 3 warmup runs):

| Metric | Measured (p50) | Measured (p95) | Budget |
| :--- | ---: | ---: | ---: |
| `namespace` warm startup overhead (`nix --version` vs raw `nix`) | **3.22 ms** | **2.56 ms** | `< 20 ms` |
| `rewrite` profile shim overhead (script vs direct) | **0.54 ms** | **0.69 ms** | `< 20 ms` |
| `rewrite` real Nixpkgs glibc-linked ELF (`hello`) total wall time | **3.41 ms** | **3.77 ms** | `< 20 ms` |
| `NIXI_MOUNT_ID` nested short-circuit overhead | **0.198 ms** | **0.126 ms** | `< 1 ms` |

---

## Security Model

- **Strict TLS Everywhere:** All HTTPS calls (`nixi doctor`, `rewrite` proxy upstream fetches, `nixi update`) enforce full certificate and hostname verification via `rustls` (`ring` provider). Respects `NIX_SSL_CERT_FILE`, `SSL_CERT_FILE`, `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY`.
- **Authenticated `rewrite` Proxy & `nixi-agent`:** Loopback listeners bind strictly to `127.0.0.1:0` with 256-bit OS-CSPRNG tokens validated in constant time (redacted in `NIXI_DEBUG`). Upstream Ed25519 `narinfo` signatures and pre-rewrite `NarHash` SHA-256 digests are verified before serving (HTTP `502` on mismatch), NAR symlinks are validated against directory traversal escapes, rewritten NARs are re-signed with an ephemeral in-memory Ed25519 key (`require-sigs = true`), and staged NAR files are evicted immediately after serving.
- **Sticky `/tmp` & Zero-Drift Slots:** Verifies `/tmp` is root/user-owned with the sticky bit (`01000`) before creating `/tmp/nXXXX` and persists the slot in `state/rewrite-slot` so a squatted slot never silently drifts to a different prefix.
- **Tamper-Evident Bundles & Self-Updates:** Every store path materialized into the shared bundle CAS is SHA-256 verified against the bundle manifest before atomic `rename(2)`; `nixi update` enforces pinned Ed25519 + SHA-256 verification, strict unknown-field-rejecting JSON parsing, anti-downgrade, and automatic rollback.
- **Safe Rust by Default:** `#![deny(unsafe_code)]`, `unwrap_used = "deny"`, and `expect_used = "deny"` are enforced workspace-wide; `nixi-core`, `nixi-store`, and `nixi-cli` contain zero `unsafe` code.

---

## Configuration & Exit Codes

### Environment Variables

| Variable | Description |
| :--- | :--- |
| `NIXI_HOME` | Relocate store, runtime, and state (default: `~/.nixi`). Setting explicitly opts out of host `/nix` passthrough. |
| `NIXI_ENGINE` | Force a specific engine: `namespace` \| `bwrap` \| `rewrite` \| `proot` \| `vm` \| `wsl`. Hard-fails with exit code `3` if unavailable (never silently falls back). |
| `NIXI_DEBUG` | Diagnostics verbosity on `stderr`: `0` (quiet, default) \| `1` (info) \| `2` (redacted trace). |
| `XDG_BIN_HOME` | Override shim install directory for `nixi init` / `uninstall` / profile sync (default: `~/.local/bin`). |
| `NIX_SSL_CERT_FILE` / `SSL_CERT_FILE` | Custom CA bundle PEM path (e.g., corporate MITM proxies). |
| `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` | Standard proxy settings honored by both `nixi` and embedded Nix. |

### Exit Codes

| Code | Meaning |
| ---: | :--- |
| `0` | Success (or child Nix command exited `0`) |
| `1` | General runtime or I/O error |
| `2` | Invalid CLI usage or invalid `NIXI_*` environment variable |
| `3` | No viable execution engine available, or forced `NIXI_ENGINE` unavailable |
| `4` | Security / TLS / Ed25519 / SHA-256 / anti-downgrade verification failure |
| `128+N` | Child terminated by POSIX signal `N` |

---

## Building from Source & Testing

### Prerequisites
- Rust `1.100+` with targets `x86_64-unknown-linux-musl` (and optionally `aarch64-unknown-linux-musl`)
- `musl-gcc` (and `aarch64-linux-gnu-gcc` for cross-checks)

### Run Tests & Lints

```bash
cargo fmt --all --check
cargo test --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

### Build the Release Static Musl PIE Binary

```bash
# Download and SHA-256-verify pinned Nix 2.36.0 + proot v5.3.0 payload
./scripts/build-payload.sh x86_64

# Build stripped static-PIE release binary
CC_x86_64_unknown_linux_musl=musl-gcc \
  NIXI_PAYLOAD_PATH="$PWD/.cache/payload/nixi-payload-x86_64-linux.tar.gz" \
  NIXI_EMBEDDED_NIX_VERSION=2.36.0 \
  cargo build --release --target x86_64-unknown-linux-musl --locked
```

---

## Roadmap & Current Status

- **Milestone 1 (`v0.1` — Better `nix-portable`, Linux `x86_64`):** Complete on Debian `x86_64` (`aarch64` cross-compile checked; multi-distro CI matrix pending)
- **Milestone 2 (`v0.5` — Real Everyday Nix: Profiles, `rewrite` Engine, Atomic `nixi update`, Linux `x86_64`):** Complete (live-verified against `cache.nixos.org`; placeholder release pubkey pending real offline signing key)
- **Milestone 3 (`v1.0` — Upgraded `nix bundle`, macOS, Windows):** **In progress** (74 workspace tests passing on Linux)
  - *Done & tested on Linux:* Default `--bundler` injection, standalone single-file `App` & `mkShell` (`DevShell`) bundles with shared CAS deduplication + SHA-256 verification, pure-Rust Mach-O 64/Fat `CS_ADHOC` signer/verifier, authenticated `nixi-agent` IPC server/client, macOS/Windows tier selectors & path translation.
  - *Remaining for `v1.0`:* Tier 1 SquashFS-zstd `squashfuse_ll` FUSE launch + full `BUNDLER_FLAKE_NIX` closure wiring; `#[cfg(windows)]` platform compilation & Win32 WSL2/WHPX/ConPTY/DACL/`.exe`-shim implementations; macOS Darwin NAR re-signing wiring + `Virtualization.framework` FFI; native `macos-14`, `windows-2022`, and multi-distro Linux CI verification.
- **Milestone 4 (`v1.5` — Remote SSH Engine, Android/Termux, FreeBSD/OpenBSD):** Planned

See [`ROADMAP.md`](ROADMAP.md) and [`specs/README.md`](specs/README.md) for the complete engineering specifications.

## License

Dual-licensed under `MIT OR Apache-2.0`.

# 02 — System Architecture

*Depends on:* [`01-security-and-invariants.md`](01-security-and-invariants.md)

This specification defines `nixi`'s module architecture, binary packaging, unified directory layout, environment variable contract, diagnostics and exit codes, performance budgets, locking and atomic bootstrap protocol, shim dispatch, and networking/offline behavior.

## 1. Design Philosophy & Module DAG (CUPID & KISS)

`nixi` is implemented in **Rust** as a single statically linked native executable per platform (eliminating shell-wrapper chains such as `nix-portable`'s `/bin/sh` + `find` + `busybox` startup sequence).

Modules follow CUPID and KISS: plain data structs, direct functions, small explicit contracts, zero speculative DI containers or plugin frameworks, and zero unrequested telemetry, RBAC, multi-tenancy, i18n, or feature flags.

### Unidirectional Crate/Module Dependency Graph
```text
core (types, env config, paths, redaction, diagnostics, error codes)
  │
  ├── platform (locks, fs atomic ops, process exec, signals, proxy/CA)
  │     │
  │     ├── store (bootstrap extraction, nix.conf/registry gen, profile sync, rewrite proxy)
  │     │
  │     └── engines (linux_ns, linux_bwrap, linux_proot, rewrite, macos_vz, win_wsl, win_vm, remote_ssh)
  │           │
  │           └── bundler (nix bundle interception, mkShell, CAS, squashfs)
  │                 │
  │                 └── cli (argv[0] dispatch, init, uninstall, doctor, update)
```

No lower module may import a higher module. Platform-specific `unsafe` syscalls and FFI live strictly inside `platform` and `engines` submodules per [`01-security-and-invariants.md` §9](01-security-and-invariants.md#9-unsafe--lint-suppressor-policy).

## 2. Single-Binary Packaging

`nixi` ships as a **single, self-contained compiled binary** per target platform containing the launcher plus the compressed runtime payload (static `nix`, `proot` on Linux/Termux, `squashfuse_ll` on Linux, embedded `nixi-agent` Linux guest binary on macOS/Windows, bundled default `flake-registry.json`, `nixi` bundler flake, and fallback CA bundle):

| Target | Toolchain / Linkage | Packaging Notes |
| :--- | :--- | :--- |
| Linux `x86_64`, `aarch64` | `*-unknown-linux-musl` static PIE (`+crt-static`) | Zero glibc dependency; runs identically on Ubuntu, Debian, Fedora, Arch, Alpine, NixOS, and minimal scratch containers |
| macOS `arm64`, `x86_64` | Universal Mach-O (`lipo`) linked only against system `libSystem` & `Virtualization.framework` | Signed & notarized with `com.apple.security.virtualization` entitlement; embedded payload stored inside a signed Mach-O section (never unsigned trailing bytes) |
| Windows `x64`, `ARM64` | `*-pc-windows-msvc` (`+crt-static`) | Zero `vcruntime140.dll` dependency; Authenticode-signed with payload in a signed PE resource section |
| FreeBSD `x86_64`, `aarch64` | Native FreeBSD static/base-libc ELF | Thin runtime payload (SSH remote orchestrator + native host `/nix` passthrough) |
| Android Termux `aarch64` | `aarch64-linux-android` (Bionic) or musl static PIE | Paired with Bionic-compatible `proot` |

## 3. Unified `$NIXI_HOME` Directory Layout

All `nixi` state, store data, caches, locks, and VM/distro images live strictly under `$NIXI_HOME` so moving or setting `NIXI_HOME` provides complete hermetic isolation.

- **Default `$NIXI_HOME`:**
  - **All Unix platforms** (Linux, macOS, FreeBSD, OpenBSD, Termux): `~/.nixi` (never `~/Library/Application Support/nixi` on macOS, avoiding spaces that break Nix scripts and matching the canonical `~/.nixi/store` path).
  - **Windows:** `%LOCALAPPDATA%\nixi`.

```text
$NIXI_HOME/
├── store/                  # Backing directory for /nix/store (physical store objects)
├── var/                    # Backing directory for /nix/var (db.sqlite, profiles, gcroots, temproots)
├── nix/
│   ├── store -> ../store   # Compatibility symlink for Nix local-root queries
│   └── var   -> ../var
├── etc/
│   ├── nix.conf            # Managed base Nix config (layered via NIX_USER_CONF_FILES)
│   └── flake-registry.json # Bundled default nixpkgs registry
├── runtime/
│   ├── <payload-sha256>/   # Atomically extracted self-contained runtime payload
│   │   ├── bin/            # nix (multicall), proot, squashfuse_ll, libexec/nix/build-remote
│   │   ├── bundler/        # Embedded nixi bundler flake
│   │   └── ca-bundle.crt   # Fallback root CA bundle
│   └── current             # Atomic symlink (Unix) or atomic pointer file (Windows) -> <payload-sha256>
├── run/                    # 0700 directory for runtime Unix sockets (substituter, agent, ControlMaster)
├── locks/                  # bootstrap.lock, engine.lock, profile-sync.lock, gc-coord.lock
├── state/
│   ├── engine.bin          # Compact binary probe cache (Linux/macOS/Windows)
│   ├── rewrite-slot        # Persisted 10-byte /tmp/nXXXX slot (rewrite engine only)
│   ├── profile-manifest    # List of host-exposed profile binary shim names
│   └── .ready-<build-id>   # Lock-free warm-path sentinel file
├── cache/
│   └── bundles/
│       └── store/          # Shared content-addressed bundle CAS store
├── vm/                     # macOS/Windows micro-VM sparse ext4 store.img & kernel/initrd
└── distro/                 # Windows dedicated nixi WSL2 distro (ext4.vhdx)
```

### Host `PATH` Shim Directories (Separate from `$NIXI_HOME`)
- **Unix:** `~/.local/bin` (configurable via standard `XDG_BIN_HOME` or already-on-`PATH` check).
- **Windows:** `%LOCALAPPDATA%\nixi\bin`.
- Keeping host shims separate from `$NIXI_HOME/store` guarantees `nixi uninstall` removes `PATH` integration cleanly without destroying the user's Nix store.

## 4. Environment Variable Contract

`nixi` exposes exactly four environment variable controls:

| Variable | Values & Default | Semantics |
| :--- | :--- | :--- |
| `NIXI_HOME` | Absolute path (default: `~/.nixi` on Unix, `%LOCALAPPDATA%\nixi` on Windows) | Relocates the entire `nixi` store, runtime, locks, VM/distro images, and bundle CAS cache. Validated per [`01-security-and-invariants.md` §7](01-security-and-invariants.md#7-boundary-validation--fail-fast-internal-rules). |
| `NIXI_ENGINE` | `namespace` \| `bwrap` \| `rewrite` \| `proot` \| `vm` \| `wsl` \| `remote` (unset = auto-probe) | Forces a specific backend. **Hard-fail rule:** If explicitly set and unavailable on the current host, `nixi` **must fail immediately** with exit code `3` and a plain-English diagnostic—never silently falling back to another engine. |
| `NIXI_REMOTE` | `[ssh://][<user>@]<host>[:<port>]` (unset by default) | SSH target for the `remote` engine. Activates `remote` mode when `NIXI_ENGINE=remote` is set **or** automatically as the final fallback when all local engines on the host are blocked. |
| `NIXI_DEBUG` | `0` (default) \| `1` \| `2` | `0`: quiet normal operation. `1`: log engine selection, probe outcomes, path translations, and fallback decisions to `stderr`. `2`: full trace including sanitized argv, mount table, IPC handshakes, and timing breakdown (strictly redacted per [`01-security-and-invariants.md` §6](01-security-and-invariants.md#6-secret-hygiene--redaction)). |

## 5. Diagnostics & Exit-Code Contract

### `stderr`-Only Diagnostics
- `nixi` must **never** write diagnostic banners, fallback notices, or debug traces to `stdout`. Machine-readable Nix commands (`nix build --json`, `nix eval --raw`, `nix print-dev-env`) rely on unpolluted `stdout`.
- When auto-probing falls back from a faster engine due to host restrictions (e.g., blocked user namespaces or disabled virtualization), `nixi` prints a concise 3-part notice to `stderr`:
  1. **What was blocked** (e.g., `Ubuntu AppArmor restricts unprivileged user namespaces`).
  2. **Which fallback was chosen** (e.g., `Falling back to proot`).
  3. **One actionable tip** if performance is impacted (e.g., `Tip: install the system bwrap AppArmor profile or run 'nixi doctor' for details`).
- **Deduplication:** Fallback notices are emitted once per terminal session (keyed by parent session/TTY or suppressed on non-TTY pipes unless `NIXI_DEBUG>=1`) so scripts running `nix` in a loop are not flooded.

### Exit Codes
- When `nixi` successfully launches Nix or a profile binary, `nixi` propagates the child process's exact exit code verbatim (`128 + signal` on Unix signal termination).
- `nixi`-internal errors (before child launch, or in `nixi init`/`uninstall`/`doctor`/`update`):
  - `0`: Success.
  - `1`: General runtime, I/O, or operational failure.
  - `2`: Invalid CLI usage or invalid `NIXI_*` environment variable value.
  - `3`: Requested `NIXI_ENGINE` unavailable or no viable engine available on host.
  - `4`: Cryptographic verification, TLS, or security invariant failure.

## 6. Non-Functional Performance Budgets

### Warm Startup Overhead: `<20ms` (Linux & Native macOS)
Target warm overhead before the invoked Nix or profile binary enters `main()` (measured on warm page cache, SSD, modern x86_64/arm64 CPU):

| Phase | Operations (Linux Tier 1 `namespace`) | Target Budget |
| :--- | :--- | :--- |
| 1. Static ELF launch | `execve(nixi)` (static musl PIE, zero dynamic loader `.so` resolution) | 0.3–0.6 ms |
| 2. Fast-path & state read | Check `NIXI_MOUNT_ID` (if match → immediate `execve` in `<0.5ms`); check `.ready-<build-id>` sentinel; single `openat`+`read`+`close` of `state/engine.bin` | 0.1–0.2 ms |
| 3. User + Mount namespace | `unshare(CLONE_NEWUSER \| CLONE_NEWNS)`, write `setgroups`, `uid_map`, `gid_map` | 0.2–0.4 ms |
| 4. Rootfs synthesis | `open(".", O_PATH)`, `MS_PRIVATE`, `tmpfs` mount, `getdents64("/")` + ~15 bind mounts/symlinks, bind `$NIXI_HOME/{store,var}` → `/nix`, `pivot_root`, `umount2(MNT_DETACH)`, `fchdir` | 1.2–3.0 ms |
| 5. Direct handoff | In-place `execve("/nix/store/.../bin/<cmd>", argv, envp)` (zero `fork()`, zero `/bin/sh`) | 0.5–1.5 ms |
| **Total Overhead** | **Hard ceiling: `<20ms`** | **~2.5–6.0 ms typical** |

On native macOS (`rewrite` Tier 1), warm overhead consists of binary launch + `lstat` verification of the persisted `/tmp/nXXXX` symlink + direct `execve`, targeting **~2–5 ms** (well under `<20ms`).

### Background Micro-VM Wake Latency: `<500ms` (macOS & Windows)
- Background micro-VMs auto-pause after **60 seconds** of inactivity (dropping vCPU usage to 0% while retaining Linux page cache in RAM, paired with virtio memory ballooning to reclaim idle RAM).
- On the next `nix` or profile command, `nixi` resumes the paused VM in memory (`VZVirtualMachine.resume()` on macOS; WHPX vCPU resume on Windows) and dispatches over the persistent `nixi-agent` channel.
- **Target wake + dispatch latency:** **~20–100 ms** typical; **hard ceiling: `<500ms`**.

## 7. Locking & Atomic Bootstrap Protocol

### Lock-Free Warm Path, Atomic Cold Path
- **Warm invocations never acquire `flock()`** for bootstrap verification. `nixi` performs a single `stat` on `$NIXI_HOME/state/.ready-<build-id>`. If present, bootstrap is skipped immediately.
- **Cold bootstrap (or post-update payload extraction):**
  1. Acquire exclusive lock on `$NIXI_HOME/locks/bootstrap.lock`. If contended, wait (printing a single `stderr` notice after 1 second: `Waiting for another nixi process to finish initializing...`) and re-check `.ready-<build-id>` upon acquisition.
  2. Sweep stale `$NIXI_HOME/runtime/.staging-<pid>-*` directories whose creator PID is dead.
  3. Extract embedded payload into `$NIXI_HOME/runtime/.staging-<pid>-<rand>/` (`0700`, same filesystem) with full archive hardening per [`01-security-and-invariants.md` §3](01-security-and-invariants.md#3-archive-extraction-hardening).
  4. `fsync` the staging directory (`fsync_dir`), atomically `rename(2)` to `$NIXI_HOME/runtime/<payload-sha256>/`, `fsync` the parent `runtime/` directory (`fsync_dir`), atomically swap `runtime/current`, write `.ready-<build-id>`, and release `bootstrap.lock`.

### Concurrency Lock Registry
Use `flock(2)` on Unix (`LockFileEx` on Windows). On NFS filesystems (detected via `statfs` `f_type == NFS_SUPER_MAGIC` on Linux HPC clusters) where `flock` may be unsupported or local-only, fall back to atomic `O_CREAT | O_EXCL` lockfiles with PID + hostname liveness checks.

| Lockfile | Mode | Purpose |
| :--- | :--- | :--- |
| `locks/bootstrap.lock` | Exclusive on cold init; none on warm hit | Prevents concurrent first-run terminals from corrupting extraction |
| `locks/engine.lock` | Exclusive on VM/WSL/proxy startup & shutdown | Serializes single-writer VM/daemon lifecycle and `state/engine.bin` updates |
| `locks/profile-sync.lock` | Exclusive during profile shim sync | Serializes reading `~/.nix-profile` and updating host `PATH` shims |
| `locks/gc-coord.lock` | Shared during bundle CAS reads; exclusive during CAS pruning | Prevents bundle cache cleanup from racing active executions |

### Nix Native Store Concurrency
- Inside `$NIXI_HOME/var/nix/`, Nix uses `db/db.sqlite`, `db/big-lock`, `gc.lock`, `temproots/<pid>`, and per-path `/nix/store/<hash>-<name>.lock` (`fcntl` locks).
- **Native Linux (`namespace`/`bwrap`/`proot`):** All concurrent terminals bind-mount the exact same underlying `$NIXI_HOME/store` and `$NIXI_HOME/var` inodes, allowing safe multi-terminal concurrent Nix builds and GC.
- **VM-backed hosts (macOS `vm`, Windows `wsl`/`vm`):** Because `fcntl` and SQLite WAL do not synchronize across host/guest boundaries, **exactly one** guest VM/distro instance owns `$NIXI_HOME`'s `ext4` store, multiplexing all concurrent host terminals through `nix-daemon` inside the guest.

## 8. Shim Dispatch & Nested-Invocation Short-Circuit

- **Unix shims:** All `PATH` shims (both the 8 `nix*` commands and host-callable profile binaries) are **symlinks** pointing to the `nixi` binary. Because symlinks resolve by path rather than inode, atomic `rename(2)` during `nixi update` updates every shim in O(1) with zero inode skew.
- **Windows shims:** Native `.exe` shims in `%LOCALAPPDATA%\nixi\bin` (no `.bat`/`.cmd` wrappers, which mangle quoting and trigger `Terminate batch job (Y/N)?`). `nixi update` atomically re-syncs all managed `.exe` shims as part of the update transaction.
- **Nested-invocation short-circuit (`<0.5ms`):** When `nixi` enters a namespace or guest environment, it exports `NIXI_MOUNT_ID=<dev>:<ino>` (the `stat("/nix/store")` device and inode pair). If a Nix-managed tool invokes another `nixi` shim, `nixi` checks `NIXI_MOUNT_ID` against `stat("/nix/store")`; on match, it bypasses engine setup completely and directly `execve`s the target binary.

## 9. Networking, Proxies, Custom CAs & Offline Mode

- **Proxy propagation:** Preserve and forward `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (and lowercase variants) verbatim into Linux namespaces, macOS/Windows micro-VMs, WSL2, and `nixi update`/`nixi doctor` HTTPS clients. Inside VMs, rewrite loopback proxy hosts (`127.0.0.1` / `localhost`) to the host gateway address when reachable.
- **Custom & corporate CA certificates:**
  - Respect `NIX_SSL_CERT_FILE` and `SSL_CERT_FILE` first.
  - When unset, auto-discover the host trust store (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, macOS Keychain exported roots, or Windows Root Cert Store) and fall back to `$NIXI_HOME/runtime/current/ca-bundle.crt`.
  - Propagate resolved CA certs into `nix.conf` (`ssl-cert-file`) and into macOS/Windows micro-VM guest `/etc/ssl/certs` on VM boot.
- **Offline / air-gapped operation:** Because the single `nixi` binary embeds its full runtime payload, first-run bootstrap requires **zero network access**. Offline commands (`nix eval`, `nix build --offline`, running already-cached packages, `nixi init`, `nixi uninstall`) succeed without network; `nixi doctor` clearly reports `offline / cache.nixos.org unreachable` rather than crashing.

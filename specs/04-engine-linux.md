# 04 — Linux Rootless Engine

*Depends on:* [`01-security-and-invariants.md`](01-security-and-invariants.md), [`02-architecture.md`](02-architecture.md), [`03-nix-compatibility.md`](03-nix-compatibility.md)

This specification defines `nixi`'s Linux rootless engine ladder, host `/nix` and NixOS interoperability, container/CI/HPC handling, and probe caching.

## 1. Rootless Engine Ladder

On Linux (`x86_64`, `aarch64`), `nixi` probes backends in strict priority order and selects the fastest working engine (unless overridden via `NIXI_ENGINE`, which hard-fails if unavailable per [`02-architecture.md` §4](02-architecture.md#4-environment-variable-contract)):

| Priority | `NIXI_ENGINE` | Mechanism | Warm Overhead | `cache.nixos.org` | Nix Build Sandbox | Primary Failure Modes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1 (Default)** | `namespace` | In-process `unshare(CLONE_NEWUSER \| CLONE_NEWNS)` + `pivot_root` | ~2.5–6 ms (`<20ms`) | 100% native | Full (nested userns) | Ubuntu 23.10+/24.04 AppArmor, Docker default seccomp, `unprivileged_userns_clone=0` |
| **2** | `bwrap` | Host-installed `/usr/bin/bwrap` | ~5–15 ms (`<20ms`) | 100% native | `false` / nested if allowed | Missing host `bwrap`, no AppArmor profile, Docker default seccomp |
| **3** | `rewrite` | Full-NAR 10-byte `/tmp/nXXXX` rewriting (`03` §4) | ~2–5 ms (`<20ms`) | 100% (via proxy) | `false` (uncached builds fall back to `proot`) | Non-sticky/hostile `/tmp`, uncached local build |
| **4 (Fallback)** | `proot` | Bundled static `proot` (`ptrace` path virtualization) | ~15–40 ms + runtime overhead | 100% native | `false` | `ptrace` blocked (seccomp / `yama.ptrace_scope=3`) → falls back to `remote` if `NIXI_REMOTE` set |

## 2. Tier 1: Native User & Mount Namespaces (`namespace`)

Executed **in-process** in `nixi`'s static musl binary with zero intermediate `fork()` or shell invocations:

1. **Preserve working directory:** Open `.` with `open(".", O_PATH | O_DIRECTORY | O_CLOEXEC)` so `fchdir(orig_cwd_fd)` restores the user's working directory after `pivot_root`.
2. **Create namespaces:** Call `unshare(CLONE_NEWUSER | CLONE_NEWNS)`.
3. **Identity UID/GID mapping:**
   - Write `"deny"` to `/proc/self/setgroups` (mandatory on Linux ≥3.19 for unprivileged `gid_map`).
   - Write `"<uid> <uid> 1\n"` to `/proc/self/uid_map` and `"<gid> <gid> 1\n"` to `/proc/self/gid_map`.
   - **Never map to UID 0:** Identity mapping preserves `CAP_SYS_ADMIN` inside the new user namespace while preventing Nix from assuming root/multi-user daemon semantics and preventing `ssh`/file-ownership breakage.
4. **Synthesize virtual root with `/nix`:**
   - Isolate mount propagation: `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)`.
   - Mount a minimal `tmpfs` (`size=1M,mode=0755`) onto `$NIXI_HOME/run/mnt` (created `0700`).
   - Iterate top-level entries of `/` via `getdents64`:
     - Skip `nix`.
     - For symlinks (e.g., `/bin -> usr/bin`, `/lib64 -> usr/lib64`), recreate via `symlink(2)` so relative symlinks resolve cleanly.
     - For directories, `mkdir` + `mount(src, dst, NULL, MS_BIND | MS_REC, NULL)`.
     - For regular files, create empty file + bind-mount.
   - Create `<newroot>/nix`, `<newroot>/nix/store`, and `<newroot>/nix/var`; bind-mount `$NIXI_HOME/store` → `<newroot>/nix/store` and `$NIXI_HOME/var` → `<newroot>/nix/var`.
5. **Pivot root (NEVER `chroot`):**
   - Execute `chdir(newroot)`, `pivot_root(".", ".")`, `umount2(".", MNT_DETACH)`, and `fchdir(orig_cwd_fd)`.
   - *Invariant:* Linux rejects `unshare(CLONE_NEWUSER)` inside any `chroot()`ed process (`EPERM`), which breaks Nix's own build sandbox and `buildFHSEnv`. `pivot_root` + lazy detach preserves nested user namespaces.
6. **Host hygiene & mount flag edge cases:**
   - **Mask `/var/run/nscd/socket`:** If present, bind-mount `/dev/null` over `/var/run/nscd/socket` so Nix's glibc does not crash or fail DNS lookups against an ABI-incompatible host `nscd`.
   - **Locked parent mount flags:** When remounting any bind mount, query existing flags via `statvfs()` and preserve `MS_RDONLY`, `MS_NOSUID`, `MS_NODEV`, and `MS_NOEXEC` to avoid unprivileged `EPERM`.
7. **Direct handoff:** Export `NIXI_MOUNT_ID=<dev>:<ino>` (from `stat("/nix/store")`) and `execve` the target Nix or profile binary in-place.

## 3. Tier 2: Host `bwrap` (`bwrap`)

- `nixi` does **not** bundle its own `bwrap` (an unconfined bundled `bwrap` fails identically to Tier 1 `namespace`).
- Tier 2 exclusively probes the host system binary `/usr/bin/bwrap`, which succeeds in two locked-down environments where Tier 1 fails:
  1. **Ubuntu 23.10+ / 24.04 LTS / 25.04 (`kernel.apparmor_restrict_unprivileged_userns=1`):** Unconfined binaries are stripped of capabilities inside userns, whereas `/usr/bin/bwrap` succeeds when `/etc/apparmor.d/bwrap-userns-restrict` (or `bwrap`) is loaded.
  2. **Enterprise/HPC setuid-root `bwrap`:** Hardened hosts with `kernel.unprivileged_userns_clone=0` or `user.max_user_namespaces=0` that ship a setuid-root `/usr/bin/bwrap`.
- `nixi` constructs the minimal `/usr/bin/bwrap` `argv` array directly (mirroring top-level `/` entries, binding `$NIXI_HOME/store` → `/nix/store` and `$NIXI_HOME/var` → `/nix/var`, masking `/var/run/nscd/socket`, and passing `--` before the target command).

## 4. Tier 3: Linux Binary Path Rewriting (`rewrite`)

- Implements the shared rewriting contract defined in [`03-nix-compatibility.md` §4](03-nix-compatibility.md#4-shared-binary-path-rewriting-contract-rewrite-engine) for Linux ELF binaries (`PT_INTERP`, `DT_RUNPATH`, `.rodata`), `makeWrapper` scripts, `#!` shebangs, and internal symlinks.
- Avoids `proot`'s 2×–10× `ptrace` syscall overhead for cached `cache.nixos.org` packages on locked-down hosts (e.g., Docker default seccomp or `unprivileged_userns_clone=0`) where `/tmp` passes the root/sticky-bit verification.
- **Automatic fallback to Tier 4 (`proot`):** Triggered immediately with a `stderr` notice whenever:
  - `/tmp` fails ownership or sticky-bit verification, or the persisted `/tmp/nXXXX` slot is squatted after reboot.
  - A derivation misses the binary cache and requires an uncached local build (`realStoreDir != storeDir`).

## 5. Tier 4: Bundled Static `proot` (`proot`)

- Uses `nixi`'s bundled static musl `proot` to virtualize `/nix/store` → `$NIXI_HOME/store` and `/nix/var` → `$NIXI_HOME/var` via `ptrace`.
- Forces `sandbox = false` in Nix's configuration.
- **Seccomp auto-probe:** Runs a 3-second probe (`/bin/true` under `proot`); if kernel seccomp bugs cause `proot` to fail, automatically retries with `PROOT_NO_SECCOMP=1` and records the working mode in `$NIXI_HOME/state/engine.bin`.
- Emits the standard 3-part `stderr` fallback notice ([`02-architecture.md` §5](02-architecture.md#5-diagnostics--exit-code-contract)) explaining why namespaces were blocked and recommending a remediation (e.g., enabling the `bwrap` AppArmor profile).
- If `ptrace` is also blocked (container seccomp or `kernel.yama.ptrace_scope=3`), falls back to `remote` if `NIXI_REMOTE` is configured, else exits with code `3` and plain-English diagnostics.

## 6. Host `/nix` & NixOS Interoperability

`nixi` must never mount `overlayfs` over an existing host `/nix/store` (mixing host `/nix/store` paths with a separate `$NIXI_HOME/var/nix/db/db.sqlite` causes `nix store gc` to whiteout host libraries and causes substitution collisions).

- **Detection:** Check for `/etc/NIXOS` or an existing readable `/nix/store` paired with an active host Nix daemon (`/nix/var/nix/daemon-socket/socket`) or writable `/nix/var/nix/db/db.sqlite`.
- **Default mode (when `NIXI_HOME` is NOT explicitly set by the user):**
  - Pass through cleanly to the host `/nix` store (setting `NIX_REMOTE=daemon` when the host daemon socket is accessible) without entering a mount namespace or shadowing `/nix/store`.
  - All host glibc libraries, `db.sqlite`, and `nix store gc` remain 100% consistent.
  - During `nixi init`, if `/run/current-system/sw/bin/nix` (or another system `nix`) is already on `PATH`, inform the user clearly on `stderr` rather than silently shadowing NixOS system binaries unless confirmed/ordered in `PATH`.
- **Explicit isolated mode (when the user explicitly sets `NIXI_HOME`):**
  - Enter full Tier 1 `pivot_root` isolation binding `$NIXI_HOME/{store,var}` to `/nix/{store,var}`, using `nixi`'s self-contained static binaries.
  - Emit a one-time `stderr` note (on `NIXI_DEBUG>=1` or interactive NixOS sessions) clarifying that host NixOS dynamically linked binaries outside `$NIXI_HOME/store` are not reachable inside the isolated store.

## 7. Containers, CI Runners & HPC Clusters

- **Docker / Podman / Kubernetes:** Docker's default seccomp profile blocks `unshare`, `mount`, and `pivot_root` (`EPERM`). `nixi` probes Tier 1 → Tier 2 cleanly in `<50ms` and lands automatically on Tier 3 (`rewrite`) or Tier 4 (`proot`) with zero container flag changes required.
- **Rootless Podman / nested containers:** `nixi` preserves existing mount flags and probes nested userns support before enabling `sandbox = relaxed` vs `sandbox = false`.
- **HPC clusters (NFS `$HOME`):** When `statfs($NIXI_HOME)` reports `NFS_SUPER_MAGIC`, `nixi` uses atomic `O_CREAT | O_EXCL` lockfiles with PID+hostname liveness checks instead of `flock(2)` ([`02-architecture.md` §7](02-architecture.md#7-locking--atomic-bootstrap-protocol)).

## 8. Probe Cache & Invalidation (`state/engine.bin`)

To keep warm startup under `<20ms`, `nixi` does **not** re-probe engines on every invocation.

- On cold start (or cache miss), `nixi` acquires `locks/engine.lock`, runs the bounded 3-second probes down the ladder, and atomically writes `$NIXI_HOME/state/engine.bin` containing:
  - Selected engine ID and flags (e.g., `proot_no_seccomp`, `sandbox_capable`, `host_nix_passthrough`).
  - Resolved CA bundle path.
  - **Environment fingerprint:** `/proc/sys/kernel/random/boot_id` + hash of `/proc/self/cgroup` + `stat("/proc/self/ns/mnt").st_ino` + `nixi` build ID.
- On warm start, `nixi` reads `state/engine.bin` in a single `openat`+`read`+`close` (`<0.15ms`). If the fingerprint mismatches (reboot, container migration, or `nixi update`), `nixi` transparently re-probes.

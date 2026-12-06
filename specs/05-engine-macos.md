# 05 — macOS Rootless Engine

*Depends on:* [`01-security-and-invariants.md`](01-security-and-invariants.md), [`02-architecture.md`](02-architecture.md), [`03-nix-compatibility.md`](03-nix-compatibility.md)

This specification defines `nixi`'s two-tier rootless architecture on macOS (`arm64` Apple Silicon and `x86_64` Intel): native Mach-O binary path rewriting (`rewrite`) backed by a silent `Virtualization.framework` Linux micro-VM (`vm`).

## 1. Platform Support & Engine Ladder

| Architecture | Minimum OS (Tier 1 `rewrite`) | Minimum OS (Tier 2 `vm` with VirtioFS) |
| :--- | :--- | :--- |
| Apple Silicon (`arm64`) | macOS 12.0+ (Monterey) | macOS 13.0+ (Ventura) |
| Intel (`x86_64`) | macOS 12.0+ (Monterey) | macOS 13.0+ (Ventura) |

| Priority | `NIXI_ENGINE` | Target Packages | Warm Overhead | Primary Failure / Fallback Triggers |
| :--- | :--- | :--- | :--- | :--- |
| **1 (Default)** | `rewrite` | Native `aarch64-darwin` / `x86_64-darwin` | ~2–5 ms (`<20ms`) | Uncached local build, unpatchable Mach-O, `/tmp` slot blocked/squatted, Linux target requested |
| **2 (Fallback)** | `vm` | `aarch64-linux` / `x86_64-linux` (matching host arch) | ~20–100 ms wake (`<500ms`) | Virtualization unsupported (nested M1/M2/Intel VM, MDM block, macOS <13) → falls back to `remote` if `NIXI_REMOTE` set |

## 2. Tier 1: Native Mach-O Rewriting (`rewrite`)

macOS has no unprivileged mount namespaces and protects `/` with a read-only Signed System Volume (preventing rootless creation of `/nix` or `/etc/synthetic.conf`). Tier 1 executes real Darwin Nix binaries natively without root or `DYLD_INSERT_LIBRARIES` (which SIP strips across Apple-signed binaries and which cannot intercept `#!` shebangs).

### Rewriting & Signing Mechanics
Inherits the full shared rewriting contract from [`03-nix-compatibility.md` §4](03-nix-compatibility.md#4-shared-binary-path-rewriting-contract-rewrite-engine) (authenticated local substituter proxy, pre-rewrite `narinfo` Ed25519 + `NarHash` verification, fixed-width 10-byte `/tmp/nXXXX` slot with `/private/tmp` root+sticky-bit check, full-NAR rewriting of binaries/scripts/shebangs/symlinks, ephemeral-signed `narinfo`, and `/nix/store` → `/tmp/nXXXX` execution/output bridging), plus two macOS-mandatory invariants:

1. **In-Process Ad-Hoc Mach-O Code Signing (`CS_ADHOC`):**
   - On Apple Silicon (`arm64`), AMFI enforces mandatory code signing and kills any Mach-O binary whose page hashes do not match `LC_CODE_SIGNATURE` with `SIGKILL` (`Code Signature Invalid`).
   - Every modified Mach-O executable and `.dylib` (single-arch or fat/universal slice) **must** be ad-hoc signed with valid SHA-256 page hashes (`CS_ADHOC` `CodeDirectory`).
   - Signing is performed **in-process** inside `nixi`'s Rust Mach-O signer—never shelling out to `/usr/bin/codesign` (which fails on fresh Macs lacking Xcode Command Line Tools).
2. **Mandatory Atomic `rename(2)` for XNU `vnode` Cache:**
   - The XNU kernel caches code-signature validation state per `vnode`; modifying a Mach-O file in place leaves a stale signature hash in the kernel cache and triggers `SIGKILL` even after re-signing.
   - Any rewritten Mach-O file materialized on disk **must** be written to a sibling temporary file and atomically moved into place via `rename(2)` to allocate a fresh `vnode`.
3. **Post-Reboot Symlink Recreation:**
   - macOS clears `/private/tmp` on reboot. Every warm invocation of `nixi` (including host-callable profile shims) verifies or recreates the exact persisted `/tmp/nXXXX` slot from `$NIXI_HOME/state/rewrite-slot` via `symlink(2)` + `lstat` before `execve` ([`03-nix-compatibility.md` §4](03-nix-compatibility.md#4-shared-binary-path-rewriting-contract-rewrite-engine)).

## 3. Exact Tier 1 → Tier 2 Fallback Triggers

`nixi` automatically falls back from Tier 1 (`rewrite`) to Tier 2 (`vm`)—emitting a clear `stderr` notice ([`02-architecture.md` §5](02-architecture.md#5-diagnostics--exit-code-contract))—under any of these conditions:

1. **Explicit override:** `NIXI_ENGINE=vm` is set.
2. **Uncached local build:** A requested derivation misses the binary cache and requires a local non-builtin build (`realStoreDir != storeDir`).
3. **Hostile or squatted `/tmp` slot:** `/private/tmp` fails ownership/sticky-bit verification, or another local user squatted the persisted `/tmp/nXXXX` slot after reboot.
4. **Unpatchable binary:** A package contains a proprietary notarized `.app` or Mach-O structure that fails ad-hoc re-signing validation.
5. **Linux target requested:** The user explicitly evaluates/builds a `*-linux` system target (e.g., `aarch64-linux` or `x86_64-linux` container/OCI build).

### Darwin-Only Target Diagnostic Under Tier 2 (`vm`)
- Because Tier 2 runs a Linux kernel, it cannot build or execute `*-darwin`-only derivations.
- If a user invokes a `*-darwin`-only derivation while running under `vm` fallback, `nixi` must detect the system mismatch and emit a clear plain-English `stderr` diagnostic explaining that the active Linux micro-VM builds `*-linux` targets (suggesting `nixi doctor` to diagnose why native macOS `rewrite` was bypassed).

## 4. Tier 2: Silent Linux Micro-VM (`vm`)

### Hypervisor & Entitlement
- Uses Apple's built-in `Virtualization.framework` (`VZVirtualMachine`) directly via a minimal FFI bridge (no external QEMU, Docker Desktop, or root daemon).
- The `nixi` binary carries the `com.apple.security.virtualization` entitlement (signed & notarized for distribution; ad-hoc signed with entitlement for local dev builds).
- Probes `VZVirtualMachine.isSupported` before booting. If unsupported (nested VM on M1/M2/Intel, macOS <13, or MDM policy blocking virtualization), falls back to `remote` if `NIXI_REMOTE` is configured, else exits with code `3` and plain-English diagnostics.

### Storage & Filesystem Layout
- **Guest `/nix/store` on sparse `ext4` (`virtio-blk`):** Stored at `$NIXI_HOME/vm/store.img`. APFS is case-insensitive by default (breaking Linux nixpkgs builds) and VirtioFS carries 2×–3× metadata overhead; keeping `/nix/store` on a guest-local `ext4` image guarantees native Linux case-sensitivity, fast small-file I/O, and safe single-daemon `db.sqlite` locking ([`02-architecture.md` §7](02-architecture.md#7-locking--atomic-bootstrap-protocol)).
- **User workspace on VirtioFS (`VZVirtioFileSystemDeviceConfiguration`):** Mounts the user's `$HOME` (or active workspace root) seamlessly into the guest at its exact host path so relative and absolute project paths match 1-to-1.
- **Proxies & custom CAs:** Propagates host `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` and resolved CA certs into the guest `/etc/ssl/certs` on boot ([`02-architecture.md` §9](02-architecture.md#9-networking-proxies-custom-cas--offline-mode)).

### `vsock` `nixi-agent` & IPC Security
- Host `nixi` communicates with the embedded Linux `nixi-agent` inside the guest over `VZVirtioSocketDevice` (`vsock`), bypassing macOS firewalls/VPNs and avoiding SSH overhead (~2–5 ms command dispatch).
- Host-side coordinator socket (used by concurrent host terminals to multiplex onto the single running VM) lives inside `$NIXI_HOME/run/` (`0700`) and verifies `getpeereid()` matches `geteuid()` per [`01-security-and-invariants.md` §5](01-security-and-invariants.md#5-local-ipc-authentication).
- Protocol multiplexes `argv`, `cwd`, `env`, `stdin`/`stdout`/`stderr`, raw TTY flags, `TIOCSWINSZ` resizes, `SIGINT`/`SIGTERM`, and exact exit codes using bounded length-prefixed frames (max 16 MiB).

### Idle Auto-Pause & `<500ms` Wake Lifecycle
- Guarded by `$NIXI_HOME/locks/engine.lock`:
  - **Active:** `nixi-agent` tracks active client streams.
  - **Idle (60 s with 0 active commands):** Host coordinator triggers `VZVirtioTraditionalMemoryBalloonDevice` to reclaim idle guest RAM and calls `VZVirtualMachine.pause()`, dropping vCPU usage to 0% while retaining Linux page cache.
  - **Wake (`<500ms` budget):** Next `nixi` invocation signals the coordinator, which calls `VZVirtualMachine.resume()` (~5–50 ms) and immediately dispatches over the open `vsock` channel (event-driven readiness, zero `sleep` polling).
  - **Extended idle (30 min):** Cleanly shuts down the VM to free all memory; next invocation performs a cold boot (20 s timeout per [`01-security-and-invariants.md` §8](01-security-and-invariants.md#8-bounded-io-timeouts--resource-cleanup)).

## 5. Existing Host `/nix` APFS Volume Interoperability

Consistent with Linux ([`04-engine-linux.md` §6](04-engine-linux.md#6-host-nix--nixos-interoperability)):
- If `/nix/store` already exists on the host (e.g., from an existing Determinate or official Nix macOS APFS volume installer) and `NIXI_HOME` is **not** explicitly set, `nixi` detects the active host Nix daemon (`/nix/var/nix/daemon-socket/socket`) and passes through cleanly without duplicating stores.
- If `NIXI_HOME` **is** explicitly set, `nixi` operates strictly against `$NIXI_HOME` using its Tier 1 `rewrite` or Tier 2 `vm` engine.

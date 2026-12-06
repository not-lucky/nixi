# 06 — Windows Rootless Engine

*Depends on:* [`01-security-and-invariants.md`](01-security-and-invariants.md), [`02-architecture.md`](02-architecture.md), [`03-nix-compatibility.md`](03-nix-compatibility.md)

This specification defines `nixi`'s Windows (`x64` and `ARM64`) rootless engine ladder: transparent WSL2 bridge (`wsl`), embedded WHPX Linux micro-VM (`vm`), and rootless user-space lightweight VM fallback, along with native `.exe` shims, path translation, and ConPTY/signal forwarding.

## 1. Platform Support & Engine Ladder

| Priority | `NIXI_ENGINE` | Architectures | Admin Required? | Warm Dispatch / Wake | Primary Failure Modes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1 (Default)** | `wsl` | `x64`, `ARM64` | None (once WSL2 is enabled) | ~5–20 ms (persistent agent) | WSL2 not installed/enabled, WSL1-only host, corporate IT policy |
| **2** | `vm` (WHPX) | `x64` (primary), `ARM64` (where WHPX supported) | Runtime: none (feature enable requires admin) | `<500ms` idle wake | `HypervisorPlatform` disabled, ARM64 WHPX unavailable |
| **3 (Fallback)** | `vm` (User-space TCG) | `x64`, `ARM64` | **None** | Multi-second cold / `<500ms` paused | 10×–30× CPU slowdown; heavy builds impractical → recommend WSL2 or `NIXI_REMOTE` |

## 2. Tier 1: Transparent WSL2 Bridge (`wsl`)

### Detection & Dedicated Distro Management
1. **Detection:** Probe `wsl.exe --status` and `wsl.exe --list --verbose` with `WSL_UTF8=1` set in the child environment (preventing UTF-16LE output corruption). Verify WSL version 2 is active (WSL1 lacks real Linux namespaces and breaks Nix sandboxing/performance).
2. **Dedicated `nixi` distro:** On first run (under `locks/engine.lock`), import `nixi`'s embedded minimal Linux rootfs into `$NIXI_HOME\distro` (default `%LOCALAPPDATA%\nixi\distro`) via:
   `wsl.exe --import nixi <NIXI_HOME>\distro <staged-rootfs.tar> --version 2`
   - Importing into user-writable `%LOCALAPPDATA%` requires **zero administrator privileges** once WSL2 is enabled.
   - Isolates `nixi`'s `ext4.vhdx` store from the user's personal Ubuntu/Debian distros, prevents `PATH` collisions, and allows clean removal.
   - Ships a tuned `/etc/wsl.conf`:
     ```ini
     [interop]
     appendWindowsPath = false
     ```
     (eliminating slow Windows `PATH` scanning on every Linux `exec`).
   - `/nix/store` and `/nix/var` live strictly inside the distro's `ext4.vhdx` (never on DrvFs `/mnt/c`, which runs over 9P and is 5×–10× slower on small-file workloads and breaks POSIX symlinks).

### Unprivileged `nixi-agent` Transport & Authentication
Unprivileged Windows processes receive `WSAEACCES` when attempting to open kernel `AF_HYPERV` sockets to the WSL2 utility VM. `nixi` therefore never uses `AF_HYPERV` for WSL2:

- **Primary transport:** Start persistent guest `nixi-agent` inside the `nixi` WSL2 distro bound to WSL2's `wslrelay` loopback (`127.0.0.1:<ephemeral-port>`), authenticated with a 256-bit CSPRNG per-session bearer token persisted only in `$NIXI_HOME\run\wsl-agent.token` with a **user-only Windows DACL** (`TOKEN_USER` read/write only, per [`01-security-and-invariants.md` §5](01-security-and-invariants.md#5-local-ipc-authentication)).
- **Fallback transport:** If loopback forwarding is blocked by host firewall/policy, fall back automatically to direct `wsl.exe -d nixi --` stdio/pipe transport (higher per-call latency ~80–150 ms, zero network sockets).

## 3. Tier 2: Embedded Linux Micro-VM (`vm` via WHPX)

When WSL2 is absent, `nixi` probes `WinHvPlatform.dll` (`WHvGetCapability` for `WHvCapabilityCodeHypervisorPresent`):

- **Execution:** Boots an embedded minimal Linux kernel + initrd + guest `nixi-agent` with `/nix/store` on a sparse `ext4` disk image at `$NIXI_HOME\vm\store.img` and the user's project directory mounted into the guest via `virtio-fs` / `virtio-9p`.
- **Architecture note (`x64` vs `ARM64`):** Full WHPX acceleration is supported on Windows `x64` and on Windows `ARM64` hosts where `WinHvPlatform.dll` exposes ARM64 partition support; if `WinHvPlatform.dll` is unavailable or rejects partition creation on an `ARM64` host, `nixi` falls cleanly to Tier 3 (user-space VM) and reports the exact reason on `stderr`.
- **IPC transport (NOT `AF_HYPERV`):** Because `AF_HYPERV` is kernel-mode Hyper-V VMBus only, `nixi`'s user-space WHPX VMM exposes `virtio-vsock` to the Linux guest and bridges host CLI clients over a **user-only DACL Windows Named Pipe** (`\\.\pipe\nixi-<user-sid>-<home-hash>`, `PIPE_REJECT_REMOTE_CLIENTS`) per [`01-security-and-invariants.md` §5](01-security-and-invariants.md#5-local-ipc-authentication).
- **Idle Auto-Pause & `<500ms` Wake:** Mirrors the macOS lifecycle ([`02-architecture.md` §6](02-architecture.md#6-non-functional-performance-budgets)): auto-pauses vCPUs after 60 s idle (0% CPU, warm Linux page cache) and wakes in `<500ms` via event-driven Named Pipe wake signal (zero `sleep` polling); shuts down cleanly after 30 min idle.

## 4. Tier 3: Rootless User-Space Lightweight VM Fallback

When neither WSL2 nor WHPX is available (locked-down corporate Windows laptop with no admin rights and hypervisor disabled):

- `nixi` falls back to a bundled rootless user-space VM (QEMU TCG emulation, matching `x86_64-linux` or `aarch64-linux`) backed by the same `$NIXI_HOME\vm\store.img` sparse `ext4` image and user-only DACL Named Pipe bridge, supporting idle pause + `<500ms` wake once booted.
- **Explicit performance notice (`02` §5):** Emits the 3-part `stderr` diagnostic explaining that WSL2 and WHPX are unavailable, that user-space emulation is active (~10×–30× slower than native), and recommending enabling WSL2 or setting `NIXI_REMOTE` for heavy builds.

## 5. Native `.exe` Shims, Path Translation & ConPTY

### Native `.exe` Shims (`%LOCALAPPDATA%\nixi\bin`)
- Both the 8 `nix*` commands (`nix.exe`, `nix-shell.exe`, `nix-build.exe`, `nix-instantiate.exe`, `nix-env.exe`, `nix-channel.exe`, `nix-store.exe`, `nix-collect-garbage.exe`) and host-callable profile binaries (`rg.exe`, etc.) are **native compiled `.exe` binaries** (never `.bat` or `.cmd` scripts, which mangle quoting, break PowerShell/VS Code/IDE `CreateProcess` calls, and prompt `Terminate batch job (Y/N)?` on `Ctrl+C`).
- Every shim inspects `argv[0]` (stripping `.exe` case-insensitively) and dispatches to the active Windows engine.
- During `nixi update`, all managed `.exe` shims are atomically re-synced to match the updated binary ([`09-cli-and-lifecycle.md` §4](09-cli-and-lifecycle.md#4-nixi-update)).

### In-Process Path Translation (`C:\repo` ↔ `/mnt/c/repo`)
`nixi` translates paths directly in-process (never spawning `wslpath.exe`, which adds 50–100 ms per argument):
- **Drive paths:** `X:\dir\file` and `X:/dir/file` ↔ `/mnt/x/dir/file` (respecting custom `[automount] root` from `/etc/wsl.conf` when present).
- **WSL UNC paths:** `\\wsl.localhost\nixi\...` and legacy `\\wsl$\nixi\...` ↔ `/...`.
- **Network UNC paths (`\\server\share`):** Emit a clear `stderr` warning that network UNC shares are not auto-mounted inside WSL2/VM.
- **Line endings & symlinks:** Keep `stdout`/`stderr` strictly binary-clean (no LF ↔ CRLF rewriting). Never place Nix store or profile symlinks on NTFS (`/mnt/c`), as Windows symlinks require Admin/Developer Mode and fail with `EIO` across `\\wsl$`.

### ConPTY, Signals & Exit Codes
- When attached to a Windows Console, enable `ENABLE_VIRTUAL_TERMINAL_PROCESSING` and `ENABLE_VIRTUAL_TERMINAL_INPUT` (bridged via ConPTY `CreatePseudoConsole` to the guest PTY).
- Register `SetConsoleCtrlHandler` to translate `CTRL_C_EVENT` → `SIGINT` and `CTRL_BREAK_EVENT` → `SIGTERM` over the `nixi-agent` control channel.
- Forward `WINDOW_BUFFER_SIZE_EVENT` to guest `TIOCSWINSZ`.
- Propagate exact 8-bit exit codes (`128 + sig` for signal termination).
- Propagate host `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` and Windows Root Certificate Store CAs into the WSL2/VM guest ([`02-architecture.md` §9](02-architecture.md#9-networking-proxies-custom-cas--offline-mode)).

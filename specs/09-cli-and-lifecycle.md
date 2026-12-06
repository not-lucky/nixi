# 09 — CLI Surface & Runtime Lifecycle

*Depends on:* [`01-security-and-invariants.md`](01-security-and-invariants.md) through [`08-bundler.md`](08-bundler.md)

This specification sits at the top of the dependency DAG. It defines `nixi`'s minimal user-facing CLI surface, `argv[0]` and portable invocation dispatch, `nixi init` / `nixi uninstall`, `nixi doctor`, and `nixi update`.

## 1. Minimal CLI Surface & Dispatch Rules

`nixi` never duplicates Nix's own CLI. It exposes only four lifecycle management subcommands plus transparent passthrough for real Nix commands:

- `nixi init` — Install the 8 transparent `nix*` shims on the user's `PATH`.
- `nixi uninstall` — Shut down background micro-VMs/agents and cleanly remove `nixi`'s `PATH` shims and RC/Registry edits.
- `nixi doctor` — Diagnose active backend, host restrictions, binary cache access, and runtime health in plain English.
- `nixi update` — Atomically update `nixi` and its embedded Nix runtime payload with cryptographic verification and rollback.

### `argv[0]` & Subcommand Disambiguation Order
On every startup, `nixi` resolves dispatch in exact priority order:

1. **Check `basename(argv[0])` (strip `.exe` case-insensitively on Windows):**
   - If `basename(argv[0])` is one of the **8 Nix commands** (`nix`, `nix-shell`, `nix-build`, `nix-instantiate`, `nix-env`, `nix-channel`, `nix-store`, `nix-collect-garbage`): dispatch directly into the active engine as that Nix command, preserving `argv[0]` and `argv[1..]` verbatim (supports both `nixi init` shims and manual symlinks like `ln -s ./nixi ./nix`).
   - If `basename(argv[0])` is a **managed profile binary** listed in `$NIXI_HOME/state/profile-manifest`: dispatch into the active engine executing `~/.nix-profile/bin/<basename>` ([`03-nix-compatibility.md` §3](03-nix-compatibility.md#3-working-profiles--host-callable-binaries)).
   - If `basename(argv[0])` is `nixi`: proceed to Step 2.
2. **Inspect `argv[1]` (when invoked as `nixi`):**
   - `init` | `uninstall` | `doctor` | `update` → execute the corresponding `nixi` lifecycle command.
   - `nix` | `nix-shell` | `nix-build` | `nix-instantiate` | `nix-env` | `nix-channel` | `nix-store` | `nix-collect-garbage` → **portable mode** (`./nixi nix shell nixpkgs#git`), shifting `argv[1]` to become `argv[0]` for the Nix multicall binary with zero installation required.
   - `--version` / `-V` → print `nixi <version> (embedded nix <nix-version>)` and exit `0`.
   - `--help` / `-h` / empty `argv` → print concise plain-English usage listing the 4 subcommands, portable usage, and the 4 `NIXI_*` environment variables, and exit `0`.
   - Any other token → print concise usage error to `stderr` and exit `2`.

*Internal hidden mechanisms (not exposed in `--help`):* `nixi-agent` (embedded Linux guest binary inside macOS/Windows VMs and WSL2) and internal pre-swap ABI validation during `nixi update`.

## 2. `nixi init` & `nixi uninstall`

### `nixi init`
1. Run cold bootstrap if not yet initialized ([`02-architecture.md` §7](02-architecture.md#7-locking--atomic-bootstrap-protocol)).
2. Copy/install the `nixi` binary (if invoked from a temporary download path) into the user shim directory:
   - **Unix:** `~/.local/bin/nixi` (creating `~/.local/bin` with `0755` if absent), and create **symlinks** for the 8 `nix*` commands pointing to `nixi` (never clobbering existing non-`nixi` binaries without warning; on NixOS, note existing `/run/current-system/sw/bin/nix` per [`04-engine-linux.md` §6](04-engine-linux.md#6-host-nix--nixos-interoperability)).
   - **Windows:** `%LOCALAPPDATA%\nixi\bin\nixi.exe` plus native compiled `.exe` shims for the 8 `nix*.exe` commands.
3. **Zero-RC-edit `PATH` integration:**
   - **Unix:** If `~/.local/bin` is already present in `$PATH`, make **zero** shell-profile edits. Otherwise:
     - **Fish:** Write standalone `~/.config/fish/conf.d/nixi.fish` (never mutating `config.fish`).
     - **Bash / Zsh / POSIX:** Append a strictly fenced block (`# >>> nixi init >>>` … `# <<< nixi init <<<`) via atomic write-temp + `rename(2)` preserving file permissions.
   - **Windows:** Read `HKCU\Environment\Path` as `REG_EXPAND_SZ` (never downgrading to `REG_SZ`, which breaks `%USERPROFILE%`), append `%LOCALAPPDATA%\nixi\bin` if absent (case-insensitive check), write back, and broadcast `WM_SETTINGCHANGE` (`SendMessageTimeoutW`, 5 s timeout) so Explorer and new terminals pick up the change immediately.

### `nixi uninstall`
1. Acquire `locks/engine.lock` and cleanly shut down any running background micro-VM (`Virtualization.framework` / WHPX / user-space VM) or guest `nixi-agent`.
2. Remove the 8 `nix*` shims and any profile shims listed in `$NIXI_HOME/state/profile-manifest` (never deleting unrelated user files).
3. Remove only `nixi`'s `PATH` modifications:
   - Delete `~/.config/fish/conf.d/nixi.fish` if present.
   - Strip strictly the `# >>> nixi init >>>` … `# <<< nixi init <<<` fenced block from RC files (only when both markers exist) via atomic temp + `rename(2)`.
   - On Windows, remove only `%LOCALAPPDATA%\nixi\bin` from `HKCU\Environment\Path` (`REG_EXPAND_SZ`) and broadcast `WM_SETTINGCHANGE`.
4. Remove the `nixi` binary from `~/.local/bin/nixi` (Unix `unlink`) or `%LOCALAPPDATA%\nixi\bin\nixi.exe` (Windows self-delete rename dance).
5. Preserve `$NIXI_HOME` (avoiding accidental loss of the user's Nix store) and print one clear line showing the manual command (`rm -rf ~/.nixi` or `Remove-Item -Recurse -Force "$env:LOCALAPPDATA\nixi"`) if the user also wishes to reclaim store disk space.

## 3. `nixi doctor`

Outputs clear, plain-English diagnostics (no cryptic kernel error codes, no raw stack traces, secrets redacted per [`01-security-and-invariants.md` §6](01-security-and-invariants.md#6-secret-hygiene--redaction)) covering:

1. **Runtime & Environment:** `nixi` version, embedded Nix version, `$NIXI_HOME` path, disk free space (warn if `<2 GiB`), `noexec` probe on `$NIXI_HOME`, lock health (detect stale locks), and active `NIXI_*` overrides.
2. **Engine Ladder Probes (all bounded to 3 s per [`01-security-and-invariants.md` §8](01-security-and-invariants.md#8-bounded-io-timeouts--resource-cleanup)):**
   - **Linux:** `unshare(CLONE_NEWUSER|CLONE_NEWNS)`, `/proc/sys/user/max_user_namespaces`, `/proc/sys/kernel/unprivileged_userns_clone`, `/proc/sys/kernel/apparmor_restrict_unprivileged_userns`, host `/usr/bin/bwrap`, `/tmp` root+sticky-bit check & persisted `rewrite-slot`, `proot` (`Seccomp:` status & `kernel.yama.ptrace_scope`), and host `/nix` / NixOS detection.
   - **macOS:** `/private/tmp` sticky-bit & `rewrite-slot`, `Virtualization.framework` (`VZVirtualMachine.isSupported`), macOS version, and host `/nix` APFS detection.
   - **Windows:** `WSL_UTF8=1 wsl.exe --status`, `nixi` distro state, `WinHvPlatform.dll` WHPX availability, and `%LOCALAPPDATA%\nixi\bin` `PATH` presence.
   - **Termux / BSD / Remote:** Termux W^X `execve` probe, FreeBSD Linuxulator check, and `NIXI_REMOTE` SSH `ControlMaster` reachability (when configured).
3. **Active Backend & Actionable Tip:** Clearly prints which engine is active, what host restriction caused any fallback, and **one** concrete remediation tip when performance is degraded (e.g., narrow `/etc/apparmor.d/bwrap` profile on Ubuntu 24.04 rather than disabling global security controls).
4. **Network, Proxy & Binary Cache (5 s timeout):** HTTPS `HEAD` to `https://cache.nixos.org/nix-cache-info` with strict TLS, reporting DNS, proxy (`HTTP_PROXY`/`HTTPS_PROXY` with credentials redacted), CA bundle path, and distinguishing corporate MITM CA failures from offline states.
5. **Profile Shim Drift Check:** Verifies `~/.nix-profile/bin` matches host `PATH` shims and reports any user-file collisions.

## 4. `nixi update`

Atomically updates both the `nixi` binary and its embedded Nix runtime payload with cryptographic verification and automatic rollback:

1. **Fetch & Verify Release Manifest (15 s timeout, strict TLS):**
   - Download signed release manifest and Ed25519 signature over HTTPS.
   - Verify signature against release public keys pinned inside `nixi`.
   - Enforce monotonic anti-downgrade check (reject versions lower than currently running `nixi`). If already at latest, print `nixi is already up to date (<version>)` and exit `0`.
2. **Download & Stage (30 s idle timeout):**
   - Download new `nixi` binary for the current OS/arch into a `0700` sibling temp file in the same directory as `current_exe()`, verifying its SHA-256 digest and Ed25519 signature.
   - Set executable mode (`0755` on Unix).
3. **Pre-Swap Internal Verification:**
   - Execute the staged binary's internal non-public ABI smoke check (validating it launches on the host libc/kernel and can read its embedded payload header). If it fails, delete the staged file and abort without modifying the current install.
4. **Atomic Swap & Shim Synchronization:**
   - **Unix:** Atomically `rename(2)` the staged binary over `current_exe()`. Because all 8 `nix*` shims and profile shims are symlinks to `nixi`, every shim updates atomically in O(1) with zero inode skew.
   - **Windows:** Rename the running `nixi.exe` to `nixi.exe.old`, move the staged binary into `nixi.exe`, mark `nixi.exe.old` for deletion (sweeping any leftover `*.old` on next startup), and atomically re-sync all 8 `nix*.exe` shims and managed profile `.exe` shims so no shim remains pinned to the old binary.
5. **Payload Extraction & Rollback:**
   - Trigger atomic cold bootstrap of the new embedded Nix payload (`locks/bootstrap.lock`) into `$NIXI_HOME/runtime/<new-sha256>/`, keeping the previous runtime directory until the swap succeeds.
   - If post-swap validation fails, restore the previous binary (`.old` → `nixi.exe` on Windows; backup copy on Unix) and keep the previous `runtime/current` pointer intact, reporting the exact failure to `stderr`.

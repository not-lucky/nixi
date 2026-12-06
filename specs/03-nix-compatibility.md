# 03 — Nix Compatibility, Profiles & Shared Rewrite Contract

*Depends on:* [`01-security-and-invariants.md`](01-security-and-invariants.md), [`02-architecture.md`](02-architecture.md)

This specification defines how `nixi` achieves full drop-in compatibility with the standard Nix ecosystem, exposes host-callable profile binaries on `PATH`, and implements the shared binary path rewriting contract used by both Linux Tier 3 and macOS Tier 1.

## 1. Standard Nix CLI Surface

Upstream Nix compiles its CLI into a single multicall binary (`nix`) that dispatches legacy commands by inspecting `basename(argv[0])`. `nixi` preserves `argv[0]` verbatim when invoking the embedded Nix binary.

### User-Facing `PATH` Shims (8 Commands)
`nixi init` places exactly these 8 transparent shims on the user's host `PATH`:

| Command | Category | Role |
| :--- | :--- | :--- |
| `nix` | Modern CLI | `run`, `shell`, `develop`, `build`, `flake`, `profile`, `store`, `bundle`, `eval`, `repl`, `search`, `copy`, `path-info`, `print-dev-env`, `registry`, `hash`, `log`, `why-depends`, `fmt` |
| `nix-shell` | Legacy CLI | Interactive/shebang shells (`#!/usr/bin/env nix-shell` supported because shims are real compiled executables, avoiding nested-shebang kernel limits) |
| `nix-build` | Legacy CLI | Legacy expression builds |
| `nix-instantiate` | Legacy CLI | Expression evaluation & `.drv` instantiation |
| `nix-env` | Legacy CLI | Legacy profile management |
| `nix-channel` | Legacy CLI | Legacy channel subscriptions |
| `nix-store` | Legacy CLI | Store queries, GC roots, realisation, repair |
| `nix-collect-garbage` | Legacy CLI | Garbage collection & generation pruning |

### Internal-Only Nix Entrypoints
- Internal helpers (`libexec/nix/build-remote`, `nix-daemon`, `nix-copy-closure`, `nix-hash`, `nix-prefetch-url`) live inside `$NIXI_HOME/runtime/current/bin/` and `$NIXI_HOME/runtime/current/libexec/nix/` and are on `PATH` inside the Nix execution environment without cluttering the user's host `PATH`.

## 2. Zero-Friction Default Configuration

`nixi` generates `$NIXI_HOME/etc/nix.conf` during bootstrap and passes it via `NIX_USER_CONF_FILES` **before** `~/.config/nix/nix.conf`, ensuring user overrides in `~/.config/nix/nix.conf` always take precedence.

### Managed Base `nix.conf`
```ini
experimental-features = nix-command flakes
flake-registry = <NIXI_HOME>/etc/flake-registry.json
substituters = https://cache.nixos.org
trusted-public-keys = cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=
# sandbox is set dynamically per active engine:
#   namespace / vm / wsl -> relaxed (or true when nested userns succeeds)
#   bwrap / rewrite / proot -> false
```

- **`~/.nix-profile` compatibility:** `nixi` intentionally does **not** set `use-xdg-base-directories = true` by default so `~/.nix-profile/bin` remains the canonical profile path across both `nix profile` and `nix-env`.
- **Bundled Flake Registry (`flake-registry.json`):** Maps `nixpkgs` to `github:NixOS/nixpkgs/nixpkgs-unstable` (plus Nix's standard indirect entries) so `nix run nixpkgs#jq` and `nix shell nixpkgs#git` work immediately on first run.
- **Unified `NIX_PATH`:** When `NIX_PATH` is unset, `nixi` sets `NIX_PATH="nixpkgs=flake:nixpkgs"`. If `~/.nix-defexpr/channels` exists (because the user ran `nix-channel --add/--update`), `nixi` prepends `~/.nix-defexpr/channels` ahead of `nixpkgs=flake:nixpkgs`. Legacy `<nixpkgs>` workflows (`nix-shell -p ripgrep`, `nix-build '<nixpkgs>' -A hello`) therefore work out of the box without running `nix-channel --update`.
- **Host environment hygiene:** Preserve host `PATH`, `TERM`, `LANG`/`LC_*`, `XDG_*`, `SSH_AUTH_SOCK`, and proxy variables (`02-architecture.md` §9). Never clobber `LD_LIBRARY_PATH` on the host side; strip incompatible host `LD_LIBRARY_PATH` only inside the Nix store binary invocation when required.

## 3. Working Profiles & Host-Callable Binaries

In `nix-portable`, binaries installed via `nix profile install` or `nix-env -i` fail when invoked directly from the host shell because `~/.nix-profile/bin/<tool>` symlinks into `/nix/store/...`, which does not exist on the host rootfs (causing `ENOENT` on the symlink, ELF `PT_INTERP`, `DT_RUNPATH`, or `#!` shebang).

`nixi` solves this across all platforms via a **managed host-callable profile shim synchronizer**.

### Synchronization Trigger & Atomicity
1. Whenever a mutating profile command completes (`nix profile install|remove|upgrade|rollback|wipe-history` or `nix-env -i|-e|-u|--rollback|--switch-generation`), `nixi` acquires `$NIXI_HOME/locks/profile-sync.lock`.
2. `nixi` enumerates executable entries in `~/.nix-profile/bin/` (or the guest profile bin directory on macOS `vm` / Windows `wsl`/`vm`).
3. `nixi` reconciles the host shim directory (`~/.local/bin` on Unix; `%LOCALAPPDATA%\nixi\bin` on Windows) against `$NIXI_HOME/state/profile-manifest`:
   - **Add:** For each new profile binary `<cmd>`, create a shim **only if** `<cmd>` does not already exist as a non-`nixi`-managed user file (if a collision with an existing user binary occurs, emit a `stderr` warning and do not overwrite the user's file).
   - **Remove:** Unlink any previously managed shim recorded in `profile-manifest` that is no longer present in `~/.nix-profile/bin/`.
   - **Update manifest:** Atomically write the updated `profile-manifest` via temp-file + `rename(2)`.
4. **Scope discipline:** Only executable binaries from `~/.nix-profile/bin` are mirrored onto host `PATH`. Desktop files (`.desktop`) and `share/` directories are not mirrored.

### Per-Platform Execution Mechanics
- **Linux (`namespace`/`bwrap`/`proot`):** Host symlink `~/.local/bin/<cmd> -> nixi`. On invocation, `nixi` checks `NIXI_MOUNT_ID` (`<0.5ms` short-circuit if already inside namespace), otherwise enters the cached Linux engine (`~2–5ms` on Tier 1) and `execve`s `~/.nix-profile/bin/<cmd>`.
- **Linux & macOS (`rewrite`):** Host symlink `~/.local/bin/<cmd> -> nixi`. On invocation, `nixi` verifies/recreates the persisted 10-byte `/tmp/nXXXX` symlink (`lstat` check, `<1ms`) and `execve`s the rewritten binary directly via `/tmp/nXXXX/...`.
- **macOS (`vm`):** Host symlink `~/.local/bin/<cmd> -> nixi`. Wakes paused VM if idle (`<500ms`) and dispatches `<cmd>` over `vsock` to `nixi-agent`, forwarding `cwd`, `env`, stdio, TTY, and signals.
- **Windows (`wsl`/`vm`):** Native compiled `.exe` shim `%LOCALAPPDATA%\nixi\bin\<cmd>.exe`. Translates Windows paths/args, connects to `nixi-agent`, and forwards ConPTY/signals/exit codes.

## 4. Shared Binary Path Rewriting Contract (`rewrite` Engine)

Both Linux Tier 3 ([`04-engine-linux.md`](04-engine-linux.md)) and macOS Tier 1 ([`05-engine-macos.md`](05-engine-macos.md)) use the `rewrite` engine to run prebuilt `cache.nixos.org` binaries at native speed without mount namespaces or `ptrace` overhead.

### Core Store-Hash & Path-Length Invariant
- `cache.nixos.org` computes derivation output hashes from logical `storeDir = /nix/store` (exactly **10 bytes**). Changing Nix's logical `storeDir` yields 0% cache hits.
- Replacing `/nix/store` in-place inside compiled binaries (ELF `.rodata`, Mach-O `LC_LOAD_DYLIB`/`__TEXT,__cstring`, Go/Rust binaries) requires a target path of **exactly 10 bytes** so offsets and pointers remain valid.

### Fixed-Width 10-Byte Symlink Algorithm (`/tmp/nXXXX`)
1. **Parent directory security check (`01` §1, §7):** Resolve `/tmp` via `realpath` (e.g., `/private/tmp` on macOS). Verify via `lstat` that the resolved parent directory is owned by `root` (`uid == 0`) or `geteuid()`, and if group- or world-writable (`mode & 0022 != 0`), verify the **sticky bit** (`01000`) is set. If `/tmp` fails this check, `rewrite` refuses to run and falls back to `proot` (Linux) or `vm` (macOS).
2. **Deterministic slot derivation (initial store creation only):** Compute `seed = blake3(uid_le_bytes || canonical_nixi_home_bytes)` and encode the first 4 base-62 characters (`[0-9A-Za-z]`, 14.7M slots) into `/tmp/nXXXX` (always **10 bytes** regardless of 3-digit macOS UIDs or 6+ digit LDAP/HPC UIDs).
3. **Initial slot probing & persistence:** Attempt `symlink("$NIXI_HOME/store", "/tmp/nXXXX")`. If `EEXIST`, inspect via `lstat`: if owned by `geteuid()` and pointing to `$NIXI_HOME/store`, reuse it; otherwise increment a counter and hash the next deterministic slot (up to 64 attempts). Once created, persist the chosen 10-byte path atomically in `$NIXI_HOME/state/rewrite-slot`.
4. **Post-reboot warm-start verification (NO slot drift):** On every subsequent invocation, read the **exact** persisted slot from `$NIXI_HOME/state/rewrite-slot` and verify via `lstat` that it exists, is a symlink owned by `geteuid()`, and points to `$NIXI_HOME/store`.
   - If missing (e.g., `/tmp` cleared on reboot), atomically recreate that exact symlink via `symlink(2)` and re-verify via `lstat`.
   - If another local user has squatted the persisted slot (`EEXIST` with foreign UID or wrong target), **never** silently probe to a new slot (which would break all already-rewritten binaries in `$NIXI_HOME/store`). Instead, fall back to `proot` (Linux) or `vm` (macOS) with a clear `stderr` diagnostic—or hard-fail with exit code `3` if `NIXI_ENGINE=rewrite` was explicitly forced.

### Authenticated In-Flight Substituter Proxy
To ensure commands like `nix run nixpkgs#rg` or `nix shell` receive rewritten binaries *before* `execve` within the same invocation—without ever disabling `require-sigs`:

1. `nixi` starts an in-process local HTTP substituter proxy bound to `$NIXI_HOME/run/substituter.sock` (`0700` dir, peer-UID verified) or `127.0.0.1:<ephemeral-port>` with a 256-bit per-session random bearer token in the URL path (per [`01-security-and-invariants.md` §5](01-security-and-invariants.md#5-local-ipc-authentication)).
2. `nixi` generates an ephemeral in-memory Ed25519 signing key pair for the session and passes `--option substituters <proxy-url>` and `--option trusted-public-keys <ephemeral-pub-key>` to Nix (keeping `require-sigs = true`).
3. On a `narinfo` / `nar` request from Nix:
   - Proxy fetches upstream `narinfo` and `nar` from `cache.nixos.org` (strict TLS, bounded timeouts per [`01-security-and-invariants.md` §8](01-security-and-invariants.md#8-bounded-io-timeouts--resource-cleanup)).
   - Proxy verifies the upstream `narinfo` Ed25519 signature against `cache.nixos.org`'s public key and verifies the unmodified NAR's SHA-256 `NarHash`. Any mismatch aborts immediately (HTTP 502).
   - **Full-NAR rewriting:** Proxy walks every entry in the NAR stream:
     - **Regular files:** Replaces every 10-byte occurrence of `/nix/store` with `/tmp/nXXXX` across ELF/Mach-O binaries, `makeWrapper` shell scripts, `#!` shebangs, and text/config files. On macOS, applies in-process `CS_ADHOC` Mach-O ad-hoc code signing to every modified Mach-O executable and `.dylib` ([`05-engine-macos.md`](05-engine-macos.md)).
     - **Symlinks:** Rewrites symlink targets starting with `/nix/store/` to `/tmp/nXXXX/`.
   - Proxy re-serializes the valid NAR, computes the new `NarHash` and `NarSize`, signs the rewritten `narinfo` with the ephemeral session Ed25519 private key, and serves it to Nix. Nix verifies the signature and registers the path natively in `db.sqlite` (`ValidPaths`).

### Execution, Output Bridging & Local Build Fallback
Because Nix evaluates with logical `storeDir = /nix/store` and physical store `$NIXI_HOME/store` (aliased at `/tmp/nXXXX`) without mount namespaces:

- **`nix run` / `nix shell` / `nix develop` / `nix-shell`:** `nixi` resolves target store paths (`nix build --no-link` / `nix print-dev-env`), translates `/nix/store/` prefixes in `PATH` and dev-env exports to `/tmp/nXXXX/`, and `execve`s `/tmp/nXXXX/<hash>-<name>/bin/<prog>` directly.
- **`nix build`:** After build completion, `nixi` rewrites any created `./result*` symlink targets from `/nix/store/...` to `/tmp/nXXXX/...`.
- **`nix profile` / `nix-env`:** Profile shims execute directly via `/tmp/nXXXX/...`.
- **Uncached non-builtin local builds:** Nix cannot execute non-sandboxed local builds when `realStoreDir != storeDir`. Whenever a requested derivation is not available in the binary cache and requires a local build, `nixi` detects the uncached build requirement and automatically falls back to `proot` (Linux) or `vm` (macOS) with a clear `stderr` diagnostic (or hard-fails with exit code `3` if `NIXI_ENGINE=rewrite` was forced).
- **Closure export:** `nix copy --to` out of a rewritten store requires reverse-rewriting `/tmp/nXXXX` back to `/nix/store` (or using a non-rewrite engine).

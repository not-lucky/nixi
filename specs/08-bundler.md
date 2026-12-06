# 08 — Upgraded `nix bundle` Bundler

*Depends on:* [`01-security-and-invariants.md`](01-security-and-invariants.md), [`02-architecture.md`](02-architecture.md), [`03-nix-compatibility.md`](03-nix-compatibility.md), [`04-engine-linux.md`](04-engine-linux.md), [`05-engine-macos.md`](05-engine-macos.md), [`06-engine-windows.md`](06-engine-windows.md)

This specification defines `nixi`'s drop-in upgraded `nix bundle` bundler: seamless default invocation via standard `nix bundle`, native support for `mkShell` development environments, content-addressed on-disk deduplication across bundles, and zero-extract SquashFS-zstd mounting with CAS fallback.

## 1. Drop-In Registration with Standard `nix bundle`

Upstream `nix bundle <installable>` defaults to `--bundler github:NixOS/bundlers` (a direct `github:` flakeref, not an indirect registry ID). To make standard `nix bundle` use `nixi`'s upgraded bundler automatically without breaking explicit user overrides:

1. `nixi` ships its embedded bundler flake inside `$NIXI_HOME/runtime/current/bundler/`.
2. When `nixi`'s `nix` shim dispatches a `nix bundle` command, it inspects `argv` (stopping at `--`):
   - If the user **did not** pass `--bundler` (or `--bundler=...`), `nixi` injects `--bundler path:<NIXI_HOME>/runtime/current/bundler` immediately after `bundle`.
   - If the user **did** pass `--bundler <other>` (including `--bundler github:NixOS/bundlers`), `nixi` leaves `argv` untouched so upstream or custom bundlers continue to work verbatim.

## 2. Supporting `mkShell` Development Environments

Standard `nix-bundle` assumes a derivation produces `$out/bin/<mainProgram>`, which fails on `mkShell` / `devShells` derivations (whose builder intentionally aborts and whose value lies in `buildInputs`, `nativeBuildInputs`, `PATH`, environment variables, and `shellHook`).

### Bundle-Time Capture
When the target installable is a `mkShell` / `devShell` derivation (detected by `drv` attributes or `devShells.*` output):
1. **Environment capture:** Before invoking the Nix bundler (or via pure derivation-attribute evaluation in Nix), `nixi` captures the evaluated shell environment (`nix print-dev-env --json` orchestrated by the shim, or evaluating `stdenv/setup` attributes in Nix) into a deterministic `dev-env.sh` manifest inside the bundle.
2. **Full closure scanning:** Compute the complete transitive closure of all `/nix/store/<hash>-<name>` paths referenced by `dev-env.sh`, `shellHook`, `buildInputs`, `nativeBuildInputs`, `propagatedBuildInputs`, plus bundled `bashInteractive` and `coreutils` required to execute `shellHook` reliably on minimal target hosts.
3. **Ephemeral host-variable sanitization:** Strip or guard host-specific variables (`TMPDIR`, `TEMP`, `HOME`, `PWD`, `NIX_BUILD_TOP`, `SHLVL`, `SHELL`, `USER`, `LOGNAME`) in `dev-env.sh` so the bundle inherits the target host's runtime environment cleanly.

### Dual-Mode Runtime Entrypoint
Inside the bundle's mounted `/nix/store`:
1. Source `dev-env.sh` and execute `shellHook` using bundled `bash`.
2. **Interactive mode (no arguments: `./my-dev-shell`):** `exec "${SHELL:-<bundled-bash>}"` (or bundled `bash --norc` if host `$SHELL` is unavailable), dropping the user directly into the configured dev shell.
3. **Command mode (arguments passed: `./my-dev-shell -- cargo test`):** `exec "$@"` directly inside the dev environment so bundled `mkShell` artifacts work seamlessly in CI pipelines and scripts.

## 3. Single-File Bundle Format (SquashFS-zstd)

Following KISS ([`02-architecture.md` §1](02-architecture.md#1-design-philosophy--module-dag-cupid--kiss)), `nixi` standardizes on a single canonical zero-extract archive format: **SquashFS with zstd compression** (`squashfuse_ll`, ~150 KB static musl binary, low RAM overhead, battle-tested unprivileged FUSE-in-userns support on Linux 4.18+).

### Binary Layout
```text
┌──────────────────────────────────────────────┐
│ Static musl ELF bundle launcher stub         │  (includes squashfuse_ll & manifest parser)
├──────────────────────────────────────────────┤
│ SquashFS-zstd image                          │  (contains /nix/store/<hash>-<name>/... closure)
├──────────────────────────────────────────────┤
│ JSON manifest (entrypoint, mode, store paths │  (per-store-path SHA-256 digests)
│ + SHA-256 digests, SquashFS offset & length) │
├──────────────────────────────────────────────┤
│ Fixed 32-byte trailer (magic + manifest off) │
└──────────────────────────────────────────────┘
```

## 4. Zero-Extract Launch Ladder & Content-Addressed Deduplication

A generated bundle runs standalone on any Linux host—**with or without `nixi` installed**—using a clean 2-step launch ladder:

### Tier 1: Zero-Extract Per-Invocation SquashFS FUSE + Userns (Default on Linux 4.18+)
1. Enter a private `CLONE_NEWUSER | CLONE_NEWNS` namespace with identity UID/GID mapping and `pivot_root` ([`04-engine-linux.md` §2](04-engine-linux.md#2-tier-1-native-user--mount-namespaces-namespace)).
2. Mount the appended SquashFS-zstd image read-only via in-namespace `squashfuse_ll` directly onto `/nix/store` (event-driven readiness via FD/pipe notification—zero `sleep` polling per [`01-security-and-invariants.md` §7](01-security-and-invariants.md#7-boundary-validation--fail-fast-internal-rules)).
3. `execve` the bundle entrypoint (application binary or `mkShell` dual-mode launcher).
4. **Automatic cleanup:** Because the FUSE mount lives strictly inside the invocation's private mount namespace, the Linux kernel unmounts it automatically when the process exits—requiring zero background daemons or cross-process refcounting.

### Tier 2: Content-Addressed Shared CAS Extraction Fallback (No `/dev/fuse` or Blocked Userns)
When `/dev/fuse` is unavailable (e.g., restricted containers) or FUSE-in-userns fails:
1. Select the shared content-addressed store (CAS) directory:
   - `$NIXI_HOME/cache/bundles/store` when `NIXI_HOME` is set or `$HOME/.nixi` exists.
   - `~/.cache/nixi-bundles/store` on standalone target hosts where `nixi` is not installed.
2. For each `<hash>-<name>` store path listed in the bundle manifest:
   - Check if `<cas>/<hash>-<name>` already exists (fast lock-free hit—ten bundles sharing `glibc`, `openssl`, and `python3` store **only one copy on disk**).
   - On cache miss, acquire a per-path `flock(2)` (`<cas>/.<hash>.lock`), extract the store path from the SquashFS image into a `0700` sibling staging dir with full archive hardening ([`01-security-and-invariants.md` §3](01-security-and-invariants.md#3-archive-extraction-hardening)), verify its SHA-256 digest against the manifest, and atomically `rename(2)` into `<cas>/<hash>-<name>`.
3. Launch using userns bind-mounting only the bundle's manifest paths (or `<cas>`) to `/nix/store`. If userns is also blocked on the target host, fall back to `proot` with a one-line `stderr` notice ([`02-architecture.md` §5](02-architecture.md#5-diagnostics--exit-code-contract)).

## 5. Cross-Platform Target Scope

- **Linux hosts (`04`):** `nix bundle` builds self-contained Linux (`x86_64-linux` / `aarch64-linux`) bundles natively.
- **macOS (`05`) & Windows (`06`) hosts:** `nix bundle` produces self-contained Linux bundles transparently via the macOS `Virtualization.framework` micro-VM or Windows WSL2/micro-VM backend.
- **Out of scope for v1.0:** Native macOS `.app`/Mach-O self-contained bundle emission is explicitly deferred beyond `v1.0`.

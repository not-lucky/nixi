# 07 — Termux, BSD & Remote Nix Engine

*Depends on:* [`01-security-and-invariants.md`](01-security-and-invariants.md), [`02-architecture.md`](02-architecture.md), [`03-nix-compatibility.md`](03-nix-compatibility.md)

This specification defines `nixi`'s execution strategies on Android (Termux), BSD (FreeBSD and OpenBSD), and ultra-restricted hosts via the Remote Nix Engine (`NIXI_ENGINE=remote` / `NIXI_REMOTE`).

## 1. Android (Termux)

### Host Constraints & Detection
- Detect Termux via `TERMUX_VERSION` and `$PREFIX` (`/data/data/com.termux/files/usr`).
- **Bionic vs. glibc:** Termux links against Android Bionic libc (`/system/bin/linker64`), whereas upstream `nixpkgs` `aarch64-linux` binaries require `/nix/store/.../lib/ld-linux-aarch64.so.1`.
- **SELinux & W^X (`noexec`):** Android SELinux blocks `unshare(CLONE_NEWUSER)` for `untrusted_app` domains, `/sdcard` is mounted `noexec`, and `/data/local/tmp` is inaccessible. On Android 10+ (API 29+) apps with `targetSdkVersion >= 29`, `execve()` in writable app home directories returns `EACCES`.
  - Default `$NIXI_HOME` on Termux remains `$HOME/.nixi` (inside `/data/data/com.termux/files/home/.nixi`, which is executable on F-Droid Termux builds with `targetSdkVersion=28`).
  - `nixi` probes executability in `$NIXI_HOME` on startup; if `execve` fails with `EACCES`, it emits a clear `stderr` diagnostic and falls back to `remote` (when `NIXI_REMOTE` is configured).

### Termux Engine (`proot`)
- Maps to `NIXI_ENGINE=proot` using a Bionic-compatible `proot` binding `$NIXI_HOME/{store,var}` to `/nix/{store,var}` and binding Termux's `$PREFIX/etc/resolv.conf` and `/etc/hosts` for glibc DNS resolution.
- **Hardlink workaround:** Always pass `--link2symlink` to `proot` to avoid Android SELinux hardlink denials.
- **Android 12+ Phantom Process Killer mitigation:** Default Nix `--max-jobs 2` and `--cores 2` on Android so Nix builds do not exceed Android's 32-phantom-process limit and get killed by the OS.
- Forces `sandbox = false` in `nix.conf`.

## 2. FreeBSD & OpenBSD

### FreeBSD
- **Linuxulator (`/compat/linux`) probe:** FreeBSD's kernel ABI layer runs unmodified Linux ELF binaries, but does **not** implement Linux user namespaces or mount namespaces, and `chroot(2)` requires root (or a privileged FreeBSD Jail). Unprivileged `bwrap`, `namespace`, and `proot` cannot provide a rootless Linux `/nix/store`.
- **Engine selection:**
  1. If a native host `/nix/store` already exists (e.g., FreeBSD `sysutils/nix` installed by admin) and `NIXI_HOME` is unset, pass through directly to the native host Nix installation.
  2. Otherwise (unprivileged FreeBSD without `/nix`), map directly to `NIXI_ENGINE=remote` when `NIXI_REMOTE` is configured, or exit with code `3` and plain-English guidance pointing to `NIXI_REMOTE` or native `sysutils/nix`.

### OpenBSD
- OpenBSD has no Linux binary compatibility layer and no unprivileged bind-mount namespaces (`pledge`/`unveil` do not virtualize `/nix/store`).
- `nixi` compiles natively on OpenBSD as a first-class `remote` client (`NIXI_ENGINE=remote`), passing through only if a native host `/nix/store` already exists.

## 3. Remote Nix Engine over SSH (`remote`)

### Activation & Target Validation
- Activated when `NIXI_ENGINE=remote` is explicitly set, or automatically as the final fallback when all local engines fail and `NIXI_REMOTE` is set.
- `NIXI_REMOTE` is validated strictly per [`01-security-and-invariants.md` §7](01-security-and-invariants.md#7-boundary-validation--fail-fast-internal-rules) (`[ssh://][<user>@]<host>[:<port>]`, forbidding leading `-`, whitespace, and control characters). If `NIXI_ENGINE=remote` is set without `NIXI_REMOTE`, hard-fail with exit code `2` and plain-English guidance.

### SSH Transport & Connection Multiplexing
- Invokes standard host `ssh` (including Windows native OpenSSH `ssh.exe` — zero custom SSH client implementation).
- **Security flags (mandatory on every invocation):**
  - `-o StrictHostKeyChecking=accept-new` (or `yes` when non-interactive/CI; **never** `no` and **never** `UserKnownHostsFile=/dev/null`).
  - `-o BatchMode=yes` for background sync/liveness checks.
  - `-o ForwardAgent=no` by default.
  - `-o ConnectTimeout=10` (per [`01-security-and-invariants.md` §8](01-security-and-invariants.md#8-bounded-io-timeouts--resource-cleanup)).
  - Always pass `--` before the validated `[user@]host`.
- **Unix `ControlMaster` multiplexing:**
  - Uses `-o ControlMaster=auto -o ControlPersist=10m -o ControlPath=$NIXI_HOME/run/ssh-%C.sock` (`%C` fixed-length hash prevents exceeding the 108-byte Linux / 104-byte macOS `sun_path` limit; directory is `0700`).
  - Before dispatching, verifies liveness via `ssh -O check -S <sock>` (3 s timeout); if stale, unlinks `<sock>` and reconnects cleanly.
- **Windows:** Win32-OpenSSH does not support `ControlMaster`; invokes standard `ssh.exe` directly without `ControlMaster` flags.

### Shell-Inert Remote `argv` Framing (Zero Injection Across All Login Shells)
OpenSSH concatenates remote command arguments and evaluates them via the remote user's login `$SHELL -c` (which may be `bash`, `zsh`, `sh`, `fish`, `csh`, or `tcsh`). POSIX single-quoting breaks on `fish` (`\'` escape) and `csh`/`tcsh` (`!` expansion, newlines), and passing `argv` over `stdin` breaks interactive TTY sessions.

Therefore, `nixi` frames every remote command as follows:
1. Serialize `cwd_remote`, target command, and `argv` as a NUL-delimited byte buffer, then encode with standard Base64 (`[A-Za-z0-9+/=]`, pure shell-inert ASCII).
2. Pass a fixed, constant remote trampoline command with **only** that Base64 token (zero untrusted characters ever enter `$SHELL -c`):
   ```text
   /bin/sh -c 'cd "$1" && ...' _ <base64-payload>
   ```
   (Specifically, the fixed `/bin/sh` trampoline decodes the Base64 NUL-delimited payload via POSIX tools / remote `nixi` helper without consuming `stdin`, leaving `stdin` 100% free for interactive `nix shell` / `nix develop` / `nix repl` PTYs.)
3. **Remote PGID cleanup on disconnect:** The trampoline records its process group ID (`$$`), traps `HUP`/`TERM`, and forwards `SIGTERM` → `SIGKILL` to `-<pgid>` when the SSH channel drops so `Ctrl+C` or network loss never leaks remote `nix` builds.

### Bidirectional Workspace Sync & `./result` Handling
- **Deterministic remote workspace path:** `~/.cache/nixi/workspaces/<blake3(canonical_local_root)>/` (project root detected via nearest `flake.nix` or `.git`, falling back to `cwd`).
- **Pre-command push sync:**
  - Preferred: `rsync -az --delete --protect-args --timeout=60 --filter=':- .gitignore'` with mandatory secret exclusions (`--exclude=.env --exclude=.env.* --exclude=*.key --exclude=*.pem --exclude=*.p12 --exclude=*.pfx --exclude=id_rsa* --exclude=id_ed25519* --exclude=.netrc` per [`01-security-and-invariants.md` §6](01-security-and-invariants.md#6-secret-hygiene--redaction)), while explicitly syncing `.git` incrementally so Nix flake evaluation succeeds.
  - Fallback (when `rsync` is absent on either host): `tar --zstd -cf -` (applying the same `.gitignore` + secret exclusions) streamed over `ssh` into remote `tar --zstd -xf - -C <remote_dir>`.
- **Post-command sync & `./result` symlinks:**
  - Pull back modified workspace files (e.g., `flake.lock` generated by `nix flake update`) using the same exclusion filters.
  - A remote `nix build` creates `./result -> /nix/store/<hash>-<name>`, which would dangle locally. `nixi` preserves `./result` on the remote host and writes a local `.nixi-result` metadata file recording the remote store path and build host, printing the remote store path clearly on `stderr`.
- **TTY allocation:** Pass `ssh -tt` if and only if `isatty(stdin)` is true; otherwise pass `ssh -T` so piped `stdout`/`stderr` (`nix build --json`, `nix eval --raw`) remains binary-clean.

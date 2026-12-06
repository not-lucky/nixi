//! Tier 1 Linux engine: in-process user + mount namespaces (`unshare` + `pivot_root`) (`specs/04` §2).
//!
//! Executes strictly in-process with zero intermediate `fork()` or shell invocations on the hot path.
//! Probing runs in a bounded 3-second child invocation of `current_exe()` with `.arg0("nixi")`
//! so it is 100% safe under multi-threaded callers (such as `cargo test`) and never mutates the
//! parent process's namespaces.

use std::ffi::OsString;
use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use nixi_core::diag::Diag;
use nixi_core::error::{NixiError, Result};
use nixi_core::paths::NixiPaths;
use nixi_platform::fs::{ensure_dir_with_mode, stat_dev_ino};
use nixi_platform::process::{exec_replace, format_envp, run_command_with_timeout};

/// Hidden internal probe flag (not exposed in `--help`, zero env knobs).
pub use nixi_core::internal::INTERNAL_PROBE_NS_ARG as INTERNAL_PROBE_ARG;
/// Default timeout for engine capability probes (`specs/01` §8).
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Outcome of probing Tier 1 native Linux user+mount namespaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceProbeResult {
    pub available: bool,
    pub nested_userns: bool,
    pub reason: Option<String>,
}

#[allow(unsafe_code)] // Scoped strictly to Linux namespace/mount/pivot_root syscalls.
mod sys {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::RawFd;
    use std::path::Path;

    pub fn getuid() -> u32 {
        // SAFETY: `getuid(2)` is always safe and has no preconditions.
        unsafe { libc::getuid() }
    }

    pub fn getgid() -> u32 {
        // SAFETY: `getgid(2)` is always safe and has no preconditions.
        unsafe { libc::getgid() }
    }

    pub fn open_cwd_opath() -> io::Result<RawFd> {
        let dot = CString::new(".").map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // SAFETY: `dot` is a valid NUL-terminated string; `open` with `O_PATH | O_DIRECTORY | O_CLOEXEC`
        // takes no mode argument and returns a file descriptor or -1.
        let fd = unsafe {
            libc::open(
                dot.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(fd)
        }
    }

    pub fn fchdir(fd: RawFd) -> io::Result<()> {
        // SAFETY: `fd` is an open directory FD obtained from `open_cwd_opath`.
        let rc = unsafe { libc::fchdir(fd) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn close_fd(fd: RawFd) {
        if fd >= 0 {
            // SAFETY: `fd` is an open file descriptor owned by the caller and closed once.
            unsafe {
                libc::close(fd);
            }
        }
    }

    pub fn unshare(flags: libc::c_int) -> io::Result<()> {
        // SAFETY: `unshare(2)` takes only a bitmask of `CLONE_NEW*` flags.
        let rc = unsafe { libc::unshare(flags) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn mount(
        source: Option<&Path>,
        target: &Path,
        fstype: Option<&str>,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> io::Result<()> {
        let c_src = match source {
            Some(p) => Some(
                CString::new(p.as_os_str().as_bytes())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            ),
            None => None,
        };
        let c_target = CString::new(target.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let c_fstype = match fstype {
            Some(s) => {
                Some(CString::new(s).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?)
            }
            None => None,
        };
        let c_data = match data {
            Some(s) => {
                Some(CString::new(s).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?)
            }
            None => None,
        };

        let src_ptr = c_src.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
        let fstype_ptr = c_fstype.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
        let data_ptr = c_data
            .as_ref()
            .map_or(std::ptr::null(), |s| s.as_ptr().cast::<libc::c_void>());

        // SAFETY: All non-null pointers point to live NUL-terminated `CString`s owned in this
        // stack frame for the entire duration of `libc::mount`.
        let rc = unsafe { libc::mount(src_ptr, c_target.as_ptr(), fstype_ptr, flags, data_ptr) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn pivot_root(new_root: &Path, put_old: &Path) -> io::Result<()> {
        let c_new = CString::new(new_root.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let c_old = CString::new(put_old.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // SAFETY: `SYS_pivot_root` takes two NUL-terminated path strings alive across the syscall.
        let rc = unsafe { libc::syscall(libc::SYS_pivot_root, c_new.as_ptr(), c_old.as_ptr()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn umount2(target: &Path, flags: libc::c_int) -> io::Result<()> {
        let c_target = CString::new(target.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // SAFETY: `c_target` is a live NUL-terminated path string for the duration of `umount2`.
        let rc = unsafe { libc::umount2(c_target.as_ptr(), flags) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// Probes Tier 1 `namespace` support in a bounded 3-second child subprocess of `current_exe()`.
///
/// Uses `.arg0("nixi")` so even if the binary was renamed to `nix`, it never recurses.
pub fn probe_namespace(mnt_dir: &Path) -> NamespaceProbeResult {
    let Ok(exe) = std::env::current_exe() else {
        return NamespaceProbeResult {
            available: false,
            nested_userns: false,
            reason: Some("unable to locate current nixi executable".to_string()),
        };
    };

    let _ = ensure_dir_with_mode(mnt_dir, 0o700);
    let mut cmd = Command::new(exe);
    cmd.arg0("nixi").arg(INTERNAL_PROBE_ARG).arg(mnt_dir);

    match run_command_with_timeout(&mut cmd, PROBE_TIMEOUT) {
        Ok(out) if out.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let nested = stdout.trim() == "ok:nested";
            NamespaceProbeResult {
                available: true,
                nested_userns: nested,
                reason: None,
            }
        }
        Ok(out) if out.timed_out => NamespaceProbeResult {
            available: false,
            nested_userns: false,
            reason: Some("namespace probe timed out after 3s".to_string()),
        },
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            NamespaceProbeResult {
                available: false,
                nested_userns: false,
                reason: Some(if stderr.is_empty() {
                    "unprivileged user/mount namespaces are blocked by the host kernel or AppArmor"
                        .to_string()
                } else {
                    stderr
                }),
            }
        }
        Err(err) => NamespaceProbeResult {
            available: false,
            nested_userns: false,
            reason: Some(err.message().to_string()),
        },
    }
}

/// Executes inside the short-lived `--__nixi-internal-probe-ns` child process.
///
/// Verifies `unshare(CLONE_NEWUSER | CLONE_NEWNS)`, identity UID/GID mapping, `tmpfs` mount,
/// and whether a nested `unshare(CLONE_NEWUSER)` succeeds (for Nix `sandbox = relaxed`).
pub fn run_internal_probe(mnt_dir: &Path) -> Result<bool> {
    let uid = sys::getuid();
    let gid = sys::getgid();

    sys::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS).map_err(|e| {
        NixiError::engine_unavailable(format!("unshare(CLONE_NEWUSER|CLONE_NEWNS) failed: {e}"))
    })?;

    write_identity_uid_gid_maps(uid, gid)?;

    sys::mount(
        None,
        Path::new("/"),
        None,
        libc::MS_REC | libc::MS_PRIVATE,
        None,
    )
    .map_err(|e| NixiError::engine_unavailable(format!("mount MS_PRIVATE failed: {e}")))?;

    let canonical_mnt = fs::canonicalize(mnt_dir).map_err(|e| {
        NixiError::engine_unavailable(format!("canonicalize probe mount dir failed: {e}"))
    })?;

    sys::mount(
        Some(Path::new("tmpfs")),
        &canonical_mnt,
        Some("tmpfs"),
        0,
        Some("size=1M,mode=0755"),
    )
    .map_err(|e| NixiError::engine_unavailable(format!("mount tmpfs failed: {e}")))?;

    let _ = sys::umount2(&canonical_mnt, libc::MNT_DETACH);

    // Test whether a nested user namespace is permitted (required for Nix build sandbox).
    let nested_ok = sys::unshare(libc::CLONE_NEWUSER).is_ok();
    Ok(nested_ok)
}

/// Writes `"deny"` to `/proc/self/setgroups` and identity mappings to `uid_map` / `gid_map`.
///
/// Never maps to UID 0 (`specs/04-engine-linux.md` §2.3).
fn write_identity_uid_gid_maps(uid: u32, gid: u32) -> Result<()> {
    // Ignore ENOENT on very old kernels (<3.19) lacking /proc/self/setgroups.
    if let Err(e) = fs::write("/proc/self/setgroups", b"deny")
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(NixiError::engine_unavailable(format!(
            "failed to write /proc/self/setgroups: {e}"
        )));
    }
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n")).map_err(|e| {
        NixiError::engine_unavailable(format!("failed to write /proc/self/uid_map: {e}"))
    })?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n")).map_err(|e| {
        NixiError::engine_unavailable(format!("failed to write /proc/self/gid_map: {e}"))
    })?;
    Ok(())
}

/// Enters Tier 1 in-process user+mount namespaces, synthesizes `/` with `/nix/{store,var}`,
/// pivots root (`pivot_root(".", ".")`, never `chroot`), masks `nscd`, exports `NIXI_MOUNT_ID`,
/// and `execve`s `program` in-place preserving `argv[0]`.
pub fn exec_in_namespace(
    paths: &NixiPaths,
    program: &Path,
    argv: &[OsString],
    mut env_pairs: Vec<(OsString, OsString)>,
    diag: &mut Diag<'_>,
) -> NixiError {
    let uid = sys::getuid();
    let gid = sys::getgid();

    // 1. Capture working directory path (for post-pivot_root chdir) + O_PATH FD fallback.
    let orig_cwd = std::env::current_dir().ok();
    let orig_cwd_fd = sys::open_cwd_opath().unwrap_or(-1);

    // Ensure mountpoint exists and canonicalize before unshare so rel_mnt has zero symlinks.
    if let Err(e) = ensure_dir_with_mode(&paths.run_mnt_dir(), 0o700) {
        sys::close_fd(orig_cwd_fd);
        return NixiError::general("failed to prepare namespace mount directory")
            .with_detail(e.to_string());
    }
    let canonical_newroot = match fs::canonicalize(paths.run_mnt_dir()) {
        Ok(p) => p,
        Err(e) => {
            sys::close_fd(orig_cwd_fd);
            return NixiError::general("failed to canonicalize namespace mount directory")
                .with_detail(e.to_string());
        }
    };
    let canonical_store = fs::canonicalize(paths.store_dir()).unwrap_or_else(|_| paths.store_dir());
    let canonical_var = fs::canonicalize(paths.var_dir()).unwrap_or_else(|_| paths.var_dir());

    // 2. Create user + mount namespaces in-process.
    if let Err(e) = sys::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) {
        sys::close_fd(orig_cwd_fd);
        return NixiError::engine_unavailable("failed to enter Linux user/mount namespace")
            .with_detail(e.to_string());
    }

    // 3. Identity UID/GID mapping (never UID 0).
    if let Err(e) = write_identity_uid_gid_maps(uid, gid) {
        sys::close_fd(orig_cwd_fd);
        return e;
    }

    // 4. Isolate mount propagation and mount tmpfs at canonical_newroot.
    if let Err(e) = sys::mount(
        None,
        Path::new("/"),
        None,
        libc::MS_REC | libc::MS_PRIVATE,
        None,
    ) {
        sys::close_fd(orig_cwd_fd);
        return NixiError::engine_unavailable("failed to set root mount propagation to MS_PRIVATE")
            .with_detail(e.to_string());
    }
    if let Err(e) = sys::mount(
        Some(Path::new("tmpfs")),
        &canonical_newroot,
        Some("tmpfs"),
        0,
        Some("size=1M,mode=0755"),
    ) {
        sys::close_fd(orig_cwd_fd);
        return NixiError::engine_unavailable("failed to mount tmpfs for virtual root")
            .with_detail(e.to_string());
    }

    // 5. Mirror top-level `/` entries using safe `read_dir("/")` (handles DT_UNKNOWN automatically).
    if let Err(e) = mirror_root_entries(&canonical_newroot, diag) {
        sys::close_fd(orig_cwd_fd);
        return e;
    }

    // 6. Detach self-cloned newroot mountpoint inside newroot if `$NIXI_HOME` sits under a bound tree.
    if let Ok(rel_mnt) = canonical_newroot.strip_prefix("/") {
        let self_clone = canonical_newroot.join(rel_mnt);
        let _ = sys::umount2(&self_clone, libc::MNT_DETACH);
    }

    // 7. Create /nix/{store,var} and bind-mount `$NIXI_HOME/{store,var}`.
    let nix_store_dst = canonical_newroot.join("nix").join("store");
    let nix_var_dst = canonical_newroot.join("nix").join("var");
    if let Err(e) =
        fs::create_dir_all(&nix_store_dst).and_then(|()| fs::create_dir_all(&nix_var_dst))
    {
        sys::close_fd(orig_cwd_fd);
        return NixiError::general("failed to create /nix mountpoints in virtual root")
            .with_detail(e.to_string());
    }
    if let Err(e) = sys::mount(
        Some(&canonical_store),
        &nix_store_dst,
        None,
        libc::MS_BIND | libc::MS_REC,
        None,
    ) {
        sys::close_fd(orig_cwd_fd);
        return NixiError::engine_unavailable(
            "failed to bind-mount $NIXI_HOME/store to /nix/store",
        )
        .with_detail(e.to_string());
    }
    if let Err(e) = sys::mount(
        Some(&canonical_var),
        &nix_var_dst,
        None,
        libc::MS_BIND | libc::MS_REC,
        None,
    ) {
        sys::close_fd(orig_cwd_fd);
        return NixiError::engine_unavailable("failed to bind-mount $NIXI_HOME/var to /nix/var")
            .with_detail(e.to_string());
    }

    // 8. Pivot root (NEVER chroot) and detach old root.
    if let Err(e) = std::env::set_current_dir(&canonical_newroot) {
        sys::close_fd(orig_cwd_fd);
        return NixiError::engine_unavailable("failed to chdir into virtual root")
            .with_detail(e.to_string());
    }
    if let Err(e) = sys::pivot_root(Path::new("."), Path::new(".")) {
        sys::close_fd(orig_cwd_fd);
        return NixiError::engine_unavailable("pivot_root failed").with_detail(e.to_string());
    }
    if let Err(e) = sys::umount2(Path::new("."), libc::MNT_DETACH) {
        sys::close_fd(orig_cwd_fd);
        return NixiError::engine_unavailable("failed to detach old root after pivot_root")
            .with_detail(e.to_string());
    }
    let _ = std::env::set_current_dir(Path::new("/"));

    // 9. Restore working directory inside the NEW mount tree so getcwd(2) never returns ENOENT.
    let restored = orig_cwd
        .as_deref()
        .is_some_and(|cwd| std::env::set_current_dir(cwd).is_ok());
    if !restored && orig_cwd_fd >= 0 {
        let _ = sys::fchdir(orig_cwd_fd);
    }
    sys::close_fd(orig_cwd_fd);

    // 10. Mask host nscd sockets with /dev/null if present (prevents glibc ABI crashes).
    mask_nscd_sockets(diag);

    // 11. Export NIXI_MOUNT_ID=<dev>:<ino> from stat("/nix/store") for <1ms nested short-circuit.
    if let Some((dev, ino)) = stat_dev_ino(Path::new("/nix/store")) {
        env_pairs.retain(|(k, _)| k != "NIXI_MOUNT_ID");
        env_pairs.push((
            OsString::from("NIXI_MOUNT_ID"),
            OsString::from(format!("{dev}:{ino}")),
        ));
    }

    let envp = format_envp(&env_pairs);
    exec_replace(program, argv, &envp)
}

fn mirror_root_entries(newroot: &Path, diag: &mut Diag<'_>) -> Result<()> {
    let entries = fs::read_dir("/").map_err(|e| {
        NixiError::engine_unavailable("failed to read '/' entries").with_detail(e.to_string())
    })?;

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let name = entry.file_name();
        if name == "nix" {
            continue;
        }
        let src = PathBuf::from("/").join(&name);
        let dst = newroot.join(&name);

        let Ok(meta) = fs::symlink_metadata(&src) else {
            diag.trace(&format!(
                "skipping unreadable root entry '{}'",
                src.display()
            ));
            continue;
        };

        let ft = meta.file_type();
        if ft.is_symlink() {
            if let Ok(target) = fs::read_link(&src) {
                let _ = symlink(&target, &dst);
            }
        } else if ft.is_dir() {
            if fs::create_dir(&dst).is_ok()
                && let Err(e) =
                    sys::mount(Some(&src), &dst, None, libc::MS_BIND | libc::MS_REC, None)
            {
                diag.trace(&format!(
                    "skipping unbindable root dir '{}': {e}",
                    src.display()
                ));
            }
        } else if ft.is_file()
            && File::create(&dst).is_ok()
            && let Err(e) = sys::mount(Some(&src), &dst, None, libc::MS_BIND, None)
        {
            diag.trace(&format!(
                "skipping unbindable root file '{}': {e}",
                src.display()
            ));
        }
    }
    Ok(())
}

fn mask_nscd_sockets(diag: &mut Diag<'_>) {
    let dev_null = Path::new("/dev/null");
    if !dev_null.exists() {
        return;
    }
    for sock in ["/var/run/nscd/socket", "/run/nscd/socket"] {
        let p = Path::new(sock);
        if p.exists()
            && let Err(e) = sys::mount(Some(dev_null), p, None, libc::MS_BIND, None)
        {
            diag.trace(&format!("could not mask {sock}: {e}"));
        }
    }
}

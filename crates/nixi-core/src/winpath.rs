//! In-process Windows ↔ Linux path translation and `.exe` shim normalization (`specs/06` §5).
//!
//! Avoids spawning `wslpath.exe` (50–100 ms per argument) while preserving exact case and
//! emitting explicit warnings for unmounted network UNC shares (`\\server\share`).

/// Outcome of translating a Windows path into a Linux guest path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinToLinuxPath {
    /// Successfully translated to a Linux guest path.
    Translated(String),
    /// Network UNC share (`\\server\share\...`) is not auto-mounted inside WSL2/micro-VM.
    NetworkUncWarning { original: String, reason: String },
    /// Already a relative or POSIX path; passed through with normalized slashes.
    Passthrough(String),
}

/// Default WSL2 automount root prefix.
pub const DEFAULT_WSL_AUTOMOUNT_ROOT: &str = "/mnt";

/// Translates a Windows path into a Linux guest path using `automount_root` (default `/mnt`).
///
/// Handles:
/// - Drive paths: `C:\repo\file` and `C:/repo/file` → `<automount_root>/c/repo/file`
/// - WSL UNC paths: `\\wsl.localhost\nixi\...` and `\\wsl$\nixi\...` → `/...`
/// - Network UNC shares: `\\server\share\...` → [`WinToLinuxPath::NetworkUncWarning`]
#[must_use]
pub fn windows_to_linux_path(input: &str, automount_root: &str) -> WinToLinuxPath {
    let root = automount_root.trim_end_matches('/');
    let root = if root.is_empty() { "/mnt" } else { root };

    // 1. WSL UNC paths (`\\wsl.localhost\<distro>\...` or `\\wsl$\<distro>\...`).
    if let Some(rest) = strip_prefix_ignore_ascii_case(input, r"\\wsl.localhost\")
        .or_else(|| strip_prefix_ignore_ascii_case(input, r"\\wsl$\"))
    {
        // Skip the `<distro>` component.
        let linux_rel = match rest.find(['\\', '/']) {
            Some(idx) => &rest[idx + 1..],
            None => "",
        };
        let normalized = linux_rel.replace('\\', "/");
        if normalized.is_empty() {
            return WinToLinuxPath::Translated("/".to_string());
        }
        return WinToLinuxPath::Translated(format!("/{}", normalized.trim_start_matches('/')));
    }

    // 2. Other UNC network paths (`\\server\share...`).
    if input.starts_with(r"\\") {
        return WinToLinuxPath::NetworkUncWarning {
            original: input.to_string(),
            reason: format!(
                "network UNC path '{input}' is not auto-mounted inside the Linux guest; copy or map it to a local drive"
            ),
        };
    }

    // 3. Drive-letter paths (`X:\...`, `X:/...`, or bare `X:`).
    let bytes = input.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = &input[2..];
        if rest.is_empty() || rest == "\\" || rest == "/" {
            return WinToLinuxPath::Translated(format!("{root}/{drive}"));
        }
        if rest.starts_with('\\') || rest.starts_with('/') {
            let norm = rest.replace('\\', "/");
            return WinToLinuxPath::Translated(format!(
                "{root}/{drive}/{}",
                norm.trim_start_matches('/')
            ));
        }
    }

    WinToLinuxPath::Passthrough(input.replace('\\', "/"))
}

/// Translates a Linux guest path back to a Windows path when under `automount_root/<drive>`.
#[must_use]
pub fn linux_to_windows_path(input: &str, automount_root: &str) -> String {
    let root = automount_root.trim_end_matches('/');
    let prefix = if root.is_empty() {
        "/mnt/".to_string()
    } else {
        format!("{root}/")
    };

    if let Some(rest) = input.strip_prefix(&prefix) {
        let bytes = rest.as_bytes();
        if !bytes.is_empty() && bytes[0].is_ascii_alphabetic() {
            let drive = (bytes[0] as char).to_ascii_uppercase();
            if bytes.len() == 1 {
                return format!("{drive}:\\");
            }
            if bytes[1] == b'/' {
                let tail = rest[2..].replace('/', "\\");
                return format!("{drive}:\\{tail}");
            }
        }
    }

    input.to_string()
}

/// Strips a trailing `.exe` suffix case-insensitively for Windows `argv[0]` shim dispatch.
#[must_use]
pub fn strip_exe_suffix(name: &str) -> &str {
    if name.len() >= 4 && name[name.len() - 4..].eq_ignore_ascii_case(".exe") {
        &name[..name.len() - 4]
    } else {
        name
    }
}

/// Parses `[automount] root = ...` from `/etc/wsl.conf` text, defaulting to `/mnt`.
#[must_use]
pub fn parse_wsl_automount_root(wsl_conf: &str) -> String {
    let mut in_automount = false;
    for raw in wsl_conf.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_automount = line[1..line.len() - 1]
                .trim()
                .eq_ignore_ascii_case("automount");
            continue;
        }
        if in_automount
            && let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("root")
        {
            let val = v.trim().trim_end_matches('/');
            if val.starts_with('/') && !val.is_empty() {
                return val.to_string();
            }
        }
    }
    DEFAULT_WSL_AUTOMOUNT_ROOT.to_string()
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_drive_wsl_unc_and_network_unc_paths() {
        assert_eq!(
            windows_to_linux_path(r"C:\Users\alice\repo", "/mnt"),
            WinToLinuxPath::Translated("/mnt/c/Users/alice/repo".to_string())
        );
        assert_eq!(
            windows_to_linux_path("D:/work/nixi", "/custom"),
            WinToLinuxPath::Translated("/custom/d/work/nixi".to_string())
        );
        assert_eq!(
            windows_to_linux_path(r"\\wsl.localhost\nixi\nix\store\abc", "/mnt"),
            WinToLinuxPath::Translated("/nix/store/abc".to_string())
        );
        assert_eq!(
            windows_to_linux_path(r"\\WSL$\nixi\home\user", "/mnt"),
            WinToLinuxPath::Translated("/home/user".to_string())
        );
        assert!(matches!(
            windows_to_linux_path(r"\\fileserver\share\project", "/mnt"),
            WinToLinuxPath::NetworkUncWarning { .. }
        ));
        assert_eq!(
            linux_to_windows_path("/mnt/c/Users/alice/repo", "/mnt"),
            r"C:\Users\alice\repo"
        );
        assert_eq!(strip_exe_suffix("nix-shell.EXE"), "nix-shell");
        assert_eq!(strip_exe_suffix("rg.exe"), "rg");
        assert_eq!(strip_exe_suffix("nix"), "nix");
    }

    #[test]
    fn parses_custom_wsl_conf_automount_root() {
        let conf = "[interop]\nappendWindowsPath = false\n[automount]\nroot = /windir/\n";
        assert_eq!(parse_wsl_automount_root(conf), "/windir");
        assert_eq!(parse_wsl_automount_root(""), "/mnt");
    }
}

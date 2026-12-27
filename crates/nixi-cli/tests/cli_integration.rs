//! Real-process integration, concurrency, SIGKILL recovery, MITM TLS, and static safety-gate tests
//! (`specs/10-testing-and-verification.md`).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::symlink;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use nixi_cli::doctor::run_doctor_with_url;
use nixi_core::env::{DebugLevel, EnvConfig};
use nixi_core::exit_code;
use nixi_core::nix_cmds::NIX_SHIM_COMMANDS;
use nixi_core::paths::NixiPaths;
use nixi_platform::locks::{DEFAULT_LOCK_TIMEOUT, FileLock};
use nixi_store::bootstrap::{PayloadMeta, ensure_bootstrapped_from_reader};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tar::{Builder, Header};

const NIXI_BIN: &str = env!("CARGO_BIN_EXE_nixi");

#[test]
fn cli_help_version_and_invalid_usage_exit_codes() {
    let out = Command::new(NIXI_BIN).arg("--help").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("nixi init"));
    assert!(out.stderr.is_empty());

    let ver = Command::new(NIXI_BIN).arg("--version").output().unwrap();
    assert_eq!(ver.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver.stdout).starts_with("nixi "));
    assert!(ver.stderr.is_empty());

    let bad_cmd = Command::new(NIXI_BIN).arg("nonexistent").output().unwrap();
    assert_eq!(bad_cmd.status.code(), Some(exit_code::USAGE as i32));
    assert!(bad_cmd.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad_cmd.stderr).contains("unknown command"));

    let bad_engine = Command::new(NIXI_BIN)
        .arg("doctor")
        .env("NIXI_ENGINE", "bogus")
        .output()
        .unwrap();
    assert_eq!(bad_engine.status.code(), Some(exit_code::USAGE as i32));
    assert!(bad_engine.stdout.is_empty());
}

#[test]
fn broken_pipe_exits_cleanly_without_panic() {
    let mut child = Command::new(NIXI_BIN)
        .arg("--help")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Immediately close the read end of stdout before child finishes writing.
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("panicked"),
        "unexpected panic on broken pipe: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn portable_and_manual_symlink_dispatch_work_under_namespace_and_bwrap() {
    let tmp = tempfile::tempdir().unwrap();
    let nixi_home = tmp.path().join("nixi-home");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // Portable mode under Tier 1 namespace.
    let out = Command::new(NIXI_BIN)
        .args(["nix", "eval", "--expr", "1+1"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("nix:eval --expr 1+1"), "stdout={stdout}");

    // Manual symlink mode (`ln -s nixi nix-shell`) preserving argv[0] verbatim.
    let link_dir = tmp.path().join("links");
    fs::create_dir_all(&link_dir).unwrap();
    let nix_shell_link = link_dir.join("nix-shell");
    symlink(NIXI_BIN, &nix_shell_link).unwrap();

    let out2 = Command::new(&nix_shell_link)
        .args(["-p", "git"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(
        out2.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(stdout2.contains("nix-shell:-p git"), "stdout={stdout2}");

    // Tier 2 host `/usr/bin/bwrap` when actually permitted on this host (Ubuntu 24.04 AppArmor
    // runners may restrict bwrap uid_map, in which case forced NIXI_ENGINE=bwrap must exit 3).
    let bwrap_probe = nixi_engines::linux_bwrap::probe_bwrap();
    let out_bwrap = Command::new(NIXI_BIN)
        .args(["nix-build", "--version"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("NIXI_ENGINE", "bwrap")
        .output()
        .unwrap();
    if bwrap_probe.available {
        assert_eq!(
            out_bwrap.status.code(),
            Some(0),
            "bwrap stderr: {}",
            String::from_utf8_lossy(&out_bwrap.stderr)
        );
        let stdout_b = String::from_utf8_lossy(&out_bwrap.stdout);
        assert!(
            stdout_b.contains("nix-build:--version"),
            "stdout={stdout_b}"
        );
    } else {
        assert_eq!(
            out_bwrap.status.code(),
            Some(exit_code::ENGINE_UNAVAILABLE as i32)
        );
    }

    // Forced unavailable engine (proot not in test stub payload) must hard-fail with exit 3.
    let hard_fail = Command::new(NIXI_BIN)
        .args(["nix", "--version"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("NIXI_ENGINE", "proot")
        .output()
        .unwrap();
    assert_eq!(
        hard_fail.status.code(),
        Some(exit_code::ENGINE_UNAVAILABLE as i32)
    );
}

#[test]
fn init_and_uninstall_zero_rc_edit_fenced_rc_and_collision_safety() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let nixi_home = tmp.path().join("nixi-home");
    let shim_dir = home.join(".local/bin");
    fs::create_dir_all(&shim_dir).unwrap();

    // Place a colliding user binary at `~/.local/bin/nix-env` that nixi must never clobber or delete.
    let user_binary = shim_dir.join("nix-env");
    fs::write(&user_binary, b"#!/bin/sh\necho user-owned\n").unwrap();

    // Create a symlinked `.bashrc` (Stow/Home Manager style).
    let real_bashrc = tmp.path().join("real-bashrc");
    fs::write(&real_bashrc, b"# user config\n").unwrap();
    let bashrc_link = home.join(".bashrc");
    symlink(&real_bashrc, &bashrc_link).unwrap();

    // Case 1: shim_dir IS already on PATH -> zero RC edits.
    let out1 = Command::new(NIXI_BIN)
        .arg("init")
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("PATH", format!("{}:/usr/bin:/bin", shim_dir.display()))
        .output()
        .unwrap();
    assert_eq!(
        out1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(fs::read_to_string(&real_bashrc).unwrap(), "# user config\n");
    assert!(
        String::from_utf8_lossy(&out1.stderr).contains("not managed by nixi"),
        "expected collision warning"
    );
    assert_eq!(
        fs::read_to_string(&user_binary).unwrap(),
        "#!/bin/sh\necho user-owned\n"
    );

    // Case 2: shim_dir NOT on PATH -> fenced RC edit preserving symlink + Fish conf.d.
    fs::create_dir_all(home.join(".config/fish")).unwrap();
    let out2 = Command::new(NIXI_BIN)
        .arg("init")
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(0));
    assert!(
        fs::symlink_metadata(&bashrc_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let rc_after = fs::read_to_string(&real_bashrc).unwrap();
    assert!(rc_after.contains("# >>> nixi init >>>"));
    assert!(home.join(".config/fish/conf.d/nixi.fish").is_file());

    // All non-colliding shims exist as symlinks.
    for cmd in NIX_SHIM_COMMANDS {
        if cmd != "nix-env" {
            assert!(
                fs::symlink_metadata(shim_dir.join(cmd))
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "missing symlink for {cmd}"
            );
        }
    }

    // Uninstall cleans shims + RC block + nixi.fish while preserving user binary and NIXI_HOME.
    let uninst = Command::new(NIXI_BIN)
        .arg("uninstall")
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert_eq!(uninst.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&real_bashrc).unwrap(), "# user config\n");
    assert!(!home.join(".config/fish/conf.d/nixi.fish").exists());
    assert!(!shim_dir.join("nix").exists());
    assert!(user_binary.is_file(), "user binary must not be deleted");
    assert!(nixi_home.is_dir(), "NIXI_HOME must be preserved");
}

#[test]
fn parallel_16_way_cold_bootstrap_with_genuine_lock_contention() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let nixi_home = tmp.path().join("nixi-home");
    fs::create_dir_all(&home).unwrap();
    let paths = NixiPaths::new(nixi_home.clone());

    // Hold bootstrap.lock before spawning all 16 children so all 16 genuinely contend on cold init.
    let lock = FileLock::acquire(&paths.bootstrap_lock(), DEFAULT_LOCK_TIMEOUT, || {}).unwrap();

    let mut children = Vec::with_capacity(16);
    for i in 0..16 {
        let child = Command::new(NIXI_BIN)
            .args(["nix", "eval", "--expr", &format!("{i}+{i}")])
            .env("HOME", &home)
            .env("NIXI_HOME", &nixi_home)
            .env_remove("NIXI_ENGINE")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        children.push((i, child));
    }

    // Release the lock so all 16 processes race through bootstrap.
    drop(lock);

    for (i, child) in children {
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "worker {i} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(&format!("{i}+{i}")),
            "worker {i} stdout={stdout}"
        );
    }

    // Verify zero leftover staging directories and exactly one extracted runtime dir + current symlink.
    let entries: Vec<String> = fs::read_dir(paths.runtime_dir())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !entries.iter().any(|n| n.starts_with(".staging-")),
        "leftover staging dirs: {entries:?}"
    );
    assert_eq!(
        entries.len(),
        2,
        "expected <sha256> and current; got {entries:?}"
    );
}

#[test]
fn sigkill_mid_extraction_is_swept_and_recovered_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let nixi_home = tmp.path().join("nixi-home");
    fs::create_dir_all(&home).unwrap();

    // Spawn the ignored worker in this test binary (zero hooks in production `nixi`).
    let self_test_bin = std::env::current_exe().unwrap();
    let mut worker = Command::new(self_test_bin)
        .args([
            "--ignored",
            "--exact",
            "--nocapture",
            "sigkill_mid_extract_worker",
        ])
        .env("NIXI_TEST_SIGKILL_HOME", &nixi_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Build a valid tar.gz archive and feed only its first half so extraction creates `.staging-*`
    // and blocks waiting for more bytes from stdin.
    let enc = GzEncoder::new(Vec::new(), Compression::fast());
    let mut builder = Builder::new(enc);
    let data = vec![b'X'; 64 * 1024];
    let mut h = Header::new_gnu();
    h.set_size(data.len() as u64);
    h.set_mode(0o644);
    builder.append_data(&mut h, "blob.bin", &data[..]).unwrap();
    let archive_bytes = builder.into_inner().unwrap().finish().unwrap();

    let mut worker_stdin = worker.stdin.take().unwrap();
    let half = (archive_bytes.len() / 2).max(32);
    worker_stdin.write_all(&archive_bytes[..half]).unwrap();
    worker_stdin.flush().unwrap();

    // Wait for deterministic ready byte from the worker confirming `.staging-*` exists on disk.
    let mut worker_stdout = worker.stdout.take().unwrap();
    let mut acc = Vec::new();
    let mut byte = [0u8; 1];
    while !acc.ends_with(b"NIXI_STAGING_READY") {
        worker_stdout.read_exact(&mut byte).unwrap();
        acc.push(byte[0]);
    }

    // SIGKILL the worker mid-extraction.
    worker.kill().unwrap();
    let _ = worker.wait();
    drop(worker_stdin);

    let paths = NixiPaths::new(nixi_home.clone());
    let has_stale_staging = fs::read_dir(paths.runtime_dir())
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with(".staging-"));
    assert!(
        has_stale_staging,
        "expected stale .staging-* dir after SIGKILL"
    );

    // Now run the REAL production `nixi` binary: it must sweep `.staging-*` and succeed cleanly.
    let out = Command::new(NIXI_BIN)
        .args(["nix", "eval", "--expr", "42"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let remaining_staging = fs::read_dir(paths.runtime_dir())
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with(".staging-"));
    assert!(!remaining_staging, "stale .staging-* dir was not swept");
}

#[test]
#[ignore]
fn sigkill_mid_extract_worker() {
    let nixi_home = std::env::var_os("NIXI_TEST_SIGKILL_HOME").unwrap();
    let paths = NixiPaths::new(std::path::PathBuf::from(nixi_home));

    // Wrap stdin so we emit 'R' to stdout as soon as the first read happens inside extraction.
    struct SignalingReader {
        stdin: std::io::Stdin,
        signaled: bool,
    }
    impl Read for SignalingReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.stdin.read(buf)?;
            if !self.signaled {
                self.signaled = true;
                let mut out = std::io::stdout();
                out.write_all(b"NIXI_STAGING_READY")?;
                out.flush()?;
            }
            Ok(n)
        }
    }

    let reader = SignalingReader {
        stdin: std::io::stdin(),
        signaled: false,
    };
    let meta = PayloadMeta {
        payload_sha256: "deadbeef",
        build_id: "sigkill-test",
    };
    let mut err_buf = Vec::new();
    let mut diag = nixi_core::diag::Diag::new(DebugLevel::Quiet, &mut err_buf);
    let _ = ensure_bootstrapped_from_reader(&paths, reader, meta, &mut diag);
}

#[test]
fn doctor_mitm_tls_fails_closed_without_ca_and_succeeds_with_custom_ca() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    let server_cfg = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_cert.der().to_vec())],
                PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap(),
            )
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut tcp, _)) = listener.accept() {
                let mut conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                let mut buf = [0u8; 512];
                if tls.read(&mut buf).is_ok() {
                    let _ = tls.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    let _ = tls.flush();
                }
            }
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let nixi_home = tmp.path().join("nixi");
    let cfg = EnvConfig {
        nixi_home: nixi_home.clone(),
        nixi_home_explicit: true,
        engine_override: None,
        debug: DebugLevel::Quiet,
        home_dir: Some(tmp.path().to_path_buf()),
    };
    let paths = NixiPaths::new(nixi_home);
    let url = format!("https://127.0.0.1:{port}/nix-cache-info");

    // 1. Without custom CA (uses host CAs which do NOT trust our ephemeral MITM CA) -> exit 4!
    let mut out1 = Vec::new();
    let code1 = run_doctor_with_url(&cfg, &paths, &url, &mut out1);
    assert_eq!(
        code1,
        exit_code::SECURITY,
        "output:\n{}",
        String::from_utf8_lossy(&out1)
    );

    // 2. With custom CA installed at fallback path & probed directly via network probe.
    let ca_file = tmp.path().join("corp-ca.pem");
    fs::write(&ca_file, ca_pem).unwrap();
    let outcome =
        nixi_platform::network::probe_https_head(&url, Some(&ca_file), Duration::from_secs(3));
    assert_eq!(
        outcome,
        nixi_platform::network::HttpsProbeOutcome::Reachable { status: 200 }
    );

    handle.join().unwrap();
}

#[test]
fn static_source_gate_enforces_deny_unsafe_and_safety_comments() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let crates_dir = workspace_root.join("crates");

    let mut checked_files = 0usize;
    for crate_entry in fs::read_dir(&crates_dir).unwrap().flatten() {
        let src_dir = crate_entry.path().join("src");
        if !src_dir.is_dir() {
            continue;
        }
        // Every crate root must declare #![deny(unsafe_code)].
        for root_name in ["lib.rs", "main.rs"] {
            let root_file = src_dir.join(root_name);
            if root_file.is_file() {
                let content = fs::read_to_string(&root_file).unwrap();
                assert!(
                    content.contains("#![deny(unsafe_code)]"),
                    "{} is missing #![deny(unsafe_code)]",
                    root_file.display()
                );
            }
        }

        for rs_entry in fs::read_dir(&src_dir).unwrap().flatten() {
            let path = rs_entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            checked_files += 1;
            let content = fs::read_to_string(&path).unwrap();
            let lines: Vec<&str> = content.lines().collect();

            for (idx, line) in lines.iter().enumerate() {
                assert!(
                    !line.contains("TODO") && !line.contains("FIXME"),
                    "found TODO/FIXME in {}:{}",
                    path.display(),
                    idx + 1
                );

                let trimmed = line.trim();
                if (trimmed.starts_with("unsafe {") || trimmed.contains(" unsafe {"))
                    && !trimmed.starts_with("//")
                {
                    let start = idx.saturating_sub(5);
                    let has_safety = lines[start..idx]
                        .iter()
                        .any(|prev| prev.contains("// SAFETY:"));
                    assert!(
                        has_safety,
                        "unsafe block at {}:{} lacks a preceding // SAFETY: comment",
                        path.display(),
                        idx + 1
                    );
                }
            }
        }
    }
    assert!(
        checked_files >= 15,
        "expected to audit >=15 source files, checked {checked_files}"
    );
}

#[test]
fn init_rejects_relative_xdg_bin_home_and_supports_force_replace() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let nixi_home = dir.path().join("nixi-home");
    let shim_dir = dir.path().join("shims");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&shim_dir).unwrap();

    // 1. Relative XDG_BIN_HOME must fail with USAGE (exit 2).
    let rel = Command::new(NIXI_BIN)
        .arg("init")
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_BIN_HOME", "relative/bin")
        .output()
        .unwrap();
    assert_eq!(rel.status.code(), Some(exit_code::USAGE as i32));

    // 2. Conflicting non-nixi core 'nix' file must fail init without --force and remain untouched.
    let conflicting_nix = shim_dir.join("nix");
    fs::write(&conflicting_nix, "#!/bin/sh\necho legacy\n").unwrap();
    let blocked = Command::new(NIXI_BIN)
        .arg("init")
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_BIN_HOME", &shim_dir)
        .env("PATH", format!("{}:/usr/bin:/bin", shim_dir.display()))
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(exit_code::GENERAL as i32));
    assert!(
        String::from_utf8_lossy(&blocked.stderr).contains("--force"),
        "expected --force hint in stderr: {}",
        String::from_utf8_lossy(&blocked.stderr)
    );
    assert!(
        !fs::symlink_metadata(&conflicting_nix)
            .unwrap()
            .file_type()
            .is_symlink(),
        "conflicting nix file must not be overwritten without --force"
    );

    // 3. With --force, nixi init replaces the conflicting 'nix' file with a nixi symlink.
    let forced = Command::new(NIXI_BIN)
        .args(["init", "--force"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_BIN_HOME", &shim_dir)
        .env("PATH", format!("{}:/usr/bin:/bin", shim_dir.display()))
        .output()
        .unwrap();
    assert!(
        forced.status.success(),
        "nixi init --force failed: {}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert_eq!(
        fs::read_link(&conflicting_nix).unwrap(),
        std::path::Path::new("nixi")
    );
}

#[test]
fn doctor_json_and_tmp_noexec_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let nixi_home = dir.path().join("nixi-home");
    fs::create_dir_all(nixi_home.join("store")).unwrap();
    fs::write(nixi_home.join("store/sample-entry"), vec![b'x'; 2048]).unwrap();

    // 1. Plain-text doctor surfaces /tmp noexec status.
    let text_out = Command::new(NIXI_BIN)
        .arg("doctor")
        .env("NIXI_HOME", &nixi_home)
        .output()
        .unwrap();
    let text_stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        text_stdout.contains("/tmp noexec="),
        "expected /tmp noexec= in doctor output:\n{text_stdout}"
    );

    // 2. JSON mode emits structured diagnostics and rejects unknown flags with exit 2.
    let json_out = Command::new(NIXI_BIN)
        .args(["doctor", "--json"])
        .env("NIXI_HOME", &nixi_home)
        .output()
        .unwrap();
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    assert!(json_stdout.trim_start().starts_with('{'));
    assert!(json_stdout.trim_end().ends_with('}'));
    for key in [
        "\"version\":",
        "\"nix_version\":",
        "\"embedded_nix_version\":",
        "\"nixi_home\":",
        "\"store_bytes\": 2048",
        "\"disk_free_bytes\":",
        "\"tmp_noexec\":",
        "\"engines\":",
        "\"tiers\":",
        "\"active_backend\":",
        "\"shims_clean\":",
        "\"cache_reachable\":",
        "\"network\":",
        "\"exit_code\":",
    ] {
        assert!(
            json_stdout.contains(key),
            "doctor --json missing key {key}:\n{json_stdout}"
        );
    }

    let bad_flag = Command::new(NIXI_BIN)
        .args(["doctor", "--unknown"])
        .output()
        .unwrap();
    assert_eq!(bad_flag.status.code(), Some(exit_code::USAGE as i32));
}

#[test]
fn nested_nix_develop_warns_and_clean_dev_env_scrubs_outer_vars() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let nixi_home = dir.path().join("nixi-home");
    fs::create_dir_all(&home).unwrap();

    // First invocation bootstraps nixi_home with the test stub.
    let init = Command::new(NIXI_BIN)
        .args(["nix", "--version"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    // Replace runtime/current/bin/nix with a probe script that prints argv and target env vars.
    let nix_bin = nixi_home.join("runtime/current/bin/nix");
    fs::write(
        &nix_bin,
        "#!/bin/sh\necho \"ARGV:$*\"\necho \"RF=${RUSTFLAGS:-}\"\necho \"CT=${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS:-}\"\necho \"CP=${CARGO_PROFILE_RELEASE_LTO:-}\"\necho \"CC=${CC:-}\"\necho \"KEEP=${NIXI_TEST_KEEP:-}\"\n",
    )
    .unwrap();
    fs::set_permissions(&nix_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Entering `nix develop` with IN_NIX_SHELL=impure emits warning and inherits outer vars.
    let warn_out = Command::new(NIXI_BIN)
        .args(["nix", "develop", ".#formal"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("IN_NIX_SHELL", "impure")
        .env("RUSTFLAGS", "-C opt-level=3")
        .env(
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
            "-C link-arg=-fuse-ld=mold",
        )
        .env("CARGO_PROFILE_RELEASE_LTO", "true")
        .env("CC", "clang")
        .env("NIXI_TEST_KEEP", "preserved")
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(warn_out.status.code(), Some(0));
    let warn_stderr = String::from_utf8_lossy(&warn_out.stderr);
    assert!(
        warn_stderr.contains("IN_NIX_SHELL") && warn_stderr.contains("--clean-dev-env"),
        "expected nested devShell warning on stderr, got: {warn_stderr}"
    );
    let warn_stdout = String::from_utf8_lossy(&warn_out.stdout);
    assert!(warn_stdout.contains("RF=-C opt-level=3"));
    assert!(warn_stdout.contains("CT=-C link-arg=-fuse-ld=mold"));

    // 2. With --clean-dev-env, warning is suppressed, flag is stripped, and outer vars are scrubbed.
    let clean_out = Command::new(NIXI_BIN)
        .args(["nix", "develop", "--clean-dev-env", ".#formal"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("IN_NIX_SHELL", "impure")
        .env("RUSTFLAGS", "-C opt-level=3")
        .env(
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
            "-C link-arg=-fuse-ld=mold",
        )
        .env("CARGO_PROFILE_RELEASE_LTO", "true")
        .env("CC", "clang")
        .env("NIXI_TEST_KEEP", "preserved")
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(clean_out.status.code(), Some(0));
    let clean_stderr = String::from_utf8_lossy(&clean_out.stderr);
    assert!(
        !clean_stderr.contains("IN_NIX_SHELL"),
        "unexpected warning with --clean-dev-env: {clean_stderr}"
    );
    let clean_stdout = String::from_utf8_lossy(&clean_out.stdout);
    assert!(
        clean_stdout.contains("ARGV:develop .#formal\n"),
        "expected --clean-dev-env stripped from argv: {clean_stdout}"
    );
    assert!(clean_stdout.contains("RF=\n"), "stdout: {clean_stdout}");
    assert!(clean_stdout.contains("CT=\n"), "stdout: {clean_stdout}");
    assert!(clean_stdout.contains("CP=\n"), "stdout: {clean_stdout}");
    assert!(clean_stdout.contains("CC=\n"), "stdout: {clean_stdout}");
    assert!(
        clean_stdout.contains("KEEP=preserved\n"),
        "stdout: {clean_stdout}"
    );

    // 3. With -Q, warning is suppressed even without --clean-dev-env.
    let quiet_out = Command::new(NIXI_BIN)
        .args(["nix", "develop", "-Q", ".#formal"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("IN_NIX_SHELL", "impure")
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(quiet_out.status.code(), Some(0));
    assert!(
        !String::from_utf8_lossy(&quiet_out.stderr).contains("IN_NIX_SHELL"),
        "unexpected warning with -Q"
    );
}

#[test]
fn dev_exec_caches_print_dev_env_invalidates_on_stale_store_or_lock_and_guards_nested_shell() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let nixi_home = dir.path().join("nixi-home");
    let cache_home = dir.path().join("xdg-cache");
    let project = dir.path().join("repo");
    let counter_file = dir.path().join("eval-count");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&cache_home).unwrap();
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("flake.nix"), "{ outputs = _: {}; }\n").unwrap();
    fs::write(project.join("flake.lock"), "{\"version\": 7}\n").unwrap();

    // Bootstrap nixi_home first.
    let init = Command::new(NIXI_BIN)
        .args(["nix", "--version"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    // Populate a fake store package under $NIXI_HOME/store so /nix/store/.../bin exists inside namespace.
    let tool_bin = nixi_home.join("store/aaa111-mocktool/bin");
    fs::create_dir_all(&tool_bin).unwrap();
    fs::write(tool_bin.join("mocktool"), "#!/bin/sh\necho mocktool-ok\n").unwrap();
    fs::set_permissions(tool_bin.join("mocktool"), fs::Permissions::from_mode(0o755)).unwrap();

    // Replace runtime/current/bin/nix with a stub that increments counter_file on `print-dev-env`.
    let nix_bin = nixi_home.join("runtime/current/bin/nix");
    let stub = format!(
        "#!/bin/sh\nif [ \"$1\" = \"print-dev-env\" ]; then\n  c=0\n  [ -f \"{cnt}\" ] && c=$(cat \"{cnt}\")\n  echo $((c + 1)) > \"{cnt}\"\n  echo \"export DEV_EXEC_TEST_VAR='from-dev-env'\"\n  echo \"export PATH='/nix/store/aaa111-mocktool/bin:{tool_bin}:$PATH'\"\n  exit 0\nfi\necho \"unexpected:$*\" >&2\nexit 1\n",
        cnt = counter_file.display(),
        tool_bin = tool_bin.display()
    );
    fs::write(&nix_bin, stub).unwrap();
    fs::set_permissions(&nix_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Cold run: cache miss -> runs print-dev-env (count=1) and executes command in dev env.
    let out1 = Command::new(NIXI_BIN)
        .args([
            "dev-exec",
            ".#formal",
            "--",
            "sh",
            "-c",
            "echo $DEV_EXEC_TEST_VAR:$(mocktool)",
        ])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env_remove("IN_NIX_SHELL")
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(
        out1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out1.stdout).trim(),
        "from-dev-env:mocktool-ok"
    );
    assert_eq!(fs::read_to_string(&counter_file).unwrap().trim(), "1");

    // 2. Warm run: cache hit -> does NOT re-invoke print-dev-env (count stays 1).
    let out2 = Command::new(NIXI_BIN)
        .args([
            "dev-exec",
            ".#formal",
            "--",
            "sh",
            "-c",
            "echo $DEV_EXEC_TEST_VAR",
        ])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env_remove("IN_NIX_SHELL")
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out2.stdout).trim(), "from-dev-env");
    assert_eq!(fs::read_to_string(&counter_file).unwrap().trim(), "1");

    // 3. --refresh forces re-evaluation (count=2).
    let out3 = Command::new(NIXI_BIN)
        .args(["dev-exec", "--refresh", ".#formal", "--", "true"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env_remove("IN_NIX_SHELL")
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(out3.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&counter_file).unwrap().trim(), "2");

    // 4. Stale /nix/store path invalidates cache (count=3).
    fs::remove_dir_all(nixi_home.join("store/aaa111-mocktool")).unwrap();
    let out4 = Command::new(NIXI_BIN)
        .args(["dev-exec", ".#formal", "--", "true"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env_remove("IN_NIX_SHELL")
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(out4.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&counter_file).unwrap().trim(), "3");

    // Recreate store dir so subsequent run can hit cache again if key matched.
    fs::create_dir_all(&tool_bin).unwrap();

    // 5. Changing flake.lock changes cache key -> re-evaluates (count=4).
    fs::write(project.join("flake.lock"), "{\"version\": 8}\n").unwrap();
    let out5 = Command::new(NIXI_BIN)
        .args([
            "dev-exec",
            "--clean-dev-env",
            ".#formal",
            "--",
            "sh",
            "-c",
            "echo RF=${RUSTFLAGS:-}",
        ])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env("IN_NIX_SHELL", "impure")
        .env("RUSTFLAGS", "-C link-arg=-fuse-ld=mold")
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(out5.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out5.stdout).trim(), "RF=");
    assert!(
        !String::from_utf8_lossy(&out5.stderr).contains("IN_NIX_SHELL"),
        "expected no warning with --clean-dev-env"
    );
    assert_eq!(fs::read_to_string(&counter_file).unwrap().trim(), "4");
}

#[test]
fn gc_pins_flake_roots_sweeps_stale_origins_and_reports_dry_run_and_freed_bytes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let nixi_home = dir.path().join("nixi-home");
    let project = dir.path().join("project");
    let log_file = dir.path().join("nix-calls.log");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("flake.nix"), "{ outputs = _: {}; }\n").unwrap();

    // Bootstrap nixi_home.
    let init = Command::new(NIXI_BIN)
        .args(["nix", "--version"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    // Seed a fake garbage store entry and a stale GC root for a deleted repo.
    let garbage = nixi_home.join("store/zzz999-garbage");
    fs::create_dir_all(&garbage).unwrap();
    fs::write(garbage.join("blob.bin"), vec![b'g'; 4096]).unwrap();

    let gcroots = nixi_home.join("gcroots");
    fs::create_dir_all(&gcroots).unwrap();
    fs::write(
        gcroots.join("deadbeef0000-default.origin"),
        format!("{}\n", dir.path().join("deleted-repo").display()),
    )
    .unwrap();
    symlink("/nix/store/stale", gcroots.join("deadbeef0000-default")).unwrap();

    // Replace runtime/current/bin/nix with a stub handling `develop --profile` and `store gc`.
    let nix_bin = nixi_home.join("runtime/current/bin/nix");
    let stub = format!(
        "#!/bin/sh\necho \"$*\" >> \"{log}\"\nif [ \"$1\" = \"develop\" ]; then\n  exit 0\nfi\nif [ \"$1\" = \"store\" ] && [ \"$2\" = \"gc\" ]; then\n  if [ \"$3\" = \"--dry-run\" ]; then\n    echo \"/nix/store/zzz999-garbage\"\n    exit 0\n  fi\n  rm -rf /nix/store/zzz999-garbage \"{garbage}\"\n  echo \"1 store paths deleted, 4.00 KiB freed\"\n  exit 0\nfi\nexit 1\n",
        log = log_file.display(),
        garbage = garbage.display()
    );
    fs::write(&nix_bin, stub).unwrap();
    fs::set_permissions(&nix_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Dry-run reports reclaimable bytes without mutating store or stale roots.
    let dry = Command::new(NIXI_BIN)
        .args(["gc", "--dry-run"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(
        dry.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_stdout.contains("4096 bytes"), "stdout: {dry_stdout}");
    assert!(dry_stdout.contains(".#default"), "stdout: {dry_stdout}");
    assert!(
        dry_stdout.contains("deadbeef0000-default"),
        "stdout: {dry_stdout}"
    );
    assert!(garbage.exists(), "dry-run must not delete store entries");
    assert!(
        gcroots.join("deadbeef0000-default.origin").exists(),
        "dry-run must not delete stale gcroots"
    );

    // 2. Live GC cleans stale root, pins `.#default` automatically, runs `nix store gc`, and reports 4096 bytes freed.
    let live = Command::new(NIXI_BIN)
        .arg("gc")
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(
        live.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&live.stderr)
    );
    let live_stdout = String::from_utf8_lossy(&live.stdout);
    assert!(live_stdout.contains("freed"), "stdout: {live_stdout}");
    assert!(live_stdout.contains("4096 bytes"), "stdout: {live_stdout}");
    assert!(
        live_stdout.contains("free on disk"),
        "stdout: {live_stdout}"
    );
    assert!(!garbage.exists(), "live GC should have removed garbage");
    assert!(!gcroots.join("deadbeef0000-default.origin").exists());
    let calls = fs::read_to_string(&log_file).unwrap();
    assert!(
        calls.contains("develop .#default --profile"),
        "expected default flake root pinning in log:\n{calls}"
    );
    assert!(
        calls.contains("store gc\n"),
        "expected store gc in log:\n{calls}"
    );
}

#[test]
fn gc_collapses_temproot_spam_supports_verbose_and_emits_structured_json() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let nixi_home = dir.path().join("nixi-home");
    let project = dir.path().join("project");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("flake.nix"), "{ outputs = _: {}; }\n").unwrap();

    let init = Command::new(NIXI_BIN)
        .args(["nix", "--version"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    let garbage = nixi_home.join("store/zzz888-garbage");
    fs::create_dir_all(&garbage).unwrap();
    fs::write(garbage.join("blob.bin"), vec![b'x'; 2048]).unwrap();

    // Stub emits 25 stale temproot lines on stderr for both --dry-run and live GC.
    let nix_bin = nixi_home.join("runtime/current/bin/nix");
    let stub = format!(
        "#!/bin/sh\nif [ \"$1\" = \"develop\" ]; then\n  exit 0\nfi\nif [ \"$1\" = \"store\" ] && [ \"$2\" = \"gc\" ]; then\n  i=1\n  while [ $i -le 25 ]; do\n    echo \"removing stale temporary roots file \\\"/nix/var/nix/temproots/$i\\\"\" >&2\n    i=$((i + 1))\n  done\n  if [ \"$3\" = \"--dry-run\" ]; then\n    echo \"/nix/store/zzz888-garbage\"\n    exit 0\n  fi\n  rm -rf /nix/store/zzz888-garbage \"{garbage}\"\n  echo \"1 store paths deleted, 2.00 KiB freed\"\n  exit 0\nfi\nexit 1\n",
        garbage = garbage.display()
    );
    fs::write(&nix_bin, stub).unwrap();
    fs::set_permissions(&nix_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Default dry-run collapses 25 temproot lines into a single summary line on stderr.
    let dry = Command::new(NIXI_BIN)
        .args([
            "gc",
            "--keep-flake",
            ".#ci",
            "--keep-flake",
            ".#formal",
            "--dry-run",
        ])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    let dry_err = String::from_utf8_lossy(&dry.stderr);
    assert!(
        dry_err.contains("Swept 25 stale temproot(s)."),
        "expected collapsed summary in stderr: {dry_err}"
    );
    assert!(
        !dry_err.contains("removing stale temporary roots file"),
        "expected raw temproot lines suppressed by default: {dry_err}"
    );

    // 2. --verbose preserves all raw temproot lines.
    let verbose = Command::new(NIXI_BIN)
        .args(["gc", "--keep-flake", ".#ci", "--dry-run", "--verbose"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(verbose.status.code(), Some(0));
    let verb_err = String::from_utf8_lossy(&verbose.stderr);
    assert_eq!(
        verb_err
            .lines()
            .filter(|l| l.contains("removing stale temporary roots file"))
            .count(),
        25
    );

    // 3. --dry-run --json emits pure structured JSON on stdout.
    let dry_json = Command::new(NIXI_BIN)
        .args([
            "gc",
            "--keep-flake",
            ".#ci",
            "--keep-flake",
            ".#formal",
            "--dry-run",
            "--json",
        ])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(dry_json.status.code(), Some(0));
    let dry_json_out = String::from_utf8_lossy(&dry_json.stdout);
    assert!(
        dry_json_out.trim_start().starts_with('{'),
        "stdout: {dry_json_out}"
    );
    assert!(
        dry_json_out.trim_end().ends_with('}'),
        "stdout: {dry_json_out}"
    );
    assert!(
        dry_json_out.contains("\"dry_run\": true"),
        "stdout: {dry_json_out}"
    );
    assert!(
        dry_json_out.contains("\"reclaimed_bytes\": 2048"),
        "stdout: {dry_json_out}"
    );
    assert!(
        dry_json_out.contains("\"reclaimed_paths\": 1"),
        "stdout: {dry_json_out}"
    );
    assert!(
        dry_json_out.contains("\"pinned_roots\": [\".#ci\", \".#formal\"]"),
        "stdout: {dry_json_out}"
    );
    assert!(
        dry_json_out.contains("\"stale_temproots_swept\": 25"),
        "stdout: {dry_json_out}"
    );
    assert!(
        dry_json_out.contains("\"disk_free_bytes\":"),
        "stdout: {dry_json_out}"
    );

    // 4. Live --json deletes garbage and reports reclaimed_bytes, reclaimed_paths, pinned_roots, disk_free_bytes.
    let live_json = Command::new(NIXI_BIN)
        .args(["gc", "--keep-flake", ".#ci", "--json"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(live_json.status.code(), Some(0));
    let live_json_out = String::from_utf8_lossy(&live_json.stdout);
    assert!(
        live_json_out.contains("\"dry_run\": false"),
        "stdout: {live_json_out}"
    );
    assert!(
        live_json_out.contains("\"reclaimed_bytes\": 2048"),
        "stdout: {live_json_out}"
    );
    assert!(
        live_json_out.contains("\"reclaimed_paths\": 1"),
        "stdout: {live_json_out}"
    );
    assert!(
        live_json_out.contains("\"pinned_roots\": [\".#ci\"]"),
        "stdout: {live_json_out}"
    );
    assert!(
        live_json_out.contains("\"stale_temproots_swept\": 25"),
        "stdout: {live_json_out}"
    );
    assert!(!garbage.exists());
}

#[test]
fn dev_exec_warm_prepopulates_multiple_flake_refs_for_instant_cache_hits() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let nixi_home = dir.path().join("nixi-home");
    let cache_home = dir.path().join("cache");
    let project = dir.path().join("repo");
    let counter_file = dir.path().join("eval-count");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&cache_home).unwrap();
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("flake.nix"), "{ outputs = _: {}; }\n").unwrap();
    fs::write(project.join("flake.lock"), "{\"version\": 7}\n").unwrap();

    let init = Command::new(NIXI_BIN)
        .args(["nix", "--version"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    let nix_bin = nixi_home.join("runtime/current/bin/nix");
    let stub = format!(
        "#!/bin/sh\nif [ \"$1\" = \"print-dev-env\" ]; then\n  printf '%s\\n' \"$3\" >> \"{cnt}\"\n  echo \"export WARM_REF='$3'\"\n  exit 0\nfi\nexit 1\n",
        cnt = counter_file.display()
    );
    fs::write(&nix_bin, stub).unwrap();
    fs::set_permissions(&nix_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let eval_count = || {
        fs::read_to_string(&counter_file)
            .unwrap_or_default()
            .lines()
            .count()
    };

    // 1. Pre-warm both .#ci and .#formal in one shot (count=2).
    let warm1 = Command::new(NIXI_BIN)
        .args(["dev-exec", "--warm", ".#ci", ".#formal"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(
        warm1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&warm1.stderr)
    );
    let warm1_out = String::from_utf8_lossy(&warm1.stdout);
    assert!(
        warm1_out.contains("dev-exec warm: .#ci (warmed)"),
        "stdout: {warm1_out}"
    );
    assert!(
        warm1_out.contains("dev-exec warm: .#formal (warmed)"),
        "stdout: {warm1_out}"
    );
    assert_eq!(eval_count(), 2);

    // 2. First real commands for both refs hit cache immediately (count stays 2).
    for flake_ref in [".#ci", ".#formal"] {
        let out = Command::new(NIXI_BIN)
            .args(["dev-exec", flake_ref, "--", "sh", "-c", "echo $WARM_REF"])
            .current_dir(&project)
            .env("HOME", &home)
            .env("NIXI_HOME", &nixi_home)
            .env("XDG_CACHE_HOME", &cache_home)
            .env_remove("IN_NIX_SHELL")
            .env_remove("NIXI_ENGINE")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), flake_ref);
    }
    assert_eq!(eval_count(), 2);

    // 3. Re-running --warm reports cached without re-evaluating; --warm --refresh re-evaluates both (count=4).
    let warm2 = Command::new(NIXI_BIN)
        .args(["dev-exec", "--warm", ".#ci", ".#formal"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(warm2.status.code(), Some(0));
    let warm2_out = String::from_utf8_lossy(&warm2.stdout);
    assert!(
        warm2_out.contains("dev-exec warm: .#ci (cached)"),
        "stdout: {warm2_out}"
    );
    assert!(
        warm2_out.contains("dev-exec warm: .#formal (cached)"),
        "stdout: {warm2_out}"
    );
    assert_eq!(eval_count(), 2);

    let warm3 = Command::new(NIXI_BIN)
        .args(["dev-exec", "--warm", "--refresh", ".#ci", ".#formal"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(warm3.status.code(), Some(0));
    assert_eq!(eval_count(), 4);
}

#[test]
fn dev_exec_warm_parallelizes_unique_misses_deduplicates_and_preserves_order() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let nixi_home = dir.path().join("nixi-home");
    let cache_home = dir.path().join("cache");
    let project = dir.path().join("repo");
    let calls_file = dir.path().join("calls.log");
    let active_dir = dir.path().join("active");
    let overlap_marker = dir.path().join("overlapped");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&cache_home).unwrap();
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(&active_dir).unwrap();
    fs::write(project.join("flake.nix"), "{ outputs = _: {}; }\n").unwrap();
    fs::write(project.join("flake.lock"), "{\"version\": 7}\n").unwrap();

    let init = Command::new(NIXI_BIN)
        .args(["nix", "--version"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    // Stub sleeps longer for earlier refs so workers complete out of order, records concurrent
    // overlap, emits per-target stderr, and fails on .#fail with exit 42.
    let nix_bin = nixi_home.join("runtime/current/bin/nix");
    let stub = format!(
        "#!/bin/sh\nif [ \"$1\" = \"print-dev-env\" ]; then\n  ref=\"$3\"\n  printf '%s\\n' \"$ref\" >> \"{calls}\"\n  marker=\"{active}/$$\"\n  : > \"$marker\"\n  active_count=$(ls -1 \"{active}\" | wc -l)\n  if [ \"$active_count\" -ge 2 ]; then\n    : > \"{overlap}\"\n  fi\n  case \"$ref\" in\n    .#a) sleep 0.25 ;;\n    .#b) sleep 0.05 ;;\n    .#c) sleep 0.15 ;;\n    .#fail) sleep 0.10 ;;\n  esac\n  rm -f \"$marker\"\n  echo \"warn:$ref\" >&2\n  if [ \"$ref\" = \".#fail\" ]; then\n    exit 42\n  fi\n  echo \"export WARM_REF='$ref'\"\n  exit 0\nfi\nexit 1\n",
        calls = calls_file.display(),
        active = active_dir.display(),
        overlap = overlap_marker.display(),
    );
    fs::write(&nix_bin, stub).unwrap();
    fs::set_permissions(&nix_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Warm .#a, .#b, .#c, and duplicate .#a: deduplicates .#a to 3 evals, preserves order.
    let warm = Command::new(NIXI_BIN)
        .args(["dev-exec", "--warm", ".#a", ".#b", ".#c", ".#a"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(
        warm.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&warm.stderr)
    );
    let stdout_lines: Vec<&str> = std::str::from_utf8(&warm.stdout).unwrap().lines().collect();
    assert_eq!(
        stdout_lines,
        vec![
            "dev-exec warm: .#a (warmed)",
            "dev-exec warm: .#b (warmed)",
            "dev-exec warm: .#c (warmed)",
            "dev-exec warm: .#a (warmed)",
        ]
    );
    let stderr_lines: Vec<&str> = std::str::from_utf8(&warm.stderr)
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("warn:"))
        .collect();
    assert_eq!(stderr_lines, vec!["warn:.#a", "warn:.#b", "warn:.#c"]);
    let calls: Vec<String> = fs::read_to_string(&calls_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        calls.len(),
        3,
        "duplicate .#a should be deduplicated: {calls:?}"
    );
    if std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get) >= 2 {
        assert!(
            overlap_marker.exists(),
            "expected concurrent overlap across multi-flake dev-exec --warm workers"
        );
    }

    // 2. Mixed cache hit (.#a) + failing miss (.#fail) + succeeding miss (.#d) propagates exit 42
    //    after emitting earlier cached lines in original order.
    let fail_run = Command::new(NIXI_BIN)
        .args(["dev-exec", "--warm", ".#a", ".#fail", ".#d"])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_CACHE_HOME", &cache_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(fail_run.status.code(), Some(42));
    let fail_stdout: Vec<&str> = std::str::from_utf8(&fail_run.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(fail_stdout, vec!["dev-exec warm: .#a (cached)"]);
    let fail_stderr = String::from_utf8_lossy(&fail_run.stderr);
    assert!(
        fail_stderr.contains("warn:.#fail"),
        "expected failing worker stderr flushed: {fail_stderr}"
    );
}

#[test]
fn gc_pins_multiple_flakes_in_parallel_deduplicates_preserves_order_and_aborts_on_failure() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let nixi_home = dir.path().join("nixi-home");
    let project = dir.path().join("repo");
    let calls_file = dir.path().join("gc-calls.log");
    let active_dir = dir.path().join("gc-active");
    let overlap_marker = dir.path().join("gc-overlapped");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(&active_dir).unwrap();
    fs::write(project.join("flake.nix"), "{ outputs = _: {}; }\n").unwrap();

    let init = Command::new(NIXI_BIN)
        .args(["nix", "--version"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    let nix_bin = nixi_home.join("runtime/current/bin/nix");
    let stub = format!(
        "#!/bin/sh\nif [ \"$1\" = \"develop\" ]; then\n  ref=\"$2\"\n  printf 'develop %s\\n' \"$ref\" >> \"{calls}\"\n  marker=\"{active}/$$\"\n  : > \"$marker\"\n  active_count=$(ls -1 \"{active}\" | wc -l)\n  if [ \"$active_count\" -ge 2 ]; then\n    : > \"{overlap}\"\n  fi\n  case \"$ref\" in\n    .#a) sleep 0.25 ;;\n    .#b) sleep 0.05 ;;\n    .#c) sleep 0.15 ;;\n    .#bad) sleep 0.10 ;;\n  esac\n  rm -f \"$marker\"\n  if [ \"$ref\" = \".#bad\" ]; then\n    echo \"pin error for .#bad\" >&2\n    exit 1\n  fi\n  exit 0\nfi\nif [ \"$1\" = \"store\" ] && [ \"$2\" = \"gc\" ]; then\n  printf 'store gc\\n' >> \"{calls}\"\n  echo \"0 store paths deleted, 0 B freed\"\n  exit 0\nfi\nexit 1\n",
        calls = calls_file.display(),
        active = active_dir.display(),
        overlap = overlap_marker.display(),
    );
    fs::write(&nix_bin, stub).unwrap();
    fs::set_permissions(&nix_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Multi-flake pin deduplicates .#a, overlaps workers, preserves output order, and runs
    //    `store gc` only after all pins finish.
    let ok_gc = Command::new(NIXI_BIN)
        .args([
            "gc",
            "--keep-flake",
            ".#a",
            "--keep-flake",
            ".#b",
            "--keep-flake",
            ".#c",
            "--keep-flake",
            ".#a",
        ])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(
        ok_gc.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok_gc.stderr)
    );
    let pinned_lines: Vec<&str> = std::str::from_utf8(&ok_gc.stdout)
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("Pinned GC root "))
        .collect();
    assert_eq!(pinned_lines.len(), 4, "stdout lines: {pinned_lines:?}");
    assert!(pinned_lines[0].starts_with("Pinned GC root '.#a' -> "));
    assert!(pinned_lines[1].starts_with("Pinned GC root '.#b' -> "));
    assert!(pinned_lines[2].starts_with("Pinned GC root '.#c' -> "));
    assert!(pinned_lines[3].starts_with("Pinned GC root '.#a' -> "));

    let calls: Vec<String> = fs::read_to_string(&calls_file)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        calls.len(),
        4,
        "expected 3 unique develop pins + 1 store gc: {calls:?}"
    );
    assert_eq!(calls.last().map(String::as_str), Some("store gc"));
    if std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get) >= 2 {
        assert!(
            overlap_marker.exists(),
            "expected concurrent overlap across multi-flake gc pin workers"
        );
    }

    // 2. Pin failure aborts GC before `nix store gc` and flushes captured stderr under --json.
    fs::write(&calls_file, "").unwrap();
    let fail_gc = Command::new(NIXI_BIN)
        .args([
            "gc",
            "--keep-flake",
            ".#a",
            "--keep-flake",
            ".#bad",
            "--keep-flake",
            ".#c",
            "--json",
        ])
        .current_dir(&project)
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_ne!(fail_gc.status.code(), Some(0));
    let fail_err = String::from_utf8_lossy(&fail_gc.stderr);
    assert!(
        fail_err.contains("pin error for .#bad"),
        "expected failing pin stderr flushed under --json: {fail_err}"
    );
    assert!(
        fail_err.contains("aborting GC to protect active devShells"),
        "expected GC abort message: {fail_err}"
    );
    let fail_calls = fs::read_to_string(&calls_file).unwrap();
    assert!(
        !fail_calls.contains("store gc"),
        "nix store gc must not run after a pin failure:\n{fail_calls}"
    );
}

#[test]
fn doctor_and_gc_avoid_full_store_walks_on_populated_store() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let nixi_home = dir.path().join("nixi-home");
    fs::create_dir_all(&home).unwrap();

    // Bootstrap nixi_home.
    let init = Command::new(NIXI_BIN)
        .args(["nix", "--version"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    // Populate a synthetic multi-thousand-file store (50 dirs * 50 files * 64 B = 160_000 B).
    let store_dir = nixi_home.join("store");
    let payload = [b'x'; 64];
    for i in 0..50 {
        let pkg_dir = store_dir.join(format!("pkg-{i:04}"));
        fs::create_dir_all(&pkg_dir).unwrap();
        for j in 0..50 {
            fs::write(pkg_dir.join(format!("file-{j:03}.dat")), payload).unwrap();
        }
    }

    // 1. Plain-text doctor succeeds without needing store_bytes.
    let doc_text = Command::new(NIXI_BIN)
        .arg("doctor")
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .output()
        .unwrap();
    let doc_text_out = String::from_utf8_lossy(&doc_text.stdout);
    assert!(
        doc_text_out.contains("nixi doctor"),
        "stdout: {doc_text_out}"
    );

    // 2. JSON doctor computes exact store_bytes across all 2,500 files.
    let doc_json = Command::new(NIXI_BIN)
        .args(["doctor", "--json"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .output()
        .unwrap();
    let doc_json_out = String::from_utf8_lossy(&doc_json.stdout);
    assert!(
        doc_json_out.contains("\"store_bytes\": 160000"),
        "expected exact store_bytes in doctor --json:\n{doc_json_out}"
    );

    // 3. Live GC with zero deleted paths reports 0 bytes immediately.
    let nix_bin = nixi_home.join("runtime/current/bin/nix");
    fs::write(
        &nix_bin,
        "#!/bin/sh\nif [ \"$1\" = \"store\" ] && [ \"$2\" = \"gc\" ]; then\n  echo \"0 store paths deleted, 0.00 MiB freed\"\n  exit 0\nfi\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&nix_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let gc_zero = Command::new(NIXI_BIN)
        .args(["gc", "--json"])
        .current_dir(dir.path())
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(gc_zero.status.code(), Some(0));
    let gc_zero_out = String::from_utf8_lossy(&gc_zero.stdout);
    assert!(
        gc_zero_out.contains("\"reclaimed_bytes\": 0")
            && gc_zero_out.contains("\"reclaimed_paths\": 0"),
        "stdout: {gc_zero_out}"
    );

    // 4. Live GC parses Nix's freed-byte summary without walking the store.
    fs::write(
        &nix_bin,
        "#!/bin/sh\nif [ \"$1\" = \"store\" ] && [ \"$2\" = \"gc\" ]; then\n  echo \"2 store paths deleted, 1.50 MiB freed\"\n  exit 0\nfi\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&nix_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let gc_parsed = Command::new(NIXI_BIN)
        .args(["gc", "--json"])
        .current_dir(dir.path())
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env_remove("NIXI_ENGINE")
        .output()
        .unwrap();
    assert_eq!(gc_parsed.status.code(), Some(0));
    let gc_parsed_out = String::from_utf8_lossy(&gc_parsed.stdout);
    assert!(
        gc_parsed_out.contains("\"reclaimed_bytes\": 1572864")
            && gc_parsed_out.contains("\"reclaimed_paths\": 2"),
        "stdout: {gc_parsed_out}"
    );
}

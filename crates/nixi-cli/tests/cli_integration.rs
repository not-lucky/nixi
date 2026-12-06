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
    fs::create_dir_all(&nixi_home).unwrap();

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
        "\"embedded_nix_version\":",
        "\"tmp_noexec\":",
        "\"engines\":",
        "\"active_backend\":",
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

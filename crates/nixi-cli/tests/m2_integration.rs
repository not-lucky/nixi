#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Milestone 2 hermetic integration and fault-injection test suite:
//! - `nixi update` signature tamper, SHA-256 tamper, downgrade, up-to-date, ABI failure,
//!   post-swap bootstrap failure rollback (binary + `runtime/current`), and full atomic swap.
//! - Profile shim sync, `argv[0]` profile binary dispatch, `nixi doctor` Tier 3 + drift check,
//!   and `nixi uninstall` profile shim cleanup.
//! - Forced `NIXI_ENGINE=rewrite` hard-fail (exit 3) on squatted persisted `/tmp/nXXXX` slot.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nixi_core::exit_code;
use nixi_core::nixbase32::{base64_encode, hex_encode};
use nixi_core::paths::NixiPaths;
use nixi_store::profile::sync_profile_shims;
use nixi_store::self_update::{SelfUpdateOptions, SelfUpdateOutcome, run_self_update};
use nixi_store::update::{UpdateOptions, UpdateOutcome, current_target_triple, run_atomic_update};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use sha2::{Digest, Sha256};

const NIXI_BIN: &str = env!("CARGO_BIN_EXE_nixi");

struct MockHttpsServer {
    port: u16,
    ca_path: PathBuf,
    _dir: tempfile::TempDir,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockHttpsServer {
    fn start(routes: HashMap<String, Vec<u8>>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "127.0.0.1");
        params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        fs::write(&ca_path, cert.pem()).unwrap();

        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let Ok(conn) = rustls::ServerConnection::new(Arc::clone(&server_cfg)) else {
                    continue;
                };
                let mut tls = rustls::StreamOwned::new(conn, stream);
                let mut buf = [0u8; 4096];
                let Ok(n) = tls.read(&mut buf) else {
                    continue;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if let Some(body) = routes.get(path) {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes());
                    let _ = tls.write_all(body);
                } else {
                    let _ = tls.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = tls.flush();
            }
        });

        Self {
            port,
            ca_path,
            _dir: dir,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockHttpsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn gen_ed25519() -> (Ed25519KeyPair, [u8; 32]) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(kp.public_key().as_ref());
    (kp, pub_bytes)
}

fn make_manifest(
    kp: &Ed25519KeyPair,
    version: &str,
    released_at_utc: u64,
    bin_url: &str,
    bin_bytes: &[u8],
    tamper_sha: bool,
) -> (Vec<u8>, Vec<u8>) {
    let mut sha = Sha256::digest(bin_bytes);
    if tamper_sha {
        sha[0] ^= 0xFF;
    }
    let sha_hex = hex_encode(&sha);
    let bin_sig = base64_encode(kp.sign(bin_bytes).as_ref());
    let target = current_target_triple();
    let manifest = format!(
        r#"{{
  "version": "{version}",
  "released_at_utc": {released_at_utc},
  "artifacts": {{
    "{target}": {{
      "url": "{bin_url}",
      "sha256": "{sha_hex}",
      "signature": "{bin_sig}"
    }}
  }}
}}"#
    )
    .into_bytes();
    let manifest_sig = kp.sign(&manifest).as_ref().to_vec();
    (manifest, manifest_sig)
}

fn base_update_opts(
    port: u16,
    ca_path: PathBuf,
    pubkey: [u8; 32],
    current_version: &str,
    exe_path: PathBuf,
    nixi_home: PathBuf,
) -> UpdateOptions {
    UpdateOptions {
        manifest_url: format!("https://127.0.0.1:{port}/manifest.json"),
        manifest_sig_url: format!("https://127.0.0.1:{port}/manifest.json.sig"),
        pinned_public_key: pubkey,
        current_version: current_version.to_string(),
        current_released_at_utc: Some(1_700_000_000),
        target_triple: current_target_triple().to_string(),
        current_exe_path: exe_path,
        nixi_home,
        ca_bundle: Some(ca_path),
        timeout_manifest: Duration::from_secs(5),
        timeout_download_idle: Duration::from_secs(5),
        abi_check_timeout: Duration::from_secs(5),
        bootstrap_timeout: Duration::from_secs(5),
    }
}

#[test]
fn update_fault_injection_tamper_downgrade_abi_rollback_and_success() {
    let (kp, pubkey) = gen_ed25519();

    // Helper script binaries for ABI/bootstrap simulation.
    let old_bin = b"#!/bin/sh\necho old-v0.5.0\n".to_vec();
    let abi_fail_bin =
        b"#!/bin/sh\nif [ \"$1\" = \"--__nixi-internal-abi-check\" ]; then exit 9; fi\nexit 0\n"
            .to_vec();
    let boot_fail_bin = b"#!/bin/sh\n\
if [ \"$1\" = \"--__nixi-internal-abi-check\" ]; then exit 0; fi\n\
if [ \"$1\" = \"--__nixi-internal-bootstrap\" ]; then\n\
  ln -sfn \"$NIXI_HOME/runtime/broken\" \"$NIXI_HOME/runtime/current\"\n\
  exit 7\n\
fi\n\
exit 0\n"
        .to_vec();
    let good_new_bin = b"#!/bin/sh\n\
if [ \"$1\" = \"--__nixi-internal-abi-check\" ]; then exit 0; fi\n\
if [ \"$1\" = \"--__nixi-internal-bootstrap\" ]; then exit 0; fi\n\
echo new-v0.6.0\n"
        .to_vec();

    // 1. Manifest signature tamper -> exit 4 (security)
    {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("nixi");
        fs::write(&exe, &old_bin).unwrap();
        let mut routes = HashMap::new();
        let (m, mut msig) = make_manifest(
            &kp,
            "0.6.0",
            1_750_000_000,
            "https://127.0.0.1:1/nixi",
            &good_new_bin,
            false,
        );
        msig[0] ^= 0xAA;
        routes.insert("/manifest.json".to_string(), m);
        routes.insert("/manifest.json.sig".to_string(), msig);
        let srv = MockHttpsServer::start(routes);
        let opts = base_update_opts(
            srv.port,
            srv.ca_path.clone(),
            pubkey,
            "0.5.0",
            exe.clone(),
            dir.path().join(".nixi"),
        );
        let err = run_atomic_update(&opts).unwrap_err();
        assert_eq!(err.exit_code(), exit_code::SECURITY);
        assert_eq!(fs::read(&exe).unwrap(), old_bin);
    }

    // 2. Binary SHA-256 tamper -> exit 4 (security)
    {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("nixi");
        fs::write(&exe, &old_bin).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        drop(listener);
        let mut routes = HashMap::new();
        // Start server after building routes with known port via placeholder? Better: use relative?
        // Manifest requires https://; spin up server once with dynamic port?
        // Instead, host binary on a dedicated server!
        let mut bin_routes = HashMap::new();
        bin_routes.insert("/nixi-new".to_string(), good_new_bin.clone());
        let bin_srv = MockHttpsServer::start(bin_routes);

        let (m, msig) = make_manifest(
            &kp,
            "0.6.0",
            1_750_000_000,
            &format!("https://127.0.0.1:{}/nixi-new", bin_srv.port),
            &good_new_bin,
            true,
        );
        routes.insert("/manifest.json".to_string(), m);
        routes.insert("/manifest.json.sig".to_string(), msig);
        let srv = MockHttpsServer::start(routes);
        let combined_ca = dir.path().join("combined-ca.pem");
        let mut ca_bytes = fs::read(&srv.ca_path).unwrap();
        ca_bytes.extend_from_slice(&fs::read(&bin_srv.ca_path).unwrap());
        fs::write(&combined_ca, ca_bytes).unwrap();

        let opts = base_update_opts(
            srv.port,
            combined_ca,
            pubkey,
            "0.5.0",
            exe.clone(),
            dir.path().join(".nixi"),
        );
        let err = run_atomic_update(&opts).unwrap_err();
        assert_eq!(err.exit_code(), exit_code::SECURITY);
        assert_eq!(fs::read(&exe).unwrap(), old_bin);
    }

    // 3. Version downgrade (0.4.0 < 0.5.0) -> exit 4 (security)
    {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("nixi");
        fs::write(&exe, &old_bin).unwrap();
        let (m, msig) = make_manifest(
            &kp,
            "0.4.0",
            1_750_000_000,
            "https://127.0.0.1:1/nixi",
            &good_new_bin,
            false,
        );
        let mut routes = HashMap::new();
        routes.insert("/manifest.json".to_string(), m);
        routes.insert("/manifest.json.sig".to_string(), msig);
        let srv = MockHttpsServer::start(routes);
        let opts = base_update_opts(
            srv.port,
            srv.ca_path.clone(),
            pubkey,
            "0.5.0",
            exe,
            dir.path().join(".nixi"),
        );
        let err = run_atomic_update(&opts).unwrap_err();
        assert_eq!(err.exit_code(), exit_code::SECURITY);
    }

    // 4. Already up-to-date (0.5.0 == 0.5.0) -> Ok(AlreadyUpToDate)
    {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("nixi");
        fs::write(&exe, &old_bin).unwrap();
        let (m, msig) = make_manifest(
            &kp,
            "0.5.0",
            1_750_000_000,
            "https://127.0.0.1:1/nixi",
            &good_new_bin,
            false,
        );
        let mut routes = HashMap::new();
        routes.insert("/manifest.json".to_string(), m);
        routes.insert("/manifest.json.sig".to_string(), msig);
        let srv = MockHttpsServer::start(routes);
        let opts = base_update_opts(
            srv.port,
            srv.ca_path.clone(),
            pubkey,
            "0.5.0",
            exe,
            dir.path().join(".nixi"),
        );
        assert_eq!(
            run_atomic_update(&opts).unwrap(),
            UpdateOutcome::AlreadyUpToDate {
                version: "0.5.0".to_string()
            }
        );
    }

    // 5. Pre-swap ABI failure -> aborts before swap, original binary intact.
    {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("nixi");
        fs::write(&exe, &old_bin).unwrap();
        let mut bin_routes = HashMap::new();
        bin_routes.insert("/nixi-abi-fail".to_string(), abi_fail_bin.clone());
        let bin_srv = MockHttpsServer::start(bin_routes);

        let (m, msig) = make_manifest(
            &kp,
            "0.6.0",
            1_750_000_000,
            &format!("https://127.0.0.1:{}/nixi-abi-fail", bin_srv.port),
            &abi_fail_bin,
            false,
        );
        let mut routes = HashMap::new();
        routes.insert("/manifest.json".to_string(), m);
        routes.insert("/manifest.json.sig".to_string(), msig);
        let srv = MockHttpsServer::start(routes);
        let combined_ca = dir.path().join("combined-ca.pem");
        let mut ca_bytes = fs::read(&srv.ca_path).unwrap();
        ca_bytes.extend_from_slice(&fs::read(&bin_srv.ca_path).unwrap());
        fs::write(&combined_ca, ca_bytes).unwrap();

        let opts = base_update_opts(
            srv.port,
            combined_ca,
            pubkey,
            "0.5.0",
            exe.clone(),
            dir.path().join(".nixi"),
        );
        assert!(run_atomic_update(&opts).is_err());
        assert_eq!(fs::read(&exe).unwrap(), old_bin);
    }

    // 6. Post-swap bootstrap failure -> automatic rollback of BOTH binary and runtime/current!
    {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("nixi");
        fs::write(&exe, &old_bin).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        let nixi_home = dir.path().join(".nixi");
        let paths = NixiPaths::new(nixi_home.clone());
        fs::create_dir_all(paths.runtime_dir()).unwrap();
        let orig_runtime_target = paths.runtime_dir().join("orig-v0.5.0");
        fs::create_dir_all(&orig_runtime_target).unwrap();
        symlink(&orig_runtime_target, paths.runtime_current()).unwrap();

        let mut bin_routes = HashMap::new();
        bin_routes.insert("/nixi-boot-fail".to_string(), boot_fail_bin.clone());
        let bin_srv = MockHttpsServer::start(bin_routes);

        let (m, msig) = make_manifest(
            &kp,
            "0.6.0",
            1_750_000_000,
            &format!("https://127.0.0.1:{}/nixi-boot-fail", bin_srv.port),
            &boot_fail_bin,
            false,
        );
        let mut routes = HashMap::new();
        routes.insert("/manifest.json".to_string(), m);
        routes.insert("/manifest.json.sig".to_string(), msig);
        let srv = MockHttpsServer::start(routes);
        let combined_ca = dir.path().join("combined-ca.pem");
        let mut ca_bytes = fs::read(&srv.ca_path).unwrap();
        ca_bytes.extend_from_slice(&fs::read(&bin_srv.ca_path).unwrap());
        fs::write(&combined_ca, ca_bytes).unwrap();

        let opts = base_update_opts(
            srv.port,
            combined_ca,
            pubkey,
            "0.5.0",
            exe.clone(),
            nixi_home,
        );
        assert!(run_atomic_update(&opts).is_err());
        assert_eq!(fs::read(&exe).unwrap(), old_bin);
        assert_eq!(
            fs::read_link(paths.runtime_current()).unwrap(),
            orig_runtime_target
        );
    }

    // 7. Full atomic update success with O(1) symlink switch.
    {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("nixi");
        let shim = dir.path().join("nix");
        fs::write(&exe, &old_bin).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&exe, &shim).unwrap();

        let mut bin_routes = HashMap::new();
        bin_routes.insert("/nixi-good".to_string(), good_new_bin.clone());
        let bin_srv = MockHttpsServer::start(bin_routes);

        let (m, msig) = make_manifest(
            &kp,
            "0.6.0",
            1_750_000_000,
            &format!("https://127.0.0.1:{}/nixi-good", bin_srv.port),
            &good_new_bin,
            false,
        );
        let mut routes = HashMap::new();
        routes.insert("/manifest.json".to_string(), m);
        routes.insert("/manifest.json.sig".to_string(), msig);
        let srv = MockHttpsServer::start(routes);
        let combined_ca = dir.path().join("combined-ca.pem");
        let mut ca_bytes = fs::read(&srv.ca_path).unwrap();
        ca_bytes.extend_from_slice(&fs::read(&bin_srv.ca_path).unwrap());
        fs::write(&combined_ca, ca_bytes).unwrap();

        let opts = base_update_opts(
            srv.port,
            combined_ca,
            pubkey,
            "0.5.0",
            exe.clone(),
            dir.path().join(".nixi"),
        );
        assert_eq!(
            run_atomic_update(&opts).unwrap(),
            UpdateOutcome::Updated {
                from_version: "0.5.0".to_string(),
                to_version: "0.6.0".to_string()
            }
        );
        // Existing symlink `nix -> nixi` executes new binary immediately with O(1) switch.
        let out = Command::new(&shim).output().unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "new-v0.6.0");
    }
}

#[test]
fn profile_shim_dispatch_doctor_drift_and_uninstall_work_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let shim_dir = home.join(".local/bin");
    let nixi_home = home.join(".nixi");
    let paths = NixiPaths::new(nixi_home.clone());
    fs::create_dir_all(&shim_dir).unwrap();

    // Run `nixi init` first to install ~/.local/bin/nixi and core shims.
    let init_out = Command::new(NIXI_BIN)
        .arg("init")
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_BIN_HOME", &shim_dir)
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "nixi init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    // Create a host-executable profile script under $NIXI_HOME/store/fake-hello/bin/hello-m2
    let store_pkg_bin = paths.store_dir().join("fake-hello/bin");
    fs::create_dir_all(&store_pkg_bin).unwrap();
    let hello_script = store_pkg_bin.join("hello-m2");
    fs::write(&hello_script, b"#!/bin/sh\necho hello-from-profile:$1\n").unwrap();
    fs::set_permissions(&hello_script, fs::Permissions::from_mode(0o755)).unwrap();
    symlink("/nix/store/fake-hello", home.join(".nix-profile")).unwrap();

    // Sync profile shims -> creates ~/.local/bin/hello-m2 -> ~/.local/bin/nixi.
    let nixi_installed = shim_dir.join("nixi");
    let report = sync_profile_shims(&paths, &home, &shim_dir, &nixi_installed, true).unwrap();
    assert_eq!(report.added, vec!["hello-m2".to_string()]);

    // Execute via argv[0] shim under `rewrite` engine (<5ms direct exec!).
    let run_out = Command::new(shim_dir.join("hello-m2"))
        .arg("world")
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("NIXI_ENGINE", "rewrite")
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "hello-m2 rewrite exec failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run_out.stdout).trim(),
        "hello-from-profile:world"
    );

    // `nixi doctor` reports Tier 3 (rewrite) and clean Profile Shims status.
    let doc_out = Command::new(&nixi_installed)
        .arg("doctor")
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_BIN_HOME", &shim_dir)
        .output()
        .unwrap();
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(doc_stdout.contains("Tier 3 (rewrite):"));
    assert!(doc_stdout.contains("Profile Shims:"));
    assert!(doc_stdout.contains("clean (in sync with ~/.nix-profile/bin)"));

    // Clean up `/tmp/nXXXX` created by this test after verifying uninstall removes hello-m2.
    let slot_path = fs::read_to_string(paths.rewrite_slot_file()).ok();

    let uninst_out = Command::new(&nixi_installed)
        .arg("uninstall")
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("XDG_BIN_HOME", &shim_dir)
        .output()
        .unwrap();
    assert!(uninst_out.status.success());
    assert!(fs::symlink_metadata(shim_dir.join("hello-m2")).is_err());

    if let Some(s) = slot_path {
        let _ = fs::remove_file(s.trim());
    }
}

#[test]
fn forced_rewrite_engine_hard_fails_exit_3_on_squatted_slot() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let nixi_home = home.join(".nixi");
    let paths = NixiPaths::new(nixi_home.clone());
    fs::create_dir_all(paths.state_dir()).unwrap();

    // Persist a slot path and squat it with a regular file.
    let squatted = format!("/tmp/nSQ{:02}", std::process::id() % 100);
    let _ = fs::remove_file(&squatted);
    fs::write(&squatted, b"squatter").unwrap();
    fs::write(paths.rewrite_slot_file(), format!("{squatted}\n")).unwrap();

    let out = Command::new(NIXI_BIN)
        .args(["nix", "--version"])
        .env("HOME", &home)
        .env("NIXI_HOME", &nixi_home)
        .env("NIXI_ENGINE", "rewrite")
        .output()
        .unwrap();

    let _ = fs::remove_file(&squatted);
    assert_eq!(
        out.status.code(),
        Some(i32::from(exit_code::ENGINE_UNAVAILABLE)),
        "expected exit 3, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn self_update_checks_verifies_checksum_and_atomically_replaces_binary() {
    let dir = tempfile::tempdir().unwrap();
    let exe_path = dir.path().join("nixi");
    fs::write(&exe_path, b"#!/bin/sh\necho old-version\n").unwrap();
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();

    let new_binary = b"#!/bin/sh\necho new-version-0.6.0\n".to_vec();
    let new_sha256 = hex_encode(&Sha256::digest(&new_binary));
    let asset_name = format!("nixi-{}-linux", std::env::consts::ARCH);

    // Start a mock HTTPS server with placeholder port replaced once bound.
    // We serve two release endpoints: `/latest-ok` (matching checksum) and `/latest-bad-sum`.
    let placeholder_routes = HashMap::new();
    let probe = MockHttpsServer::start(placeholder_routes);
    drop(probe);

    // Bind routes using a two-step local TLS server helper via MockHttpsServer:
    // since MockHttpsServer binds an ephemeral port, serve release JSON with relative-path-matched
    // URLs? Wait: `https_get_stream` requires full `https://127.0.0.1:<port>/...` URLs.
    // Let's test `run_self_update` with a dedicated small server that injects its own port.
    let srv_dir = tempfile::tempdir().unwrap();
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    params.subject_alt_names = vec![SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let ca_path = srv_dir.path().join("ca.pem");
    fs::write(&ca_path, cert.pem()).unwrap();

    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("https://127.0.0.1:{port}");

    let release_ok_json = format!(
        r#"{{
            "tag_name": "v0.6.0",
            "assets": [
                {{ "name": "{asset_name}", "browser_download_url": "{base}/bin" }},
                {{ "name": "SHA256SUMS.txt", "browser_download_url": "{base}/sums-ok" }}
            ]
        }}"#
    );
    let release_bad_sum_json = format!(
        r#"{{
            "tag_name": "v0.6.0",
            "assets": [
                {{ "name": "{asset_name}", "browser_download_url": "{base}/bin" }},
                {{ "name": "SHA256SUMS.txt", "browser_download_url": "{base}/sums-bad" }}
            ]
        }}"#
    );

    let mut routes: HashMap<String, Vec<u8>> = HashMap::new();
    routes.insert("/latest-ok".to_string(), release_ok_json.into_bytes());
    routes.insert(
        "/latest-bad-sum".to_string(),
        release_bad_sum_json.into_bytes(),
    );
    routes.insert("/bin".to_string(), new_binary.clone());
    routes.insert(
        "/sums-ok".to_string(),
        format!("{new_sha256}  {asset_name}\n").into_bytes(),
    );
    routes.insert(
        "/sums-bad".to_string(),
        format!("0000000000000000000000000000000000000000000000000000000000000000  {asset_name}\n")
            .into_bytes(),
    );

    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let routes = Arc::new(routes);
    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let cfg = Arc::clone(&server_cfg);
                    let routes = Arc::clone(&routes);
                    thread::spawn(move || {
                        let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                            return;
                        };
                        let mut tls = rustls::StreamOwned::new(conn, stream);
                        let mut buf = [0u8; 4096];
                        let Ok(n) = tls.read(&mut buf) else {
                            return;
                        };
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        if let Some(body) = routes.get(path) {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = tls.write_all(hdr.as_bytes());
                            let _ = tls.write_all(body);
                        } else {
                            let _ = tls.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                        let _ = tls.flush();
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 1. Already up to date when current >= latest.
    let up_to_date = run_self_update(&SelfUpdateOptions {
        api_url: format!("{base}/latest-ok"),
        current_version: "0.6.0".to_string(),
        arch: std::env::consts::ARCH.to_string(),
        current_exe_path: exe_path.clone(),
        ca_bundle: Some(ca_path.clone()),
        check_only: false,
        timeout_api: Duration::from_secs(5),
        timeout_download_idle: Duration::from_secs(5),
    })
    .unwrap();
    assert_eq!(
        up_to_date,
        SelfUpdateOutcome::AlreadyUpToDate {
            current_version: "0.6.0".to_string(),
            latest_version: "0.6.0".to_string(),
        }
    );

    // 2. `--check` reports UpdateAvailable without modifying the binary.
    let check_res = run_self_update(&SelfUpdateOptions {
        api_url: format!("{base}/latest-ok"),
        current_version: "0.5.1".to_string(),
        arch: std::env::consts::ARCH.to_string(),
        current_exe_path: exe_path.clone(),
        ca_bundle: Some(ca_path.clone()),
        check_only: true,
        timeout_api: Duration::from_secs(5),
        timeout_download_idle: Duration::from_secs(5),
    })
    .unwrap();
    assert_eq!(
        check_res,
        SelfUpdateOutcome::UpdateAvailable {
            current_version: "0.5.1".to_string(),
            latest_version: "0.6.0".to_string(),
            asset_name: asset_name.clone(),
        }
    );
    assert_eq!(
        fs::read(&exe_path).unwrap(),
        b"#!/bin/sh\necho old-version\n"
    );

    // 3. Mismatched SHA256SUMS.txt fails closed with SECURITY exit code and leaves binary intact.
    let bad_sum = run_self_update(&SelfUpdateOptions {
        api_url: format!("{base}/latest-bad-sum"),
        current_version: "0.5.1".to_string(),
        arch: std::env::consts::ARCH.to_string(),
        current_exe_path: exe_path.clone(),
        ca_bundle: Some(ca_path.clone()),
        check_only: false,
        timeout_api: Duration::from_secs(5),
        timeout_download_idle: Duration::from_secs(5),
    })
    .unwrap_err();
    assert_eq!(bad_sum.exit_code(), exit_code::SECURITY);
    assert_eq!(
        fs::read(&exe_path).unwrap(),
        b"#!/bin/sh\necho old-version\n"
    );

    // 4. Valid checksum downloads, chmods +x, and atomically replaces the binary.
    let updated = run_self_update(&SelfUpdateOptions {
        api_url: format!("{base}/latest-ok"),
        current_version: "0.5.1".to_string(),
        arch: std::env::consts::ARCH.to_string(),
        current_exe_path: exe_path.clone(),
        ca_bundle: Some(ca_path.clone()),
        check_only: false,
        timeout_api: Duration::from_secs(5),
        timeout_download_idle: Duration::from_secs(5),
    })
    .unwrap();
    assert_eq!(
        updated,
        SelfUpdateOutcome::Updated {
            from_version: "0.5.1".to_string(),
            to_version: "0.6.0".to_string(),
            verified_checksum: true,
        }
    );
    assert_eq!(fs::read(&exe_path).unwrap(), new_binary);
    assert_eq!(
        fs::metadata(&exe_path).unwrap().permissions().mode() & 0o777,
        0o755
    );

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

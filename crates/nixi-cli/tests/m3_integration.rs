#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Milestone 3 (`v1.0`) integration tests:
//! - Standalone single-file `App` bundle launch without `nixi` installed.
//! - Standalone single-file `mkShell` (`DevShell`) bundle in command mode (`-- <cmd>`),
//!   verifying `dev-env.sh` sourcing, `shellHook`, and host-variable sanitization.
//! - Content-addressed shared CAS deduplication across bundles & SHA-256 tamper rejection.
//! - `NIXI_ENGINE=vm` / `NIXI_ENGINE=wsl` Linux hard-fail (exit 3) & `.exe` argv0 dispatch.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use nixi_core::exit_code;
use nixi_store::bundler::{
    BundleMode, build_single_file_bundle, materialize_bundle_to_cas, read_bundle_manifest,
    sanitize_dev_env_script,
};

const NIXI_BIN: &str = env!("CARGO_BIN_EXE_nixi");

#[test]
fn standalone_app_and_mkshell_bundles_execute_with_shared_cas_and_tamper_detection() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("build-store");

    // 1. Shared library/helper store path + App store path + DevShell store path.
    let shared_name = "00000000000000000000000000000000-shared-data";
    let app_name = "11111111111111111111111111111111-hello-m3";
    let dev_name = "22222222222222222222222222222222-devshell-m3";

    fs::create_dir_all(store.join(shared_name)).unwrap();
    fs::write(
        store.join(shared_name).join("greeting.txt"),
        b"from-shared-cas",
    )
    .unwrap();

    fs::create_dir_all(store.join(app_name).join("bin")).unwrap();
    let app_script = store.join(app_name).join("bin/hello-m3");
    fs::write(
        &app_script,
        format!("#!/bin/sh\necho \"app:$(cat /nix/store/{shared_name}/greeting.txt):$1\"\n"),
    )
    .unwrap();
    fs::set_permissions(&app_script, fs::Permissions::from_mode(0o755)).unwrap();

    fs::create_dir_all(store.join(dev_name).join("bin")).unwrap();
    let raw_dev_env = format!(
        "HOME='/wrong/builder/home'\n\
         TMPDIR='/wrong/tmp'\n\
         export MY_M3_DEV='ready'\n\
         export SHARED_FILE='/nix/store/{shared_name}/greeting.txt'\n\
         shellHook='export HOOK_RAN=yes'\n"
    );
    let clean_dev_env = sanitize_dev_env_script(&raw_dev_env);
    fs::write(store.join(dev_name).join("dev-env.sh"), clean_dev_env).unwrap();
    // Tiny POSIX sh wrapper inside store for standalone DevShell execution.
    let sh_wrapper = store.join(dev_name).join("bin/sh-runner");
    fs::write(&sh_wrapper, b"#!/bin/sh\nexec /bin/sh \"$@\"\n").unwrap();
    fs::set_permissions(&sh_wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    // 2. Build both single-file standalone bundles using NIXI_BIN as the launcher stub!
    let app_bundle = dir.path().join("hello-m3-bundle");
    build_single_file_bundle(
        Path::new(NIXI_BIN),
        &store,
        &[shared_name.to_string(), app_name.to_string()],
        BundleMode::App {
            entrypoint: format!("{app_name}/bin/hello-m3"),
        },
        &app_bundle,
    )
    .unwrap();

    let dev_bundle = dir.path().join("devshell-m3-bundle");
    build_single_file_bundle(
        Path::new(NIXI_BIN),
        &store,
        &[shared_name.to_string(), dev_name.to_string()],
        BundleMode::DevShell {
            dev_env_path: format!("{dev_name}/dev-env.sh"),
            bash_path: format!("{dev_name}/bin/sh-runner"),
        },
        &dev_bundle,
    )
    .unwrap();

    // 3. Verify shared CAS deduplication across both bundles on a clean standalone host.
    let fresh_home = dir.path().join("standalone-home");
    fs::create_dir_all(&fresh_home).unwrap();
    let cas_dir = fresh_home.join(".cache/nixi-bundles/store");
    let (_, app_manifest) = read_bundle_manifest(&app_bundle).unwrap().unwrap();
    let (_, dev_manifest) = read_bundle_manifest(&dev_bundle).unwrap().unwrap();

    let app_cas = materialize_bundle_to_cas(&app_bundle, &app_manifest, &cas_dir).unwrap();
    assert_eq!(app_cas.cache_hits, 0);
    assert_eq!(app_cas.extracted, 2);
    assert!(cas_dir.join(shared_name).is_dir());
    assert!(cas_dir.join(app_name).is_dir());

    let dev_cas = materialize_bundle_to_cas(&dev_bundle, &dev_manifest, &cas_dir).unwrap();
    assert_eq!(
        dev_cas.cache_hits, 1,
        "shared-data must be deduplicated in CAS"
    );
    assert_eq!(dev_cas.extracted, 1);

    // 4. Execute standalone App and DevShell bundles when userns or bwrap is permitted on this host.
    let probe_mnt = dir.path().join("probe-mnt");
    fs::create_dir_all(&probe_mnt).unwrap();
    let can_mount_ns = nixi_engines::linux_ns::probe_namespace(&probe_mnt).available
        || nixi_engines::linux_bwrap::probe_bwrap().available;

    let app_out = Command::new(&app_bundle)
        .arg("v1.0")
        .env("HOME", &fresh_home)
        .env_remove("NIXI_HOME")
        .env_remove("NIXI_MOUNT_ID")
        .output()
        .unwrap();
    if can_mount_ns {
        assert!(
            app_out.status.success(),
            "standalone App bundle failed: {}",
            String::from_utf8_lossy(&app_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&app_out.stdout).trim(),
            "app:from-shared-cas:v1.0"
        );

        let dev_out = Command::new(&dev_bundle)
            .args([
                "--",
                "/bin/sh",
                "-c",
                "printf '%s|%s|%s|%s' \"$MY_M3_DEV\" \"$HOOK_RAN\" \"$HOME\" \"$(cat $SHARED_FILE)\"",
            ])
            .env("HOME", &fresh_home)
            .env_remove("NIXI_HOME")
            .env_remove("NIXI_MOUNT_ID")
            .output()
            .unwrap();
        assert!(
            dev_out.status.success(),
            "standalone DevShell bundle failed: {}",
            String::from_utf8_lossy(&dev_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&dev_out.stdout),
            format!("ready|yes|{}|from-shared-cas", fresh_home.display())
        );
    } else {
        assert_eq!(
            app_out.status.code(),
            Some(i32::from(exit_code::ENGINE_UNAVAILABLE))
        );
    }

    // 5. Tamper with manifest SHA-256 in memory -> CAS extraction rejects with exit code 4 (SECURITY).
    let mut tampered = dev_manifest.clone();
    tampered.store_paths[0].sha256[0] ^= 0xFF;
    let empty_cas = dir.path().join("tamper-cas");
    let err = materialize_bundle_to_cas(&dev_bundle, &tampered, &empty_cas).unwrap_err();
    assert_eq!(err.exit_code(), exit_code::SECURITY);
}

#[test]
fn forced_vm_and_wsl_engines_hard_fail_exit_3_on_linux() {
    let dir = tempfile::tempdir().unwrap();
    let nixi_home = dir.path().join(".nixi");
    for eng in ["vm", "wsl"] {
        let out = Command::new(NIXI_BIN)
            .args(["nix", "--version"])
            .env("HOME", dir.path())
            .env("NIXI_HOME", &nixi_home)
            .env("NIXI_ENGINE", eng)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(i32::from(exit_code::ENGINE_UNAVAILABLE)),
            "expected exit 3 for NIXI_ENGINE={eng}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

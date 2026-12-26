mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use common::fixture as res;
use tempfile::TempDir;

fn apkrs_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_apkrs"))
}

#[test]
fn cli_version_and_help_commands() {
    for flag in ["v", "version", "-version", "--version", "-V"] {
        let out = Command::new(apkrs_bin())
            .arg(flag)
            .output()
            .expect("run apkrs version");
        assert!(out.status.success(), "{flag} failed");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            env!("CARGO_PKG_VERSION")
        );
    }

    for sub in ["help", "d", "b", "if", "cf", "lf", "pr"] {
        let mut cmd = Command::new(apkrs_bin());
        cmd.arg(sub);
        if sub != "help" {
            cmd.arg("--help");
        }
        let out = cmd.output().expect("run help");
        assert!(out.status.success(), "help failed for {sub}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(&format!("apkrs {}", env!("CARGO_PKG_VERSION"))),
            "missing header for {sub}"
        );
    }
}

#[test]
fn cli_invalid_arguments_exit_with_error() {
    let cases: &[(&[&str], &str)] = &[
        (&["unknown-cmd"], "Unrecognized command"),
        (&["d"], "Input apk file was not specified"),
        (&["d", "--unknown-flag", "a.apk"], "Unrecognized option"),
        (&["d", "-j", "notanumber", "a.apk"], "Invalid value"),
        (&["b", "--unknown-flag"], "Unrecognized option"),
        (&["if"], "Input apk file was not specified"),
        (&["pr"], "Input arsc file was not specified"),
    ];

    for (args, expected_stderr) in cases {
        let out = Command::new(apkrs_bin())
            .args(*args)
            .output()
            .expect("run apkrs with invalid args");
        assert!(
            !out.status.success(),
            "expected failure for args {args:?}, got success"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_stderr),
            "expected stderr containing {expected_stderr:?} for {args:?}, got: {stderr}"
        );
    }
}

#[test]
fn cli_decode_build_flags_and_double_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let fw_dir = tmp.path().join("fw");
    let apk = res("issue636/issue636.apk");

    // 1. Decode with --no-debug-info, -j 4, -p fw_dir, -o out1
    let out1 = tmp.path().join("out1");
    let st = Command::new(apkrs_bin())
        .args([
            "d",
            "-f",
            "--no-debug-info",
            "-j",
            "4",
            "-p",
            fw_dir.to_str().unwrap(),
            "-o",
            out1.to_str().unwrap(),
            apk.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "decode failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert!(out1.join("AndroidManifest.xml").is_file());
    assert!(out1.join("apktool.yml").is_file());
    assert!(out1.join("smali").is_dir());

    // Without -f, re-decoding into existing non-empty directory must fail
    let st_no_f = Command::new(apkrs_bin())
        .args([
            "d",
            "-p",
            fw_dir.to_str().unwrap(),
            "-o",
            out1.to_str().unwrap(),
            apk.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!st_no_f.status.success());

    // 2. Decode --only-manifest
    let out_manifest = tmp.path().join("out_manifest");
    let st = Command::new(apkrs_bin())
        .args([
            "d",
            "-f",
            "-s",
            "--only-manifest",
            "-p",
            fw_dir.to_str().unwrap(),
            "-o",
            out_manifest.to_str().unwrap(),
            apk.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(st.status.success());
    assert!(out_manifest.join("AndroidManifest.xml").is_file());
    assert!(out_manifest.join("resources.arsc").is_file());
    assert!(out_manifest.join("classes.dex").is_file());
    assert!(!out_manifest.join("res").exists());
    assert!(!out_manifest.join("smali").exists());

    // 3. Build with --debuggable & --net-sec-conf
    let rebuilt = tmp.path().join("rebuilt.apk");
    let st = Command::new(apkrs_bin())
        .args([
            "b",
            "-f",
            "--debuggable",
            "--net-sec-conf",
            "-p",
            fw_dir.to_str().unwrap(),
            "-o",
            rebuilt.to_str().unwrap(),
            out1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert!(rebuilt.is_file());

    // 4. Second-generation decode of our rebuilt APK (validates DEX + ARSC + AXML integrity!)
    let out2 = tmp.path().join("out2");
    let st = Command::new(apkrs_bin())
        .args([
            "d",
            "-f",
            "-p",
            fw_dir.to_str().unwrap(),
            "-o",
            out2.to_str().unwrap(),
            rebuilt.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "second decode failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    let manifest2 = fs::read_to_string(out2.join("AndroidManifest.xml")).unwrap();
    assert!(manifest2.contains("android:debuggable=\"true\""));
    assert!(manifest2.contains("android:networkSecurityConfig=\"@xml/network_security_config\""));

    // 5. Build with --no-apk
    let st = Command::new(apkrs_bin())
        .args([
            "b",
            "-f",
            "--no-apk",
            "-p",
            fw_dir.to_str().unwrap(),
            out1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(st.status.success());
    assert!(out1.join("build/apk/classes.dex").is_file());
}

#[test]
fn cli_framework_lifecycle_and_publicize_resources() {
    let tmp = TempDir::new().unwrap();
    let fw_dir = tmp.path().join("fw");
    let fw_apk = res("framework/framework.apk");

    // install-framework
    let st = Command::new(apkrs_bin())
        .args([
            "if",
            "-p",
            fw_dir.to_str().unwrap(),
            "-t",
            "cli_tag",
            fw_apk.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(st.status.success());

    // list-frameworks
    let st = Command::new(apkrs_bin())
        .args(["lf", "-p", fw_dir.to_str().unwrap(), "-t", "cli_tag"])
        .output()
        .unwrap();
    assert!(st.status.success());
    let listed = String::from_utf8_lossy(&st.stdout);
    assert!(listed.contains("2-cli_tag.apk"), "got: {listed}");

    // clean-frameworks
    let st = Command::new(apkrs_bin())
        .args(["cf", "-p", fw_dir.to_str().unwrap(), "-t", "cli_tag"])
        .output()
        .unwrap();
    assert!(st.status.success());

    let st = Command::new(apkrs_bin())
        .args(["lf", "-p", fw_dir.to_str().unwrap(), "-a"])
        .output()
        .unwrap();
    assert!(st.status.success());
    assert!(String::from_utf8_lossy(&st.stdout).trim().is_empty());

    // publicize-resources on an extracted resources.arsc
    let arsc_path = tmp.path().join("resources.arsc");
    let zip = apkrs::zip::ZipArchive::open(&res("sparse/sparse.apk")).unwrap();
    let entry = zip.get_entry("resources.arsc").unwrap();
    zip.extract_entry_to(entry, &arsc_path).unwrap();
    let orig_len = fs::metadata(&arsc_path).unwrap().len();

    let st = Command::new(apkrs_bin())
        .args(["pr", arsc_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "publicize-resources failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(fs::metadata(&arsc_path).unwrap().len(), orig_len);
}

#[test]
fn cli_shared_library_flag_and_conflict_warnings() {
    let tmp = TempDir::new().unwrap();
    let fw_dir = tmp.path().join("fw");
    let lib_apk = res("shared_library/library.apk");
    let client_apk = res("shared_library/client.apk");
    let out_dir = tmp.path().join("client_out");

    let lib_arg = format!(
        "com.google.android.test.shared_library:{}",
        lib_apk.display()
    );
    let st = Command::new(apkrs_bin())
        .args([
            "d",
            "-f",
            "-p",
            fw_dir.to_str().unwrap(),
            "-l",
            &lib_arg,
            "-o",
            out_dir.to_str().unwrap(),
            client_apk.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "shared lib decode failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert!(out_dir.join("res/values/strings.xml").is_file());

    // Conflict warning check: -r with --only-manifest
    let conflict_out = tmp.path().join("conflict_out");
    let st = Command::new(apkrs_bin())
        .args([
            "d",
            "-f",
            "-r",
            "--only-manifest",
            "-p",
            fw_dir.to_str().unwrap(),
            "-o",
            conflict_out.to_str().unwrap(),
            res("sparse/sparse.apk").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(st.status.success());
    let stderr = String::from_utf8_lossy(&st.stderr);
    assert!(
        stderr.contains("Ignoring --only-manifest"),
        "expected conflict warning in stderr, got: {stderr}"
    );
}

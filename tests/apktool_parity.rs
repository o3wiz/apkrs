mod common;

use std::fs;
use std::path::Path;

use apkrs::config::{DecodeResolve, DecodeSources};
use apkrs::res::string_encoder::{
    encode_text_value, find_format_specifiers, normalize_format_specifiers,
};
use apkrs::res::string_pool::{ResText, decode_cesu8};
use apkrs::util::io::copy_directory;
use apkrs::zip::utils::normalize_for_fs;
use apkrs::{ApkBuilder, ApkDecoder, ApkFile, ApkInfo, Framework};
use common::{external_fixtures_root, fixture, make_config};
use tempfile::TempDir;

fn strip_newlines(s: &str) -> String {
    s.replace(['\r', '\n'], "")
}

#[test]
fn escape_xml_value_test() {
    let esc = |s: &str| encode_text_value(&ResText::Plain(s.to_string()));
    assert_eq!("foo", esc("foo"));
    assert_eq!("\"'foo'\"", esc("'foo'"));
    assert_eq!("\\\"foo\\\"", esc("\"foo\""));
    assert_eq!("foo&amp;bar", esc("foo&bar"));
    assert_eq!("&lt;foo>", esc("<foo>"));
    assert_eq!("&lt;![CDATA[foo]]&gt;", esc("<![CDATA[foo]]>"));
    assert_eq!("", esc("\u{0000}"));
}

#[test]
fn positional_specifiers_test() {
    assert_eq!("test", normalize_format_specifiers("test"));
    assert_eq!(
        "%1$s, %2$s, and 1 other.",
        normalize_format_specifiers("%s, %s, and 1 other.")
    );
    assert_eq!(
        "%1$s, %2$s and 1 other",
        normalize_format_specifiers("%1$s, %2$s and 1 other")
    );
    assert_eq!(
        "%1$s, %2$s, and %3$d other.",
        normalize_format_specifiers("%s, %s, and %d other.")
    );
    assert_eq!("%1$d%", normalize_format_specifiers("%d%"));
    assert_eq!(
        "%1$s, %2$s, 50%",
        normalize_format_specifiers("%s, %s, 50%")
    );
    let (seq, pos) = find_format_specifiers("foo %d bar %");
    assert_eq!(vec![4, 11], seq);
    assert!(pos.is_empty());
    assert_eq!(
        "%1$d item%nfor %2$s",
        normalize_format_specifiers("%d item%nfor %s")
    );
    assert_eq!("%1$s %<s %2$s", normalize_format_specifiers("%s %<s %s"));
}

#[test]
fn cesu8_surrogate_pair_test() {
    // U+1F600 GRINNING FACE encoded in CESU-8 (ED A0 BD ED B8 80)
    let cesu = [0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80];
    assert_eq!(decode_cesu8(&cesu).as_deref(), Some("😀"));
}

#[test]
fn zip_path_traversal_security_test() {
    assert!(normalize_for_fs("").is_err());
    assert!(normalize_for_fs("/etc/passwd").is_err());
    assert!(normalize_for_fs("../evil.txt").is_err());
    assert!(normalize_for_fs("a/../../evil.txt").is_err());
    assert!(normalize_for_fs("a/\0b").is_err());
    let expected_norm = if cfg!(windows) { r"a\b\c" } else { "a/b/c" };
    assert_eq!(normalize_for_fs("a/./b//c/").unwrap(), expected_norm);
}

#[test]
fn malicious_yaml_test() {
    let bad = "version: 0.1.0\napkFileName: ../evil.apk\n";
    assert!(ApkInfo::parse_str(bad).is_err());
}

#[test]
fn external_entity_doctype_rejected_test() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("doctype");
    copy_directory(&fixture("doctype"), &dir).unwrap();
    let cfg = make_config(tmp.path());
    let res = ApkBuilder::new(&dir, cfg).unwrap().build(None);
    assert!(res.is_err(), "DOCTYPE should have been rejected");
}

#[test]
fn default_baksmali_variable_issue1481_test() {
    let tmp = TempDir::new().unwrap();
    let orig = tmp.path().join("issue1481-orig");
    let decoded = tmp.path().join("issue1481-new");
    copy_directory(&fixture("issue1481"), &orig).unwrap();

    let cfg = make_config(tmp.path());
    let jar = tmp.path().join("issue1481.jar");
    ApkBuilder::new(&orig, cfg.clone())
        .unwrap()
        .build(Some(&jar))
        .unwrap();
    ApkDecoder::new(&jar, cfg)
        .unwrap()
        .decode(&decoded)
        .unwrap();

    let expected = concat!(
        ".class public final Lcom/ibotpeaches/issue1481/BuildConfig;\n",
        ".super Ljava/lang/Object;\n",
        ".source \"BuildConfig.java\"\n",
        "\n\n# static fields\n",
        ".field public static final APPLICATION_ID:Ljava/lang/String; = \"com.ibotpeaches.issue1481\"\n\n",
        ".field public static final BUILD_TYPE:Ljava/lang/String; = \"debug\"\n\n",
        ".field public static final DEBUG:Z\n\n",
        ".field public static final FLAVOR:Ljava/lang/String; = \"\"\n\n",
        ".field public static final VERSION_CODE:I = 0x1\n\n",
        ".field public static final VERSION_NAME:Ljava/lang/String; = \"1.0\"\n",
        "\n\n# direct methods\n",
        ".method static constructor <clinit>()V\n",
        "    .locals 1\n\n",
        "    .prologue\n",
        "    .line 7\n",
        "    const-string v0, \"true\"\n\n",
        "    invoke-static {v0}, Ljava/lang/Boolean;->parseBoolean(Ljava/lang/String;)Z\n\n",
        "    move-result v0\n\n",
        "    sput-boolean v0, Lcom/ibotpeaches/issue1481/BuildConfig;->DEBUG:Z\n\n",
        "    return-void\n",
        ".end method\n\n",
        ".method public constructor <init>()V\n",
        "    .locals 0\n\n",
        "    .prologue\n",
        "    .line 6\n",
        "    invoke-direct {p0}, Ljava/lang/Object;-><init>()V\n\n",
        "    return-void\n",
        ".end method"
    );

    let obtained =
        fs::read_to_string(decoded.join("smali/com/ibotpeaches/issue1481/BuildConfig.smali"))
            .unwrap();
    assert_eq!(strip_newlines(expected), strip_newlines(&obtained));
}

#[test]
fn dex_static_field_value_issue2543_test() {
    let tmp = TempDir::new().unwrap();
    let orig = tmp.path().join("issue2543-orig");
    let decoded = tmp.path().join("issue2543-new");
    copy_directory(&fixture("issue2543"), &orig).unwrap();

    let mut cfg = make_config(tmp.path());
    cfg.baksmali_debug_mode = false;
    let jar = tmp.path().join("issue2543.jar");
    ApkBuilder::new(&orig, cfg.clone())
        .unwrap()
        .build(Some(&jar))
        .unwrap();
    ApkDecoder::new(&jar, cfg)
        .unwrap()
        .decode(&decoded)
        .unwrap();

    let expected = concat!(
        ".class public LHelloWorld;\n",
        ".super Ljava/lang/Object;\n",
        "\n\n# static fields\n",
        ".field private static b:Z = false\n\n",
        ".field private static c:Z = true\n",
        "\n\n# direct methods\n",
        ".method public static main([Ljava/lang/String;)V\n",
        "    .locals 1\n\n",
        "    return-void\n",
        ".end method"
    );

    let obtained = fs::read_to_string(decoded.join("smali/HelloWorld.smali")).unwrap();
    assert_eq!(strip_newlines(expected), strip_newlines(&obtained));
}

#[test]
fn build_and_decode_testapp_full_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let orig = tmp.path().join("testapp-orig");
    let decoded = tmp.path().join("testapp-new");
    copy_directory(&fixture("testapp"), &orig).unwrap();

    let cfg = make_config(tmp.path());
    let apk = tmp.path().join("testapp.apk");
    ApkBuilder::new(&orig, cfg.clone())
        .unwrap()
        .build(Some(&apk))
        .unwrap();
    ApkDecoder::new(&apk, cfg.clone())
        .unwrap()
        .decode(&decoded)
        .unwrap();

    // Verify metadata
    let info = ApkInfo::load(&decoded.join("apktool.yml")).unwrap();
    assert_eq!(info.version.as_deref(), Some(apkrs::VERSION));
    assert!(info.feature_flags.contains("brut.feature.permission"));
    assert!(info.feature_flags.contains("brut.feature.activity"));
    assert!(!info.do_not_compress.contains(&"jpg".to_string()));
    assert!(
        info.do_not_compress
            .contains(&"assets/0byte_file.jpg".to_string())
    );

    // Verify stored mp3
    let apk_file = ApkFile::open(&apk).unwrap();
    assert!(apk_file.get_entry("res/raw/rain.mp3").unwrap().is_stored());

    // Verify key decoded files exist
    assert!(decoded.join("AndroidManifest.xml").is_file());
    assert!(decoded.join("res/values/public.xml").is_file());
    assert!(decoded.join("res/values/overlayable.xml").is_file());
    assert!(decoded.join("res/values/attrs.xml").is_file());
    assert!(decoded.join("res/values-neuter/strings.xml").is_file());
    assert!(decoded.join("res/values-feminine/strings.xml").is_file());
    assert!(
        decoded
            .join("res/values-b+ast+Latn+IT+arevela/strings.xml")
            .is_file()
    );
    assert!(
        decoded
            .join("res/drawable/$avd_hide_password__0.xml")
            .is_file()
    );
    assert!(decoded.join("res/font/lobster.xml").is_file());
    assert!(decoded.join("res/font/lobster_regular.otf").is_file());
    assert!(!decoded.join("res/values/fonts.xml").is_file());
    assert!(decoded.join("smali/HelloWorld.smali").is_file());
    assert!(decoded.join("smali/MainActivity.smali").is_file());
    assert!(
        decoded
            .join("smali_classes2/HelloDualDexSupport.smali")
            .is_file()
    );
    assert!(
        decoded
            .join("smali_classes3/HelloTripleDexSupport.smali")
            .is_file()
    );

    // Verify 9-patch image pixel parity (including npTc & npLb optical bounds!)
    let check_png_exact = |rel: &str| {
        let orig_px = decode_rgba(&orig.join(rel));
        let new_px = decode_rgba(&decoded.join(rel));
        assert_eq!(orig_px.0, new_px.0, "width mismatch for {rel}");
        assert_eq!(orig_px.1, new_px.1, "height mismatch for {rel}");
        assert_eq!(orig_px.2, new_px.2, "pixel mismatch for {rel}");
    };
    check_png_exact("res/drawable-xxhdpi/textfield_activated_holo_dark.9.png");

    // Verify rebuilt APK can ALSO be rebuilt a second time cleanly!
    let apk2 = tmp.path().join("testapp2.apk");
    ApkBuilder::new(&decoded, cfg)
        .unwrap()
        .build(Some(&apk2))
        .unwrap();
    assert!(apk2.is_file());
}

fn decode_rgba(path: &Path) -> (u32, u32, Vec<u8>) {
    let data = fs::read(path).unwrap();
    let mut dec = png::Decoder::new(std::io::Cursor::new(&data));
    dec.set_transformations(
        png::Transformations::EXPAND | png::Transformations::STRIP_16 | png::Transformations::ALPHA,
    );
    let mut r = dec.read_info().unwrap();
    let mut buf = vec![0u8; r.output_buffer_size().unwrap()];
    let info = r.next_frame(&mut buf).unwrap();
    buf.truncate(info.buffer_size());
    (info.width, info.height, buf)
}

#[test]
fn reference_version_code_issue1234_test() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("out");
    let cfg = make_config(tmp.path());
    ApkDecoder::new(&fixture("issue1234/issue1234.apk"), cfg)
        .unwrap()
        .decode(&out)
        .unwrap();
    let info = ApkInfo::load(&out.join("apktool.yml")).unwrap();
    assert_eq!(info.version_info.version_name.as_deref(), Some("v1.0.0"));
}

#[test]
fn dynamic_dex_full_and_main_test() {
    let tmp = TempDir::new().unwrap();
    let apk = fixture("dynamic_dex/dynamic_dex.apk");

    // Main classes only
    let mut cfg = make_config(tmp.path());
    cfg.decode_sources = DecodeSources::OnlyMainClasses;
    let out_main = tmp.path().join("out-main");
    ApkDecoder::new(&apk, cfg.clone())
        .unwrap()
        .decode(&out_main)
        .unwrap();
    ApkBuilder::new(&out_main, cfg)
        .unwrap()
        .build(None)
        .unwrap();

    // All sources (-a)
    let mut cfg_full = make_config(tmp.path());
    cfg_full.decode_sources = DecodeSources::Full;
    let out_full = tmp.path().join("out-full");
    ApkDecoder::new(&apk, cfg_full.clone())
        .unwrap()
        .decode(&out_full)
        .unwrap();
    ApkBuilder::new(&out_full, cfg_full)
        .unwrap()
        .build(None)
        .unwrap();
}

#[test]
fn framework_install_list_clean_test() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = make_config(tmp.path());
    cfg.framework_tag = Some("testtag".to_string());
    let fw = Framework::new(cfg.clone());
    let installed = fw.install(&fixture("framework/framework.apk")).unwrap();
    assert!(installed.is_file());
    let list = fw.list_directory().unwrap();
    assert_eq!(list.len(), 1);
    fw.clean_directory().unwrap();
    assert!(fw.list_directory().unwrap().is_empty());
}

#[test]
fn empty_9patch_decode_test() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("empty_9patch_out");
    let cfg = make_config(tmp.path());
    ApkDecoder::new(&fixture("empty_9patch/empty_9patch.apk"), cfg)
        .unwrap()
        .decode(&out)
        .unwrap();
    let png = out.join("res/drawable-xhdpi/empty.9.png");
    assert!(png.is_file());
    assert_eq!(fs::metadata(&png).unwrap().len(), 0);
}

#[test]
fn real_world_issue_apks_decode_and_rebuild_test() {
    let apks = [
        "issue636/issue636.apk",
        "issue1157/issue1157.apk",
        "issue1170/issue1170.apk",
        "issue1244/issue1244.apk",
        "issue1264/issue1264.apk",
        "issue1456/issue1456.apk",
        "issue1589/issue1589.apk",
        "issue1594/not_sparse.apk",
        "issue1594/sparse.apk",
        "issue1680/issue1680.apk",
        "issue1730/issue1730.apk",
        "issue3366/issue3366.apk",
        "sparse/sparse.apk",
        "sparse/not-sparse.apk",
        "unknown_compression/unknown_compression.apk",
    ];

    let tmp = TempDir::new().unwrap();
    let mut failures = Vec::new();
    for (idx, rel) in apks.iter().enumerate() {
        let apk_path = fixture(rel);
        let out_dir = tmp.path().join(format!("apk_{idx}"));
        let cfg = make_config(tmp.path());
        if let Err(e) = ApkDecoder::new(&apk_path, cfg.clone()).and_then(|d| d.decode(&out_dir)) {
            failures.push(format!("DECODE {rel}: {e}"));
            continue;
        }
        let rebuilt = tmp.path().join(format!("rebuilt_{idx}.apk"));
        if let Err(e) = ApkBuilder::new(&out_dir, cfg).and_then(|b| b.build(Some(&rebuilt))) {
            failures.push(format!("REBUILD {rel}: {e}"));
            continue;
        }
        if !rebuilt.is_file() {
            failures.push(format!("MISSING {rel}"));
        }
    }
    assert!(
        failures.is_empty(),
        "Failures across real-world APKs:\n{}",
        failures.join("\n")
    );
}

#[test]
#[ignore = "requires APKTOOL_TEST_RESOURCES pointing to an external Apktool test resources directory"]
fn external_large_apktool_corpus_decode_and_rebuild_test() {
    let root = external_fixtures_root().expect(
        "Set APKTOOL_TEST_RESOURCES to an Apktool brut.apktool/apktool-lib/src/test/resources directory",
    );
    let apks = [
        "issue767/issue767.apk",
        "issue1498/issue1498.apk",
        "issue1605/issue1605.apk",
        "issue1994/issue1994.apk",
        "issue2701/issue2701.apk",
        "issue3533/issue3533.apk",
        "issue3705/issue3705.apk",
        "protected_chunks/protected_chunks.apk",
    ];

    let tmp = TempDir::new().unwrap();
    let mut failures = Vec::new();
    for (idx, rel) in apks.iter().enumerate() {
        let apk_path = root.join(rel);
        let out_dir = tmp.path().join(format!("ext_apk_{idx}"));
        let cfg = make_config(tmp.path());
        if let Err(e) = ApkDecoder::new(&apk_path, cfg.clone()).and_then(|d| d.decode(&out_dir)) {
            failures.push(format!("DECODE {rel}: {e}"));
            continue;
        }
        let rebuilt = tmp.path().join(format!("ext_rebuilt_{idx}.apk"));
        if let Err(e) = ApkBuilder::new(&out_dir, cfg).and_then(|b| b.build(Some(&rebuilt))) {
            failures.push(format!("REBUILD {rel}: {e}"));
            continue;
        }
        if !rebuilt.is_file() {
            failures.push(format!("MISSING {rel}"));
        }
    }
    assert!(
        failures.is_empty(),
        "Failures across external corpus APKs:\n{}",
        failures.join("\n")
    );
}

#[test]
fn arbitrary_write_security_apk_test() {
    let tmp = TempDir::new().unwrap();
    let out = tmp.path().join("safe_out");
    let cfg = make_config(tmp.path());
    ApkDecoder::new(&fixture("arbitrary_write/GHSA-2hqv-2xv4-5h5w.apk"), cfg)
        .unwrap()
        .decode(&out)
        .unwrap();
    // Ensure nothing escaped out into tmp.path()
    let mut entries: Vec<String> = fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert!(
        entries.iter().all(|n| n == "safe_out" || n == "framework"),
        "Unexpected escaped files: {:?}",
        entries
    );
}

#[test]
fn build_and_decode_jar_test() {
    let tmp = TempDir::new().unwrap();
    let orig = tmp.path().join("testjar-orig");
    let decoded = tmp.path().join("testjar-new");
    copy_directory(&fixture("testjar"), &orig).unwrap();
    let cfg = make_config(tmp.path());
    let jar = tmp.path().join("testjar.jar");
    ApkBuilder::new(&orig, cfg.clone())
        .unwrap()
        .build(Some(&jar))
        .unwrap();
    ApkDecoder::new(&jar, cfg)
        .unwrap()
        .decode(&decoded)
        .unwrap();
    assert!(decoded.join("smali/Test.smali").is_file());
}

#[test]
fn issue2836_lazy_resolve_test() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = make_config(tmp.path());
    cfg.decode_resolve = DecodeResolve::Lazy;
    let out = tmp.path().join("out");
    ApkDecoder::new(&fixture("issue2836/issue2836.apk"), cfg)
        .unwrap()
        .decode(&out)
        .unwrap();
    assert!(out.join("AndroidManifest.xml").is_file());
}

#[test]
fn shared_library_decode_and_build_test() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = make_config(tmp.path());
    cfg.library_files.insert(
        "com.google.android.test.shared_library".to_string(),
        vec![
            fixture("shared_library/library.apk")
                .to_string_lossy()
                .into_owned(),
        ],
    );
    let out = tmp.path().join("client_out");
    ApkDecoder::new(&fixture("shared_library/client.apk"), cfg.clone())
        .unwrap()
        .decode(&out)
        .unwrap();
    let rebuilt = tmp.path().join("client_rebuilt.apk");
    ApkBuilder::new(&out, cfg)
        .unwrap()
        .build(Some(&rebuilt))
        .unwrap();
    assert!(rebuilt.is_file());
}

#[test]
fn debuggable_and_net_sec_conf_test() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("netconf");
    copy_directory(&fixture("network_config/none"), &dir).unwrap();
    let mut cfg = make_config(tmp.path());
    cfg.debuggable = true;
    cfg.net_sec_conf = true;
    let out_apk = tmp.path().join("netconf.apk");
    ApkBuilder::new(&dir, cfg.clone())
        .unwrap()
        .build(Some(&out_apk))
        .unwrap();

    let decoded = tmp.path().join("netconf_dec");
    ApkDecoder::new(&out_apk, cfg)
        .unwrap()
        .decode(&decoded)
        .unwrap();
    let manifest = fs::read_to_string(decoded.join("AndroidManifest.xml")).unwrap();
    assert!(
        manifest.contains("android:debuggable=\"true\""),
        "manifest: {manifest}"
    );
    assert!(
        manifest.contains("android:networkSecurityConfig=\"@xml/network_security_config\""),
        "manifest: {manifest}"
    );
    assert!(
        decoded
            .join("res/xml/network_security_config.xml")
            .is_file()
    );
}

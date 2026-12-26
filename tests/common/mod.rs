use std::path::{Path, PathBuf};

use apkrs::config::Config;

/// Returns the root directory of the repository-bundled test fixtures (`tests/fixtures`).
pub fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

/// Resolves a relative path inside the repository-bundled `tests/fixtures` directory.
pub fn fixture(rel: &str) -> PathBuf {
    let path = fixtures_root().join(rel);
    assert!(
        path.exists(),
        "Missing bundled test fixture: {} (resolved to {})",
        rel,
        path.display()
    );
    path
}

/// Returns the optional external Apktool test resources directory configured via
/// the `APKTOOL_TEST_RESOURCES` environment variable.
#[allow(dead_code)]
pub fn external_fixtures_root() -> Option<PathBuf> {
    std::env::var_os("APKTOOL_TEST_RESOURCES")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Builds a `Config` isolated to a temporary framework directory.
#[allow(dead_code)]
pub fn make_config(tmp: &Path) -> Config {
    let mut cfg = Config::new(apkrs::VERSION);
    cfg.framework_directory = Some(tmp.join("framework").to_string_lossy().into_owned());
    cfg
}

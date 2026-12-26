use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use parking_lot::Mutex;
use sha1::{Digest, Sha1};

use crate::config::Config;
use crate::error::{ApktoolError, Result};
use crate::log_d;
use crate::log_w;
use crate::meta::ApkInfo;
use crate::res::framework::Framework;
use crate::res::table::{APP_PACKAGE_ID, SYS_PACKAGE_ID};

#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
static EMBEDDED_AAPT2: &[u8] = include_bytes!("../../prebuilt/macosx/aapt2");
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
static EMBEDDED_AAPT2: &[u8] = include_bytes!("../../prebuilt/linux/aapt2");
#[cfg(all(
    target_os = "windows",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
static EMBEDDED_AAPT2: &[u8] = include_bytes!("../../prebuilt/windows/aapt2.exe");

static CACHED_AAPT2_PATH: OnceLock<PathBuf> = OnceLock::new();
static AAPT2_EXTRACT_LOCK: Mutex<()> = Mutex::new(());

pub struct AaptManager;

impl AaptManager {
    pub fn binary_name() -> &'static str {
        "aapt2"
    }

    /// Extracts the embedded `aapt2` binary once into a content-hashed path in the OS temp dir,
    /// avoiding repeated multi-megabyte copies while remaining safe across threads and processes.
    pub fn get_binary_file() -> Result<PathBuf> {
        if let Some(p) = CACHED_AAPT2_PATH.get()
            && p.is_file()
        {
            return Ok(p.clone());
        }

        #[cfg(not(target_pointer_width = "64"))]
        return Err(ApktoolError::msg(
            "aapt2 binaries are not available for 32-bit platforms.",
        ));

        #[cfg(not(any(
            all(
                target_os = "macos",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ),
            all(target_os = "linux", target_arch = "x86_64"),
            all(
                target_os = "windows",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )))]
        return Err(ApktoolError::msg(format!(
            "No embedded aapt2 binary for platform {}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )));

        #[cfg(any(
            all(
                target_os = "macos",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ),
            all(target_os = "linux", target_arch = "x86_64"),
            all(
                target_os = "windows",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        ))]
        {
            let _guard = AAPT2_EXTRACT_LOCK.lock();
            if let Some(p) = CACHED_AAPT2_PATH.get()
                && p.is_file()
            {
                return Ok(p.clone());
            }

            let digest = Sha1::digest(EMBEDDED_AAPT2);
            let short_hash = format!(
                "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
            );
            let ext = if cfg!(windows) { ".exe" } else { "" };
            let tmp_dir = std::env::temp_dir();
            let dest = tmp_dir.join(format!("apkrs_aapt2_{short_hash}{ext}"));
            let expected_len = EMBEDDED_AAPT2.len() as u64;

            let needs_write = !dest.is_file()
                || fs::metadata(&dest).map(|m| m.len()).unwrap_or(0) != expected_len;
            if needs_write {
                let mut tmp = tempfile::Builder::new()
                    .prefix(&format!("apkrs_aapt2_{short_hash}_"))
                    .suffix(ext)
                    .tempfile_in(&tmp_dir)?;
                tmp.write_all(EMBEDDED_AAPT2)?;
                tmp.flush()?;
                Self::set_executable(tmp.path())?;
                // Close the write handle before persisting to prevent ETXTBSY on Linux
                // and sharing violations on Windows.
                let temp_path = tmp.into_temp_path();
                match temp_path.persist_noclobber(&dest) {
                    Ok(()) => {}
                    Err(err) => {
                        let existing_ok = dest.is_file()
                            && fs::metadata(&dest).map(|m| m.len()).unwrap_or(0) == expected_len;
                        if !existing_ok {
                            err.path.persist(&dest).map_err(|e| e.error)?;
                        }
                    }
                }
            }
            Self::set_executable(&dest)?;
            let _ = CACHED_AAPT2_PATH.set(dest.clone());
            Ok(dest)
        }
    }

    fn set_executable(bin_file: &Path) -> Result<()> {
        if !bin_file.is_file() {
            return Err(ApktoolError::msg(format!(
                "Could not read aapt binary: {}",
                bin_file.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(bin_file)?.permissions();
            let mode = perms.mode();
            if (mode & 0o100) == 0 {
                perms.set_mode(mode | 0o755);
                fs::set_permissions(bin_file, perms)?;
            }
        }
        Ok(())
    }

    pub fn get_binary_version(bin_file: &Path) -> Result<u32> {
        Self::set_executable(bin_file)?;
        let output = Command::new(bin_file)
            .arg("version")
            .output()
            .map_err(|e| {
                ApktoolError::msg(format!(
                    "Could not execute aapt binary: {}: {}",
                    bin_file.display(),
                    e
                ))
            })?;
        let combined = if !output.stdout.is_empty() {
            String::from_utf8_lossy(&output.stdout).into_owned()
        } else {
            String::from_utf8_lossy(&output.stderr).into_owned()
        };
        Self::version_from_string(combined.trim())
    }

    pub fn version_from_string(version_str: &str) -> Result<u32> {
        if version_str.starts_with("Android Asset Packaging Tool (aapt) 2:")
            || version_str.starts_with("Android Asset Packaging Tool (aapt) 2.")
        {
            return Ok(2);
        }
        if version_str.starts_with("Android Asset Packaging Tool, v0.") {
            return Ok(1);
        }
        Err(ApktoolError::msg(format!(
            "Could not identify aapt binary version: {version_str}"
        )))
    }
}

pub struct AaptInvoker<'a> {
    apk_info: &'a ApkInfo,
    config: &'a Config,
}

impl<'a> AaptInvoker<'a> {
    pub fn new(apk_info: &'a ApkInfo, config: &'a Config) -> Self {
        Self { apk_info, config }
    }

    pub fn invoke(
        &self,
        out_file: &Path,
        manifest: Option<&Path>,
        res_dir: Option<&Path>,
    ) -> Result<()> {
        let bin_file = match self.config.aapt_binary.as_deref() {
            Some(p) if !p.is_empty() => PathBuf::from(p),
            _ => match AaptManager::get_binary_file() {
                Ok(p) => p,
                Err(e) => {
                    log_w!(
                        "{}: {} (defaulting to $PATH binary)",
                        AaptManager::binary_name(),
                        e
                    );
                    PathBuf::from(AaptManager::binary_name())
                }
            },
        };

        let mut res_zip: Option<PathBuf> = None;

        if let Some(res_dir) = res_dir {
            let rz = res_dir
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("build")
                .join("resources.zip");
            if rz.exists() {
                fs::remove_file(&rz)?;
            }
            if let Some(p) = rz.parent() {
                fs::create_dir_all(p)?;
            }

            let mut args: Vec<String> = Vec::with_capacity(16);
            args.push("compile".to_string());
            if self.config.verbose {
                args.push("-v".to_string());
            }
            args.push("-o".to_string());
            args.push(rz.to_string_lossy().into_owned());
            args.push("--dir".to_string());
            args.push(res_dir.to_string_lossy().into_owned());
            args.push("--legacy".to_string());
            if self.config.no_crunch {
                args.push("--no-crunch".to_string());
            }
            if !self.apk_info.feature_flags.is_empty() {
                let flags: Vec<String> = self
                    .apk_info
                    .feature_flags
                    .iter()
                    .map(|f| format!("{f}=true"))
                    .collect();
                args.push("--feature-flags".to_string());
                args.push(flags.join(","));
            }

            run_command(&bin_file, &args)?;
            log_d!("aapt2 compile command ran: {:?} {:?}", bin_file, args);
            res_zip = Some(rz);
        }

        let Some(manifest) = manifest else {
            return Ok(());
        };

        let mut args: Vec<String> = Vec::with_capacity(32);
        args.push("link".to_string());
        if self.config.verbose {
            args.push("-v".to_string());
        }
        args.push("-o".to_string());
        args.push(out_file.to_string_lossy().into_owned());
        args.push("--manifest".to_string());
        args.push(manifest.to_string_lossy().into_owned());

        let res_info = &self.apk_info.resources_info;
        let pkg_id = res_info.package_id_or_neg1();
        if pkg_id >= 0 {
            if pkg_id == 0 {
                args.push("--shared-lib".to_string());
            } else if pkg_id > SYS_PACKAGE_ID as i32 {
                args.push("--package-id".to_string());
                args.push(pkg_id.to_string());
                if pkg_id < APP_PACKAGE_ID as i32 {
                    args.push("--allow-reserved-package-id".to_string());
                }
            }
        }
        if let Some(ref pkg_name) = res_info.package_name {
            args.push("--rename-resources-package".to_string());
            args.push(pkg_name.clone());
        }
        if res_info.is_sparse_entries() {
            args.push("--enable-sparse-encoding".to_string());
        }
        if res_info.is_compact_entries() {
            args.push("--enable-compact-entries".to_string());
        }
        if res_info.is_keep_raw_values() {
            args.push("--keep-raw-values".to_string());
        }
        if !self.apk_info.feature_flags.is_empty() {
            let flags: Vec<String> = self
                .apk_info
                .feature_flags
                .iter()
                .map(|f| format!("{f}=true"))
                .collect();
            args.push("--feature-flags".to_string());
            args.push(flags.join(","));
        }

        // Disable automatic changes.
        args.push("--no-auto-version".to_string());
        args.push("--no-version-vectors".to_string());
        args.push("--no-version-transitions".to_string());
        args.push("--no-resource-deduping".to_string());
        args.push("--no-compile-sdk-metadata".to_string());
        args.push("--warn-manifest-validation".to_string());

        for inc in self.get_include_files()? {
            args.push("-I".to_string());
            args.push(inc.to_string_lossy().into_owned());
        }
        if let Some(ref rz) = res_zip {
            args.push(rz.to_string_lossy().into_owned());
        }

        run_command(&bin_file, &args)?;
        log_d!("aapt2 link command ran: {:?} {:?}", bin_file, args);
        Ok(())
    }

    fn get_include_files(&self) -> Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        let uf = &self.apk_info.uses_framework;
        if !uf.ids.is_empty() {
            let fw = Framework::new(self.config.clone());
            for &id in &uf.ids {
                files.push(fw.get_file(id as u32, uf.tag.as_deref())?);
            }
        }
        for lib_name in &self.apk_info.uses_library {
            if let Some(lib_paths) = self.config.library_files.get(lib_name) {
                for p in lib_paths {
                    files.push(PathBuf::from(p));
                }
            } else {
                log_w!("Shared library was not provided: {}", lib_name);
            }
        }
        Ok(files)
    }
}

fn run_command(bin: &Path, args: &[String]) -> Result<()> {
    let output = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| ApktoolError::msg(format!("Could not execute {}: {}", bin.display(), e)))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stderr.lines() {
            log_w!("{}", line);
        }
        return Err(ApktoolError::msg(format!(
            "brut.common.BrutException: could not exec (exit code = {}): {} {:?}\n{}{}",
            output.status.code().unwrap_or(-1),
            bin.display(),
            args,
            stderr,
            stdout
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aapt_version_strings() {
        assert_eq!(
            AaptManager::version_from_string("Android Asset Packaging Tool (aapt) 2.20-eng.202612")
                .unwrap(),
            2
        );
        assert_eq!(
            AaptManager::version_from_string("Android Asset Packaging Tool (aapt) 2:19").unwrap(),
            2
        );
        assert_eq!(
            AaptManager::version_from_string("Android Asset Packaging Tool, v0.2").unwrap(),
            1
        );
        assert!(AaptManager::version_from_string("unknown tool 1.0").is_err());
    }

    #[test]
    fn concurrent_embedded_aapt2_extraction_succeeds() {
        let handles: Vec<_> = (0..4)
            .map(|_| std::thread::spawn(AaptManager::get_binary_file))
            .collect();
        let mut paths = Vec::new();
        for handle in handles {
            let path = handle.join().unwrap().unwrap();
            assert!(path.is_file());
            paths.push(path);
        }
        assert!(paths.windows(2).all(|w| w[0] == w[1]));
    }
}

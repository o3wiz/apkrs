use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use crate::config::Config;
use crate::error::{ApktoolError, Result};
use crate::log_d;
use crate::log_w;
use crate::meta::ApkInfo;
use crate::res::framework::Framework;
use crate::res::table::{APP_PACKAGE_ID, SYS_PACKAGE_ID};

#[cfg(target_os = "macos")]
static EMBEDDED_AAPT2: &[u8] = include_bytes!("../../prebuilt/macosx/aapt2");
#[cfg(target_os = "linux")]
static EMBEDDED_AAPT2: &[u8] = include_bytes!("../../prebuilt/linux/aapt2");
#[cfg(target_os = "windows")]
static EMBEDDED_AAPT2: &[u8] = include_bytes!("../../prebuilt/windows/aapt2.exe");

static CACHED_AAPT2_PATH: OnceLock<PathBuf> = OnceLock::new();

pub struct AaptManager;

impl AaptManager {
    pub fn binary_name() -> &'static str {
        "aapt2"
    }

    /// Extracts the embedded `aapt2` binary ONCE into a version+hash-keyed path in the OS temp dir,
    /// avoiding Java Apktool's expensive 9.6MB copy on every single invocation!
    pub fn get_binary_file() -> Result<PathBuf> {
        if let Some(p) = CACHED_AAPT2_PATH.get() {
            if p.is_file() {
                return Ok(p.clone());
            }
        }

        #[cfg(not(target_pointer_width = "64"))]
        return Err(ApktoolError::msg(
            "aapt2 binaries are not available for 32-bit platforms.",
        ));

        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        return Err(ApktoolError::msg(format!(
            "Could not identify platform: {}",
            std::env::consts::OS
        )));

        #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
        {
            let mut sha = sha1_smol::Sha1::new();
            sha.update(EMBEDDED_AAPT2);
            let digest = sha.digest().to_string();
            let short_hash = &digest[..12];
            let ext = if cfg!(windows) { ".exe" } else { "" };
            let dest = std::env::temp_dir().join(format!("apkrs_aapt2_{short_hash}{ext}"));

            if !dest.is_file()
                || fs::metadata(&dest).map(|m| m.len()).unwrap_or(0) != EMBEDDED_AAPT2.len() as u64
            {
                let tmp = std::env::temp_dir().join(format!(
                    "apkrs_aapt2_{short_hash}_{}.tmp{ext}",
                    std::process::id()
                ));
                fs::write(&tmp, EMBEDDED_AAPT2)?;
                Self::set_executable(&tmp)?;
                // Atomic rename (on Windows, remove existing if needed).
                if fs::rename(&tmp, &dest).is_err() {
                    let _ = fs::remove_file(&tmp);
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
    let output = Command::new(bin).args(args).output().map_err(|e| {
        ApktoolError::msg(format!(
            "Could not execute {}: {}",
            bin.display(),
            e
        ))
    })?;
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

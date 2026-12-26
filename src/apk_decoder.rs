use std::fs;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::apk_file::ApkFile;
use crate::config::Config;
use crate::dex::SmaliDecoder;
use crate::error::{ApktoolError, Result};
use crate::log_i;
use crate::res::decoder::ResDecoder;
use crate::util::io::{delete_directory, get_file_extension_str, is_non_empty_directory};

pub const RAW_DIRS: &[&str] = &["assets", "lib"];

const NO_COMPRESS_EXTS: &[&str] = &[
    "dex", "arsc", "so", "jpg", "jpeg", "png", "gif", "wav", "mp2", "mp3", "ogg", "aac", "mpg",
    "mpeg", "mid", "midi", "smf", "jet", "rtttl", "imy", "xmf", "mp4", "m4a", "m4v", "3gp",
    "3gpp", "3g2", "3gpp2", "amr", "awb", "wma", "wmv", "webm", "webp", "mkv",
];

pub struct ApkDecoder {
    apk_path: PathBuf,
    config: Config,
}

impl ApkDecoder {
    pub fn new(apk_file: &Path, config: Config) -> Result<Self> {
        if !apk_file.is_file() || fs::File::open(apk_file).is_err() {
            return Err(ApktoolError::InFileNotFound(apk_file.to_path_buf()));
        }
        Ok(Self {
            apk_path: apk_file.to_path_buf(),
            config,
        })
    }

    pub fn decode(&self, out_dir: &Path) -> Result<()> {
        let apk_file = ApkFile::open(&self.apk_path)?;

        // Check destination without following symlinks (matches LinkOption.NOFOLLOW_LINKS)
        if let Ok(meta) = fs::symlink_metadata(out_dir) {
            if meta.file_type().is_dir() {
                if !self.config.forced && is_non_empty_directory(out_dir) {
                    return Err(ApktoolError::OutDirExists(out_dir.to_path_buf()));
                }
                delete_directory(out_dir)?;
            } else {
                if !self.config.forced {
                    return Err(ApktoolError::OutDirExists(out_dir.to_path_buf()));
                }
                let _ = fs::remove_file(out_dir);
            }
        }
        fs::create_dir_all(out_dir)?;

        let apk_name = self
            .apk_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let threads_msg = if self.config.jobs > 1 {
            format!(" with {} threads", self.config.jobs)
        } else {
            String::new()
        };
        log_i!(
            "Using Apktool {} on {}{}",
            self.config.version,
            apk_name,
            threads_msg
        );

        let jobs = self.config.jobs.max(1);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build()
            .map_err(|e| ApktoolError::msg(format!("Failed to create thread pool: {e}")))?;

        pool.install(|| self.decode_in_pool(&apk_file, out_dir))
    }

    fn decode_in_pool(&self, apk_file: &ApkFile, out_dir: &Path) -> Result<()> {
        let smali_decoder = if !self.config.is_decode_sources_none() {
            Some(SmaliDecoder::new(apk_file, self.config.baksmali_debug_mode))
        } else {
            None
        };
        let mut res_decoder = if !self.config.is_decode_resources_none() {
            Some(ResDecoder::new(apk_file, self.config.clone()))
        } else {
            None
        };

        // Run DEX decoding AND resource/manifest decoding concurrently via Rayon!
        let (src_res, res_res) = rayon::join(
            || self.decode_sources(apk_file, smali_decoder.as_ref(), out_dir),
            || -> Result<()> {
                self.decode_resources(apk_file, res_decoder.as_mut(), out_dir)?;
                self.decode_manifest(apk_file, res_decoder.as_mut(), out_dir)?;
                Ok(())
            },
        );
        src_res?;
        res_res?;

        let dex_files = smali_decoder
            .as_ref()
            .map(|d| d.dex_files())
            .unwrap_or_default();
        let res_file_map: FxHashMap<String, String> = res_decoder
            .as_ref()
            .map(|d| d.res_file_map().clone())
            .unwrap_or_default();

        self.copy_original_files(apk_file, out_dir);
        self.copy_raw_files(apk_file, out_dir, &dex_files, &res_file_map);
        self.copy_unknown_files(apk_file, out_dir, &dex_files, &res_file_map);

        let inferred_api = smali_decoder
            .as_ref()
            .map(|d| d.inferred_api_level())
            .unwrap_or(0);
        self.write_apk_info(apk_file, out_dir, &res_file_map, inferred_api)?;

        Ok(())
    }

    fn decode_sources(
        &self,
        apk_file: &ApkFile,
        smali_decoder: Option<&SmaliDecoder<'_>>,
        out_dir: &Path,
    ) -> Result<()> {
        let all_src = self.config.is_decode_sources_full();
        let no_src = self.config.is_decode_sources_none();

        let dex_names: Vec<String> = apk_file
            .entries()
            .iter()
            .map(|e| &e.name)
            .filter(|name| {
                if all_src {
                    name.ends_with(".dex")
                } else {
                    is_classes_dex(name)
                }
            })
            .cloned()
            .collect();

        if no_src {
            for name in &dex_names {
                self.copy_raw_file(apk_file, out_dir, name)?;
            }
            return Ok(());
        }

        let decoder = smali_decoder.unwrap();
        dex_names.par_iter().try_for_each(|name| -> Result<()> {
            log_i!("Baksmaling {}...", name);
            decoder.decode(name, out_dir)
        })
    }

    fn decode_resources(
        &self,
        apk_file: &ApkFile,
        res_decoder: Option<&mut ResDecoder<'_>>,
        out_dir: &Path,
    ) -> Result<()> {
        if !apk_file.has_entry("resources.arsc") {
            return Ok(());
        }
        if !self.config.is_decode_resources_full() {
            self.copy_raw_file(apk_file, out_dir, "resources.arsc")?;
        } else if let Some(dec) = res_decoder {
            dec.decode_resources(out_dir)?;
        }
        Ok(())
    }

    fn decode_manifest(
        &self,
        apk_file: &ApkFile,
        res_decoder: Option<&mut ResDecoder<'_>>,
        out_dir: &Path,
    ) -> Result<()> {
        if !apk_file.has_entry("AndroidManifest.xml") {
            return Ok(());
        }
        if self.config.is_decode_resources_none() {
            self.copy_raw_file(apk_file, out_dir, "AndroidManifest.xml")?;
        } else if let Some(dec) = res_decoder {
            dec.decode_manifest(out_dir)?;
        }
        Ok(())
    }

    fn copy_raw_file(&self, apk_file: &ApkFile, out_dir: &Path, name: &str) -> Result<()> {
        log_i!("Copying raw {}...", name);
        let entry = apk_file.get_entry(name)?;
        apk_file.archive().extract_entry_into_dir(entry, out_dir, name);
        Ok(())
    }

    fn copy_original_files(&self, apk_file: &ApkFile, out_dir: &Path) {
        let original_dir = out_dir.join("original");
        log_i!("Copying original files...");
        let targets: Vec<_> = apk_file
            .entries()
            .iter()
            .filter(|e| is_original_file(&e.name))
            .collect();
        targets.par_iter().for_each(|entry| {
            apk_file
                .archive()
                .extract_entry_into_dir(entry, &original_dir, &entry.name);
        });
    }

    fn copy_raw_files(
        &self,
        apk_file: &ApkFile,
        out_dir: &Path,
        dex_files: &FxHashSet<String>,
        res_file_map: &FxHashMap<String, String>,
    ) {
        let no_assets = self.config.is_decode_assets_none();
        for &dir_name in RAW_DIRS {
            let prefix = format!("{dir_name}/");
            if !apk_file.has_entries_with_prefix(&prefix) || (no_assets && dir_name == "assets") {
                continue;
            }
            log_i!("Copying {}...", dir_name);
            let targets: Vec<_> = apk_file
                .entries_with_prefix(&prefix)
                .iter()
                .filter(|e| {
                    !is_original_file(&e.name)
                        && !dex_files.contains(&e.name)
                        && !res_file_map.contains_key(&e.name)
                })
                .collect();
            targets.par_iter().for_each(|entry| {
                apk_file
                    .archive()
                    .extract_entry_into_dir(entry, out_dir, &entry.name);
            });
        }
    }

    fn copy_unknown_files(
        &self,
        apk_file: &ApkFile,
        out_dir: &Path,
        dex_files: &FxHashSet<String>,
        res_file_map: &FxHashMap<String, String>,
    ) {
        let unknown_dir = out_dir.join("unknown");
        log_i!("Copying unknown files...");
        let targets: Vec<_> = apk_file
            .entries()
            .iter()
            .filter(|e| {
                !is_standard_file(&e.name)
                    && !dex_files.contains(&e.name)
                    && !res_file_map.contains_key(&e.name)
            })
            .collect();
        targets.par_iter().for_each(|entry| {
            apk_file
                .archive()
                .extract_entry_into_dir(entry, &unknown_dir, &entry.name);
        });
    }

    fn write_apk_info(
        &self,
        apk_file: &ApkFile,
        out_dir: &Path,
        res_file_map: &FxHashMap<String, String>,
        inferred_api_level: u32,
    ) -> Result<()> {
        let mut apk_info = apk_file.apk_info();
        apk_info.version = Some(self.config.version.clone());

        if self.config.is_decode_resources_none() || !apk_file.has_entry("AndroidManifest.xml") {
            if inferred_api_level > 0 {
                apk_info.sdk_info.min_sdk_version = Some(inferred_api_level.to_string());
            }
        }

        let no_compress_set: FxHashSet<&str> = NO_COMPRESS_EXTS.iter().copied().collect();
        let mut uncompressed_exts: FxHashSet<String> = FxHashSet::default();
        let mut uncompressed_files: FxHashSet<String> = FxHashSet::default();

        for entry in apk_file.entries().iter().filter(|e| e.is_stored()) {
            let mapped = res_file_map
                .get(&entry.name)
                .map(|s| s.as_str())
                .unwrap_or(&entry.name);
            let ext = get_file_extension_str(mapped, '/');
            if entry.uncompressed_size > 0 && !ext.is_empty() && no_compress_set.contains(ext) {
                uncompressed_exts.insert(ext.to_string());
            } else {
                uncompressed_files.insert(mapped.to_string());
            }
        }

        if !uncompressed_exts.is_empty() && !uncompressed_files.is_empty() {
            uncompressed_files.retain(|name| {
                let ext = get_file_extension_str(name, '/');
                !uncompressed_exts.contains(ext)
            });
        }

        if !uncompressed_exts.is_empty() {
            let mut exts_list: Vec<String> = uncompressed_exts.into_iter().collect();
            exts_list.sort();
            apk_info.do_not_compress.extend(exts_list);
        }
        if !uncompressed_files.is_empty() {
            let mut files_list: Vec<String> = uncompressed_files.into_iter().collect();
            files_list.sort();
            apk_info.do_not_compress.extend(files_list);
        }

        apk_info.save(&out_dir.join("apktool.yml"))?;
        Ok(())
    }
}

/// Matches `classes([2-9]|[1-9][0-9]+)?\.dex`
pub fn is_classes_dex(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("classes") else {
        return false;
    };
    let Some(num) = rest.strip_suffix(".dex") else {
        return false;
    };
    if num.is_empty() {
        return true;
    }
    let bytes = num.as_bytes();
    if bytes.len() == 1 {
        (b'2'..=b'9').contains(&bytes[0])
    } else {
        (b'1'..=b'9').contains(&bytes[0]) && bytes[1..].iter().all(|b| b.is_ascii_digit())
    }
}

/// Matches `AndroidManifest\.xml|META-INF/[^/]+\.(RSA|SF|MF)|stamp-cert-sha256`
fn is_original_file(name: &str) -> bool {
    if name == "AndroidManifest.xml" || name == "stamp-cert-sha256" {
        return true;
    }
    if let Some(rest) = name.strip_prefix("META-INF/") {
        if !rest.contains('/') {
            if let Some(dot) = rest.rfind('.') {
                if dot > 0 {
                    let ext = &rest[dot + 1..];
                    return matches!(ext, "RSA" | "SF" | "MF");
                }
            }
        }
    }
    false
}

/// Matches `resources\.arsc|(assets|lib)/.*|<CLASSES_FILES>|<ORIGINAL_FILES>`
fn is_standard_file(name: &str) -> bool {
    name == "resources.arsc"
        || name.starts_with("assets/")
        || name.starts_with("lib/")
        || is_classes_dex(name)
        || is_original_file(name)
}

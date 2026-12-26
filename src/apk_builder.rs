use std::fs;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use rustc_hash::FxHashSet;
use walkdir::WalkDir;

use crate::apk_decoder::RAW_DIRS;
use crate::config::Config;
use crate::dex::SmaliBuilder;
use crate::error::{ApktoolError, Result};
use crate::log_i;
use crate::log_w;
use crate::meta::{ApkInfo, SDK_NOUGAT};
use crate::res::aapt::{AaptInvoker, AaptManager};
use crate::res::chunk::{ResChunkHeader, RES_XML_TYPE};
use crate::res::xml_utils::{
    inject_debuggable_attribute, inject_network_security_config, inject_uses_sdk_tag,
    inject_version_attributes, replace_references_in_attributes,
};
use crate::util::binary::ByteReader;
use crate::util::io::{
    copy_directory, delete_directory, get_file_extension_str, recursive_modified_time_ms,
    resolve_directory_name, sanitize_path,
};
use crate::zip::{ZipArchive, ZipSource, ZipWriteItem, ZipWriter};

pub struct ApkBuilder {
    apk_dir: PathBuf,
    build_dir: PathBuf,
    out_dir: PathBuf,
    config: Config,
}

impl ApkBuilder {
    pub fn new(apk_dir: &Path, config: Config) -> Result<Self> {
        if !apk_dir.is_dir() || fs::read_dir(apk_dir).is_err() {
            return Err(ApktoolError::InDirNotFound(apk_dir.to_path_buf()));
        }
        let build_dir = apk_dir.join("build");
        let out_dir = build_dir.join("apk");
        Ok(Self {
            apk_dir: apk_dir.to_path_buf(),
            build_dir,
            out_dir,
            config,
        })
    }

    pub fn build(&self, out_file: Option<&Path>) -> Result<()> {
        let apk_info = ApkInfo::load(&self.apk_dir.join("apktool.yml"))?;
        let min_sdk = apk_info.sdk_info.min_sdk_version_int()?;
        let smali_builder = SmaliBuilder::new(min_sdk);
        let aapt_invoker = AaptInvoker::new(&apk_info, &self.config);

        if self.config.forced {
            delete_directory(&self.build_dir)?;
        }
        fs::create_dir_all(&self.out_dir)?;

        let dir_name = resolve_directory_name(&self.apk_dir)?;
        let threads_msg = if self.config.jobs > 1 {
            format!(" with {} threads", self.config.jobs)
        } else {
            String::new()
        };
        log_i!(
            "Using Apktool {} on {}{}",
            self.config.version,
            dir_name,
            threads_msg
        );

        let jobs = self.config.jobs.max(1);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build()
            .map_err(|e| ApktoolError::msg(format!("Failed to create thread pool: {e}")))?;

        pool.install(|| -> Result<()> {
            // Run Smali compilation AND aapt2 resource compilation/linking CONCURRENTLY!
            let (src_res, res_res) = rayon::join(
                || self.build_sources(&smali_builder),
                || self.build_resources(&apk_info, &aapt_invoker),
            );
            src_res?;
            res_res?;

            self.copy_original_files()?;
            self.build_apk_file(&apk_info, out_file)?;
            Ok(())
        })
    }

    fn build_sources(&self, smali_builder: &SmaliBuilder) -> Result<()> {
        let mut entries: Vec<PathBuf> = fs::read_dir(&self.apk_dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        entries.sort();

        // Copy raw .dex files
        let mut dex_files: FxHashSet<String> = FxHashSet::default();
        for p in &entries {
            if p.is_file() {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name.ends_with(".dex") {
                        self.copy_raw_file(p)?;
                        dex_files.insert(name.to_string());
                    }
                }
            }
        }

        // Collect smali dirs to compile
        let mut smali_jobs: Vec<(String, String)> = Vec::new();
        for p in &entries {
            if !p.is_dir() {
                continue;
            }
            let Some(dir_name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let file_name = if dir_name == "smali" {
                "classes.dex".to_string()
            } else if let Some(rest) = dir_name.strip_prefix("smali_") {
                let raw = format!("{}.dex", rest.replace('@', "/"));
                match sanitize_path(&self.out_dir, &raw) {
                    Ok(clean) => clean,
                    Err(_) => {
                        log_w!(
                            "Smali folder name resolves to invalid dex path: {} -> {}",
                            dir_name,
                            raw
                        );
                        continue;
                    }
                }
            } else {
                continue;
            };
            if !dex_files.contains(&file_name) {
                smali_jobs.push((dir_name.to_string(), file_name));
            }
        }

        // Compile all smali folders in parallel (and inside each folder, all .smali files parse in parallel!)
        smali_jobs
            .par_iter()
            .try_for_each(|(dir_name, file_name)| -> Result<()> {
                let smali_dir = self.apk_dir.join(dir_name);
                let dex_file = self.out_dir.join(file_name);
                if !is_file_newer(&smali_dir, &dex_file)? {
                    log_i!("{} has not changed.", dir_name);
                    return Ok(());
                }
                log_i!("Smaling {} folder into {}...", dir_name, file_name);
                if dex_file.exists() {
                    fs::remove_file(&dex_file)?;
                }
                smali_builder.build(&smali_dir, &dex_file)
            })
    }

    fn build_resources(&self, apk_info: &ApkInfo, aapt_invoker: &AaptInvoker<'_>) -> Result<()> {
        let manifest = self.apk_dir.join("AndroidManifest.xml");
        if !manifest.is_file() {
            return Ok(());
        }

        // Check if manifest is already binary XML
        let is_binary_manifest = {
            let bytes = fs::read(&manifest)?;
            if bytes.len() >= 8 {
                let mut reader = ByteReader::new(&bytes);
                ResChunkHeader::read(&mut reader)
                    .map(|h| h.chunk_type == RES_XML_TYPE)
                    .unwrap_or(false)
            } else {
                false
            }
        };

        if is_binary_manifest {
            self.copy_raw_file(&manifest)?;
        }

        let arsc_file = self.apk_dir.join("resources.arsc");
        if arsc_file.is_file() {
            self.copy_raw_file(&arsc_file)?;
            return Ok(());
        }

        if is_binary_manifest {
            return Ok(());
        }

        let res_dir = self.apk_dir.join("res");
        if !res_dir.is_dir() {
            self.build_manifest_only(&manifest, apk_info, aapt_invoker)?;
            return Ok(());
        }

        self.build_resources_fully(&manifest, &arsc_file, &res_dir, apk_info, aapt_invoker)
    }

    fn build_manifest_only(
        &self,
        manifest: &Path,
        apk_info: &ApkInfo,
        aapt_invoker: &AaptInvoker<'_>,
    ) -> Result<()> {
        let out_manifest = self.out_dir.join("AndroidManifest.xml");
        if !is_file_newer(manifest, &out_manifest)? {
            log_i!("AndroidManifest.xml has not changed.");
            return Ok(());
        }

        let tmp_manifest = self.build_dir.join("AndroidManifest.xml");
        fs::copy(manifest, &tmp_manifest)?;

        inject_uses_sdk_tag(&tmp_manifest, &apk_info.sdk_info)?;
        inject_version_attributes(&tmp_manifest, &apk_info.version_info)?;
        replace_references_in_attributes(&tmp_manifest, &self.apk_dir)?;

        if self.config.debuggable {
            log_i!("Setting 'debuggable' attribute to 'true' in AndroidManifest.xml...");
            inject_debuggable_attribute(&tmp_manifest)?;
        }

        log_i!(
            "Building AndroidManifest.xml with {}...",
            AaptManager::binary_name()
        );

        let tmp_file = tempfile::Builder::new().prefix("APKTOOL").tempfile()?;
        let tmp_path = tmp_file.path().to_path_buf();
        if out_manifest.exists() {
            fs::remove_file(&out_manifest)?;
        }
        aapt_invoker.invoke(&tmp_path, Some(&tmp_manifest), None)?;

        let tmp_zip = ZipArchive::open(&tmp_path)?;
        let entry = tmp_zip.get_entry("AndroidManifest.xml")?;
        tmp_zip.extract_entry_to(entry, &out_manifest)?;
        Ok(())
    }

    fn build_resources_fully(
        &self,
        manifest: &Path,
        _arsc_file: &Path,
        res_dir: &Path,
        apk_info: &ApkInfo,
        aapt_invoker: &AaptInvoker<'_>,
    ) -> Result<()> {
        let out_manifest = self.out_dir.join("AndroidManifest.xml");
        let out_arsc = self.out_dir.join("resources.arsc");
        let out_res_dir = self.out_dir.join("res");

        if !is_file_newer(manifest, &out_manifest)? && !is_file_newer(res_dir, &out_res_dir)? {
            log_i!("AndroidManifest.xml and resources have not changed.");
            return Ok(());
        }

        let tmp_manifest = self.build_dir.join("AndroidManifest.xml");
        fs::copy(manifest, &tmp_manifest)?;

        inject_uses_sdk_tag(&tmp_manifest, &apk_info.sdk_info)?;
        inject_version_attributes(&tmp_manifest, &apk_info.version_info)?;
        replace_references_in_attributes(&tmp_manifest, &self.apk_dir)?;

        if self.config.debuggable {
            log_i!("Setting 'debuggable' attribute to 'true' in AndroidManifest.xml...");
            inject_debuggable_attribute(&tmp_manifest)?;
        }

        if self.config.net_sec_conf {
            log_i!("Adding permissive network security config in manifest...");
            inject_network_security_config(&tmp_manifest, &self.apk_dir)?;
            if apk_info.sdk_info.target_sdk_version_int()? < SDK_NOUGAT {
                log_w!("Target SDK version is lower than 24, Network Security Configuration might be ignored!");
            }
        }

        log_i!(
            "Building resources with {}...",
            AaptManager::binary_name()
        );

        let tmp_file = tempfile::Builder::new().prefix("APKTOOL").tempfile()?;
        let tmp_path = tmp_file.path().to_path_buf();

        if out_manifest.exists() {
            fs::remove_file(&out_manifest)?;
        }
        if out_arsc.exists() {
            fs::remove_file(&out_arsc)?;
        }
        delete_directory(&out_res_dir)?;

        aapt_invoker.invoke(&tmp_path, Some(&tmp_manifest), Some(res_dir))?;

        let tmp_zip = ZipArchive::open(&tmp_path)?;
        let m_entry = tmp_zip.get_entry("AndroidManifest.xml")?;
        tmp_zip.extract_entry_to(m_entry, &out_manifest)?;
        if tmp_zip.has_entry("resources.arsc") {
            let a_entry = tmp_zip.get_entry("resources.arsc")?;
            tmp_zip.extract_entry_to(a_entry, &out_arsc)?;
        }

        // Extract compiled res/ files in parallel via Rayon!
        let res_entries = tmp_zip.entries_with_prefix("res/");
        res_entries.par_iter().for_each(|entry| {
            let sub_name = &entry.name[4..];
            tmp_zip.extract_entry_into_dir(entry, &out_res_dir, sub_name);
        });

        Ok(())
    }

    fn copy_raw_file(&self, file: &Path) -> Result<()> {
        let rel = file.strip_prefix(&self.apk_dir).unwrap_or(file);
        let out_file = self.out_dir.join(rel);
        if !is_file_newer(file, &out_file)? {
            log_i!("{} has not changed.", rel.display());
            return Ok(());
        }
        log_i!("Copying raw {}...", rel.display());
        if let Some(p) = out_file.parent() {
            fs::create_dir_all(p)?;
        }
        fs::copy(file, &out_file)?;
        Ok(())
    }

    fn copy_original_files(&self) -> Result<()> {
        if !self.config.copy_original {
            return Ok(());
        }
        let original_dir = self.apk_dir.join("original");
        if !original_dir.is_dir() {
            return Ok(());
        }
        log_i!("Copying original files...");
        copy_directory(&original_dir, &self.out_dir)?;
        Ok(())
    }

    fn build_apk_file(&self, apk_info: &ApkInfo, out_file_opt: Option<&Path>) -> Result<()> {
        if self.config.no_apk {
            return Ok(());
        }

        let out_file = match out_file_opt {
            Some(p) => p.to_path_buf(),
            None => {
                let apk_name = apk_info.apk_file_name.as_deref().unwrap_or("out.apk");
                self.apk_dir.join("dist").join(apk_name)
            }
        };

        let do_not_compress: FxHashSet<&str> = apk_info
            .do_not_compress
            .iter()
            .map(|s| s.as_str())
            .collect();
        let should_compress = |entry_name: &str| -> bool {
            if do_not_compress.is_empty() {
                return true;
            }
            let ext = get_file_extension_str(entry_name, '/');
            !do_not_compress.contains(entry_name) && !do_not_compress.contains(ext)
        };

        log_i!("Building apk file...");
        let mut items: Vec<ZipWriteItem> = Vec::new();

        // 1. Built files in build/apk
        collect_dir_zip_items(&self.out_dir, None, &should_compress, &mut items)?;

        // 2. Standard raw dirs (assets, lib)
        for &dir_name in RAW_DIRS {
            let raw_dir = self.apk_dir.join(dir_name);
            if raw_dir.is_dir() {
                log_i!("Importing {}...", dir_name);
                collect_dir_zip_items(&self.apk_dir, Some(dir_name), &should_compress, &mut items)?;
            }
        }

        // 3. Unknown files
        let unknown_dir = self.apk_dir.join("unknown");
        if unknown_dir.is_dir() {
            log_i!("Importing unknown files...");
            collect_dir_zip_items(&unknown_dir, None, &should_compress, &mut items)?;
        }

        // Compress ALL entries in parallel with Rayon + zlib-rs SIMD and stream sequentially to APK!
        ZipWriter::write_parallel(&out_file, items)?;
        log_i!("Built apk into: {}", out_file.display());
        Ok(())
    }
}

fn collect_dir_zip_items<F>(
    base_dir: &Path,
    sub_dir: Option<&str>,
    should_compress: &F,
    out: &mut Vec<ZipWriteItem>,
) -> Result<()>
where
    F: Fn(&str) -> bool,
{
    let walk_root = match sub_dir {
        Some(sub) => base_dir.join(sub),
        None => base_dir.to_path_buf(),
    };
    let mut files: Vec<PathBuf> = WalkDir::new(&walk_root)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect();
    files.sort();

    for path in files {
        let rel = path.strip_prefix(base_dir).unwrap();
        let zip_name = rel.to_string_lossy().replace('\\', "/");
        let compress = should_compress(&zip_name);
        out.push(ZipWriteItem {
            name: zip_name,
            source: ZipSource::File(path),
            compress,
        });
    }
    Ok(())
}

fn is_file_newer(file: &Path, reference: &Path) -> Result<bool> {
    if !reference.exists() {
        return Ok(true);
    }
    Ok(recursive_modified_time_ms(file)? > recursive_modified_time_ms(reference)?)
}

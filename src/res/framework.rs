use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::error::{ApktoolError, Result};
use crate::log_i;
use crate::res::arsc_parser::BinaryResourceParser;
use crate::res::table::ResTable;
use crate::zip::{ZipArchive, ZipSource, ZipWriteItem, ZipWriter};

pub static EMBEDDED_ANDROID_FRAMEWORK: &[u8] =
    include_bytes!("../../prebuilt/android-framework.jar");

pub struct Framework {
    config: Config,
}

impl Framework {
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    pub fn default_directory() -> PathBuf {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));

        let base = if cfg!(windows) {
            std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join("AppData").join("Local"))
        } else if cfg!(target_os = "macos") {
            home.join("Library")
        } else if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            let p = PathBuf::from(xdg);
            if p.is_absolute() {
                p
            } else {
                home.join(".local").join("share")
            }
        } else {
            home.join(".local").join("share")
        };
        base.join("apktool").join("framework")
    }

    pub fn get_directory(&self) -> Result<PathBuf> {
        let dir = match self.config.framework_directory.as_deref() {
            Some(s) if !s.is_empty() => PathBuf::from(s),
            _ => Self::default_directory(),
        };
        fs::create_dir_all(&dir).map_err(|e| {
            ApktoolError::msg(format!(
                "Could not create framework directory: {}: {}",
                dir.display(),
                e
            ))
        })?;
        Ok(dir)
    }

    pub fn install(&self, apk_file: &Path) -> Result<PathBuf> {
        if !apk_file.is_file() {
            return Err(ApktoolError::InFileNotFound(apk_file.to_path_buf()));
        }
        let zip = ZipArchive::open(apk_file)?;
        let mut arsc_data = zip.read_entry_bytes("resources.arsc")?;
        let pkg_id = self.parse_and_publicize_resources(&mut arsc_data)?;
        let out_file = self.get_directory()?.join(format!(
            "{}{}",
            pkg_id,
            self.file_suffix(self.config.framework_tag.as_deref())
        ));

        let mut items = vec![ZipWriteItem {
            name: "resources.arsc".to_string(),
            source: ZipSource::Bytes(arsc_data),
            compress: false,
        }];
        if zip.has_entry("AndroidManifest.xml") {
            let manifest_data = zip.read_entry_bytes("AndroidManifest.xml")?;
            items.push(ZipWriteItem {
                name: "AndroidManifest.xml".to_string(),
                source: ZipSource::Bytes(manifest_data),
                compress: false,
            });
        }

        ZipWriter::write_parallel(&out_file, items)?;
        log_i!("Framework installed to: {}", out_file.display());
        Ok(out_file)
    }

    pub fn publicize_resources(&self, arsc_file: &Path) -> Result<()> {
        if !arsc_file.is_file() {
            return Err(ApktoolError::InFileNotFound(arsc_file.to_path_buf()));
        }
        let mut data = fs::read(arsc_file)?;
        self.parse_and_publicize_resources(&mut data)?;
        fs::write(arsc_file, &data)?;
        Ok(())
    }

    fn parse_and_publicize_resources(&self, data: &mut [u8]) -> Result<u8> {
        let table = ResTable::new(self.config.clone());
        let mut parser = BinaryResourceParser::new(true, true);
        parser.enable_collect_flags_offsets();
        let pkg_id = {
            let mut inner = table.write();
            parser.parse(data, &mut inner)?;
            if inner.package_groups.is_empty() {
                return Err(ApktoolError::msg("No packages in resources.arsc in file."));
            }
            *inner.package_groups.keys().next().unwrap()
        };

        for &(offset, count) in parser.entry_spec_flags_offsets() {
            let mut pos = offset;
            for _ in 0..count {
                if pos + 4 > data.len() {
                    break;
                }
                let flags =
                    u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                let updated = flags | 0x4000_0000; // SPEC_PUBLIC
                data[pos..pos + 4].copy_from_slice(&updated.to_le_bytes());
                pos += 4;
            }
        }
        Ok(pkg_id)
    }

    pub fn get_file(&self, id: u32, tag_override: Option<&str>) -> Result<PathBuf> {
        let dir = self.get_directory()?;
        let tag = tag_override.or(self.config.framework_tag.as_deref());
        let tagged = dir.join(format!("{}{}", id, self.file_suffix(tag)));
        if tagged.exists() {
            return Ok(tagged);
        }

        let untagged = dir.join(format!("{}{}", id, self.file_suffix(None)));
        if untagged.exists() {
            return Ok(untagged);
        }

        if id == 1 {
            let mut tmp = tempfile::Builder::new()
                .prefix(".1-")
                .suffix(".tmp")
                .tempfile_in(&dir)?;
            tmp.write_all(EMBEDDED_ANDROID_FRAMEWORK)?;
            tmp.flush()?;
            let temp_path = tmp.into_temp_path();
            if let Err(err) = temp_path.persist_noclobber(&untagged) {
                let expected_len = EMBEDDED_ANDROID_FRAMEWORK.len() as u64;
                let existing_ok = untagged.is_file()
                    && fs::metadata(&untagged).map(|m| m.len()).unwrap_or(0) == expected_len;
                if !existing_ok {
                    err.path.persist(&untagged).map_err(|e| e.error)?;
                }
            }
            return Ok(untagged);
        }

        Err(ApktoolError::FrameworkNotFound(id))
    }

    fn file_suffix(&self, tag: Option<&str>) -> String {
        match tag {
            Some(t) if !t.is_empty() => format!("-{t}.apk"),
            _ => ".apk".to_string(),
        }
    }

    pub fn clean_directory(&self) -> Result<()> {
        for file in self.list_directory()? {
            if let Some(name) = file.file_name().and_then(|n| n.to_str()) {
                log_i!("Removing framework file: {}", name);
            }
            let _ = fs::remove_file(&file);
        }
        Ok(())
    }

    pub fn list_directory(&self) -> Result<Vec<PathBuf>> {
        let ignore_tag = self.config.forced;
        let suffix = if ignore_tag {
            self.file_suffix(None)
        } else {
            self.file_suffix(self.config.framework_tag.as_deref())
        };
        let mut files = Vec::new();
        for entry in fs::read_dir(self.get_directory()?)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file()
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && is_valid_framework_file_name(name, &suffix, ignore_tag)
            {
                files.push(path);
            }
        }
        files.sort();
        Ok(files)
    }
}

fn is_valid_framework_file_name(file_name: &str, suffix: &str, ignore_tag: bool) -> bool {
    if !file_name.ends_with(suffix) {
        return false;
    }
    if ignore_tag {
        return true;
    }
    let prefix = &file_name[..file_name.len() - suffix.len()];
    !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn concurrent_embedded_framework_extraction_is_safe() {
        let tmp = TempDir::new().unwrap();
        let fw_dir = tmp.path().join("fw").to_string_lossy().into_owned();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let cfg = Config {
                    framework_directory: Some(fw_dir.clone()),
                    ..Default::default()
                };
                std::thread::spawn(move || Framework::new(cfg).get_file(1, None))
            })
            .collect();

        for handle in handles {
            let path = handle.join().unwrap().unwrap();
            assert!(path.is_file());
            assert_eq!(
                fs::metadata(&path).unwrap().len(),
                EMBEDDED_ANDROID_FRAMEWORK.len() as u64
            );
        }
    }
}

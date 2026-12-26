use std::borrow::Cow;
use std::path::{Path, PathBuf};

use parking_lot::Mutex;

use crate::error::Result;
use crate::meta::ApkInfo;
use crate::zip::{ZipArchive, ZipEntryMeta};

pub struct ApkFile {
    path: PathBuf,
    archive: ZipArchive,
    apk_info: Mutex<ApkInfo>,
}

impl ApkFile {
    pub fn open(path: &Path) -> Result<Self> {
        let archive = ZipArchive::open(path)?;
        let mut info = ApkInfo::default();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            info.apk_file_name = Some(name.to_string());
        }
        Ok(Self {
            path: path.to_path_buf(),
            archive,
            apk_info: Mutex::new(info),
        })
    }

    pub fn from_static(path: PathBuf, data: &'static [u8]) -> Result<Self> {
        let archive = ZipArchive::from_static(path.clone(), data)?;
        let mut info = ApkInfo::default();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            info.apk_file_name = Some(name.to_string());
        }
        Ok(Self {
            path,
            archive,
            apk_info: Mutex::new(info),
        })
    }

    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[inline]
    pub fn archive(&self) -> &ZipArchive {
        &self.archive
    }

    #[inline]
    pub fn apk_info(&self) -> parking_lot::MutexGuard<'_, ApkInfo> {
        self.apk_info.lock()
    }

    #[inline]
    pub fn has_entry(&self, name: &str) -> bool {
        self.archive.has_entry(name)
    }

    #[inline]
    pub fn get_entry(&self, name: &str) -> Result<&ZipEntryMeta> {
        self.archive.get_entry(name)
    }

    #[inline]
    pub fn read_entry_cow(&self, name: &str) -> Result<Cow<'_, [u8]>> {
        self.archive.read_entry_by_name_cow(name)
    }

    #[inline]
    pub fn entries(&self) -> &[ZipEntryMeta] {
        self.archive.entries()
    }

    #[inline]
    pub fn has_entries_with_prefix(&self, prefix: &str) -> bool {
        self.archive.has_entries_with_prefix(prefix)
    }

    #[inline]
    pub fn entries_with_prefix(&self, prefix: &str) -> &[ZipEntryMeta] {
        self.archive.entries_with_prefix(prefix)
    }
}

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use flate2::read::DeflateDecoder;
use memmap2::Mmap;
use rustc_hash::FxHashMap;

use crate::error::{ApktoolError, Result};
use crate::log_w;
use crate::util::io::create_parent_directories;
use crate::zip::utils::normalize_for_fs;

pub const METHOD_STORED: u16 = 0;
pub const METHOD_DEFLATED: u16 = 8;

const SIG_LOCAL_FILE_HEADER: u32 = 0x0403_4b50;
const SIG_CENTRAL_DIR_HEADER: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_EOCD_LOCATOR: u32 = 0x0706_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;

enum ZipBacking {
    Mmap(Mmap),
    Owned(Vec<u8>),
    Static(&'static [u8]),
}

impl ZipBacking {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            ZipBacking::Mmap(m) => m,
            ZipBacking::Owned(v) => v,
            ZipBacking::Static(s) => s,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ZipEntryMeta {
    pub name: String,
    pub method: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
    pub flags: u16,
}

impl ZipEntryMeta {
    #[inline]
    pub fn is_stored(&self) -> bool {
        self.method == METHOD_STORED
    }

    #[inline]
    pub fn is_deflated(&self) -> bool {
        self.method == METHOD_DEFLATED
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.uncompressed_size == 0
    }
}

/// Lock-free, memory-mapped, thread-safe ZIP archive reader.
/// All Rayon workers can read & inflate different entries concurrently without locks!
pub struct ZipArchive {
    path: PathBuf,
    backing: ZipBacking,
    entries: Vec<ZipEntryMeta>,
    by_name: FxHashMap<String, usize>,
}

// Safety: ZipBacking contains Mmap / Vec<u8> / &'static [u8], all Sync + Send.
unsafe impl Sync for ZipArchive {}
unsafe impl Send for ZipArchive {}

impl ZipArchive {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).map_err(|e| {
            ApktoolError::msg(format!("Could not open apk file: {}: {}", path.display(), e))
        })?;
        let len = file.metadata()?.len();
        if len < 22 {
            return Err(ApktoolError::msg(format!(
                "Invalid ZIP archive (too small): {}",
                path.display()
            )));
        }
        // Memory-map for zero-copy concurrent access across all CPU cores.
        // Fall back to reading into Vec if mmap fails (e.g. special filesystem).
        let backing = match unsafe { Mmap::map(&file) } {
            Ok(mmap) => ZipBacking::Mmap(mmap),
            Err(_) => {
                let mut buf = Vec::with_capacity(len as usize);
                let mut f = file;
                f.read_to_end(&mut buf)?;
                ZipBacking::Owned(buf)
            }
        };
        Self::from_backing(path.to_path_buf(), backing)
    }

    pub fn from_bytes(path: PathBuf, data: Vec<u8>) -> Result<Self> {
        Self::from_backing(path, ZipBacking::Owned(data))
    }

    pub fn from_static(path: PathBuf, data: &'static [u8]) -> Result<Self> {
        Self::from_backing(path, ZipBacking::Static(data))
    }

    fn from_backing(path: PathBuf, backing: ZipBacking) -> Result<Self> {
        let data = backing.as_slice();
        let (entries, by_name) = parse_central_directory(data)?;
        Ok(Self {
            path,
            backing,
            entries,
            by_name,
        })
    }

    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn has_entry(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    #[inline]
    pub fn get_entry(&self, name: &str) -> Result<&ZipEntryMeta> {
        self.by_name
            .get(name)
            .map(|&idx| &self.entries[idx])
            .ok_or_else(|| ApktoolError::ZipNoSuchEntry(name.to_string()))
    }

    #[inline]
    pub fn entries(&self) -> &[ZipEntryMeta] {
        &self.entries
    }

    pub fn has_entries_with_prefix(&self, prefix: &str) -> bool {
        if prefix.is_empty() {
            return !self.entries.is_empty();
        }
        let idx = self
            .entries
            .partition_point(|e| e.name.as_str() < prefix);
        idx < self.entries.len() && self.entries[idx].name.starts_with(prefix)
    }

    pub fn entries_with_prefix(&self, prefix: &str) -> &[ZipEntryMeta] {
        if prefix.is_empty() {
            return &self.entries;
        }
        let start = self
            .entries
            .partition_point(|e| e.name.as_str() < prefix);
        let mut end = start;
        while end < self.entries.len() && self.entries[end].name.starts_with(prefix) {
            end += 1;
        }
        &self.entries[start..end]
    }

    /// Reads an entry's uncompressed bytes.
    /// Zero-copy (`Cow::Borrowed`) for STORED entries!
    /// Lock-free SIMD inflate (`zlib-rs`) for DEFLATED entries!
    pub fn read_entry_cow(&self, entry: &ZipEntryMeta) -> Result<Cow<'_, [u8]>> {
        let data = self.backing.as_slice();
        let lfh = entry.local_header_offset as usize;
        if lfh + 30 > data.len() {
            return Err(ApktoolError::msg(format!(
                "ZIP local header out of bounds for entry: {}",
                entry.name
            )));
        }
        let sig = read_u32_le(data, lfh);
        if sig != SIG_LOCAL_FILE_HEADER {
            return Err(ApktoolError::msg(format!(
                "Invalid ZIP local header signature 0x{sig:08x} for entry: {}",
                entry.name
            )));
        }
        let name_len = read_u16_le(data, lfh + 26) as usize;
        let extra_len = read_u16_le(data, lfh + 28) as usize;
        let data_start = lfh + 30 + name_len + extra_len;
        let comp_size = entry.compressed_size as usize;
        let data_end = data_start.checked_add(comp_size).ok_or_else(|| {
            ApktoolError::msg(format!("ZIP entry size overflow: {}", entry.name))
        })?;
        if data_end > data.len() {
            return Err(ApktoolError::msg(format!(
                "ZIP entry data truncated: {}",
                entry.name
            )));
        }
        let raw = &data[data_start..data_end];

        match entry.method {
            METHOD_STORED => Ok(Cow::Borrowed(raw)),
            METHOD_DEFLATED => {
                let mut decoder = DeflateDecoder::new(raw);
                let cap = (entry.uncompressed_size as usize).min(64 * 1024 * 1024);
                let mut out = Vec::with_capacity(cap);
                decoder.read_to_end(&mut out).map_err(|e| {
                    ApktoolError::msg(format!(
                        "Failed to inflate ZIP entry {}: {}",
                        entry.name, e
                    ))
                })?;
                Ok(Cow::Owned(out))
            }
            m => Err(ApktoolError::msg(format!(
                "Unsupported ZIP compression method {} for entry: {}",
                m, entry.name
            ))),
        }
    }

    pub fn read_entry_by_name_cow(&self, name: &str) -> Result<Cow<'_, [u8]>> {
        let entry = self.get_entry(name)?;
        self.read_entry_cow(entry)
    }

    pub fn read_entry_bytes(&self, name: &str) -> Result<Vec<u8>> {
        Ok(self.read_entry_by_name_cow(name)?.into_owned())
    }

    pub fn extract_entry_to(&self, entry: &ZipEntryMeta, dest: &Path) -> Result<()> {
        create_parent_directories(dest)?;
        let bytes = self.read_entry_cow(entry)?;
        fs::write(dest, &*bytes)?;
        Ok(())
    }

    pub fn extract_entry_into_dir(&self, entry: &ZipEntryMeta, out_dir: &Path, out_name: &str) {
        let normalized = match normalize_for_fs(out_name) {
            Ok(n) => n,
            Err(msg) => {
                log_w!("Could not extract ZIP entry: {} ({})", entry.name, msg);
                return;
            }
        };
        let target = out_dir.join(normalized);
        if let Err(e) = self.extract_entry_to(entry, &target) {
            log_w!("Could not extract ZIP entry: {} ({})", entry.name, e);
        }
    }
}

#[inline]
fn read_u16_le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

#[inline]
fn read_u32_le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

#[inline]
fn read_u64_le(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ])
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(22 + 65535);
    let mut pos = data.len() - 22;
    let mut fallback = None;
    loop {
        if read_u32_le(data, pos) == SIG_EOCD {
            let comment_len = read_u16_le(data, pos + 20) as usize;
            if pos + 22 + comment_len == data.len() {
                return Some(pos);
            }
            if fallback.is_none() {
                let cd_size = read_u32_le(data, pos + 12) as usize;
                let cd_off = read_u32_le(data, pos + 16) as usize;
                if cd_off.saturating_add(cd_size) <= pos {
                    fallback = Some(pos);
                }
            }
        }
        if pos == min_pos {
            break;
        }
        pos -= 1;
    }
    fallback
}

fn parse_central_directory(data: &[u8]) -> Result<(Vec<ZipEntryMeta>, FxHashMap<String, usize>)> {
    let eocd_pos = find_eocd(data)
        .ok_or_else(|| ApktoolError::msg("Invalid ZIP archive: EOCD not found"))?;

    let mut total_entries = read_u16_le(data, eocd_pos + 10) as u64;
    let mut cd_size = read_u32_le(data, eocd_pos + 12) as u64;
    let mut cd_offset = read_u32_le(data, eocd_pos + 16) as u64;

    // Check for Zip64 EOCD locator right before EOCD
    if eocd_pos >= 20 && read_u32_le(data, eocd_pos - 20) == SIG_ZIP64_EOCD_LOCATOR {
        let zip64_eocd_off = read_u64_le(data, eocd_pos - 12) as usize;
        if zip64_eocd_off + 56 <= data.len() && read_u32_le(data, zip64_eocd_off) == SIG_ZIP64_EOCD
        {
            if total_entries == 0xFFFF {
                total_entries = read_u64_le(data, zip64_eocd_off + 32);
            }
            if cd_size == 0xFFFF_FFFF {
                cd_size = read_u64_le(data, zip64_eocd_off + 40);
            }
            if cd_offset == 0xFFFF_FFFF {
                cd_offset = read_u64_le(data, zip64_eocd_off + 48);
            }
        }
    }

    let cd_start = cd_offset as usize;
    let cd_end = cd_start
        .checked_add(cd_size as usize)
        .ok_or_else(|| ApktoolError::msg("ZIP central directory overflow"))?;
    if cd_end > data.len() {
        return Err(ApktoolError::msg(
            "ZIP central directory extends beyond end of file",
        ));
    }

    let cap = (total_entries as usize).min(1_000_000);
    let mut dedup: FxHashMap<String, ZipEntryMeta> =
        FxHashMap::with_capacity_and_hasher(cap, Default::default());

    let mut pos = cd_start;
    while pos + 46 <= cd_end {
        if read_u32_le(data, pos) != SIG_CENTRAL_DIR_HEADER {
            break;
        }
        let flags = read_u16_le(data, pos + 8);
        let method = read_u16_le(data, pos + 10);
        let crc32 = read_u32_le(data, pos + 16);
        let mut comp_size = read_u32_le(data, pos + 20) as u64;
        let mut uncomp_size = read_u32_le(data, pos + 24) as u64;
        let name_len = read_u16_le(data, pos + 28) as usize;
        let extra_len = read_u16_le(data, pos + 30) as usize;
        let comment_len = read_u16_le(data, pos + 32) as usize;
        let mut local_off = read_u32_le(data, pos + 42) as u64;

        let name_start = pos + 46;
        let extra_start = name_start + name_len;
        let comment_start = extra_start + extra_len;
        let next_pos = comment_start + comment_len;
        if next_pos > cd_end {
            break;
        }

        // Lenient Zip64 extra field parsing (matches jdk.util.zip.disableZip64ExtraFieldValidation=true)
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF || local_off == 0xFFFF_FFFF {
            let mut ep = extra_start;
            while ep + 4 <= comment_start {
                let header_id = read_u16_le(data, ep);
                let field_size = read_u16_le(data, ep + 2) as usize;
                let field_start = ep + 4;
                let field_end = field_start.saturating_add(field_size).min(comment_start);
                if header_id == 0x0001 {
                    let mut p = field_start;
                    if uncomp_size == 0xFFFF_FFFF && p + 8 <= field_end {
                        uncomp_size = read_u64_le(data, p);
                        p += 8;
                    }
                    if comp_size == 0xFFFF_FFFF && p + 8 <= field_end {
                        comp_size = read_u64_le(data, p);
                        p += 8;
                    }
                    if local_off == 0xFFFF_FFFF && p + 8 <= field_end {
                        local_off = read_u64_le(data, p);
                    }
                    break;
                }
                ep = field_start.saturating_add(field_size);
            }
        }

        let name_bytes = &data[name_start..extra_start];
        let name = String::from_utf8_lossy(name_bytes).into_owned();

        pos = next_pos;

        // Skip directory entries (matching ZipArchive.java: `!entry.isDirectory()`).
        if name.ends_with('/') {
            continue;
        }

        let meta = ZipEntryMeta {
            name: name.clone(),
            method,
            crc32,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            local_header_offset: local_off,
            flags,
        };
        if dedup.insert(name.clone(), meta).is_some() {
            log_w!("Duplicate ZIP entry: {}", name);
        }
    }

    let mut entries: Vec<ZipEntryMeta> = dedup.into_values().collect();
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    let mut by_name =
        FxHashMap::with_capacity_and_hasher(entries.len(), Default::default());
    for (idx, e) in entries.iter().enumerate() {
        by_name.insert(e.name.clone(), idx);
    }

    Ok((entries, by_name))
}

/// Helper to read a file as raw bytes, returning IO error cleanly.
pub fn read_file_bytes(path: &Path) -> io::Result<Vec<u8>> {
    fs::read(path)
}

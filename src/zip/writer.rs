use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::DeflateEncoder;
use rayon::prelude::*;

use crate::error::Result;
use crate::util::io::create_parent_directories;
use crate::zip::archive::{METHOD_DEFLATED, METHOD_STORED};
use crate::zip::utils::{compute_crc_bytes, normalize_for_zip};

// Reproducible DOS timestamp matching ApkFile.TIME_LOCAL = 2009-01-01 00:00:00
const FIXED_DOS_TIME: u16 = 0x0000;
const FIXED_DOS_DATE: u16 = ((2009 - 1980) << 9) | (1 << 5) | 1; // 0x3A21

const SIG_LOCAL_FILE_HEADER: u32 = 0x0403_4b50;
const SIG_CENTRAL_DIR_HEADER: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const FLAG_UTF8: u16 = 0x0800;

pub enum ZipSource {
    File(PathBuf),
    Bytes(Vec<u8>),
}

pub struct ZipWriteItem {
    pub name: String,
    pub source: ZipSource,
    pub compress: bool,
}

struct PreparedEntry {
    name: String,
    method: u16,
    crc32: u32,
    uncompressed_size: u32,
    payload: Vec<u8>,
    flags: u16,
}

struct CentralDirRecord {
    name: String,
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    local_header_offset: u32,
    flags: u16,
}

pub struct ZipWriter;

impl ZipWriter {
    /// Compresses entries in parallel across Rayon workers (in bounded chunks to keep memory low)
    /// and writes them sequentially in deterministic order to `out_path`.
    pub fn write_parallel(out_path: &Path, items: Vec<ZipWriteItem>) -> Result<()> {
        if out_path.exists() {
            fs::remove_file(out_path)?;
        } else {
            create_parent_directories(out_path)?;
        }

        let res = Self::write_parallel_inner(out_path, items);
        if res.is_err() {
            let _ = fs::remove_file(out_path);
        }
        res
    }

    fn write_parallel_inner(out_path: &Path, items: Vec<ZipWriteItem>) -> Result<()> {
        let file = File::create(out_path)?;
        let mut out = BufWriter::with_capacity(1024 * 1024, file);
        let mut cd_records = Vec::with_capacity(items.len());
        let mut offset: u64 = 0;

        // Process in batches of 128 items so parallelism saturates all cores while keeping peak RAM bounded.
        const BATCH_SIZE: usize = 128;
        let mut iter = items.into_iter();
        loop {
            let batch: Vec<ZipWriteItem> = iter.by_ref().take(BATCH_SIZE).collect();
            if batch.is_empty() {
                break;
            }
            let prepared: Result<Vec<PreparedEntry>> =
                batch.into_par_iter().map(prepare_entry).collect();
            let prepared = prepared?;

            for entry in prepared {
                let comp_size = entry.payload.len() as u32;
                let name_bytes = entry.name.as_bytes();
                let name_len = name_bytes.len() as u16;
                let version_needed: u16 = if entry.method == METHOD_DEFLATED {
                    20
                } else {
                    10
                };

                let local_offset = offset as u32;

                // Local File Header (30 bytes)
                let mut lfh = [0u8; 30];
                lfh[0..4].copy_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
                lfh[4..6].copy_from_slice(&version_needed.to_le_bytes());
                lfh[6..8].copy_from_slice(&entry.flags.to_le_bytes());
                lfh[8..10].copy_from_slice(&entry.method.to_le_bytes());
                lfh[10..12].copy_from_slice(&FIXED_DOS_TIME.to_le_bytes());
                lfh[12..14].copy_from_slice(&FIXED_DOS_DATE.to_le_bytes());
                lfh[14..18].copy_from_slice(&entry.crc32.to_le_bytes());
                lfh[18..22].copy_from_slice(&comp_size.to_le_bytes());
                lfh[22..26].copy_from_slice(&entry.uncompressed_size.to_le_bytes());
                lfh[26..28].copy_from_slice(&name_len.to_le_bytes());
                lfh[28..30].copy_from_slice(&0u16.to_le_bytes()); // extra len

                out.write_all(&lfh)?;
                out.write_all(name_bytes)?;
                out.write_all(&entry.payload)?;

                offset += 30 + name_bytes.len() as u64 + entry.payload.len() as u64;

                cd_records.push(CentralDirRecord {
                    name: entry.name,
                    method: entry.method,
                    crc32: entry.crc32,
                    compressed_size: comp_size,
                    uncompressed_size: entry.uncompressed_size,
                    local_header_offset: local_offset,
                    flags: entry.flags,
                });
            }
        }

        // Write Central Directory
        let cd_start = offset;
        for rec in &cd_records {
            let name_bytes = rec.name.as_bytes();
            let name_len = name_bytes.len() as u16;
            let version_made: u16 = 20;
            let version_needed: u16 = if rec.method == METHOD_DEFLATED {
                20
            } else {
                10
            };

            let mut cdh = [0u8; 46];
            cdh[0..4].copy_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
            cdh[4..6].copy_from_slice(&version_made.to_le_bytes());
            cdh[6..8].copy_from_slice(&version_needed.to_le_bytes());
            cdh[8..10].copy_from_slice(&rec.flags.to_le_bytes());
            cdh[10..12].copy_from_slice(&rec.method.to_le_bytes());
            cdh[12..14].copy_from_slice(&FIXED_DOS_TIME.to_le_bytes());
            cdh[14..16].copy_from_slice(&FIXED_DOS_DATE.to_le_bytes());
            cdh[16..20].copy_from_slice(&rec.crc32.to_le_bytes());
            cdh[20..24].copy_from_slice(&rec.compressed_size.to_le_bytes());
            cdh[24..28].copy_from_slice(&rec.uncompressed_size.to_le_bytes());
            cdh[28..30].copy_from_slice(&name_len.to_le_bytes());
            // extra_len, comment_len, disk_start, internal_attrs, external_attrs = 0
            cdh[42..46].copy_from_slice(&rec.local_header_offset.to_le_bytes());

            out.write_all(&cdh)?;
            out.write_all(name_bytes)?;
            offset += 46 + name_bytes.len() as u64;
        }
        let cd_size = (offset - cd_start) as u32;
        let entry_count = cd_records.len() as u16;

        // End of Central Directory (22 bytes)
        let mut eocd = [0u8; 22];
        eocd[0..4].copy_from_slice(&SIG_EOCD.to_le_bytes());
        eocd[8..10].copy_from_slice(&entry_count.to_le_bytes());
        eocd[10..12].copy_from_slice(&entry_count.to_le_bytes());
        eocd[12..16].copy_from_slice(&cd_size.to_le_bytes());
        eocd[16..20].copy_from_slice(&(cd_start as u32).to_le_bytes());
        out.write_all(&eocd)?;
        out.flush()?;
        Ok(())
    }
}

fn prepare_entry(item: ZipWriteItem) -> Result<PreparedEntry> {
    let name = normalize_for_zip(&item.name).map_err(crate::error::ApktoolError::msg)?;
    let raw = match item.source {
        ZipSource::File(p) => fs::read(&p)?,
        ZipSource::Bytes(b) => b,
    };
    let crc32 = compute_crc_bytes(&raw);
    let uncompressed_size = raw.len() as u32;
    let flags = if name.is_ascii() { 0 } else { FLAG_UTF8 };

    if item.compress {
        let mut enc =
            DeflateEncoder::new(Vec::with_capacity(raw.len() / 2), Compression::default());
        enc.write_all(&raw)?;
        let compressed = enc.finish()?;
        Ok(PreparedEntry {
            name,
            method: METHOD_DEFLATED,
            crc32,
            uncompressed_size,
            payload: compressed,
            flags,
        })
    } else {
        Ok(PreparedEntry {
            name,
            method: METHOD_STORED,
            crc32,
            uncompressed_size,
            payload: raw,
            flags,
        })
    }
}

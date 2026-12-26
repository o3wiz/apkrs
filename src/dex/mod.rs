pub mod baksmali;
pub mod mutf8;
pub mod opcodes;
pub mod reader;
pub mod smali_ast;
pub mod smali_parser;
pub mod writer;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use parking_lot::Mutex;
use rayon::prelude::*;
use rustc_hash::FxHashSet;
use walkdir::WalkDir;

use crate::apk_file::ApkFile;
use crate::dex::baksmali::disassemble_dex_file;
use crate::dex::reader::DexFile;
use crate::dex::smali_ast::SmaliClass;
use crate::dex::smali_parser::parse_smali;
use crate::dex::writer::write_dex;
use crate::error::{ApktoolError, Result};
use crate::log_w;
use crate::util::io::{create_parent_directories, get_file_extension};
use crate::zip::utils::normalize_for_fs;

/// Pure-Rust parallel DEX disassembler matching `brut.androlib.smali.SmaliDecoder`.
pub struct SmaliDecoder<'a> {
    apk_file: &'a ApkFile,
    debug_mode: bool,
    dex_files: Mutex<FxHashSet<String>>,
    inferred_api_level: AtomicU32,
}

impl<'a> SmaliDecoder<'a> {
    pub fn new(apk_file: &'a ApkFile, debug_mode: bool) -> Self {
        Self {
            apk_file,
            debug_mode,
            dex_files: Mutex::new(FxHashSet::default()),
            inferred_api_level: AtomicU32::new(0),
        }
    }

    pub fn dex_files(&self) -> FxHashSet<String> {
        self.dex_files.lock().clone()
    }

    pub fn inferred_api_level(&self) -> u32 {
        self.inferred_api_level.load(Ordering::Relaxed)
    }

    pub fn decode(&self, dex_name: &str, out_dir: &Path) -> Result<()> {
        let dex_bytes = self
            .apk_file
            .read_entry_cow(dex_name)
            .map_err(|e| ApktoolError::msg(format!("Could not baksmali file: {dex_name}: {e}")))?;
        let dex_list = DexFile::parse_container(&dex_bytes)
            .map_err(|e| ApktoolError::msg(format!("Could not baksmali file: {dex_name}: {e}")))?;

        for (dex_num, dex) in dex_list.iter().enumerate() {
            let dir_name = if dex_num > 0 || dex_name != "classes.dex" {
                let stem = dex_name
                    .rfind('.')
                    .map(|p| &dex_name[..p])
                    .unwrap_or(dex_name);
                let escaped = stem.replace('/', "@");
                let norm = normalize_for_fs(&escaped).map_err(|m| {
                    ApktoolError::msg(format!("Could not baksmali file: {dex_name}: {m}"))
                })?;
                if dex_num > 0 {
                    format!("smali_{}{}", norm, dex_num + 1)
                } else {
                    format!("smali_{norm}")
                }
            } else {
                "smali".to_string()
            };

            let smali_dir = out_dir.join(dir_name);
            disassemble_dex_file(dex, &smali_dir, self.debug_mode)?;

            let api = dex.inferred_api_level();
            let _ =
                self.inferred_api_level
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                        if cur == 0 || cur > api {
                            Some(api)
                        } else {
                            None
                        }
                    });
        }

        self.dex_files.lock().insert(dex_name.to_string());
        Ok(())
    }
}

/// Pure-Rust parallel Smali assembler matching `brut.androlib.smali.SmaliBuilder`.
/// Unlike Java Apktool (which compiles smali files sequentially with ANTLR3), this parses ALL
/// `.smali` files IN PARALLEL across Rayon workers!
pub struct SmaliBuilder {
    api_level: u32,
}

impl SmaliBuilder {
    pub fn new(api_level: i32) -> Self {
        // #3641 - Limit opcode API level to 29 or below (dex version up to 039).
        let clamped = if api_level <= 0 {
            15
        } else {
            (api_level as u32).min(29)
        };
        Self { api_level: clamped }
    }

    pub fn build(&self, smali_dir: &Path, dex_file: &Path) -> Result<()> {
        let mut smali_paths: Vec<PathBuf> = Vec::new();
        for entry in WalkDir::new(smali_dir) {
            let entry = entry.map_err(|e| {
                ApktoolError::msg(format!(
                    "Could not smali folder: {}: {}",
                    smali_dir.display(),
                    e
                ))
            })?;
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.into_path();
            if get_file_extension(&path) != "smali" {
                log_w!("Unknown file type, ignoring: {}", path.display());
                continue;
            }
            smali_paths.push(path);
        }
        smali_paths.sort();

        // Parse ALL .smali files in parallel using Rayon!
        let classes: Result<Vec<SmaliClass>> = smali_paths
            .par_iter()
            .map(|p| -> Result<SmaliClass> {
                let src = fs::read_to_string(p).map_err(|e| {
                    ApktoolError::msg(format!("Could not smali file: {}: {}", p.display(), e))
                })?;
                parse_smali(&src, &p.to_string_lossy()).map_err(|e| {
                    ApktoolError::msg(format!("Could not smali file: {}: {}", p.display(), e))
                })
            })
            .collect();
        let classes = classes?;

        let dex_bytes = write_dex(classes, self.api_level)?;

        if dex_file.exists() {
            fs::remove_file(dex_file)?;
        } else {
            create_parent_directories(dex_file)?;
        }
        fs::write(dex_file, &dex_bytes)?;
        Ok(())
    }
}

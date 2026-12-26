use std::io;

use rustc_hash::{FxHashMap, FxHashSet};

use crate::error::{ApktoolError, Result};
use crate::log_d;
use crate::log_w;
use crate::res::chunk::{
    RES_NULL_TYPE, RES_STRING_POOL_TYPE, RES_TABLE_FLAG_LIST, RES_TABLE_FLAGGED,
    RES_TABLE_LIBRARY_TYPE, RES_TABLE_OVERLAYABLE_POLICY_TYPE, RES_TABLE_OVERLAYABLE_TYPE,
    RES_TABLE_PACKAGE_TYPE, RES_TABLE_STAGED_ALIAS_TYPE, RES_TABLE_TYPE, RES_TABLE_TYPE_SPEC_TYPE,
    RES_TABLE_TYPE_TYPE, ResChunkPullParser,
};
use crate::res::config::{ResConfig, ResConfigFields};
use crate::res::data::FeatureFlag;
use crate::res::id::ResId;
use crate::res::string_pool::{ResStringPool, ResText};
use crate::res::table::{DUMMY_PREFIX, ResTableInner};
use crate::res::value::{
    BagRawItem, ResBag, ResItem, ResPrimitive, ResReference, ResValue, TYPE_DYNAMIC_REFERENCE,
    TYPE_REFERENCE, TYPE_STRING,
};
use crate::util::binary::ByteReader;

const NO_ENTRY: u32 = 0xFFFF_FFFF;
const NO_ENTRY_OFFSET16: u16 = 0xFFFF;

const TYPE_FLAG_SPARSE: u8 = 0x01;
const TYPE_FLAG_OFFSET16: u8 = 0x02;

const ENTRY_FLAG_COMPLEX: u16 = 0x0001;
const ENTRY_FLAG_COMPACT: u16 = 0x0008;

/// Zero-copy ARSC (`resources.arsc`) binary parser matching `BinaryResourceParser.java`.
pub struct BinaryResourceParser {
    keep_broken_resources: bool,
    allow_dummy_entry_specs: bool,
    dependency_mode: bool,
    value_pool_seen: bool,
    value_string_pool: ResStringPool,
    type_string_pool: ResStringPool,
    key_string_pool: ResStringPool,
    missing_entry_specs: FxHashSet<ResId>,
    invalid_configs: FxHashSet<ResConfig>,
    flag_map: Option<FxHashMap<i32, String>>,
    package_count: usize,
    current_pkg_id: u8,
    current_pkg_idx: usize,
    type_id_offset: u8,
    current_flag: Option<FeatureFlag>,
    has_sparse_entries: bool,
    has_compact_entries: bool,
    collect_flags_offsets: bool,
    entry_spec_flags_offsets: Vec<(usize, usize)>,
}

impl BinaryResourceParser {
    pub fn new(keep_broken_resources: bool, allow_dummy_entry_specs: bool) -> Self {
        Self {
            keep_broken_resources,
            allow_dummy_entry_specs,
            dependency_mode: false,
            value_pool_seen: false,
            value_string_pool: ResStringPool::new(),
            type_string_pool: ResStringPool::new(),
            key_string_pool: ResStringPool::new(),
            missing_entry_specs: FxHashSet::default(),
            invalid_configs: FxHashSet::default(),
            flag_map: None,
            package_count: 0,
            current_pkg_id: 0,
            current_pkg_idx: 0,
            type_id_offset: 0,
            current_flag: None,
            has_sparse_entries: false,
            has_compact_entries: false,
            collect_flags_offsets: false,
            entry_spec_flags_offsets: Vec::new(),
        }
    }

    /// Fast dependency parser for framework (`1.apk`) and shared library APKs:
    /// skips the multi-MB value string pool and non-attribute entry values while retaining
    /// 100% of entry specs, staged aliases, and default-config attribute definitions.
    pub fn new_dependency(keep_broken_resources: bool, allow_dummy_entry_specs: bool) -> Self {
        let mut p = Self::new(keep_broken_resources, allow_dummy_entry_specs);
        p.dependency_mode = true;
        p
    }

    pub fn enable_collect_flags_offsets(&mut self) {
        self.collect_flags_offsets = true;
    }

    pub fn entry_spec_flags_offsets(&self) -> &[(usize, usize)] {
        &self.entry_spec_flags_offsets
    }

    pub fn has_sparse_entries(&self) -> bool {
        self.has_sparse_entries
    }

    pub fn has_compact_entries(&self) -> bool {
        self.has_compact_entries
    }

    pub fn flags(&self) -> Option<impl Iterator<Item = &String>> {
        self.flag_map.as_ref().map(|m| m.values())
    }

    pub fn parse(&mut self, data: &[u8], table: &mut ResTableInner) -> Result<()> {
        self.reset();
        let mut reader = ByteReader::new(data);
        let mut parser = ResChunkPullParser::new_unbounded(&reader);

        if !self.next_chunk(&mut parser, &mut reader)? {
            return Err(ApktoolError::msg("Input file is empty."));
        }
        if parser.chunk_type() != RES_TABLE_TYPE {
            return Err(ApktoolError::msg(format!(
                "Unexpected chunk: {} (expected: RES_TABLE_TYPE)",
                parser.chunk_name()
            )));
        }

        self.parse_table(&parser, &mut reader, table)?;
        log_d!("End of chunks at 0x{:08x}", reader.position());
        if reader.remaining() > 0 {
            log_d!("Ignoring trailing data at 0x{:08x}.", reader.position());
        }
        Ok(())
    }

    fn reset(&mut self) {
        self.value_pool_seen = false;
        self.value_string_pool.reset();
        self.type_string_pool.reset();
        self.key_string_pool.reset();
        self.missing_entry_specs.clear();
        self.invalid_configs.clear();
        self.flag_map = None;
        self.package_count = 0;
        self.current_pkg_id = 0;
        self.current_pkg_idx = 0;
        self.type_id_offset = 0;
        self.current_flag = None;
        self.has_sparse_entries = false;
        self.has_compact_entries = false;
        self.entry_spec_flags_offsets.clear();
    }

    fn next_chunk(
        &self,
        parser: &mut ResChunkPullParser,
        reader: &mut ByteReader<'_>,
    ) -> Result<bool> {
        if parser.is_chunk() {
            let skipped = parser
                .skip_chunk(reader)
                .map_err(|e| ApktoolError::msg(format!("Could not decode arsc file: {e}")))?;
            if skipped > 0 {
                log_d!(
                    "Skipped unknown {} bytes at end of {} chunk.",
                    skipped,
                    parser.chunk_name()
                );
            }
        }
        while parser
            .next(reader)
            .map_err(|e| ApktoolError::msg(format!("Could not decode arsc file: {e}")))?
        {
            if parser.chunk_type() == RES_NULL_TYPE {
                log_d!(
                    "Skipping unknown chunk ({}) of {} bytes at 0x{:08x}.",
                    parser.chunk_name(),
                    parser.chunk_size(),
                    parser.chunk_start()
                );
                let _ = parser.skip_chunk(reader);
                continue;
            }
            log_d!(
                "Chunk at 0x{:08x}: {} ({} bytes)",
                parser.chunk_start(),
                parser.chunk_name(),
                parser.chunk_size()
            );
            return Ok(true);
        }
        Ok(false)
    }

    fn parse_table(
        &mut self,
        parent: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
        table: &mut ResTableInner,
    ) -> Result<()> {
        let package_count = reader.read_u32_le()? as usize;
        self.skip_unread_header(parent, reader)?;

        let mut parser =
            ResChunkPullParser::new(reader.position(), parent.data_size(), reader.len());
        while self.next_chunk(&mut parser, reader)? {
            match parser.chunk_type() {
                RES_STRING_POOL_TYPE => self.parse_string_pool(&parser, reader)?,
                RES_TABLE_FLAG_LIST => self.parse_flag_list(&parser, reader)?,
                RES_TABLE_PACKAGE_TYPE => self.parse_package(&parser, reader, table)?,
                _ => self.skip_unexpected_chunk(&parser, reader)?,
            }
        }
        if self.package_count != package_count {
            log_w!(
                "Unexpected package count: {} (expected: {})",
                self.package_count,
                package_count
            );
        }
        Ok(())
    }

    fn parse_string_pool(
        &mut self,
        parser: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
    ) -> Result<()> {
        if !self.value_pool_seen {
            self.value_pool_seen = true;
            if self.dependency_mode {
                let _ = parser.skip_chunk(reader);
            } else {
                self.value_string_pool.parse(parser, reader)?;
            }
        } else if !self.type_string_pool.is_loaded() {
            self.type_string_pool.parse(parser, reader)?;
        } else if !self.key_string_pool.is_loaded() {
            self.key_string_pool.parse(parser, reader)?;
        } else {
            self.skip_unexpected_chunk(parser, reader)?;
        }
        Ok(())
    }

    fn parse_flag_list(
        &mut self,
        parser: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
    ) -> Result<()> {
        if self.dependency_mode {
            let _ = parser.skip_chunk(reader);
            return Ok(());
        }
        let count = parser.data_size() / 4;
        if count == 0 {
            return Ok(());
        }
        if self.flag_map.is_some() {
            return self.skip_unexpected_chunk(parser, reader);
        }
        if !self.value_string_pool.is_loaded() {
            return Err(ApktoolError::msg("Missing value string pool."));
        }
        self.skip_unread_header(parser, reader)?;
        let mut map = FxHashMap::default();
        for _ in 0..count {
            let idx = reader.read_i32_le()?;
            match self.value_string_pool.get_string(idx) {
                Some(name) => {
                    map.insert(idx, name.to_string());
                }
                None => {
                    log_d!(
                        "Skipping invalid declared feature flag index: 0x{:08x}",
                        idx as u32
                    );
                }
            }
        }
        self.flag_map = Some(map);
        Ok(())
    }

    fn parse_package(
        &mut self,
        parent: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
        table: &mut ResTableInner,
    ) -> Result<()> {
        let raw_id = reader.read_u32_le()? as u8;
        let name = reader.read_utf16_fixed(128)?;
        reader.skip(16)?; // typeStrings, lastPublicType, keyStrings, lastPublicKey

        if parent.header_size() >= 288 {
            let off = reader.read_u32_le()?;
            self.type_id_offset = off as u8;
            if off > 0 {
                log_w!("Non-zero typeIdOffset detected: {}", off);
            }
        } else {
            self.type_id_offset = 0;
        }
        self.skip_unread_header(parent, reader)?;

        if let Some(pg) = table.package_groups.get_mut(&raw_id) {
            let sub_idx = pg.add_sub_package();
            self.current_pkg_id = raw_id;
            self.current_pkg_idx = sub_idx;
        } else {
            let assigned_id = table.add_package_group(raw_id, name)?;
            self.current_pkg_id = assigned_id;
            self.current_pkg_idx = 0;
        }
        if self.dependency_mode {
            self.current_pkg_mut(table).is_dependency = true;
        }
        self.package_count += 1;

        let mut parser =
            ResChunkPullParser::new(reader.position(), parent.data_size(), reader.len());
        while self.next_chunk(&mut parser, reader)? {
            match parser.chunk_type() {
                RES_STRING_POOL_TYPE => self.parse_string_pool(&parser, reader)?,
                RES_TABLE_TYPE_SPEC_TYPE => self.parse_type_spec(&parser, reader, table)?,
                RES_TABLE_TYPE_TYPE => self.parse_type(&parser, reader, table)?,
                RES_TABLE_FLAGGED => self.parse_flagged(&parser, reader, table)?,
                RES_TABLE_LIBRARY_TYPE => self.parse_library(&parser, reader, table)?,
                RES_TABLE_OVERLAYABLE_TYPE => self.parse_overlayable(&parser, reader, table)?,
                RES_TABLE_STAGED_ALIAS_TYPE => self.parse_staged_aliases(&parser, reader, table)?,
                _ => self.skip_unexpected_chunk(&parser, reader)?,
            }
        }

        self.inject_dummy_entry_specs(table)?;
        self.type_string_pool.reset();
        self.key_string_pool.reset();
        self.invalid_configs.clear();
        self.type_id_offset = 0;
        Ok(())
    }

    fn parse_type_spec(
        &mut self,
        parser: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
        table: &mut ResTableInner,
    ) -> Result<()> {
        if !self.type_string_pool.is_loaded() {
            return Err(ApktoolError::msg("Missing type string pool."));
        }
        let id = reader.read_u8()?;
        reader.skip(1)?; // res0
        reader.skip(2)?; // typesCount
        let entry_count = reader.read_u32_le()? as usize;
        self.skip_unread_header(parser, reader)?;

        if self.collect_flags_offsets {
            self.entry_spec_flags_offsets
                .push((reader.position(), entry_count));
        }
        reader.skip(entry_count * 4)?;

        let type_name = self
            .type_string_pool
            .get_string(id as i32 - 1)
            .unwrap_or("")
            .to_string();
        let pkg = self.current_pkg_mut(table);
        pkg.add_type_spec(id, &type_name)?;
        Ok(())
    }

    fn parse_type(
        &mut self,
        parser: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
        table: &mut ResTableInner,
    ) -> Result<()> {
        if !self.type_string_pool.is_loaded() {
            return Err(ApktoolError::msg("Missing type string pool."));
        }
        if !self.key_string_pool.is_loaded() {
            return Err(ApktoolError::msg("Missing key string pool."));
        }

        let id = reader.read_u8()?.wrapping_sub(self.type_id_offset);
        let flags = reader.read_u8()?;
        reader.skip(2)?; // reserved
        let entry_count = reader.read_u32_le()? as usize;
        let entries_start = reader.read_u32_le()? as usize;

        if self.dependency_mode {
            return self.parse_type_dependency(
                parser,
                reader,
                table,
                id,
                flags,
                entry_count,
                entries_start,
            );
        }

        let config = self.parse_config(reader)?;

        self.skip_unread_header(parser, reader)?;

        // #3311 - Some older apps have no TYPE_SPEC chunks, but still define TYPE chunks.
        let type_name = {
            let pkg = self.current_pkg_mut(table);
            if !pkg.has_type_spec(id) {
                let raw_name = self
                    .type_string_pool
                    .get_string(id as i32 - 1)
                    .unwrap_or("")
                    .to_string();
                pkg.add_type_spec(id, &raw_name)?;
            }
            pkg.get_type_spec(id)?.name.clone()
        };

        let keep_type = if self.invalid_configs.contains(&config) {
            if self.keep_broken_resources {
                log_w!(
                    "Keeping resources for invalid resource config: typeName={}, config={}, flag={:?}",
                    type_name,
                    config,
                    self.current_flag
                );
                let flag = self.current_flag.clone();
                self.current_pkg_mut(table)
                    .add_type(id, config.clone(), flag)?;
                true
            } else {
                log_w!(
                    "Dropping resources for invalid resource config: typeName={}, config={}, flag={:?}",
                    type_name,
                    config,
                    self.current_flag
                );
                false
            }
        } else {
            let flag = self.current_flag.clone();
            self.current_pkg_mut(table)
                .add_type(id, config.clone(), flag)?;
            true
        };

        let is_offset16 = (flags & TYPE_FLAG_OFFSET16) != 0;
        let is_sparse = (flags & TYPE_FLAG_SPARSE) != 0;
        if is_sparse {
            self.has_sparse_entries = true;
        }

        // Pack (offset << 32) | index for sorting
        let mut entries: Vec<u64> = Vec::with_capacity(entry_count.min(65536));
        for i in 0..entry_count {
            let (index, offset) = if is_sparse {
                let idx = reader.read_u16_le()? as u32;
                let off = (reader.read_u16_le()? as u32) * 4;
                (idx, off)
            } else {
                let off = if is_offset16 {
                    let o16 = reader.read_u16_le()?;
                    if o16 == NO_ENTRY_OFFSET16 {
                        NO_ENTRY
                    } else {
                        (o16 as u32) * 4
                    }
                } else {
                    reader.read_u32_le()?
                };
                (i as u32, off)
            };

            if offset == NO_ENTRY {
                if keep_type {
                    let pkg = self.current_pkg_mut(table);
                    if !pkg.has_entry_spec(id, index as u16) {
                        self.missing_entry_specs.insert(ResId::from_parts(
                            self.current_pkg_id,
                            id,
                            index as u16,
                        ));
                    }
                }
                continue;
            }

            entries.push(((offset as u64) << 32) | (index as u64));
        }

        // #3778 - Sort by offset then index so entries sharing an offset are adjacent.
        entries.sort_unstable();

        let mut i = 0;
        while i < entries.len() {
            let offset = (entries[i] >> 32) as usize;
            let mut group_end = i + 1;
            while group_end < entries.len() && (entries[group_end] >> 32) as usize == offset {
                group_end += 1;
            }

            let entry_start = parser
                .chunk_start()
                .saturating_add(entries_start)
                .saturating_add(offset);
            if entry_start >= parser.chunk_end() {
                log_w!(
                    "End of chunk hit. Skipping remaining {} entries in type: {}",
                    entries.len() - i,
                    type_name
                );
                break;
            }

            reader.jump_to(entry_start)?;
            let parsed = self.parse_entry(&type_name, reader)?;

            if !keep_type {
                i = group_end;
                continue;
            }

            let Some((key, value)) = parsed else {
                i = group_end;
                continue;
            };

            for &packed in &entries[i..group_end] {
                let index = (packed & 0xFFFF) as u16;
                let res_id = ResId::from_parts(self.current_pkg_id, id, index);

                let Some(ref val) = value else {
                    let pkg = self.current_pkg_mut(table);
                    if !pkg.has_entry_spec(id, index) {
                        self.missing_entry_specs.insert(res_id);
                    }
                    continue;
                };

                let flag = self.current_flag.clone();
                let pkg = self.current_pkg_mut(table);
                if pkg.has_entry(id, index, &config, &flag) {
                    log_w!(
                        "Ignoring repeated entry: id={}, config={}, flag={:?}",
                        res_id,
                        config,
                        flag
                    );
                    continue;
                }
                if !pkg.has_entry_spec(id, index) {
                    let key_name = self.key_string_pool.get_string(key).unwrap_or("");
                    pkg.add_entry_spec(id, index, key_name)?;
                    self.missing_entry_specs.remove(&res_id);
                }
                pkg.add_entry(id, index, config.clone(), flag, val.clone())?;
            }

            i = group_end;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_type_dependency(
        &mut self,
        parser: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
        table: &mut ResTableInner,
        id: u8,
        flags: u8,
        entry_count: usize,
        entries_start: usize,
    ) -> Result<()> {
        let cfg_size = reader.read_u32_le()? as usize;
        if cfg_size < 8 {
            return Err(ApktoolError::msg("Config size < 8"));
        }
        let cfg_bytes = reader.read_bytes(cfg_size - 4)?;
        let is_default = self.current_flag.is_none() && cfg_bytes.iter().all(|&b| b == 0);

        self.skip_unread_header(parser, reader)?;

        let type_name = {
            let pkg = self.current_pkg_mut(table);
            if !pkg.has_type_spec(id) {
                let raw_name = self
                    .type_string_pool
                    .get_string(id as i32 - 1)
                    .unwrap_or("")
                    .to_string();
                pkg.add_type_spec(id, &raw_name)?;
            }
            pkg.get_type_spec(id)?.name.clone()
        };

        let is_offset16 = (flags & TYPE_FLAG_OFFSET16) != 0;
        let is_sparse = (flags & TYPE_FLAG_SPARSE) != 0;
        let need_values = is_default && (type_name == "attr" || type_name == "^attr-private");

        // O(1) skip: for non-attr/non-default chunks where every entry_spec for this type is already known!
        if !need_values
            && !is_sparse
            && self.current_pkg_mut(table).entry_spec_count(id) >= entry_count
        {
            let _ = parser.skip_chunk(reader);
            return Ok(());
        }

        if need_values {
            let mut entries: Vec<u64> = Vec::with_capacity(entry_count.min(65536));
            for i in 0..entry_count {
                let (index, offset) = if is_sparse {
                    let idx = reader.read_u16_le()? as u32;
                    let off = (reader.read_u16_le()? as u32) * 4;
                    (idx, off)
                } else {
                    let off = if is_offset16 {
                        let o16 = reader.read_u16_le()?;
                        if o16 == NO_ENTRY_OFFSET16 {
                            NO_ENTRY
                        } else {
                            (o16 as u32) * 4
                        }
                    } else {
                        reader.read_u32_le()?
                    };
                    (i as u32, off)
                };
                if offset == NO_ENTRY {
                    let pkg = self.current_pkg_mut(table);
                    if !pkg.has_entry_spec(id, index as u16) {
                        self.missing_entry_specs.insert(ResId::from_parts(
                            self.current_pkg_id,
                            id,
                            index as u16,
                        ));
                    }
                    continue;
                }
                entries.push(((offset as u64) << 32) | (index as u64));
            }
            entries.sort_unstable();

            let default_cfg = ResConfig::default();
            let mut i = 0;
            while i < entries.len() {
                let offset = (entries[i] >> 32) as usize;
                let mut group_end = i + 1;
                while group_end < entries.len() && (entries[group_end] >> 32) as usize == offset {
                    group_end += 1;
                }
                let entry_start = parser
                    .chunk_start()
                    .saturating_add(entries_start)
                    .saturating_add(offset);
                if entry_start >= parser.chunk_end() {
                    break;
                }
                reader.jump_to(entry_start)?;
                let Some((key, Some(val))) = self.parse_entry(&type_name, reader)? else {
                    i = group_end;
                    continue;
                };
                for &packed in &entries[i..group_end] {
                    let index = (packed & 0xFFFF) as u16;
                    let res_id = ResId::from_parts(self.current_pkg_id, id, index);
                    let pkg = self.current_pkg_mut(table);
                    if pkg.has_entry(id, index, &default_cfg, &None) {
                        continue;
                    }
                    if !pkg.has_entry_spec(id, index) {
                        let key_name = self.key_string_pool.get_string(key).unwrap_or("");
                        pkg.add_entry_spec(id, index, key_name)?;
                        self.missing_entry_specs.remove(&res_id);
                    }
                    pkg.add_entry(id, index, default_cfg.clone(), None, val.clone())?;
                }
                i = group_end;
            }
            return Ok(());
        }

        // Fast spec-only scan: read ONLY missing entry specs' 8-byte headers (zero value parsing!)
        let offsets_pos = reader.position();
        let mut to_resolve: Vec<(u16, usize)> = Vec::new();
        for i in 0..entry_count {
            let (index, offset) = if is_sparse {
                let idx = reader.read_u16_le()?;
                let off = (reader.read_u16_le()? as usize) * 4;
                (idx, off)
            } else {
                let off = if is_offset16 {
                    let o16 = reader.read_u16_le()?;
                    if o16 == NO_ENTRY_OFFSET16 {
                        NO_ENTRY as usize
                    } else {
                        (o16 as usize) * 4
                    }
                } else {
                    reader.read_u32_le()? as usize
                };
                (i as u16, off)
            };

            let pkg = self.current_pkg_mut(table);
            if pkg.has_entry_spec(id, index) {
                continue;
            }
            if offset == NO_ENTRY as usize {
                self.missing_entry_specs
                    .insert(ResId::from_parts(self.current_pkg_id, id, index));
                continue;
            }
            to_resolve.push((index, offset));
        }

        let _ = offsets_pos;
        for (index, offset) in to_resolve {
            let entry_start = parser
                .chunk_start()
                .saturating_add(entries_start)
                .saturating_add(offset);
            if entry_start + 8 > parser.chunk_end() {
                continue;
            }
            reader.jump_to(entry_start)?;
            let size = reader.read_u16_le()?;
            let eflags = reader.read_u16_le()?;
            let raw_key = reader.read_i32_le()?;
            let is_compact = (eflags & ENTRY_FLAG_COMPACT) != 0;
            let key = if is_compact {
                size as i32
            } else {
                if raw_key as u32 == NO_ENTRY {
                    continue;
                }
                raw_key
            };
            let key_name = self.key_string_pool.get_string(key).unwrap_or("");
            let res_id = ResId::from_parts(self.current_pkg_id, id, index);
            let pkg = self.current_pkg_mut(table);
            if !pkg.has_entry_spec(id, index) {
                pkg.add_entry_spec(id, index, key_name)?;
                self.missing_entry_specs.remove(&res_id);
            }
        }
        let _ = parser.skip_chunk(reader);
        Ok(())
    }

    fn parse_config(&mut self, reader: &mut ByteReader<'_>) -> Result<ResConfig> {
        let start_pos = reader.position();
        let size = reader.read_u32_le()? as usize;
        if size < 8 {
            return Err(ApktoolError::msg("Config size < 8"));
        }
        let mcc = reader.read_u16_le()?;
        let mnc = reader.read_u16_le()?;

        let mut language = String::new();
        let mut region = String::new();
        if size >= 12 {
            let lang_bytes = reader.read_bytes(2)?;
            language = unpack_language_or_region(lang_bytes, b'a');
            let reg_bytes = reader.read_bytes(2)?;
            region = unpack_language_or_region(reg_bytes, b'0');
        }
        let (orientation, touchscreen) = if size >= 14 {
            (reader.read_u8()?, reader.read_u8()?)
        } else {
            (0, 0)
        };
        let density = if size >= 16 { reader.read_u16_le()? } else { 0 };
        let (keyboard, navigation, input_flags, grammatical_inflection) = if size >= 20 {
            (
                reader.read_u8()?,
                reader.read_u8()?,
                reader.read_u8()?,
                reader.read_u8()?,
            )
        } else {
            (0, 0, 0, 0)
        };
        let (screen_width, screen_height, sdk_version, minor_version) = if size >= 28 {
            (
                reader.read_u16_le()?,
                reader.read_u16_le()?,
                reader.read_u16_le()?,
                reader.read_u16_le()?,
            )
        } else {
            (0, 0, 0, 0)
        };
        let (screen_layout, ui_mode, smallest_screen_width_dp) = if size >= 32 {
            (reader.read_u8()?, reader.read_u8()?, reader.read_u16_le()?)
        } else {
            (0, 0, 0)
        };
        let (screen_width_dp, screen_height_dp) = if size >= 36 {
            (reader.read_u16_le()?, reader.read_u16_le()?)
        } else {
            (0, 0)
        };
        let (locale_script, locale_variant) = if size >= 48 {
            (reader.read_ascii_fixed(4)?, reader.read_ascii_fixed(8)?)
        } else {
            (String::new(), String::new())
        };
        let (screen_layout2, color_mode) = if size >= 52 {
            let sl2 = reader.read_u8()?;
            let cm = reader.read_u8()?;
            reader.skip(2)?; // screenConfigPad2
            (sl2, cm)
        } else {
            (0, 0)
        };

        let bytes_read = reader.position() - start_pos;
        let unknown = self.read_exceeding_bytes("Config", size, bytes_read, reader)?;

        let config = ResConfig::from_fields(&ResConfigFields {
            mcc,
            mnc,
            language,
            region,
            orientation,
            touchscreen,
            density,
            keyboard,
            navigation,
            input_flags,
            grammatical_inflection,
            screen_width,
            screen_height,
            sdk_version,
            minor_version,
            screen_layout,
            ui_mode,
            smallest_screen_width_dp,
            screen_width_dp,
            screen_height_dp,
            locale_script,
            locale_variant,
            screen_layout2,
            color_mode,
            unknown,
        });
        if config.is_invalid() {
            self.invalid_configs.insert(config.clone());
        }
        Ok(config)
    }

    fn parse_entry(
        &mut self,
        type_name: &str,
        reader: &mut ByteReader<'_>,
    ) -> Result<Option<(i32, Option<ResValue>)>> {
        let size = reader.read_u16_le()?;
        let flags = reader.read_u16_le()?;
        let mut key = reader.read_i32_le()?;

        let is_complex = (flags & ENTRY_FLAG_COMPLEX) != 0;
        let is_compact = (flags & ENTRY_FLAG_COMPACT) != 0;

        if key as u32 == NO_ENTRY && !is_compact {
            return Ok(None);
        }
        if is_compact {
            self.has_compact_entries = true;
        }

        let value = if is_complex && !is_compact {
            self.parse_bag(type_name, reader)?
        } else if is_compact {
            let val_type = ((flags >> 8) & 0xFF) as u8;
            let val = self.parse_item_parts(type_name, false, val_type, key)?;
            key = size as i32;
            val
        } else {
            self.parse_item(type_name, false, reader)?
        };

        Ok(Some((key, value)))
    }

    fn parse_bag(
        &mut self,
        type_name: &str,
        reader: &mut ByteReader<'_>,
    ) -> Result<Option<ResValue>> {
        let parent_id = reader.read_u32_le()?;
        let count = reader.read_u32_le()? as usize;

        if type_name == "id" {
            // Skip map entries? Note: Java returns early because parseType jumps to each entryStart!
            return Ok(Some(ResValue::CustomId));
        }

        let parent = ResReference::new(self.current_pkg_id, ResId::of(parent_id), false);
        let mut raw_items = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let name = reader.read_u32_le()?;
            let val = self.parse_item(type_name, true, reader)?;
            if let Some(ResValue::Item(item)) = val {
                raw_items.push(BagRawItem {
                    key: name,
                    value: item,
                });
            }
        }
        Ok(ResBag::parse(type_name, parent, raw_items).map(ResValue::Bag))
    }

    fn parse_item(
        &mut self,
        type_name: &str,
        in_bag: bool,
        reader: &mut ByteReader<'_>,
    ) -> Result<Option<ResValue>> {
        let size = reader.read_u16_le()?;
        if size < 8 {
            return Ok(None);
        }
        reader.skip(1)?; // res0
        let val_type = reader.read_u8()?;
        let data = reader.read_i32_le()?;
        self.parse_item_parts(type_name, in_bag, val_type, data)
    }

    fn parse_item_parts(
        &mut self,
        type_name: &str,
        in_bag: bool,
        val_type: u8,
        data: i32,
    ) -> Result<Option<ResValue>> {
        if type_name == "id"
            && (data == 0 || (val_type != TYPE_REFERENCE && val_type != TYPE_DYNAMIC_REFERENCE))
        {
            return Ok(Some(ResValue::CustomId));
        }
        if val_type == TYPE_STRING {
            if !self.value_string_pool.is_loaded() {
                if self.dependency_mode {
                    return Ok(Some(ResValue::Item(ResItem::String(ResText::Plain(
                        String::new(),
                    )))));
                }
                return Err(ApktoolError::msg("Missing value string pool."));
            }
            let text = self
                .value_string_pool
                .get_text(data)
                .unwrap_or_else(|| ResText::Plain(String::new()));
            if let ResText::Plain(ref s) = text
                && !s.is_empty()
                && !in_bag
                && type_name != "string"
            {
                return Ok(Some(ResValue::FileReference(s.clone())));
            }
            return Ok(Some(ResValue::Item(ResItem::String(text))));
        }
        Ok(ResItem::parse(self.current_pkg_id, val_type, data).map(ResValue::Item))
    }

    fn parse_flagged(
        &mut self,
        parent: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
        table: &mut ResTableInner,
    ) -> Result<()> {
        let flag_name_idx = reader.read_i32_le()?;
        let flag_negated = reader.read_bool()?;
        reader.skip(3)?; // padding
        self.skip_unread_header(parent, reader)?;

        let flag_name = if self.dependency_mode {
            Some(String::new())
        } else {
            self.flag_map
                .as_ref()
                .and_then(|m| m.get(&flag_name_idx))
                .cloned()
        };
        let Some(flag_name) = flag_name else {
            log_d!(
                "Skipping flagged chunk with undeclared feature flag index: 0x{:08x}",
                flag_name_idx as u32
            );
            let _ = parent.skip_chunk(reader);
            return Ok(());
        };

        self.current_flag = Some(FeatureFlag::new(flag_name, flag_negated));

        let mut parser =
            ResChunkPullParser::new(reader.position(), parent.data_size(), reader.len());
        while self.next_chunk(&mut parser, reader)? {
            if parser.chunk_type() == RES_TABLE_TYPE_TYPE {
                self.parse_type(&parser, reader, table)?;
            } else {
                self.skip_unexpected_chunk(&parser, reader)?;
            }
        }
        self.current_flag = None;
        Ok(())
    }

    fn parse_library(
        &mut self,
        parser: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
        table: &mut ResTableInner,
    ) -> Result<()> {
        let count = reader.read_u32_le()? as usize;
        self.skip_unread_header(parser, reader)?;
        for _ in 0..count {
            let pkg_id = reader.read_u32_le()? as u8;
            let pkg_name = reader.read_utf16_fixed(128)?;
            if pkg_id != 0 && !pkg_name.is_empty() {
                table.add_dynamic_ref_package(pkg_id, pkg_name);
            }
        }
        Ok(())
    }

    fn parse_overlayable(
        &mut self,
        parent: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
        table: &mut ResTableInner,
    ) -> Result<()> {
        if self.dependency_mode {
            let _ = parent.skip_chunk(reader);
            return Ok(());
        }
        let name = reader.read_utf16_fixed(256)?;
        let actor = reader.read_utf16_fixed(256)?;
        self.skip_unread_header(parent, reader)?;
        if name.is_empty() {
            return Ok(());
        }
        let mut policies: Vec<(u32, Vec<ResId>)> = Vec::new();
        let mut parser =
            ResChunkPullParser::new(reader.position(), parent.data_size(), reader.len());
        while self.next_chunk(&mut parser, reader)? {
            if parser.chunk_type() != RES_TABLE_OVERLAYABLE_POLICY_TYPE {
                self.skip_unexpected_chunk(&parser, reader)?;
                continue;
            }
            let flags = reader.read_u32_le()?;
            let entry_count = reader.read_u32_le()? as usize;
            self.skip_unread_header(&parser, reader)?;
            let mut entries = Vec::with_capacity(entry_count.min(4096));
            for _ in 0..entry_count {
                entries.push(ResId::of(reader.read_u32_le()?));
            }
            policies.push((flags, entries));
        }

        let pkg = self.current_pkg_mut(table);
        let ov = pkg.get_or_add_overlayable(&name, &actor);
        for (flags, entries) in policies {
            ov.add_policy(flags, entries);
        }
        Ok(())
    }

    fn parse_staged_aliases(
        &mut self,
        parser: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
        table: &mut ResTableInner,
    ) -> Result<()> {
        let count = reader.read_u32_le()? as usize;
        self.skip_unread_header(parser, reader)?;
        let pkg = self.current_pkg_mut(table);
        for _ in 0..count {
            let staged_id = reader.read_u32_le()?;
            let finalized_id = reader.read_u32_le()?;
            if staged_id != 0 && finalized_id != 0 {
                pkg.add_alias(ResId::of(staged_id), ResId::of(finalized_id))?;
            }
        }
        Ok(())
    }

    fn inject_dummy_entry_specs(&mut self, table: &mut ResTableInner) -> Result<()> {
        if self.allow_dummy_entry_specs {
            let parent = ResReference::new(self.current_pkg_id, ResId::NULL, false);
            let pkg = self.current_pkg_mut(table);
            let missing: Vec<ResId> = self.missing_entry_specs.drain().collect();
            for res_id in missing {
                let Ok(type_spec) = pkg.get_type_spec(res_id.type_id()).cloned() else {
                    continue;
                };
                if pkg.has_entry_spec(res_id.type_id(), res_id.entry_id()) {
                    continue;
                }
                let type_name = type_spec.name.as_str();
                let value = if type_name == "id" {
                    ResValue::CustomId
                } else if type_name == "string" {
                    ResValue::Item(ResItem::String(ResText::Plain(String::new())))
                } else if type_spec.is_bag_type() {
                    ResBag::parse(type_name, parent, Vec::new())
                        .map(ResValue::Bag)
                        .unwrap_or(ResValue::Item(ResItem::Primitive(ResPrimitive::NULL)))
                } else {
                    ResValue::Item(ResItem::Primitive(ResPrimitive::NULL))
                };
                pkg.add_entry_spec(
                    res_id.type_id(),
                    res_id.entry_id(),
                    &format!("{DUMMY_PREFIX}{res_id}"),
                )?;
                if !self.dependency_mode || type_name == "attr" || type_name == "^attr-private" {
                    pkg.add_entry(
                        res_id.type_id(),
                        res_id.entry_id(),
                        ResConfig::default(),
                        None,
                        value,
                    )?;
                }
            }
        }
        self.missing_entry_specs.clear();
        Ok(())
    }

    fn skip_unexpected_chunk(
        &self,
        parser: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
    ) -> Result<()> {
        log_w!(
            "Skipping unexpected {} chunk of {} bytes at 0x{:08x}.",
            parser.chunk_name(),
            parser.chunk_size(),
            parser.chunk_start()
        );
        let _ = parser.skip_chunk(reader);
        Ok(())
    }

    fn skip_unread_header(
        &self,
        parser: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
    ) -> io::Result<()> {
        let bytes_read = reader.position().saturating_sub(parser.chunk_start());
        let _ =
            self.read_exceeding_bytes("Chunk header", parser.header_size(), bytes_read, reader)?;
        Ok(())
    }

    fn read_exceeding_bytes(
        &self,
        name: &str,
        size: usize,
        bytes_read: usize,
        reader: &mut ByteReader<'_>,
    ) -> io::Result<Option<Vec<u8>>> {
        if size > bytes_read {
            let exceeding = size - bytes_read;
            let buf = reader.read_bytes(exceeding)?;
            if buf.iter().any(|&b| b != 0) {
                log_w!(
                    "{} size: {} bytes, read: {} bytes. Exceeding bytes: {:02X?}",
                    name,
                    size,
                    bytes_read,
                    buf
                );
                return Ok(Some(buf.to_vec()));
            }
        }
        Ok(None)
    }

    #[inline]
    fn current_pkg_mut<'a>(
        &self,
        table: &'a mut ResTableInner,
    ) -> &'a mut crate::res::table::ResPackage {
        &mut table
            .package_groups
            .get_mut(&self.current_pkg_id)
            .unwrap()
            .packages[self.current_pkg_idx]
    }
}

fn unpack_language_or_region(bytes: &[u8], base: u8) -> String {
    if bytes[0] == 0 {
        return String::new();
    }
    if (bytes[0] & 0x80) != 0 {
        let c0 = base + (bytes[1] & 0x1F);
        let c1 = base + ((bytes[1] & 0xE0) >> 5) + ((bytes[0] & 0x03) << 3);
        let c2 = base + ((bytes[0] & 0x7C) >> 2);
        let arr = [c0, c1, c2];
        String::from_utf8_lossy(&arr).into_owned()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

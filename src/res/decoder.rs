use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use indexmap::IndexMap;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::apk_file::ApkFile;
use crate::config::Config;
use crate::error::{ApktoolError, Result};
use crate::log_d;
use crate::log_i;
use crate::log_w;
use crate::res::axml_parser::decode_binary_xml;
use crate::res::data::ResOverlayable;
use crate::res::id::ResId;
use crate::res::nine_patch::decode_nine_patch;
use crate::res::string_pool::ResText;
use crate::res::table::{EntryKey, ResEntry, ResEntrySpec, ResTable, SYS_PACKAGE_ID, TypeKey};
use crate::res::value::{ResItem, ResPrimitive, ResValue};
use crate::res::xml_serializer::{ANDROID_RES_NS, ResXmlSerializer};
use crate::res::xml_utils::{pull_value_from_integers, pull_value_from_strings};
use crate::util::io::{create_parent_directories, get_file_extension_str};

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileDecodeType {
    Unknown,
    BinaryXml,
    Png9Patch,
}

/// Parallel Android resource decoder (`ResDecoder.java` + `ResFileDecoder.java` clone).
pub struct ResDecoder<'a> {
    apk_file: &'a ApkFile,
    config: Config,
    table: ResTable,
    res_file_map: FxHashMap<String, String>,
}

impl<'a> ResDecoder<'a> {
    pub fn new(apk_file: &'a ApkFile, config: Config) -> Self {
        let table = ResTable::new(config.clone());
        Self {
            apk_file,
            config,
            table,
            res_file_map: FxHashMap::default(),
        }
    }

    pub fn table(&self) -> &ResTable {
        &self.table
    }

    pub fn res_file_map(&self) -> &FxHashMap<String, String> {
        &self.res_file_map
    }

    pub fn decode_resources(&mut self, out_dir: &Path) -> Result<()> {
        if !self.apk_file.has_entry("resources.arsc") {
            return Ok(());
        }

        self.table.load(self.apk_file)?;

        log_i!("Decoding value resources...");
        self.table.resolve_main_package_bag_keys()?;

        // Snapshot all ResFileReference entries from main package (and sub-packages if SYS_PACKAGE_ID).
        let main_id = self.table.main_package_id().unwrap();
        let file_entries: Vec<(usize, EntryKey, ResEntry, String)> = {
            let inner = self.table.read();
            let pg = inner.package_groups.get(&main_id).unwrap();
            let pkgs = if main_id == SYS_PACKAGE_ID {
                &pg.packages[..]
            } else {
                &pg.packages[..1]
            };
            let mut list = Vec::new();
            for (pkg_idx, pkg) in pkgs.iter().enumerate() {
                for (ek, entry) in &pkg.entries {
                    if let ResValue::FileReference(ref path) = entry.value {
                        list.push((pkg_idx, ek.clone(), entry.clone(), path.clone()));
                    }
                }
            }
            list
        };

        log_i!("Decoding file resources...");

        // Decode all file resources IN PARALLEL across Rayon workers!
        enum FileDecodeOutcome {
            MissingInApk(usize, EntryKey, String),
            Decoded {
                orig_name: String,
                out_name: String,
                feature_flags: BTreeSet<String>,
                first_error: Option<ApktoolError>,
            },
            FailedReplaceNull {
                pkg_idx: usize,
                ek: EntryKey,
                orig_name: String,
                out_name: String,
            },
        }

        let apk_file = self.apk_file;
        let table = &self.table;
        let ignore_raw = self.config.ignore_raw_values;
        let skip_unresolved = self.config.is_decode_resolve_lazy();

        let outcomes: Vec<FileDecodeOutcome> = file_entries
            .into_par_iter()
            .map(|(pkg_idx, ek, entry, name)| {
                if !apk_file.has_entry(&name) {
                    return FileDecodeOutcome::MissingInApk(pkg_idx, ek, name);
                }

                let ext = if name.ends_with(".9.png") {
                    "9.png".to_string()
                } else {
                    get_file_extension_str(&name, '/').to_ascii_lowercase()
                };

                let decode_type = if !ext.is_empty() && entry.type_name != "raw" {
                    match ext.as_str() {
                        "xml" | "xsd" => FileDecodeType::BinaryXml,
                        "9.png" => FileDecodeType::Png9Patch,
                        _ => FileDecodeType::Unknown,
                    }
                } else {
                    FileDecodeType::Unknown
                };

                let out_file_name = format!(
                    "res/{}{}/{}{}",
                    entry.type_name,
                    entry.config.to_qualifiers(),
                    entry.name,
                    if ext.is_empty() {
                        String::new()
                    } else {
                        format!(".{ext}")
                    }
                );
                log_d!("Decoding file {} to {}", name, out_file_name);

                let out_file = out_dir.join(&out_file_name);
                let mut feature_flags = BTreeSet::new();
                let mut first_error = None;

                let raw_data = match apk_file.read_entry_cow(&name) {
                    Ok(d) => d,
                    Err(_) => {
                        log_w!("Could not decode file, replacing with NULL value: {}", name);
                        return FileDecodeOutcome::FailedReplaceNull {
                            pkg_idx,
                            ek,
                            orig_name: name,
                            out_name: out_file_name,
                        };
                    }
                };

                let decoded_bytes: Option<Vec<u8>> = match decode_type {
                    FileDecodeType::BinaryXml => {
                        match decode_binary_xml(&raw_data, table, ignore_raw, skip_unresolved, None)
                        {
                            Ok(res) => {
                                feature_flags = res.feature_flags;
                                first_error = res.first_error;
                                Some(res.xml_bytes)
                            }
                            Err(ApktoolError::RawXmlEncountered(_)) => {
                                log_d!("Could not decode binary XML file: {}", name);
                                None // fall back to raw
                            }
                            Err(_) => {
                                log_w!(
                                    "Could not decode file, replacing with NULL value: {}",
                                    name
                                );
                                return FileDecodeOutcome::FailedReplaceNull {
                                    pkg_idx,
                                    ek,
                                    orig_name: name,
                                    out_name: out_file_name,
                                };
                            }
                        }
                    }
                    FileDecodeType::Png9Patch => match decode_nine_patch(&raw_data) {
                        Ok(bytes) => Some(bytes),
                        Err(ApktoolError::NinePatchNotFound) => {
                            log_d!("Could not find 9-patch chunk in file: {}", name);
                            None // fall back to raw
                        }
                        Err(_) => {
                            log_w!("Could not decode file, replacing with NULL value: {}", name);
                            return FileDecodeOutcome::FailedReplaceNull {
                                pkg_idx,
                                ek,
                                orig_name: name,
                                out_name: out_file_name,
                            };
                        }
                    },
                    FileDecodeType::Unknown => None,
                };

                let bytes_to_write: &[u8] = match &decoded_bytes {
                    Some(v) => v.as_slice(),
                    None => &raw_data,
                };

                let write_res = (|| -> std::io::Result<()> {
                    create_parent_directories(&out_file)?;
                    fs::write(&out_file, bytes_to_write)
                })();

                if write_res.is_err() {
                    let _ = fs::remove_file(&out_file);
                    log_w!("Could not decode file, replacing with NULL value: {}", name);
                    return FileDecodeOutcome::FailedReplaceNull {
                        pkg_idx,
                        ek,
                        orig_name: name,
                        out_name: out_file_name,
                    };
                }

                FileDecodeOutcome::Decoded {
                    orig_name: name,
                    out_name: out_file_name,
                    feature_flags,
                    first_error,
                }
            })
            .collect();

        // Apply mutations & collect res_file_map / feature_flags / first_error
        let mut first_error: Option<ApktoolError> = None;
        {
            let mut inner = self.table.write();
            let mut apk_info = self.apk_file.apk_info();
            let pg = inner.package_groups.get_mut(&main_id).unwrap();

            for outcome in outcomes {
                match outcome {
                    FileDecodeOutcome::MissingInApk(pkg_idx, ek, name) => {
                        if let Some(entry) = pg.packages[pkg_idx].entries.get_mut(&ek) {
                            entry.value = ResValue::Item(ResItem::String(ResText::Plain(name)));
                        }
                    }
                    FileDecodeOutcome::Decoded {
                        orig_name,
                        out_name,
                        feature_flags,
                        first_error: err,
                    } => {
                        self.res_file_map.insert(orig_name, out_name);
                        for f in feature_flags {
                            apk_info.feature_flags.insert(f);
                        }
                        if first_error.is_none() && err.is_some() {
                            first_error = err;
                        }
                    }
                    FileDecodeOutcome::FailedReplaceNull {
                        pkg_idx,
                        ek,
                        orig_name,
                        out_name,
                    } => {
                        self.res_file_map.insert(orig_name, out_name);
                        if let Some(entry) = pg.packages[pkg_idx].entries.get_mut(&ek) {
                            entry.value = ResValue::Item(ResItem::Primitive(ResPrimitive::NULL));
                        }
                    }
                }
            }
        }

        if let Some(err) = first_error {
            return Err(err);
        }

        log_i!("Generating values XMLs...");
        self.generate_values_xmls(main_id, out_dir)?;
        self.generate_public_xml(main_id, out_dir)?;
        self.generate_staging_xmls(main_id, out_dir)?;
        self.generate_overlayable_xml(main_id, out_dir)?;
        Ok(())
    }

    fn generate_values_xmls(&self, main_id: u8, out_dir: &Path) -> Result<()> {
        // Group entries by (type_name, qualifiers), ignoring alias duplicates in sub-packages.
        let groups: Vec<((String, String), Vec<ResEntry>, bool)> = {
            let inner = self.table.read();
            let pg = inner.package_groups.get(&main_id).unwrap();
            let base_pkg = pg.base_package();
            let pkgs = if main_id == SYS_PACKAGE_ID {
                &pg.packages[..]
            } else {
                &pg.packages[..1]
            };

            let mut entries_map: FxHashMap<(String, String), Vec<ResEntry>> = FxHashMap::default();
            let mut needs_ns: FxHashSet<(String, String)> = FxHashSet::default();

            for pkg in pkgs {
                for entry in pkg.entries.values() {
                    if entry.value.is_values_xml_serializable()
                        && !base_pkg.aliases.contains_key(&entry.res_id)
                    {
                        let key = (
                            entry.type_name.clone(),
                            entry.config.to_qualifiers().to_string(),
                        );
                        if entry.flag.is_some() {
                            needs_ns.insert(key.clone());
                        }
                        entries_map.entry(key).or_default().push(entry.clone());
                    }
                }
            }

            entries_map
                .into_iter()
                .map(|(k, mut v)| {
                    v.sort_by_key(|e| e.res_id);
                    let has_ns = needs_ns.contains(&k);
                    (k, v, has_ns)
                })
                .collect()
        };

        // Serialize ALL values XML files IN PARALLEL with Rayon!
        let table = &self.table;
        groups.into_par_iter().try_for_each(
            |((type_name, qualifiers), entries, has_ns)| -> Result<()> {
                let file_stem = if type_name.ends_with('s') {
                    type_name.clone()
                } else if type_name == "^attr-private" {
                    "attrs-private".to_string()
                } else {
                    format!("{type_name}s")
                };
                let out_file = out_dir.join(format!("res/values{qualifiers}/{file_stem}.xml"));

                let mut serial = ResXmlSerializer::new(false);
                serial.start_document();
                if has_ns {
                    serial.set_prefix(Some("android"), Some(ANDROID_RES_NS));
                }
                serial.start_tag(None, "resources");
                for entry in &entries {
                    entry
                        .value
                        .serialize_to_values_xml(&mut serial, entry, table)?;
                }
                serial.end_tag(None, "resources");
                serial.end_document();

                create_parent_directories(&out_file)?;
                fs::write(&out_file, serial.as_bytes()).map_err(|e| {
                    ApktoolError::msg(format!("Could not generate {}: {}", out_file.display(), e))
                })?;
                Ok(())
            },
        )?;

        Ok(())
    }

    fn generate_public_xml(&self, main_id: u8, out_dir: &Path) -> Result<()> {
        let mut specs: Vec<ResEntrySpec> = {
            let inner = self.table.read();
            let pg = inner.package_groups.get(&main_id).unwrap();
            pg.base_package().entry_specs.values().cloned().collect()
        };
        specs.sort_by_key(|s| s.res_id);

        let mut serial = ResXmlSerializer::new(false);
        serial.start_document();
        serial.start_tag(None, "resources");
        for spec in &specs {
            serial.start_tag(None, "public");
            serial.attribute(None, "type", &spec.type_name);
            serial.attribute(None, "name", &spec.name);
            serial.attribute(None, "id", &spec.res_id.to_string());
            serial.end_tag(None, "public");
        }
        serial.end_tag(None, "resources");
        serial.end_document();

        let out_file = out_dir.join("res/values/public.xml");
        create_parent_directories(&out_file)?;
        fs::write(&out_file, serial.as_bytes())?;
        Ok(())
    }

    fn generate_staging_xmls(&self, main_id: u8, out_dir: &Path) -> Result<()> {
        if main_id != SYS_PACKAGE_ID {
            return Ok(());
        }
        let (mut sub_specs, aliases) = {
            let inner = self.table.read();
            let pg = inner.package_groups.get(&main_id).unwrap();
            let mut list: Vec<ResEntrySpec> = Vec::new();
            for sub in pg.sub_packages() {
                list.extend(sub.entry_specs.values().cloned());
            }
            (list, pg.base_package().aliases.clone())
        };
        if sub_specs.is_empty() {
            return Ok(());
        }
        sub_specs.sort_by_key(|s| s.res_id);

        let mut staging_groups: IndexMap<(u8, u8, String), Vec<ResEntrySpec>> = IndexMap::new();
        let mut final_groups: IndexMap<(u8, u8, String), Vec<ResEntrySpec>> = IndexMap::new();
        for spec in sub_specs {
            let key = (spec.pkg_id, spec.type_id, spec.type_name.clone());
            if aliases.contains_key(&spec.res_id) {
                final_groups.entry(key).or_default().push(spec);
            } else {
                staging_groups.entry(key).or_default().push(spec);
            }
        }

        if !staging_groups.is_empty() {
            write_staging_group_xml(
                &out_dir.join("res/values/public-staging.xml"),
                "staging-public-group",
                &staging_groups,
            )?;
        }
        if !final_groups.is_empty() {
            write_staging_group_xml(
                &out_dir.join("res/values/public-final.xml"),
                "staging-public-group-final",
                &final_groups,
            )?;
        }
        Ok(())
    }

    fn generate_overlayable_xml(&self, main_id: u8, out_dir: &Path) -> Result<()> {
        let (mut overlayables, entry_specs, aliases) = {
            let inner = self.table.read();
            let pg = inner.package_groups.get(&main_id).unwrap();
            let base = pg.base_package();
            if base.overlayables.is_empty() {
                return Ok(());
            }
            let ovs: Vec<ResOverlayable> = base.overlayables.values().cloned().collect();
            (ovs, base.entry_specs.clone(), base.aliases.clone())
        };
        overlayables.sort_by(|a, b| a.name.cmp(&b.name));

        let mut serial = ResXmlSerializer::new(false);
        serial.start_document();
        serial.start_tag(None, "resources");
        for ov in &overlayables {
            if ov.policies.is_empty() {
                continue;
            }
            serial.start_tag(None, "overlayable");
            serial.attribute(None, "name", &ov.name);
            if !ov.actor.is_empty() {
                serial.attribute(None, "actor", &ov.actor);
            }
            for policy in &ov.policies {
                let Some(policy_type) = ResOverlayable::render_policy_type(policy.flags) else {
                    continue;
                };
                if policy.entries.is_empty() {
                    continue;
                }
                let mut resolved_specs = Vec::with_capacity(policy.entries.len());
                for &rid in &policy.entries {
                    if rid.is_null() {
                        continue;
                    }
                    let effective = aliases.get(&rid).copied().unwrap_or(rid);
                    if let Some(spec) = entry_specs.get(&effective) {
                        resolved_specs.push(spec);
                    } else {
                        log_w!("Unresolved overlayable entry ID: {}", rid);
                    }
                }
                serial.start_tag(None, "policy");
                serial.attribute(None, "type", &policy_type);
                for spec in resolved_specs {
                    serial.start_tag(None, "item");
                    serial.attribute(None, "type", &spec.type_name);
                    serial.attribute(None, "name", &spec.name);
                    serial.end_tag(None, "item");
                }
                serial.end_tag(None, "policy");
            }
            serial.end_tag(None, "overlayable");
        }
        serial.end_tag(None, "resources");
        serial.end_document();

        let out_file = out_dir.join("res/values/overlayable.xml");
        create_parent_directories(&out_file)?;
        fs::write(&out_file, serial.as_bytes())?;
        Ok(())
    }

    pub fn decode_manifest(&mut self, out_dir: &Path) -> Result<()> {
        if !self.apk_file.has_entry("AndroidManifest.xml") {
            return Ok(());
        }

        let main_pkg_info = self.table.main_package_id().and_then(|id| {
            let inner = self.table.read();
            inner
                .package_groups
                .get(&id)
                .map(|pg| (pg.id, pg.name.clone()))
        });

        log_i!(
            "Decoding AndroidManifest.xml with {}resources...",
            if main_pkg_info.is_none() {
                "only framework "
            } else {
                ""
            }
        );

        let manifest_raw = self.apk_file.read_entry_cow("AndroidManifest.xml")?;
        let decoded = {
            let mut apk_info = self.apk_file.apk_info();
            decode_binary_xml(
                &manifest_raw,
                &self.table,
                self.config.ignore_raw_values,
                self.config.is_decode_resolve_lazy(),
                Some((&mut apk_info, self.config.analysis_mode)),
            )?
        };

        let out_manifest = out_dir.join("AndroidManifest.xml");
        create_parent_directories(&out_manifest)?;
        fs::write(&out_manifest, &decoded.xml_bytes)?;

        let mut apk_info = self.apk_file.apk_info();
        if decoded.has_raw_values && !self.config.ignore_raw_values {
            apk_info.resources_info.keep_raw_values = Some(true);
        }

        if let Some((pkg_id, resources_pkg_name)) = main_pkg_info {
            apk_info.resources_info.package_id = Some(pkg_id as i32);

            let manifest_pkg = apk_info.resources_info.package_name.as_deref();
            if !resources_pkg_name.is_empty() && Some(resources_pkg_name.as_str()) != manifest_pkg {
                apk_info.resources_info.package_name = Some(resources_pkg_name.clone());
            } else {
                apk_info.resources_info.package_name = None;
            }

            // Resolve sdkInfo from integers.xml
            if let Some(ref min_sdk) = apk_info.sdk_info.min_sdk_version.clone()
                && let Some(v) = pull_value_from_integers(out_dir, min_sdk)?
            {
                apk_info.sdk_info.min_sdk_version = Some(v);
            }
            if let Some(ref target_sdk) = apk_info.sdk_info.target_sdk_version.clone()
                && let Some(v) = pull_value_from_integers(out_dir, target_sdk)?
            {
                apk_info.sdk_info.target_sdk_version = Some(v);
            }
            if let Some(ref max_sdk) = apk_info.sdk_info.max_sdk_version.clone()
                && let Some(v) = pull_value_from_integers(out_dir, max_sdk)?
            {
                apk_info.sdk_info.max_sdk_version = Some(v);
            }

            // Resolve versionName from strings.xml
            if let Some(ref vn) = apk_info.version_info.version_name.clone()
                && let Some(v) = pull_value_from_strings(out_dir, vn)?
            {
                apk_info.version_info.version_name = Some(v);
            }

            // Record framework & library IDs used by ResTable
            let inner = self.table.read();
            if !inner.frame_package_ids.is_empty() {
                let mut ids: Vec<i32> = inner
                    .frame_package_ids
                    .iter()
                    .map(|&id| id as i32)
                    .collect();
                ids.sort_unstable();
                apk_info.uses_framework.ids = ids;
                apk_info.uses_framework.tag = self.config.framework_tag.clone();
            }
            if !inner.lib_package_ids.is_empty() {
                let mut lib_ids = inner.lib_package_ids.clone();
                lib_ids.sort_unstable();
                for id in lib_ids {
                    if id == pkg_id {
                        apk_info.uses_library.push(resources_pkg_name.clone());
                    } else if let Some(lib_name) = inner.get_dynamic_ref_package_name(id) {
                        apk_info.uses_library.push(lib_name);
                    }
                }
            }
        } else {
            apk_info.resources_info.package_name = None;
        }

        // Suppress unused TypeKey warning
        let _ = TypeKey {
            type_id: 0,
            config: Default::default(),
            flag: None,
        };

        Ok(())
    }
}

fn write_staging_group_xml(
    out_file: &Path,
    tag_name: &str,
    groups: &IndexMap<(u8, u8, String), Vec<ResEntrySpec>>,
) -> Result<()> {
    let mut serial = ResXmlSerializer::new(false);
    serial.start_document();
    serial.start_tag(None, "resources");
    for ((pkg_id, type_id, type_name), specs) in groups {
        let first_id = ResId::from_parts(*pkg_id, *type_id, 0);
        serial.start_tag(None, tag_name);
        serial.attribute(None, "type", type_name);
        serial.attribute(None, "first-id", &first_id.to_string());
        let mut last_entry_id: u32 = 0;
        for spec in specs {
            let entry_id = spec.id as u32;
            while last_entry_id < entry_id {
                serial.start_tag(None, "public");
                serial.attribute(None, "name", "removed_");
                serial.end_tag(None, "public");
                last_entry_id += 1;
            }
            last_entry_id += 1;
            serial.start_tag(None, "public");
            serial.attribute(None, "name", &spec.name);
            serial.end_tag(None, "public");
        }
        serial.end_tag(None, tag_name);
    }
    serial.end_tag(None, "resources");
    serial.end_document();

    create_parent_directories(out_file)?;
    fs::write(out_file, serial.as_bytes())?;
    Ok(())
}

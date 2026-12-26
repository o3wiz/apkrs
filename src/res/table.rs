use indexmap::IndexMap;
use parking_lot::{Mutex, RwLock};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::apk_file::ApkFile;
use crate::config::Config;
use crate::error::{ApktoolError, Result};
use crate::log_d;
use crate::log_i;
use crate::log_w;
use crate::res::arsc_parser::BinaryResourceParser;
use crate::res::config::ResConfig;
use crate::res::data::{FeatureFlag, ResOverlayable};
use crate::res::framework::Framework;
use crate::res::id::ResId;
use crate::res::value::{AttrKind, ResAttribute, ResBag, ResValue};
use crate::util::text::{is_java_identifier_part, is_java_identifier_start};

pub const SYS_PACKAGE_ID: u8 = 0x01;
pub const APP_PACKAGE_ID: u8 = 0x7F;

pub const DUMMY_PREFIX: &str = "APKTOOL_DUMMY_";
pub const RENAMED_PREFIX: &str = "APKTOOL_RENAMED_";

#[derive(Debug, Clone)]
pub struct ResTypeSpec {
    pub pkg_id: u8,
    pub id: u8,
    pub name: String,
}

impl ResTypeSpec {
    pub fn new(pkg_id: u8, id: u8, raw_name: &str) -> Self {
        let name = if is_valid_type_name(raw_name) {
            raw_name.to_string()
        } else {
            format!("invalid{:02X}", id)
        };
        Self { pkg_id, id, name }
    }

    pub fn is_bag_type(&self) -> bool {
        crate::res::value::is_bag_type_name(&self.name)
    }
}

fn is_valid_type_name(name: &str) -> bool {
    matches!(
        name,
        "anim"
            | "animator"
            | "array"
            | "attr"
            | "^attr-private"
            | "bool"
            | "color"
            | "dimen"
            | "drawable"
            | "font"
            | "fraction"
            | "id"
            | "integer"
            | "interpolator"
            | "layout"
            | "menu"
            | "mipmap"
            | "navigation"
            | "plurals"
            | "raw"
            | "string"
            | "style"
            | "transition"
            | "xml"
    )
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct TypeKey {
    pub type_id: u8,
    pub config: ResConfig,
    pub flag: Option<FeatureFlag>,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct EntryKey {
    pub res_id: ResId,
    pub type_key: TypeKey,
}

#[derive(Debug, Clone)]
pub struct ResType {
    pub type_id: u8,
    pub name: String,
    pub config: ResConfig,
    pub flag: Option<FeatureFlag>,
}

#[derive(Debug, Clone)]
pub struct ResEntrySpec {
    pub pkg_id: u8,
    pub type_id: u8,
    pub type_name: String,
    pub id: u16,
    pub res_id: ResId,
    pub name: String,
}

impl ResEntrySpec {
    pub fn new(type_spec: &ResTypeSpec, id: u16, raw_name: &str) -> Self {
        let res_id = ResId::from_parts(type_spec.pkg_id, type_spec.id, id);
        let name = if is_valid_entry_name(raw_name) {
            raw_name.to_string()
        } else {
            format!("{RENAMED_PREFIX}{res_id}")
        };
        Self {
            pkg_id: type_spec.pkg_id,
            type_id: type_spec.id,
            type_name: type_spec.name.clone(),
            id,
            res_id,
            name,
        }
    }
}

fn is_valid_entry_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !is_java_identifier_start(first) {
        return false;
    }
    for ch in chars {
        if !is_java_identifier_part(ch) && ch != '.' && ch != '-' {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone)]
pub struct ResEntry {
    pub pkg_id: u8,
    pub pkg_name: String,
    pub type_id: u8,
    pub type_name: String,
    pub config: ResConfig,
    pub flag: Option<FeatureFlag>,
    pub entry_id: u16,
    pub res_id: ResId,
    pub name: String,
    pub value: ResValue,
}

#[derive(Debug, Clone)]
pub struct ResPackage {
    pub pkg_id: u8,
    pub pkg_name: String,
    pub index: usize,
    pub is_dependency: bool,
    pub type_specs: FxHashMap<u8, ResTypeSpec>,
    pub types: FxHashMap<TypeKey, ResType>,
    pub entry_specs: FxHashMap<ResId, ResEntrySpec>,
    pub entry_spec_counts: FxHashMap<u8, usize>,
    pub entries: FxHashMap<EntryKey, ResEntry>,
    pub overlayables: IndexMap<String, ResOverlayable>,
    pub aliases: FxHashMap<ResId, ResId>,
    name_registry: FxHashMap<String, FxHashSet<String>>,
}

impl ResPackage {
    pub fn new(pkg_id: u8, pkg_name: String, index: usize) -> Self {
        Self {
            pkg_id,
            pkg_name,
            index,
            is_dependency: false,
            type_specs: FxHashMap::default(),
            types: FxHashMap::default(),
            entry_specs: FxHashMap::default(),
            entry_spec_counts: FxHashMap::default(),
            entries: FxHashMap::default(),
            overlayables: IndexMap::new(),
            aliases: FxHashMap::default(),
            name_registry: FxHashMap::default(),
        }
    }

    #[inline]
    pub fn entry_spec_count(&self, type_id: u8) -> usize {
        self.entry_spec_counts.get(&type_id).copied().unwrap_or(0)
    }

    #[inline]
    fn resolve_alias_or_self(&self, res_id: ResId) -> ResId {
        self.aliases.get(&res_id).copied().unwrap_or(res_id)
    }

    pub fn has_type_spec(&self, type_id: u8) -> bool {
        self.type_specs.contains_key(&type_id)
    }

    pub fn get_type_spec(&self, type_id: u8) -> Result<&ResTypeSpec> {
        self.type_specs.get(&type_id).ok_or_else(|| {
            ApktoolError::UndefinedResObject(format!(
                "type spec: pkgId=0x{:02x}, typeId=0x{:02x}",
                self.pkg_id, type_id
            ))
        })
    }

    pub fn add_type_spec(&mut self, type_id: u8, type_name: &str) -> Result<&ResTypeSpec> {
        if self.type_specs.contains_key(&type_id) {
            return Err(ApktoolError::msg(format!(
                "Repeated type spec: pkgId=0x{:02x}, typeId=0x{:02x}, typeName={}",
                self.pkg_id, type_id, type_name
            )));
        }
        let spec = ResTypeSpec::new(self.pkg_id, type_id, type_name);
        self.type_specs.insert(type_id, spec);
        Ok(self.type_specs.get(&type_id).unwrap())
    }

    pub fn add_type(
        &mut self,
        type_id: u8,
        config: ResConfig,
        flag: Option<FeatureFlag>,
    ) -> Result<&ResType> {
        let key = TypeKey {
            type_id,
            config: config.clone(),
            flag: flag.clone(),
        };
        if !self.types.contains_key(&key) {
            let spec_name = self.get_type_spec(type_id)?.name.clone();
            self.types.insert(
                key.clone(),
                ResType {
                    type_id,
                    name: spec_name,
                    config,
                    flag,
                },
            );
        }
        Ok(self.types.get(&key).unwrap())
    }

    pub fn has_entry_spec(&self, type_id: u8, entry_id: u16) -> bool {
        let res_id = self.resolve_alias_or_self(ResId::from_parts(self.pkg_id, type_id, entry_id));
        self.entry_specs.contains_key(&res_id)
    }

    pub fn get_entry_spec(&self, type_id: u8, entry_id: u16) -> Option<&ResEntrySpec> {
        let res_id = self.resolve_alias_or_self(ResId::from_parts(self.pkg_id, type_id, entry_id));
        self.entry_specs.get(&res_id)
    }

    pub fn add_entry_spec(
        &mut self,
        type_id: u8,
        entry_id: u16,
        raw_name: &str,
    ) -> Result<ResEntrySpec> {
        let res_id = self.resolve_alias_or_self(ResId::from_parts(self.pkg_id, type_id, entry_id));
        let type_id = res_id.type_id();
        let entry_id = res_id.entry_id();

        if self.entry_specs.contains_key(&res_id) {
            return Err(ApktoolError::msg(format!(
                "Repeated entry spec: pkgId=0x{:02x}, typeId=0x{:02x}, entryId=0x{:04x}",
                self.pkg_id, type_id, entry_id
            )));
        }

        let type_spec = self.get_type_spec(type_id)?.clone();
        let is_dup = self
            .name_registry
            .get(&type_spec.name)
            .is_some_and(|set| set.contains(raw_name));
        let effective_name = if is_dup { "" } else { raw_name };

        let spec = ResEntrySpec::new(&type_spec, entry_id, effective_name);
        self.name_registry
            .entry(type_spec.name)
            .or_default()
            .insert(spec.name.clone());
        *self.entry_spec_counts.entry(type_id).or_insert(0) += 1;
        self.entry_specs.insert(res_id, spec.clone());
        Ok(spec)
    }

    pub fn has_entry(
        &self,
        type_id: u8,
        entry_id: u16,
        config: &ResConfig,
        flag: &Option<FeatureFlag>,
    ) -> bool {
        let res_id = self.resolve_alias_or_self(ResId::from_parts(self.pkg_id, type_id, entry_id));
        let key = EntryKey {
            res_id,
            type_key: TypeKey {
                type_id: res_id.type_id(),
                config: config.clone(),
                flag: flag.clone(),
            },
        };
        self.entries.contains_key(&key)
    }

    pub fn get_default_entry(&self, type_id: u8, entry_id: u16) -> Option<&ResEntry> {
        let res_id = self.resolve_alias_or_self(ResId::from_parts(self.pkg_id, type_id, entry_id));
        let key = EntryKey {
            res_id,
            type_key: TypeKey {
                type_id: res_id.type_id(),
                config: ResConfig::default(),
                flag: None,
            },
        };
        self.entries.get(&key)
    }

    pub fn add_entry(
        &mut self,
        type_id: u8,
        entry_id: u16,
        config: ResConfig,
        flag: Option<FeatureFlag>,
        value: ResValue,
    ) -> Result<()> {
        let res_id = self.resolve_alias_or_self(ResId::from_parts(self.pkg_id, type_id, entry_id));
        let type_id = res_id.type_id();
        let entry_id = res_id.entry_id();

        let type_key = TypeKey {
            type_id,
            config: config.clone(),
            flag: flag.clone(),
        };
        let entry_key = EntryKey {
            res_id,
            type_key: type_key.clone(),
        };
        if self.entries.contains_key(&entry_key) {
            return Err(ApktoolError::msg(format!(
                "Repeated entry: pkgId=0x{:02x}, typeId=0x{:02x}, entryId=0x{:04x}, config={}",
                self.pkg_id, type_id, entry_id, config
            )));
        }

        let spec = self
            .get_entry_spec(type_id, entry_id)
            .cloned()
            .ok_or_else(|| {
                ApktoolError::UndefinedResObject(format!(
                    "entry spec: pkgId=0x{:02x}, typeId=0x{:02x}, entryId=0x{:04x}",
                    self.pkg_id, type_id, entry_id
                ))
            })?;
        if !self.types.contains_key(&type_key) {
            self.add_type(type_id, config.clone(), flag.clone())?;
        }

        let entry = ResEntry {
            pkg_id: self.pkg_id,
            pkg_name: self.pkg_name.clone(),
            type_id,
            type_name: spec.type_name.clone(),
            config,
            flag,
            entry_id,
            res_id,
            name: spec.name,
            value,
        };
        self.entries.insert(entry_key, entry);
        Ok(())
    }

    pub fn add_alias(&mut self, alias_id: ResId, final_id: ResId) -> Result<()> {
        if self.aliases.contains_key(&alias_id) {
            return Err(ApktoolError::msg(format!(
                "Repeated alias: pkgId=0x{:02x}, aliasId={}",
                self.pkg_id, alias_id
            )));
        }
        self.aliases.insert(alias_id, final_id);
        Ok(())
    }

    pub fn get_or_add_overlayable(&mut self, name: &str, actor: &str) -> &mut ResOverlayable {
        if !self.overlayables.contains_key(name) {
            self.overlayables.insert(
                name.to_string(),
                ResOverlayable::new(name.to_string(), actor.to_string()),
            );
        }
        self.overlayables.get_mut(name).unwrap()
    }
}

#[derive(Debug, Clone)]
pub struct ResPackageGroup {
    pub id: u8,
    pub name: String,
    pub packages: Vec<ResPackage>,
}

impl ResPackageGroup {
    pub fn new(id: u8, name: String) -> Self {
        let base = ResPackage::new(id, name.clone(), 0);
        Self {
            id,
            name,
            packages: vec![base],
        }
    }

    pub fn base_package(&self) -> &ResPackage {
        &self.packages[0]
    }

    pub fn base_package_mut(&mut self) -> &mut ResPackage {
        &mut self.packages[0]
    }

    pub fn sub_packages(&self) -> &[ResPackage] {
        &self.packages[1..]
    }

    pub fn add_sub_package(&mut self) -> usize {
        let idx = self.packages.len();
        self.packages
            .push(ResPackage::new(self.id, self.name.clone(), idx));
        idx
    }

    pub fn get_entry_spec(&self, type_id: u8, entry_id: u16) -> Option<&ResEntrySpec> {
        for pkg in &self.packages {
            if let Some(s) = pkg.get_entry_spec(type_id, entry_id) {
                return Some(s);
            }
        }
        None
    }

    pub fn get_default_entry(&self, type_id: u8, entry_id: u16) -> Option<&ResEntry> {
        for pkg in &self.packages {
            if let Some(e) = pkg.get_default_entry(type_id, entry_id) {
                return Some(e);
            }
        }
        None
    }
}

pub struct ResTableInner {
    pub package_groups: IndexMap<u8, ResPackageGroup>,
    pub lib_package_ids: Vec<u8>,
    pub frame_package_ids: Vec<u8>,
    pub dynamic_ref_table: IndexMap<u8, String>,
    pub next_package_id: u8,
    pub main_package_id: Option<u8>,
}

/// Thread-safe Android Resource Table supporting concurrent parallel XML decoding & values serialization.
pub struct ResTable {
    config: Config,
    inner: RwLock<ResTableInner>,
    load_lock: Mutex<()>,
}

impl ResTable {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            inner: RwLock::new(ResTableInner {
                package_groups: IndexMap::new(),
                lib_package_ids: Vec::new(),
                frame_package_ids: Vec::new(),
                dynamic_ref_table: IndexMap::new(),
                next_package_id: SYS_PACKAGE_ID + 1,
                main_package_id: None,
            }),
            load_lock: Mutex::new(()),
        }
    }

    #[inline]
    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn read(&self) -> parking_lot::RwLockReadGuard<'_, ResTableInner> {
        self.inner.read()
    }

    pub fn write(&self) -> parking_lot::RwLockWriteGuard<'_, ResTableInner> {
        self.inner.write()
    }

    pub fn main_package_id(&self) -> Option<u8> {
        self.inner.read().main_package_id
    }

    pub fn main_package_name(&self) -> Option<String> {
        let g = self.inner.read();
        let id = g.main_package_id?;
        g.package_groups.get(&id).map(|pg| pg.name.clone())
    }

    pub fn load(&self, apk_file: &ApkFile) -> Result<()> {
        if self.inner.read().main_package_id.is_some() {
            return Err(ApktoolError::msg(
                "The resource table has already been loaded.",
            ));
        }
        log_i!("Loading resource table...");
        self.load_packages_from_apk(apk_file, true)?;

        let mut inner = self.inner.write();
        let main_id = if inner.package_groups.is_empty() {
            inner
                .package_groups
                .insert(0, ResPackageGroup::new(0, String::new()));
            0
        } else if inner.package_groups.contains_key(&APP_PACKAGE_ID) {
            APP_PACKAGE_ID
        } else {
            *inner.package_groups.keys().next().unwrap()
        };
        inner.main_package_id = Some(main_id);
        Ok(())
    }

    pub fn load_packages_from_apk(&self, apk_file: &ApkFile, is_main_package: bool) -> Result<()> {
        let arsc_cow = apk_file.read_entry_cow("resources.arsc")?;
        let (keep_broken, allow_dummy) = if is_main_package {
            (
                self.config.keep_broken_resources,
                self.config.is_decode_resolve_greedy(),
            )
        } else {
            (true, true)
        };

        let mut parser = if is_main_package {
            BinaryResourceParser::new(keep_broken, allow_dummy)
        } else {
            BinaryResourceParser::new_dependency(keep_broken, allow_dummy)
        };
        {
            let mut inner = self.inner.write();
            parser.parse(&arsc_cow, &mut inner)?;
        }

        if is_main_package {
            let mut info = apk_file.apk_info();
            if parser.has_sparse_entries() {
                info.resources_info.sparse_entries = Some(true);
            }
            if parser.has_compact_entries() {
                info.resources_info.compact_entries = Some(true);
            }
            if let Some(flags) = parser.flags() {
                for f in flags {
                    info.feature_flags.insert(f.clone());
                }
            }
        }
        Ok(())
    }

    /// Ensures the package group for `pkg_id` is loaded (loading shared library or framework on demand).
    pub fn ensure_package_group_loaded(&self, pkg_id: u8) -> Result<()> {
        // Fast path: read lock check!
        {
            let inner = self.inner.read();
            let needs_lib_check = pkg_id != SYS_PACKAGE_ID
                && inner.main_package_id.is_some()
                && !inner.lib_package_ids.contains(&pkg_id)
                && self.has_configured_library_for(&inner, pkg_id);
            if !needs_lib_check && inner.package_groups.contains_key(&pkg_id) {
                return Ok(());
            }
        }

        // Slow path: serialize external framework/library loading so each package loads ONCE.
        let _guard = self.load_lock.lock();
        if pkg_id != SYS_PACKAGE_ID
            && self.inner.read().main_package_id.is_some()
            && self.try_load_library_by_id(pkg_id)?
        {
            return Ok(());
        }

        if self.inner.read().package_groups.contains_key(&pkg_id) {
            return Ok(());
        }

        self.load_framework_by_id(pkg_id)
    }

    fn has_configured_library_for(&self, inner: &ResTableInner, pkg_id: u8) -> bool {
        if self.config.library_files.is_empty() {
            return false;
        }
        let name = if inner.main_package_id == Some(pkg_id) {
            inner.package_groups.get(&pkg_id).map(|pg| pg.name.as_str())
        } else {
            inner.dynamic_ref_table.get(&pkg_id).map(|s| s.as_str())
        };
        name.is_some_and(|n| self.config.library_files.contains_key(n))
    }

    fn try_load_library_by_id(&self, pkg_id: u8) -> Result<bool> {
        let file_names = {
            let inner = self.inner.read();
            if inner.lib_package_ids.contains(&pkg_id) {
                return Ok(inner.package_groups.contains_key(&pkg_id));
            }
            let name = if inner.main_package_id == Some(pkg_id) {
                inner.package_groups.get(&pkg_id).map(|pg| pg.name.clone())
            } else {
                inner.dynamic_ref_table.get(&pkg_id).cloned()
            };
            let Some(name) = name else {
                return Ok(false);
            };
            match self.config.library_files.get(&name) {
                Some(files) => files.clone(),
                None => return Ok(false),
            }
        };

        for file_name in &file_names {
            let apk = ApkFile::open(std::path::Path::new(file_name))?;
            log_i!("Loading resource table from library: {}", file_name);
            self.load_packages_from_apk(&apk, false)?;
        }

        let mut inner = self.inner.write();
        if !inner.package_groups.contains_key(&pkg_id) {
            return Err(ApktoolError::msg(format!(
                "Library package not found: id=0x{:02x}",
                pkg_id
            )));
        }
        if !inner.lib_package_ids.contains(&pkg_id) {
            inner.lib_package_ids.push(pkg_id);
        }
        Ok(true)
    }

    fn load_framework_by_id(&self, pkg_id: u8) -> Result<()> {
        {
            let inner = self.inner.read();
            if inner.frame_package_ids.contains(&pkg_id)
                && inner.package_groups.contains_key(&pkg_id)
            {
                return Ok(());
            }
        }

        let fw = Framework::new(self.config.clone());
        let fw_path = fw.get_file(pkg_id as u32, None)?;
        let apk = ApkFile::open(&fw_path)?;
        log_i!(
            "Loading resource table from framework: {}",
            fw_path.display()
        );
        self.load_packages_from_apk(&apk, false)?;

        let mut inner = self.inner.write();
        if !inner.package_groups.contains_key(&pkg_id) {
            return Err(ApktoolError::msg(format!(
                "Framework package not found: id=0x{:02x}",
                pkg_id
            )));
        }
        if !inner.frame_package_ids.contains(&pkg_id) {
            inner.frame_package_ids.push(pkg_id);
        }
        Ok(())
    }

    /// Resolves `(pkg_id, pkg_name, type_name, entry_name)` for `res_id`, loading framework/library if needed.
    /// Returns `Ok(None)` if entry spec is undefined (but propagates `FrameworkNotFound` etc.).
    pub fn resolve_spec_info(&self, res_id: ResId) -> Result<Option<(u8, String, String, String)>> {
        if res_id.is_null() {
            return Ok(None);
        }
        self.ensure_package_group_loaded(res_id.pkg_id())?;
        let inner = self.inner.read();
        let Some(pg) = inner.package_groups.get(&res_id.pkg_id()) else {
            return Ok(None);
        };
        let Some(spec) = pg.get_entry_spec(res_id.type_id(), res_id.entry_id()) else {
            return Ok(None);
        };
        Ok(Some((
            pg.id,
            pg.name.clone(),
            spec.type_name.clone(),
            spec.name.clone(),
        )))
    }

    /// Resolves the default-config `ResEntry` for `res_id`.
    pub fn resolve_entry_cloned(&self, res_id: ResId) -> Result<Option<ResEntry>> {
        if res_id.is_null() {
            return Ok(None);
        }
        self.ensure_package_group_loaded(res_id.pkg_id())?;
        let inner = self.inner.read();
        let Some(pg) = inner.package_groups.get(&res_id.pkg_id()) else {
            return Ok(None);
        };
        if let Some(entry) = pg.get_default_entry(res_id.type_id(), res_id.entry_id()) {
            return Ok(Some(entry.clone()));
        }
        if pg.packages.iter().any(|p| p.is_dependency)
            && let Some(spec) = pg.get_entry_spec(res_id.type_id(), res_id.entry_id())
        {
            return Ok(Some(ResEntry {
                pkg_id: pg.id,
                pkg_name: pg.name.clone(),
                type_id: spec.type_id,
                type_name: spec.type_name.clone(),
                config: ResConfig::default(),
                flag: None,
                entry_id: spec.id,
                res_id: spec.res_id,
                name: spec.name.clone(),
                value: ResValue::CustomId,
            }));
        }
        Ok(None)
    }

    /// Resolves `ResAttribute` for an XML attribute ID (returns cloned ResAttribute whose `Arc<AtomicU32>`
    /// shares the live format bitmask with the table!).
    pub fn resolve_attr_for_xml(
        &self,
        res_id: ResId,
    ) -> Result<Option<(String, Option<ResAttribute>)>> {
        if res_id.is_null() {
            return Ok(None);
        }
        self.ensure_package_group_loaded(res_id.pkg_id())?;
        let inner = self.inner.read();
        let Some(pg) = inner.package_groups.get(&res_id.pkg_id()) else {
            return Ok(None);
        };
        let Some(entry) = pg.get_default_entry(res_id.type_id(), res_id.entry_id()) else {
            return Ok(None);
        };
        let attr = match &entry.value {
            ResValue::Bag(ResBag::Attribute(a)) => Some(a.clone()),
            _ => None,
        };
        Ok(Some((entry.name.clone(), attr)))
    }

    /// Injects a missing dummy `attr` spec/entry into the main package (or sys package if no main package)
    /// during binary XML decoding (thread-safe).
    pub fn inject_dummy_attr(&self, name_id: ResId, fallback_name: &str) -> Result<String> {
        let pkg_id = match self.main_package_id() {
            Some(id) => id,
            None => {
                self.ensure_package_group_loaded(SYS_PACKAGE_ID)?;
                SYS_PACKAGE_ID
            }
        };
        if self.config.is_decode_resolve_lazy() || name_id.pkg_id() != pkg_id {
            return Ok(fallback_name.to_string());
        }
        let mut inner = self.inner.write();
        let pg = inner.package_groups.get_mut(&pkg_id).ok_or_else(|| {
            ApktoolError::UndefinedResObject(format!("package group 0x{:02x}", pkg_id))
        })?;
        let pkg = pg.base_package_mut();
        if let Some(existing) = pkg.get_entry_spec(name_id.type_id(), name_id.entry_id()) {
            return Ok(existing.name.clone());
        }
        if !pkg.has_type_spec(name_id.type_id()) {
            pkg.add_type_spec(name_id.type_id(), "attr")?;
            pkg.add_type(name_id.type_id(), ResConfig::default(), None)?;
        }
        let name = if fallback_name.is_empty() {
            format!("{DUMMY_PREFIX}{name_id}")
        } else {
            fallback_name.to_string()
        };
        let spec = pkg.add_entry_spec(name_id.type_id(), name_id.entry_id(), &name)?;
        pkg.add_entry(
            name_id.type_id(),
            name_id.entry_id(),
            ResConfig::default(),
            None,
            ResValue::Bag(ResBag::Attribute(ResAttribute::default_attr())),
        )?;
        Ok(spec.name)
    }

    /// Resolves keys in all `ResBag` entries (Enum/Flags/Style) of the main package, injecting dummies if needed.
    pub fn resolve_main_package_bag_keys(&self) -> Result<()> {
        let Some(main_id) = self.main_package_id() else {
            return Ok(());
        };
        let skip_unresolved = self.config.is_decode_resolve_lazy();

        // Snapshot all bag references to resolve
        enum PendingRef {
            EnumOrFlag(ResId),
            Style(ResId),
        }
        let mut pending: Vec<PendingRef> = Vec::new();
        {
            let inner = self.inner.read();
            let pg = inner.package_groups.get(&main_id).unwrap();
            let pkgs: &[ResPackage] = if main_id == SYS_PACKAGE_ID {
                &pg.packages
            } else {
                &pg.packages[..1]
            };
            for pkg in pkgs {
                for entry in pkg.entries.values() {
                    if let ResValue::Bag(bag) = &entry.value {
                        match bag {
                            ResBag::Attribute(attr) => match &attr.kind {
                                AttrKind::Enum(syms) => {
                                    for s in syms {
                                        pending.push(PendingRef::EnumOrFlag(s.key.fixed_id()));
                                    }
                                }
                                AttrKind::Flags { symbols, .. } => {
                                    for s in symbols {
                                        pending.push(PendingRef::EnumOrFlag(s.key.fixed_id()));
                                    }
                                }
                                AttrKind::Plain => {}
                            },
                            ResBag::Style { items, .. } => {
                                for it in items {
                                    pending.push(PendingRef::Style(it.key.fixed_id()));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        for item in pending {
            match item {
                PendingRef::EnumOrFlag(key_id) => {
                    if key_id.is_null() {
                        continue;
                    }
                    if self.resolve_spec_info(key_id)?.is_some() {
                        continue;
                    }
                    if skip_unresolved || key_id.pkg_id() != main_id {
                        log_w!("Unresolved enum/flag symbol reference: {}", key_id);
                        continue;
                    }
                    log_d!(
                        "Injecting dummy for unresolved symbol reference: {}",
                        key_id
                    );
                    let mut inner = self.inner.write();
                    let pkg = inner
                        .package_groups
                        .get_mut(&main_id)
                        .unwrap()
                        .base_package_mut();
                    if !pkg.has_entry_spec(key_id.type_id(), key_id.entry_id()) {
                        if !pkg.has_type_spec(key_id.type_id()) {
                            pkg.add_type_spec(key_id.type_id(), "id")?;
                            pkg.add_type(key_id.type_id(), ResConfig::default(), None)?;
                        }
                        pkg.add_entry_spec(
                            key_id.type_id(),
                            key_id.entry_id(),
                            &format!("{DUMMY_PREFIX}{key_id}"),
                        )?;
                        pkg.add_entry(
                            key_id.type_id(),
                            key_id.entry_id(),
                            ResConfig::default(),
                            None,
                            ResValue::CustomId,
                        )?;
                    }
                }
                PendingRef::Style(key_id) => {
                    if key_id.is_null() {
                        continue;
                    }
                    if self.resolve_entry_cloned(key_id)?.is_some() {
                        continue;
                    }
                    if skip_unresolved || key_id.pkg_id() != main_id {
                        log_w!("Unresolved style item reference: {}", key_id);
                        continue;
                    }
                    log_d!(
                        "Injecting dummy for unresolved style item reference: {}",
                        key_id
                    );
                    let mut inner = self.inner.write();
                    let pkg = inner
                        .package_groups
                        .get_mut(&main_id)
                        .unwrap()
                        .base_package_mut();
                    if !pkg.has_entry_spec(key_id.type_id(), key_id.entry_id()) {
                        if !pkg.has_type_spec(key_id.type_id()) {
                            pkg.add_type_spec(key_id.type_id(), "attr")?;
                            pkg.add_type(key_id.type_id(), ResConfig::default(), None)?;
                        }
                        pkg.add_entry_spec(
                            key_id.type_id(),
                            key_id.entry_id(),
                            &format!("{DUMMY_PREFIX}{key_id}"),
                        )?;
                        pkg.add_entry(
                            key_id.type_id(),
                            key_id.entry_id(),
                            ResConfig::default(),
                            None,
                            ResValue::Bag(ResBag::Attribute(ResAttribute::default_attr())),
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}

impl ResTableInner {
    pub fn add_package_group(&mut self, mut id: u8, name: String) -> Result<u8> {
        if self.package_groups.contains_key(&id) {
            return Err(ApktoolError::msg(format!(
                "Repeated package group: id=0x{:02x}, name={}",
                id, name
            )));
        }
        if id == 0 && self.main_package_id.is_some() {
            id = self.get_dynamic_ref_package_id(&name);
            if id == 0 {
                loop {
                    let cand = self.next_package_id;
                    self.next_package_id = self.next_package_id.wrapping_add(1);
                    if !self.dynamic_ref_table.contains_key(&cand) {
                        id = cand;
                        break;
                    }
                }
            }
        }
        self.package_groups
            .insert(id, ResPackageGroup::new(id, name));
        Ok(id)
    }

    pub fn get_dynamic_ref_package_name(&self, id: u8) -> Option<String> {
        let name = self.dynamic_ref_table.get(&id).cloned();
        if name.is_none() {
            log_w!(
                "Dynamic ref package name not defined for package ID: 0x{:02x}",
                id
            );
        }
        name
    }

    pub fn get_dynamic_ref_package_id(&self, name: &str) -> u8 {
        for (&k, v) in &self.dynamic_ref_table {
            if v == name {
                return k;
            }
        }
        log_w!("Dynamic ref package ID not defined for package: {}", name);
        0
    }

    pub fn add_dynamic_ref_package(&mut self, id: u8, name: String) {
        if let Some(existing) = self.dynamic_ref_table.get(&id) {
            if existing != &name {
                log_w!(
                    "Repeated dynamic ref package ID: {} (assigned to name: {})",
                    id,
                    existing
                );
            }
            return;
        }
        for (&k, v) in &self.dynamic_ref_table {
            if v == &name {
                log_w!(
                    "Repeated dynamic ref package name: {} (assigned to ID: {})",
                    name,
                    k
                );
                return;
            }
        }
        self.dynamic_ref_table.insert(id, name);
    }
}

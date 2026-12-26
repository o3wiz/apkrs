use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::error::{ApktoolError, Result};
use crate::yaml::{YamlPullParser, YamlSerializer};

pub const SDK_BASE: i32 = 1;
pub const SDK_BASE_1_1: i32 = 2;
pub const SDK_CUPCAKE: i32 = 3;
pub const SDK_DONUT: i32 = 4;
pub const SDK_ECLAIR: i32 = 5;
pub const SDK_ECLAIR_0_1: i32 = 6;
pub const SDK_ECLAIR_MR1: i32 = 7;
pub const SDK_FROYO: i32 = 8;
pub const SDK_GINGERBREAD: i32 = 9;
pub const SDK_GINGERBREAD_MR1: i32 = 10;
pub const SDK_HONEYCOMB: i32 = 11;
pub const SDK_HONEYCOMB_MR1: i32 = 12;
pub const SDK_HONEYCOMB_MR2: i32 = 13;
pub const SDK_ICE_CREAM_SANDWICH: i32 = 14;
pub const SDK_ICE_CREAM_SANDWICH_MR1: i32 = 15;
pub const SDK_JELLY_BEAN: i32 = 16;
pub const SDK_JELLY_BEAN_MR1: i32 = 17;
pub const SDK_JELLY_BEAN_MR2: i32 = 18;
pub const SDK_KITKAT: i32 = 19;
pub const SDK_KITKAT_WATCH: i32 = 20;
pub const SDK_LOLLIPOP: i32 = 21;
pub const SDK_LOLLIPOP_MR1: i32 = 22;
pub const SDK_MARSHMALLOW: i32 = 23;
pub const SDK_NOUGAT: i32 = 24;
pub const SDK_NOUGAT_MR1: i32 = 25;
pub const SDK_O: i32 = 26;
pub const SDK_O_MR1: i32 = 27;
pub const SDK_P: i32 = 28;
pub const SDK_Q: i32 = 29;
pub const SDK_R: i32 = 30;
pub const SDK_S: i32 = 31;
pub const SDK_S_V2: i32 = 32;
pub const SDK_TIRAMISU: i32 = 33;
pub const SDK_UPSIDE_DOWN_CAKE: i32 = 34;
pub const SDK_VANILLA_ICE_CREAM: i32 = 35;
pub const SDK_BAKLAVA: i32 = 36;
pub const SDK_CINNAMON_BUN: i32 = 37;
pub const SDK_CUR_DEVELOPMENT: i32 = 10000;

#[derive(Debug, Clone, Default)]
pub struct UsesFramework {
    pub ids: Vec<i32>,
    pub tag: Option<String>,
}

impl UsesFramework {
    pub fn clear(&mut self) {
        self.ids.clear();
        self.tag = None;
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty() && self.tag.is_none()
    }

    pub fn parse(&mut self, parser: &mut YamlPullParser<'_>) -> Result<()> {
        self.clear();
        parser.read_object(|p| {
            match p.get_key()?.as_str() {
                "ids" => {
                    self.ids.clear();
                    p.read_int_seq(&mut self.ids)?;
                }
                "tag" => {
                    self.tag = p.get_string()?;
                }
                _ => {}
            }
            Ok(())
        })
    }

    pub fn serialize<W: Write>(&self, serial: &mut YamlSerializer<W>) -> std::io::Result<()> {
        if !self.ids.is_empty() {
            serial.write_int_seq("ids", &self.ids)?;
        }
        if let Some(ref tag) = self.tag {
            serial.write_string("tag", Some(tag))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct SdkInfo {
    pub min_sdk_version: Option<String>,
    pub target_sdk_version: Option<String>,
    pub max_sdk_version: Option<String>,
}

impl SdkInfo {
    pub fn clear(&mut self) {
        self.min_sdk_version = None;
        self.target_sdk_version = None;
        self.max_sdk_version = None;
    }

    pub fn is_empty(&self) -> bool {
        self.min_sdk_version.is_none()
            && self.target_sdk_version.is_none()
            && self.max_sdk_version.is_none()
    }

    pub fn min_sdk_version_int(&self) -> Result<i32> {
        to_sdk_version_int(self.min_sdk_version.as_deref())
    }

    pub fn target_sdk_version_int(&self) -> Result<i32> {
        to_sdk_version_int(self.target_sdk_version.as_deref())
    }

    pub fn max_sdk_version_int(&self) -> Result<i32> {
        to_sdk_version_int(self.max_sdk_version.as_deref())
    }

    pub fn parse(&mut self, parser: &mut YamlPullParser<'_>) -> Result<()> {
        self.clear();
        parser.read_object(|p| {
            match p.get_key()?.as_str() {
                "minSdkVersion" => self.min_sdk_version = p.get_string()?,
                "targetSdkVersion" => self.target_sdk_version = p.get_string()?,
                "maxSdkVersion" => self.max_sdk_version = p.get_string()?,
                _ => {}
            }
            Ok(())
        })
    }

    pub fn serialize<W: Write>(&self, serial: &mut YamlSerializer<W>) -> std::io::Result<()> {
        if let Some(ref v) = self.min_sdk_version {
            serial.write_string("minSdkVersion", Some(v))?;
        }
        if let Some(ref v) = self.target_sdk_version {
            serial.write_string("targetSdkVersion", Some(v))?;
        }
        if let Some(ref v) = self.max_sdk_version {
            serial.write_string("maxSdkVersion", Some(v))?;
        }
        Ok(())
    }
}

pub fn to_sdk_version_int(sdk_version: Option<&str>) -> Result<i32> {
    let s = match sdk_version {
        None | Some("") => return Ok(0),
        Some(s) => s,
    };
    let first = s.as_bytes()[0];
    if !first.is_ascii_uppercase() {
        let v: i64 = s
            .parse()
            .map_err(|_| ApktoolError::msg(format!("Invalid version: {s}")))?;
        if v < 0 {
            return Err(ApktoolError::msg(format!("Negative version: {s}")));
        }
        if v > i32::MAX as i64 {
            return Err(ApktoolError::msg(format!("Version too large: {s}")));
        }
        return Ok(v as i32);
    }
    Ok(match s {
        "Base" => SDK_BASE,
        "Base11" => SDK_BASE_1_1,
        "Cupcake" => SDK_CUPCAKE,
        "Donut" => SDK_DONUT,
        "Eclair" => SDK_ECLAIR,
        "Eclair01" => SDK_ECLAIR_0_1,
        "EclairMr1" => SDK_ECLAIR_MR1,
        "Froyo" => SDK_FROYO,
        "Gingerbread" => SDK_GINGERBREAD,
        "GingerbreadMr1" => SDK_GINGERBREAD_MR1,
        "Honeycomb" => SDK_HONEYCOMB,
        "HoneycombMr1" => SDK_HONEYCOMB_MR1,
        "HoneycombMr2" => SDK_HONEYCOMB_MR2,
        "IceCreamSandwich" => SDK_ICE_CREAM_SANDWICH,
        "IceCreamSandwichMr1" => SDK_ICE_CREAM_SANDWICH_MR1,
        "JellyBean" => SDK_JELLY_BEAN,
        "JellyBeanMr1" => SDK_JELLY_BEAN_MR1,
        "JellyBeanMr2" => SDK_JELLY_BEAN_MR2,
        "Kitkat" => SDK_KITKAT,
        "KitkatWatch" => SDK_KITKAT_WATCH,
        "Lollipop" => SDK_LOLLIPOP,
        "LollipopMr1" => SDK_LOLLIPOP_MR1,
        "M" => SDK_MARSHMALLOW,
        "N" => SDK_NOUGAT,
        "NMr1" => SDK_NOUGAT_MR1,
        "O" => SDK_O,
        "OMr1" => SDK_O_MR1,
        "P" => SDK_P,
        "Q" => SDK_Q,
        "R" => SDK_R,
        "S" => SDK_S,
        "Sv2" => SDK_S_V2,
        "Tiramisu" => SDK_TIRAMISU,
        "UpsideDownCake" => SDK_UPSIDE_DOWN_CAKE,
        "VanillaIceCream" => SDK_VANILLA_ICE_CREAM,
        "Baklava" => SDK_BAKLAVA,
        "CinnamonBun" => SDK_CINNAMON_BUN,
        _ => SDK_CUR_DEVELOPMENT,
    })
}

#[derive(Debug, Clone, Default)]
pub struct VersionInfo {
    pub version_code: Option<i32>,
    pub version_name: Option<String>,
}

impl VersionInfo {
    pub fn clear(&mut self) {
        self.version_code = None;
        self.version_name = None;
    }

    pub fn is_empty(&self) -> bool {
        self.version_code.is_none() && self.version_name.is_none()
    }

    pub fn version_code_or_neg1(&self) -> i32 {
        self.version_code.unwrap_or(-1)
    }

    pub fn parse(&mut self, parser: &mut YamlPullParser<'_>) -> Result<()> {
        self.clear();
        parser.read_object(|p| {
            match p.get_key()?.as_str() {
                "versionCode" => self.version_code = Some(p.get_int()?),
                "versionName" => self.version_name = p.get_string()?,
                _ => {}
            }
            Ok(())
        })
    }

    pub fn serialize<W: Write>(&self, serial: &mut YamlSerializer<W>) -> std::io::Result<()> {
        if let Some(vc) = self.version_code {
            serial.write_int("versionCode", vc)?;
        }
        if let Some(ref vn) = self.version_name {
            serial.write_string("versionName", Some(vn))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct ResourcesInfo {
    pub package_id: Option<i32>,
    pub package_name: Option<String>,
    pub sparse_entries: Option<bool>,
    pub compact_entries: Option<bool>,
    pub keep_raw_values: Option<bool>,
}

impl ResourcesInfo {
    pub fn clear(&mut self) {
        self.package_id = None;
        self.package_name = None;
        self.sparse_entries = None;
        self.compact_entries = None;
        self.keep_raw_values = None;
    }

    pub fn is_empty(&self) -> bool {
        self.package_id.is_none()
            && self.package_name.is_none()
            && self.sparse_entries.is_none()
            && self.compact_entries.is_none()
            && self.keep_raw_values.is_none()
    }

    pub fn package_id_or_neg1(&self) -> i32 {
        self.package_id.unwrap_or(-1)
    }

    pub fn is_sparse_entries(&self) -> bool {
        self.sparse_entries.unwrap_or(false)
    }

    pub fn is_compact_entries(&self) -> bool {
        self.compact_entries.unwrap_or(false)
    }

    pub fn is_keep_raw_values(&self) -> bool {
        self.keep_raw_values.unwrap_or(false)
    }

    pub fn parse(&mut self, parser: &mut YamlPullParser<'_>) -> Result<()> {
        self.clear();
        parser.read_object(|p| {
            match p.get_key()?.as_str() {
                "packageId" => self.package_id = Some(p.get_int()?),
                "packageName" => self.package_name = p.get_string()?,
                "sparseEntries" => self.sparse_entries = Some(p.get_bool()?),
                "compactEntries" => self.compact_entries = Some(p.get_bool()?),
                "keepRawValues" => self.keep_raw_values = Some(p.get_bool()?),
                _ => {}
            }
            Ok(())
        })
    }

    pub fn serialize<W: Write>(&self, serial: &mut YamlSerializer<W>) -> std::io::Result<()> {
        if let Some(pid) = self.package_id {
            serial.write_int("packageId", pid)?;
        }
        if let Some(ref pn) = self.package_name {
            serial.write_string("packageName", Some(pn))?;
        }
        if let Some(se) = self.sparse_entries {
            serial.write_bool("sparseEntries", se)?;
        }
        if let Some(ce) = self.compact_entries {
            serial.write_bool("compactEntries", ce)?;
        }
        if let Some(krv) = self.keep_raw_values {
            serial.write_bool("keepRawValues", krv)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct ApkInfo {
    pub version: Option<String>,
    pub apk_file_name: Option<String>,
    pub uses_framework: UsesFramework,
    pub uses_library: Vec<String>,
    pub sdk_info: SdkInfo,
    pub version_info: VersionInfo,
    pub resources_info: ResourcesInfo,
    pub feature_flags: BTreeSet<String>,
    pub do_not_compress: Vec<String>,
}

impl ApkInfo {
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)?;
        Self::parse_str(&content)
    }

    pub fn parse_str(input: &str) -> Result<Self> {
        let mut parser = YamlPullParser::new(input);
        let mut info = ApkInfo::default();
        parser.read_object(|p| {
            match p.get_key()?.as_str() {
                "version" => info.version = p.get_string()?,
                "apkFileName" => {
                    let name = p.get_string()?;
                    if let Some(ref n) = name {
                        if n == "." || n == ".." || n.contains('/') || n.contains('\\') {
                            return Err(ApktoolError::Security(format!(
                                "Malicious value for apkFileName: {n}"
                            )));
                        }
                    }
                    info.apk_file_name = name;
                }
                "usesFramework" => info.uses_framework.parse(p)?,
                "usesLibrary" => {
                    info.uses_library.clear();
                    p.read_string_seq(&mut info.uses_library)?;
                }
                "sdkInfo" => info.sdk_info.parse(p)?,
                "versionInfo" => info.version_info.parse(p)?,
                "resourcesInfo" => info.resources_info.parse(p)?,
                "featureFlags" => {
                    let mut list = Vec::new();
                    p.read_string_seq(&mut list)?;
                    info.feature_flags = list.into_iter().collect();
                }
                "doNotCompress" => {
                    info.do_not_compress.clear();
                    p.read_string_seq(&mut info.do_not_compress)?;
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(info)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let file = File::create(path)?;
        let writer = BufWriter::new(file);
        self.serialize(writer)?;
        Ok(())
    }

    pub fn to_yaml_string(&self) -> Result<String> {
        let mut buf = Vec::with_capacity(512);
        self.serialize(&mut buf)?;
        Ok(String::from_utf8(buf).unwrap())
    }

    pub fn serialize<W: Write>(&self, writer: W) -> std::io::Result<()> {
        let mut serial = YamlSerializer::new(writer);
        serial.write_string("version", self.version.as_deref())?;
        serial.write_string("apkFileName", self.apk_file_name.as_deref())?;
        if !self.uses_framework.is_empty() {
            serial.write_object("usesFramework", |s| self.uses_framework.serialize(s))?;
        }
        if !self.uses_library.is_empty() {
            serial.write_string_seq("usesLibrary", &self.uses_library)?;
        }
        if !self.sdk_info.is_empty() {
            serial.write_object("sdkInfo", |s| self.sdk_info.serialize(s))?;
        }
        if !self.version_info.is_empty() {
            serial.write_object("versionInfo", |s| self.version_info.serialize(s))?;
        }
        if !self.resources_info.is_empty() {
            serial.write_object("resourcesInfo", |s| self.resources_info.serialize(s))?;
        }
        if !self.feature_flags.is_empty() {
            serial.write_string_seq("featureFlags", &self.feature_flags)?;
        }
        if !self.do_not_compress.is_empty() {
            serial.write_string_seq("doNotCompress", &self.do_not_compress)?;
        }
        serial.flush()
    }
}

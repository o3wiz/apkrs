use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{ApktoolError, Result};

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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UsesFramework {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ids: Vec<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SdkInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_sdk_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_sdk_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VersionInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ResourcesInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_id: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sparse_entries: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compact_entries: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ApkInfo {
    pub version: Option<String>,
    pub apk_file_name: Option<String>,
    #[serde(skip_serializing_if = "UsesFramework::is_empty")]
    pub uses_framework: UsesFramework,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub uses_library: Vec<String>,
    #[serde(skip_serializing_if = "SdkInfo::is_empty")]
    pub sdk_info: SdkInfo,
    #[serde(skip_serializing_if = "VersionInfo::is_empty")]
    pub version_info: VersionInfo,
    #[serde(skip_serializing_if = "ResourcesInfo::is_empty")]
    pub resources_info: ResourcesInfo,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub feature_flags: BTreeSet<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub do_not_compress: Vec<String>,
}

impl ApkInfo {
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)?;
        Self::parse_str(&content)
    }

    pub fn parse_str(input: &str) -> Result<Self> {
        let opts = serde_saphyr::options! {
            duplicate_keys: serde_saphyr::DuplicateKeyPolicy::LastWins,
        };
        let info = serde_saphyr::from_str_with_options::<Option<ApkInfo>>(input, opts)
            .map_err(|err| ApktoolError::YamlSyntax {
                line: err.location().map(|loc| loc.line() as usize).unwrap_or(0),
                message: err.to_string(),
            })?
            .unwrap_or_default();

        if let Some(ref name) = info.apk_file_name
            && (name == "." || name == ".." || name.contains('/') || name.contains('\\'))
        {
            return Err(ApktoolError::Security(format!(
                "Malicious value for apkFileName: {name}"
            )));
        }

        Ok(info)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let file = File::create(path)?;
        let writer = BufWriter::new(file);
        self.serialize(writer)?;
        Ok(())
    }

    pub fn to_yaml_string(&self) -> Result<String> {
        serde_saphyr::to_string(self).map_err(|e| ApktoolError::msg(e.to_string()))
    }

    pub fn serialize<W: Write>(&self, mut writer: W) -> std::io::Result<()> {
        serde_saphyr::to_io_writer(&mut writer, self)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        writer.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_roundtrip_and_unknown_fields() {
        let raw = "\
version: 3.1.0
apkFileName: testapp.apk
isFrameworkApk: false
usesFramework:
  ids:
  - 1
sdkInfo:
  minSdkVersion: 14
  targetSdkVersion: Tiramisu
versionInfo:
  versionCode: 42
  versionName: 1.0
resourcesInfo:
  packageId: 127
  sparseEntries: false
featureFlags:
- brut.feature.permission
doNotCompress:
- arsc
- assets/0byte_file.jpg
";
        let info = ApkInfo::parse_str(raw).unwrap();
        assert_eq!(info.version.as_deref(), Some("3.1.0"));
        assert_eq!(info.apk_file_name.as_deref(), Some("testapp.apk"));
        assert_eq!(info.uses_framework.ids, vec![1]);
        assert_eq!(info.sdk_info.min_sdk_version.as_deref(), Some("14"));
        assert_eq!(info.sdk_info.min_sdk_version_int().unwrap(), 14);
        assert_eq!(
            info.sdk_info.target_sdk_version_int().unwrap(),
            SDK_TIRAMISU
        );
        assert_eq!(info.version_info.version_code, Some(42));
        assert_eq!(info.version_info.version_name.as_deref(), Some("1.0"));
        assert_eq!(info.resources_info.package_id, Some(127));
        assert_eq!(info.resources_info.sparse_entries, Some(false));
        assert!(info.feature_flags.contains("brut.feature.permission"));
        assert_eq!(info.do_not_compress, vec!["arsc", "assets/0byte_file.jpg"]);

        let serialized = info.to_yaml_string().unwrap();
        let reparsed = ApkInfo::parse_str(&serialized).unwrap();
        assert_eq!(info, reparsed);
    }

    #[test]
    fn rejects_malicious_apk_file_name_and_syntax_errors() {
        assert!(matches!(
            ApkInfo::parse_str("version: 3.1.0\napkFileName: ../evil.apk\n"),
            Err(ApktoolError::Security(_))
        ));
        assert!(matches!(
            ApkInfo::parse_str("version: [unterminated\n"),
            Err(ApktoolError::YamlSyntax { .. })
        ));
    }
}

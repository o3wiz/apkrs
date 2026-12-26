use std::collections::BTreeSet;

use crate::error::{ApktoolError, Result};
use crate::log_d;
use crate::log_w;
use crate::meta::ApkInfo;
use crate::res::chunk::{
    RES_NULL_TYPE, RES_STRING_POOL_TYPE, RES_XML_CDATA_TYPE, RES_XML_END_ELEMENT_TYPE,
    RES_XML_END_NAMESPACE_TYPE, RES_XML_FIRST_CHUNK_TYPE, RES_XML_LAST_CHUNK_TYPE,
    RES_XML_RESOURCE_MAP_TYPE, RES_XML_START_ELEMENT_TYPE, RES_XML_START_NAMESPACE_TYPE,
    RES_XML_TYPE, ResChunkPullParser,
};
use crate::res::data::FeatureFlag;
use crate::res::id::ResId;
use crate::res::string_pool::ResStringPool;
use crate::res::table::{APP_PACKAGE_ID, ResTable, SYS_PACKAGE_ID};
use crate::res::value::{
    ResAttribute, ResItem, TYPE_ATTRIBUTE, TYPE_DYNAMIC_ATTRIBUTE, TYPE_DYNAMIC_REFERENCE,
    TYPE_NULL, TYPE_REFERENCE, TYPE_STRING,
};
use crate::res::xml_serializer::{ANDROID_RES_NS, ANDROID_RES_NS_AUTO, ResXmlSerializer};
use crate::util::binary::ByteReader;

const FLAG_EXT_SIZE: usize = 8;
const FLAG_EXT_INFO: u8 = 0x01;
const ATTR_MIN_SIZE: usize = 20;

#[derive(Clone, Copy)]
struct FlagExt {
    flag_negated: bool,
    flag_name_index: i32,
}

#[derive(Clone, Copy)]
struct RawAttr {
    ns: i32,
    name: i32,
    raw_value: i32,
    value_type: u8,
    value_data: i32,
}

struct NamespaceStack {
    // Each depth frame is a Vec of (prefix_idx, uri_idx)
    frames: Vec<Vec<(i32, i32)>>,
}

impl NamespaceStack {
    fn new() -> Self {
        Self {
            frames: vec![Vec::new()],
        }
    }

    fn depth(&self) -> usize {
        self.frames.len().saturating_sub(1)
    }

    fn increment_depth(&mut self) {
        self.frames.push(Vec::new());
    }

    fn decrement_depth(&mut self) {
        if self.frames.len() > 1 {
            self.frames.pop();
        }
    }

    fn current_frame_is_empty(&self) -> bool {
        self.frames.last().is_none_or(|f| f.is_empty())
    }

    fn push(&mut self, prefix: i32, uri: i32) {
        if let Some(frame) = self.frames.last_mut() {
            frame.push((prefix, uri));
        }
    }

    fn pop(&mut self) {
        if let Some(frame) = self.frames.last_mut() {
            frame.pop();
        }
    }

    /// Namespaces declared immediately before entering the current START_TAG (sitting in the parent frame).
    fn pending_namespaces_for_start_tag(&self) -> &[(i32, i32)] {
        if self.frames.len() >= 2 {
            &self.frames[self.frames.len() - 2]
        } else {
            &[]
        }
    }

    fn find_prefix(&self, uri: i32) -> i32 {
        for frame in self.frames.iter().rev() {
            for &(p, u) in frame.iter().rev() {
                if u == uri {
                    return p;
                }
            }
        }
        -1
    }
}

pub struct DecodedXmlResult {
    pub xml_bytes: Vec<u8>,
    pub has_raw_values: bool,
    pub feature_flags: BTreeSet<String>,
    pub first_error: Option<ApktoolError>,
}

/// Decodes a binary Android XML (`AXML`) buffer to UTF-8 XML bytes.
/// If `manifest_info` is `Some((apk_info, analysis_mode))`, runs `ManifestPullEventHandler` logic;
/// otherwise runs `ResXmlPullEventHandler` logic.
pub fn decode_binary_xml(
    data: &[u8],
    table: &ResTable,
    ignore_raw_values: bool,
    skip_unresolved: bool,
    mut manifest_ctx: Option<(&mut ApkInfo, bool)>,
) -> Result<DecodedXmlResult> {
    let mut reader = ByteReader::new(data);
    let mut root_parser = ResChunkPullParser::new_unbounded(&reader);

    let has_root = next_chunk(&mut root_parser, &mut reader)
        .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
    if !has_root {
        return Err(ApktoolError::RawXmlEncountered(
            "Input file is empty.".into(),
        ));
    }
    if root_parser.chunk_type() != RES_XML_TYPE {
        return Err(ApktoolError::RawXmlEncountered(format!(
            "Unexpected chunk: {} (expected: RES_XML_TYPE)",
            root_parser.chunk_name()
        )));
    }

    let mut parser =
        ResChunkPullParser::new(reader.position(), root_parser.data_size(), reader.len());
    let mut string_pool = ResStringPool::new();
    let mut resource_map: Vec<ResId> = Vec::new();
    let mut namespaces = NamespaceStack::new();
    let mut has_raw_values = false;
    let mut first_error: Option<ApktoolError> = None;
    let mut feature_flags = BTreeSet::new();

    let mut serial = ResXmlSerializer::new(true);
    serial.start_document();

    let default_attr = ResAttribute::default_attr();
    let mut prev_was_end_tag = false;
    let mut skip_uses_sdk_depth = false;

    loop {
        if prev_was_end_tag {
            namespaces.decrement_depth();
            if namespaces.depth() == 0 && namespaces.current_frame_is_empty() {
                break;
            }
        }
        prev_was_end_tag = false;

        let got = next_chunk(&mut parser, &mut reader)
            .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
        if !got {
            break;
        }

        let chunk_type = parser.chunk_type();
        match chunk_type {
            RES_STRING_POOL_TYPE => {
                string_pool
                    .parse(&parser, &mut reader)
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                continue;
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                skip_unread_header(&parser, &mut reader)
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                let count = parser.data_size() / 4;
                resource_map.clear();
                resource_map.reserve(count);
                for _ in 0..count {
                    let id = reader
                        .read_u32_le()
                        .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                    resource_map.push(ResId::of(id));
                }
                continue;
            }
            _ => {}
        }

        if !(RES_XML_FIRST_CHUNK_TYPE..=RES_XML_LAST_CHUNK_TYPE).contains(&chunk_type) {
            log_w!(
                "Skipping unexpected {} chunk of {} bytes at 0x{:08x}.",
                parser.chunk_name(),
                parser.chunk_size(),
                parser.chunk_start()
            );
            let _ = parser.skip_chunk(&mut reader);
            continue;
        }

        // ResXMLTree_node
        let _line_number = reader
            .read_i32_le()
            .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
        reader
            .skip(4)
            .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?; // comment
        skip_unread_header(&parser, &mut reader)
            .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;

        match chunk_type {
            RES_XML_START_NAMESPACE_TYPE => {
                let prefix = reader
                    .read_i32_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                let uri = reader
                    .read_i32_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                namespaces.push(prefix, uri);
            }
            RES_XML_END_NAMESPACE_TYPE => {
                let _ = reader.skip(8);
                namespaces.pop();
            }
            RES_XML_START_ELEMENT_TYPE => {
                let start_pos = reader.position();
                let ns_idx = reader
                    .read_i32_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                let name_idx = reader
                    .read_i32_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                let attr_start = reader
                    .read_u16_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?
                    as usize;
                let attr_size = reader
                    .read_u16_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?
                    as usize;
                let mut attr_count = reader
                    .read_u16_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?
                    as usize;
                let _id_idx = reader
                    .read_u16_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                let _class_idx = reader
                    .read_u16_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                let _style_idx = reader
                    .read_u16_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;

                let mut flag_ext: Option<FlagExt> = None;
                if attr_start == (reader.position() - start_pos) + FLAG_EXT_SIZE {
                    let descriptor = reader
                        .read_u8()
                        .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                    let flag_negated = reader
                        .read_bool()
                        .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                    let _ = reader.skip(2);
                    let flag_name_index = reader
                        .read_i32_le()
                        .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                    if descriptor == FLAG_EXT_INFO {
                        flag_ext = Some(FlagExt {
                            flag_negated,
                            flag_name_index,
                        });
                    }
                }

                if attr_size < ATTR_MIN_SIZE {
                    log_w!(
                        "Ignoring {} attributes: size of {} bytes is smaller than minimum of {} bytes.",
                        attr_count,
                        attr_size,
                        ATTR_MIN_SIZE
                    );
                    attr_count = 0;
                }

                reader
                    .jump_to(start_pos + attr_start)
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;

                let mut attrs = Vec::with_capacity(attr_count);
                for _ in 0..attr_count {
                    let a_ns = reader
                        .read_i32_le()
                        .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                    let a_name = reader
                        .read_i32_le()
                        .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                    let a_raw = reader
                        .read_i32_le()
                        .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                    let _ = reader.skip(3); // valueSize (2) + res0 (1)
                    let a_type = reader
                        .read_u8()
                        .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                    let a_data = reader
                        .read_i32_le()
                        .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                    if attr_size > ATTR_MIN_SIZE {
                        let _ = reader.skip(attr_size - ATTR_MIN_SIZE);
                    }
                    if if a_type == TYPE_STRING {
                        a_data != a_raw
                    } else {
                        a_raw >= 0
                    } {
                        has_raw_values = true;
                    }
                    attrs.push(RawAttr {
                        ns: a_ns,
                        name: a_name,
                        raw_value: a_raw,
                        value_type: a_type,
                        value_data: a_data,
                    });
                }

                namespaces.increment_depth();
                let depth = namespaces.depth();
                let tag_ns = normalize_ns(string_pool.get_string(ns_idx));
                let tag_name = string_pool.get_string(name_idx).unwrap_or("").to_string();

                // Decode all attributes (including optional trailing featureFlag ext)
                let total_attrs = attrs.len() + if flag_ext.is_some() { 1 } else { 0 };
                let mut decoded_attrs: Vec<(Option<String>, String, String)> =
                    Vec::with_capacity(total_attrs);
                for i in 0..total_attrs {
                    let (a_ns, a_name, a_val) =
                        if let Some(fe) = flag_ext.filter(|_| i == attrs.len()) {
                            let val = string_pool
                                .get_string(fe.flag_name_index)
                                .map(|s| FeatureFlag::format(s, fe.flag_negated))
                                .unwrap_or_default();
                            (
                                Some(ANDROID_RES_NS.to_string()),
                                "featureFlag".to_string(),
                                val,
                            )
                        } else {
                            let attr = attrs[i];
                            let name_id = get_attr_res_id(&resource_map, attr.name);
                            let ns_str = resolve_attr_ns(&string_pool, attr.ns, name_id);
                            let name_str = resolve_attr_name(
                                &string_pool,
                                &namespaces,
                                attr,
                                name_id,
                                table,
                                skip_unresolved,
                                &mut first_error,
                            );
                            let val_str = resolve_attr_value(
                                &string_pool,
                                &namespaces,
                                attr,
                                name_id,
                                table,
                                &default_attr,
                                has_raw_values,
                                ignore_raw_values,
                                &mut first_error,
                            );
                            (
                                normalize_ns(ns_str.as_deref()).map(|s| s.to_string()),
                                name_str,
                                val_str,
                            )
                        };
                    decoded_attrs.push((a_ns, a_name, a_val));
                }

                // ManifestPullEventHandler: handle <uses-sdk> at depth == 2
                if let Some((ref mut apk_info, analysis_mode)) = manifest_ctx
                    && depth == 2
                    && tag_name == "uses-sdk"
                {
                    for (a_ns, a_name, a_val) in &decoded_attrs {
                        if a_ns.as_deref() == Some(ANDROID_RES_NS) {
                            match a_name.as_str() {
                                "minSdkVersion" => {
                                    apk_info.sdk_info.min_sdk_version = Some(a_val.clone());
                                }
                                "targetSdkVersion" => {
                                    apk_info.sdk_info.target_sdk_version = Some(a_val.clone());
                                }
                                "maxSdkVersion" => {
                                    apk_info.sdk_info.max_sdk_version = Some(a_val.clone());
                                }
                                _ => {}
                            }
                        }
                    }
                    if !analysis_mode {
                        skip_uses_sdk_depth = true;
                        continue;
                    }
                }

                // Emit namespaces declared on this element
                for &(p_idx, u_idx) in namespaces.pending_namespaces_for_start_tag() {
                    let prefix = string_pool.get_string(p_idx);
                    let uri = string_pool.get_string(u_idx);
                    serial.set_prefix(prefix, uri);
                }

                serial.start_tag(tag_ns, &tag_name);

                for (a_ns, a_name, a_val) in decoded_attrs {
                    // ManifestPullEventHandler onAttribute
                    let mut skip_attr = false;
                    if let Some((ref mut apk_info, analysis_mode)) = manifest_ctx
                        && depth == 1
                        && tag_name == "manifest"
                    {
                        if a_ns.is_none() && a_name == "package" {
                            apk_info.resources_info.package_name = Some(a_val.clone());
                        } else if a_ns.as_deref() == Some(ANDROID_RES_NS) {
                            if a_name == "versionCode" {
                                if let Ok(vc) = a_val.parse::<i32>() {
                                    apk_info.version_info.version_code = Some(vc);
                                    if !analysis_mode {
                                        skip_attr = true;
                                    }
                                }
                            } else if a_name == "versionName" {
                                apk_info.version_info.version_name = Some(a_val.clone());
                                if !analysis_mode {
                                    skip_attr = true;
                                }
                            }
                        }
                    }
                    if skip_attr {
                        continue;
                    }

                    // ResXmlPullEventHandler onAttribute: record android:featureFlag
                    if a_ns.as_deref() == Some(ANDROID_RES_NS)
                        && a_name == "featureFlag"
                        && !a_val.is_empty()
                    {
                        let stripped = a_val.strip_prefix('!').unwrap_or(&a_val);
                        if !stripped.is_empty() {
                            feature_flags.insert(stripped.to_string());
                        }
                    }

                    serial.attribute(a_ns.as_deref(), &a_name, &a_val);
                }
            }
            RES_XML_END_ELEMENT_TYPE => {
                let ns_idx = reader
                    .read_i32_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                let name_idx = reader
                    .read_i32_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                let depth = namespaces.depth();
                let tag_ns = normalize_ns(string_pool.get_string(ns_idx));
                let tag_name = string_pool.get_string(name_idx).unwrap_or("");
                prev_was_end_tag = true;

                if skip_uses_sdk_depth && depth == 2 && tag_name == "uses-sdk" {
                    skip_uses_sdk_depth = false;
                    continue;
                }
                serial.end_tag(tag_ns, tag_name);
            }
            RES_XML_CDATA_TYPE => {
                let text_idx = reader
                    .read_i32_le()
                    .map_err(|e| ApktoolError::RawXmlEncountered(e.to_string()))?;
                let _ = reader.skip(8); // Res_value
                if let Some(txt) = string_pool.get_string(text_idx) {
                    serial.text(txt);
                }
            }
            _ => {
                log_w!(
                    "Skipping unexpected {} chunk of {} bytes at 0x{:08x}.",
                    parser.chunk_name(),
                    parser.chunk_size(),
                    parser.chunk_start()
                );
                let _ = parser.skip_chunk(&mut reader);
            }
        }
    }

    serial.end_document();

    // If manifest_ctx present, merge feature_flags into apk_info too
    if let Some((apk_info, _)) = manifest_ctx {
        for f in &feature_flags {
            apk_info.feature_flags.insert(f.clone());
        }
    }

    Ok(DecodedXmlResult {
        xml_bytes: serial.finish_bytes(),
        has_raw_values,
        feature_flags,
        first_error,
    })
}

fn normalize_ns(ns: Option<&str>) -> Option<&str> {
    ns.filter(|s| !s.is_empty())
}

fn get_attr_res_id(resource_map: &[ResId], name_idx: i32) -> ResId {
    if name_idx < 0 {
        return ResId::NULL;
    }
    resource_map
        .get(name_idx as usize)
        .copied()
        .unwrap_or(ResId::NULL)
}

fn resolve_attr_ns(pool: &ResStringPool, attr_ns: i32, name_id: ResId) -> Option<String> {
    if attr_ns < 0 {
        if name_id.pkg_id() == APP_PACKAGE_ID {
            return Some(ANDROID_RES_NS_AUTO.to_string());
        }
        if name_id.pkg_id() == SYS_PACKAGE_ID {
            return Some(ANDROID_RES_NS.to_string());
        }
        return None;
    }
    if let Some(uri) = pool.get_string(attr_ns)
        && !uri.is_empty()
    {
        return Some(uri.to_string());
    }
    if name_id.pkg_id() == APP_PACKAGE_ID {
        Some(ANDROID_RES_NS_AUTO.to_string())
    } else {
        Some(ANDROID_RES_NS.to_string())
    }
}

fn resolve_attr_name(
    pool: &ResStringPool,
    namespaces: &NamespaceStack,
    attr: RawAttr,
    name_id: ResId,
    table: &ResTable,
    skip_unresolved: bool,
    first_error: &mut Option<ApktoolError>,
) -> String {
    if attr.name < 0 {
        return String::new();
    }
    if !name_id.is_null()
        && let Ok(Some((_, _, _, resolved_name))) = table.resolve_spec_info(name_id)
    {
        return resolved_name;
    }

    let name = pool.get_string(attr.name).unwrap_or("").to_string();
    if !name_id.is_null() {
        if skip_unresolved {
            let prefix = get_attr_prefix(pool, namespaces, attr.ns);
            log_w!(
                "Unresolved attr reference: ns={}, name={}, id={}",
                prefix,
                name,
                name_id
            );
            return name;
        }
        match table.inject_dummy_attr(name_id, &name) {
            Ok(final_name) => return final_name,
            Err(e) => {
                let prefix = get_attr_prefix(pool, namespaces, attr.ns);
                log_w!(
                    "Could not add missing attr: ns={}, name={}, id={}",
                    prefix,
                    name,
                    name_id
                );
                if first_error.is_none() {
                    *first_error = Some(e);
                }
            }
        }
    }
    name
}

#[allow(clippy::too_many_arguments)]
fn resolve_attr_value(
    pool: &ResStringPool,
    namespaces: &NamespaceStack,
    attr: RawAttr,
    name_id: ResId,
    table: &ResTable,
    default_attr: &ResAttribute,
    has_raw_values: bool,
    ignore_raw_values: bool,
    first_error: &mut Option<ApktoolError>,
) -> String {
    if has_raw_values
        && !ignore_raw_values
        && let Some(raw) = pool.get_string(attr.raw_value)
    {
        return raw.to_string();
    }

    let pkg_id = match table.main_package_id() {
        Some(id) => id,
        None => {
            if let Err(e) = table.ensure_package_group_loaded(SYS_PACKAGE_ID)
                && first_error.is_none()
            {
                *first_error = Some(e);
            }
            SYS_PACKAGE_ID
        }
    };

    let value = if attr.value_type == TYPE_STRING {
        pool.get_text(attr.value_data).map(ResItem::String)
    } else {
        ResItem::parse(pkg_id, attr.value_type, attr.value_data)
    };

    let mut decoded: Option<String> = None;
    let mut resolved_name: Option<String> = None;

    if let Some(ref val) = value {
        if !name_id.is_null() {
            match table.resolve_attr_for_xml(name_id) {
                Ok(Some((entry_name, Some(attr_def)))) => {
                    resolved_name = Some(entry_name);
                    let is_explicit_type = !matches!(
                        attr.value_type,
                        TYPE_NULL
                            | TYPE_REFERENCE
                            | TYPE_DYNAMIC_REFERENCE
                            | TYPE_ATTRIBUTE
                            | TYPE_DYNAMIC_ATTRIBUTE
                    );
                    if is_explicit_type && !attr_def.has_symbols_for_value(val) {
                        attr_def.add_value_type(attr.value_type);
                    }
                    match attr_def.format_as_attribute_value(val, table) {
                        Ok(s) => decoded = Some(s),
                        Err(e) => {
                            if first_error.is_none() {
                                *first_error = Some(e);
                            }
                        }
                    }
                }
                Ok(Some((entry_name, None))) => {
                    resolved_name = Some(entry_name);
                    log_w!("Unexpected attribute name: {}", name_id);
                }
                Ok(None) => {}
                Err(e) => {
                    if first_error.is_none() {
                        *first_error = Some(e);
                    }
                }
            }
        } else {
            match default_attr.format_as_attribute_value(val, table) {
                Ok(s) => decoded = Some(s),
                Err(e) => {
                    if first_error.is_none() {
                        *first_error = Some(e);
                    }
                }
            }
        }
    }

    if let Some(s) = decoded {
        return s;
    }

    let name_display = resolved_name
        .as_deref()
        .or_else(|| pool.get_string(attr.name))
        .unwrap_or("");
    let prefix = get_attr_prefix(pool, namespaces, attr.ns);
    log_w!(
        "Could not decode attribute value: ns={}, name={}, type=0x{:02x}, value=0x{:08x}",
        prefix,
        name_display,
        attr.value_type,
        attr.value_data as u32
    );

    if let Some(ref val) = value
        && let Ok(s) = default_attr.format_as_attribute_value(val, table)
    {
        return s;
    }
    String::new()
}

fn get_attr_prefix<'a>(
    pool: &'a ResStringPool,
    namespaces: &NamespaceStack,
    attr_ns: i32,
) -> &'a str {
    if attr_ns < 0 {
        return "";
    }
    let p_idx = namespaces.find_prefix(attr_ns);
    pool.get_string(p_idx).unwrap_or("")
}

fn next_chunk(
    parser: &mut ResChunkPullParser,
    reader: &mut ByteReader<'_>,
) -> std::io::Result<bool> {
    if parser.is_chunk() {
        let skipped = parser.skip_chunk(reader)?;
        if skipped > 0 {
            log_d!(
                "Skipped unknown {} bytes at end of {} chunk.",
                skipped,
                parser.chunk_name()
            );
        }
    }
    while parser.next(reader)? {
        if parser.chunk_type() == RES_NULL_TYPE {
            let _ = parser.skip_chunk(reader);
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

fn skip_unread_header(
    parser: &ResChunkPullParser,
    reader: &mut ByteReader<'_>,
) -> std::io::Result<()> {
    let bytes_read = reader.position().saturating_sub(parser.chunk_start());
    let header_size = parser.header_size();
    if header_size > bytes_read {
        let exceeding = header_size - bytes_read;
        let buf = reader.read_bytes(exceeding)?;
        if buf.iter().any(|&b| b != 0) {
            log_w!(
                "Chunk header size: {} bytes, read: {} bytes. Exceeding bytes: {:02X?}",
                header_size,
                bytes_read,
                buf
            );
        }
    }
    Ok(())
}

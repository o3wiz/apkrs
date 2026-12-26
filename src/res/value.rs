use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use rustc_hash::FxHashSet;

use crate::error::Result;
use crate::log_w;
use crate::res::id::ResId;
use crate::res::string_encoder::{
    encode_attribute_value, encode_attribute_value_with_type, encode_text_value,
    find_format_specifiers, normalize_format_specifiers,
};
use crate::res::string_pool::ResText;
use crate::res::table::{ResEntry, ResTable};
use crate::res::xml_serializer::{ANDROID_RES_NS, ResXmlSerializer};

// Res_value data types
pub const TYPE_NULL: u8 = 0x00;
pub const TYPE_REFERENCE: u8 = 0x01;
pub const TYPE_ATTRIBUTE: u8 = 0x02;
pub const TYPE_STRING: u8 = 0x03;
pub const TYPE_FLOAT: u8 = 0x04;
pub const TYPE_DIMENSION: u8 = 0x05;
pub const TYPE_FRACTION: u8 = 0x06;
pub const TYPE_DYNAMIC_REFERENCE: u8 = 0x07;
pub const TYPE_DYNAMIC_ATTRIBUTE: u8 = 0x08;
pub const TYPE_FIRST_INT: u8 = 0x10;
pub const TYPE_INT_DEC: u8 = 0x10;
pub const TYPE_INT_HEX: u8 = 0x11;
pub const TYPE_INT_BOOLEAN: u8 = 0x12;
pub const TYPE_FIRST_COLOR_INT: u8 = 0x1C;
pub const TYPE_INT_COLOR_ARGB8: u8 = 0x1C;
pub const TYPE_INT_COLOR_RGB8: u8 = 0x1D;
pub const TYPE_INT_COLOR_ARGB4: u8 = 0x1E;
pub const TYPE_INT_COLOR_RGB4: u8 = 0x1F;
pub const TYPE_LAST_COLOR_INT: u8 = 0x1F;
pub const TYPE_LAST_INT: u8 = 0x1F;

pub const DATA_NULL_UNDEFINED: i32 = 0;
pub const DATA_NULL_EMPTY: i32 = 1;

// Attribute bag keys
const ATTR_TYPE_KEY: u32 = 0x0100_0000;
const ATTR_MIN_KEY: u32 = 0x0100_0001;
const ATTR_MAX_KEY: u32 = 0x0100_0002;
const ATTR_L10N_KEY: u32 = 0x0100_0003;

// Attribute format masks
pub const ATTR_TYPE_ANY: u32 = 0x0000_FFFF;
pub const ATTR_TYPE_REFERENCE: u32 = 1 << 0;
pub const ATTR_TYPE_STRING: u32 = 1 << 1;
pub const ATTR_TYPE_INTEGER: u32 = 1 << 2;
pub const ATTR_TYPE_BOOLEAN: u32 = 1 << 3;
pub const ATTR_TYPE_COLOR: u32 = 1 << 4;
pub const ATTR_TYPE_FLOAT: u32 = 1 << 5;
pub const ATTR_TYPE_DIMENSION: u32 = 1 << 6;
pub const ATTR_TYPE_FRACTION: u32 = 1 << 7;
pub const ATTR_TYPE_ENUM: u32 = 1 << 16;
pub const ATTR_TYPE_FLAGS: u32 = 1 << 17;

const ATTR_L10N_NOT_REQUIRED: i32 = 0;
const ATTR_L10N_SUGGESTED: i32 = 1;

const ATTR_TYPE_MASKS: [u32; 8] = [
    ATTR_TYPE_STRING,
    ATTR_TYPE_INTEGER,
    ATTR_TYPE_BOOLEAN,
    ATTR_TYPE_COLOR,
    ATTR_TYPE_FLOAT,
    ATTR_TYPE_DIMENSION,
    ATTR_TYPE_FRACTION,
    ATTR_TYPE_REFERENCE,
];
const ATTR_TYPE_NAMES: [&str; 8] = [
    "string",
    "integer",
    "boolean",
    "color",
    "float",
    "dimension",
    "fraction",
    "reference",
];

// Plural keys
const ATTR_OTHER: u32 = 0x0100_0004;
const ATTR_ZERO: u32 = 0x0100_0005;
const ATTR_ONE: u32 = 0x0100_0006;
const ATTR_TWO: u32 = 0x0100_0007;
const ATTR_FEW: u32 = 0x0100_0008;
const ATTR_MANY: u32 = 0x0100_0009;

// Complex data decoding
const COMPLEX_UNIT_MASK: i32 = 0xF;
const COMPLEX_RADIX_SHIFT: i32 = 4;
const COMPLEX_RADIX_MASK: i32 = 0x3;
const COMPLEX_MANTISSA_SHIFT: i32 = 8;
const COMPLEX_MANTISSA_MASK: i32 = 0x00FF_FFFF;
const MANTISSA_MULT: f32 = 1.0 / ((1 << COMPLEX_MANTISSA_SHIFT) as f32);
const RADIX_MULTS: [f32; 4] = [
    MANTISSA_MULT,
    MANTISSA_MULT / ((1 << 7) as f32),
    MANTISSA_MULT / ((1 << 15) as f32),
    MANTISSA_MULT / ((1 << 23) as f32),
];

#[derive(Debug, Clone)]
pub struct ResPrimitive {
    pub value_type: u8,
    pub data: i32,
}

impl ResPrimitive {
    pub const NULL: ResPrimitive = ResPrimitive {
        value_type: TYPE_NULL,
        data: DATA_NULL_UNDEFINED,
    };
    pub const EMPTY: ResPrimitive = ResPrimitive {
        value_type: TYPE_NULL,
        data: DATA_NULL_EMPTY,
    };

    pub fn format(&self) -> Option<&'static str> {
        value_type_format(self.value_type)
    }

    pub fn to_xml_text_value(&self) -> String {
        match self.value_type {
            TYPE_NULL => {
                if self.data == DATA_NULL_EMPTY {
                    "@empty".to_string()
                } else {
                    "@null".to_string()
                }
            }
            TYPE_FLOAT => float_to_string(f32::from_bits(self.data as u32)),
            TYPE_DIMENSION => {
                let mut value = float_to_string(complex_to_float(self.data));
                match self.data & COMPLEX_UNIT_MASK {
                    0 => value.push_str("px"),
                    1 => value.push_str("dp"),
                    2 => value.push_str("sp"),
                    3 => value.push_str("pt"),
                    4 => value.push_str("in"),
                    5 => value.push_str("mm"),
                    u => {
                        log_w!("Unexpected value unit: {}", u);
                        value.push_str("??");
                    }
                }
                value
            }
            TYPE_FRACTION => {
                let mut value = float_to_string(complex_to_float(self.data) * 100.0);
                match self.data & COMPLEX_UNIT_MASK {
                    0 => value.push('%'),
                    1 => value.push_str("%p"),
                    u => {
                        log_w!("Unexpected value unit: {}", u);
                        value.push_str("??");
                    }
                }
                value
            }
            TYPE_INT_BOOLEAN => {
                if self.data != 0 {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            TYPE_INT_COLOR_ARGB8 => format!("#{:08x}", self.data as u32),
            TYPE_INT_COLOR_RGB8 => format!("#{:06x}", (self.data as u32) & 0x00FF_FFFF),
            TYPE_INT_COLOR_ARGB4 => {
                let d = self.data as u32;
                format!(
                    "#{:x}{:x}{:x}{:x}",
                    (d >> 28) & 0xF,
                    (d >> 20) & 0xF,
                    (d >> 12) & 0xF,
                    (d >> 4) & 0xF
                )
            }
            TYPE_INT_COLOR_RGB4 => {
                let d = self.data as u32;
                format!(
                    "#{:x}{:x}{:x}",
                    (d >> 20) & 0xF,
                    (d >> 12) & 0xF,
                    (d >> 4) & 0xF
                )
            }
            TYPE_INT_DEC => self.data.to_string(),
            TYPE_INT_HEX => format!("0x{:x}", self.data as u32),
            t if (TYPE_FIRST_COLOR_INT..=TYPE_LAST_COLOR_INT).contains(&t) => {
                format!("#{:08x}", self.data as u32)
            }
            t if (TYPE_FIRST_INT..=TYPE_LAST_INT).contains(&t) => self.data.to_string(),
            t => {
                log_w!("Unexpected value type: 0x{:02x}", t);
                String::new()
            }
        }
    }
}

fn complex_to_float(complex: i32) -> f32 {
    let mantissa = (complex & (COMPLEX_MANTISSA_MASK << COMPLEX_MANTISSA_SHIFT)) as f32;
    let radix = ((complex >> COMPLEX_RADIX_SHIFT) & COMPLEX_RADIX_MASK) as usize;
    mantissa * RADIX_MULTS[radix]
}

/// Formats an f32 matching Java `ResPrimitive.floatToString`:
/// - Exact integers within i64 range -> `%.1f` (e.g. `16.0`, `-0.0`)
/// - Non-zero values with `|v| < 1e-3` or `|v| >= 1e7` -> Java scientific notation (`1.23E-4`)
/// - Otherwise minimal decimal representation
pub fn float_to_string(value: f32) -> String {
    if value.is_nan() {
        return "NaN".to_string();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-Infinity".to_string()
        } else {
            "Infinity".to_string()
        };
    }
    if value == 0.0 {
        return if value.is_sign_negative() {
            "-0.0".to_string()
        } else {
            "0.0".to_string()
        };
    }
    let abs = value.abs();
    if abs < 9.223_372e18 && value.fract() == 0.0 {
        return format!("{value:.1}");
    }
    if !(1e-3..1e7).contains(&abs) {
        let s = format!("{value:E}");
        // Rust omits `.0` for single-digit mantissa like `1E-4`; Java outputs `1.0E-4`.
        if let Some(e_pos) = s.find('E') {
            let mant = &s[..e_pos];
            if !mant.contains('.') {
                return format!("{mant}.0{}", &s[e_pos..]);
            }
        }
        return s;
    }
    let s = value.to_string();
    if !s.contains('.') {
        format!("{s}.0")
    } else {
        s
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub struct ResReference {
    pub pkg_id: u8,
    pub res_id: ResId,
    pub as_attr: bool,
}

impl ResReference {
    pub fn new(pkg_id: u8, res_id: ResId, as_attr: bool) -> Self {
        Self {
            pkg_id,
            res_id,
            as_attr,
        }
    }

    pub fn fixed_id(&self) -> ResId {
        if self.res_id.pkg_id() == 0 && self.pkg_id != 0 {
            ResId::from_parts(self.pkg_id, self.res_id.type_id(), self.res_id.entry_id())
        } else {
            self.res_id
        }
    }

    pub fn to_xml_text_value(&self, table: &ResTable) -> Result<String> {
        if self.res_id.is_null() {
            return Ok("@null".to_string());
        }
        let fixed = self.fixed_id();
        let resolved = table.resolve_spec_info(fixed)?;
        let Some((spec_pkg_id, spec_pkg_name, spec_type_name, spec_entry_name)) = resolved else {
            log_w!("Unresolved resource reference: {:?}", self);
            return Ok("@null".to_string());
        };
        let include_package = self.pkg_id != spec_pkg_id;
        let include_type = !self.as_attr || spec_type_name != "attr";
        let mut out = String::with_capacity(32);
        out.push(if self.as_attr { '?' } else { '@' });
        if include_package {
            out.push_str(&spec_pkg_name);
            out.push(':');
        }
        if include_type {
            out.push_str(&spec_type_name);
            out.push('/');
        }
        out.push_str(&spec_entry_name);
        Ok(out)
    }
}

#[derive(Debug, Clone)]
pub enum ResItem {
    Primitive(ResPrimitive),
    Reference(ResReference),
    String(ResText),
}

impl ResItem {
    pub fn parse(pkg_id: u8, value_type: u8, data: i32) -> Option<Self> {
        match value_type {
            TYPE_NULL => Some(ResItem::Primitive(if data == DATA_NULL_EMPTY {
                ResPrimitive::EMPTY
            } else {
                ResPrimitive::NULL
            })),
            TYPE_REFERENCE | TYPE_DYNAMIC_REFERENCE => Some(ResItem::Reference(ResReference::new(
                pkg_id,
                ResId::of(data as u32),
                false,
            ))),
            TYPE_ATTRIBUTE | TYPE_DYNAMIC_ATTRIBUTE => Some(ResItem::Reference(ResReference::new(
                pkg_id,
                ResId::of(data as u32),
                true,
            ))),
            TYPE_FLOAT | TYPE_DIMENSION | TYPE_FRACTION => {
                Some(ResItem::Primitive(ResPrimitive { value_type, data }))
            }
            t if (TYPE_FIRST_INT..=TYPE_LAST_INT).contains(&t) => {
                Some(ResItem::Primitive(ResPrimitive {
                    value_type: t,
                    data,
                }))
            }
            t => {
                log_w!("Invalid value type: 0x{:02x}", t);
                None
            }
        }
    }

    pub fn value_type(&self) -> u8 {
        match self {
            ResItem::Primitive(p) => p.value_type,
            ResItem::Reference(r) => {
                if r.as_attr {
                    TYPE_ATTRIBUTE
                } else {
                    TYPE_REFERENCE
                }
            }
            ResItem::String(_) => TYPE_STRING,
        }
    }

    pub fn format(&self) -> Option<&'static str> {
        value_type_format(self.value_type())
    }

    pub fn to_xml_text_value(&self, table: &ResTable) -> Result<String> {
        match self {
            ResItem::Primitive(p) => Ok(p.to_xml_text_value()),
            ResItem::Reference(r) => r.to_xml_text_value(table),
            ResItem::String(s) => Ok(encode_text_value(s)),
        }
    }

    pub fn to_xml_attribute_value(&self, table: &ResTable) -> Result<String> {
        match self {
            ResItem::String(s) => Ok(encode_attribute_value(s)),
            _ => self.to_xml_text_value(table),
        }
    }
}

pub fn value_type_format(value_type: u8) -> Option<&'static str> {
    match value_type {
        TYPE_NULL
        | TYPE_REFERENCE
        | TYPE_DYNAMIC_REFERENCE
        | TYPE_ATTRIBUTE
        | TYPE_DYNAMIC_ATTRIBUTE => Some("reference"),
        TYPE_STRING => Some("string"),
        TYPE_FLOAT => Some("float"),
        TYPE_DIMENSION => Some("dimension"),
        TYPE_FRACTION => Some("fraction"),
        TYPE_INT_BOOLEAN => Some("boolean"),
        t if (TYPE_FIRST_COLOR_INT..=TYPE_LAST_COLOR_INT).contains(&t) => Some("color"),
        t if (TYPE_FIRST_INT..=TYPE_LAST_INT).contains(&t) => Some("integer"),
        t => {
            log_w!("Unexpected value type: 0x{:02x}", t);
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct BagRawItem {
    pub key: u32,
    pub value: ResItem,
}

#[derive(Debug, Clone)]
pub struct AttrSymbol {
    pub key: ResReference,
    pub value: ResPrimitive,
}

#[derive(Debug, Clone)]
pub enum AttrKind {
    Plain,
    Enum(Vec<AttrSymbol>),
    Flags {
        symbols: Vec<AttrSymbol>,
        sorted_symbols: Vec<AttrSymbol>,
    },
}

#[derive(Debug, Clone)]
pub struct ResAttribute {
    pub parent: Option<ResReference>,
    pub attr_type: Arc<AtomicU32>,
    pub min: i32,
    pub max: i32,
    pub l10n: i32,
    pub kind: AttrKind,
}

impl ResAttribute {
    pub fn default_attr() -> Self {
        Self {
            parent: None,
            attr_type: Arc::new(AtomicU32::new(ATTR_TYPE_ANY)),
            min: i32::MIN,
            max: i32::MAX,
            l10n: ATTR_L10N_NOT_REQUIRED,
            kind: AttrKind::Plain,
        }
    }

    pub fn parse(parent: ResReference, raw_items: &[BagRawItem]) -> Self {
        let mut attr_type = ATTR_TYPE_ANY;
        let mut min = i32::MIN;
        let mut max = i32::MAX;
        let mut l10n = ATTR_L10N_NOT_REQUIRED;

        let mut i = 0;
        let n = raw_items.len();
        while i < n {
            let item = &raw_items[i];
            if let ResItem::Primitive(ref p) = item.value {
                match item.key {
                    ATTR_TYPE_KEY => {
                        attr_type = p.data as u32;
                        i += 1;
                        continue;
                    }
                    ATTR_MIN_KEY => {
                        min = p.data;
                        i += 1;
                        continue;
                    }
                    ATTR_MAX_KEY => {
                        max = p.data;
                        i += 1;
                        continue;
                    }
                    ATTR_L10N_KEY => {
                        l10n = p.data;
                        i += 1;
                        continue;
                    }
                    _ => {}
                }
            }
            break;
        }

        if i == n {
            return Self {
                parent: Some(parent),
                attr_type: Arc::new(AtomicU32::new(attr_type)),
                min,
                max,
                l10n,
                kind: AttrKind::Plain,
            };
        }

        let mut symbols = Vec::with_capacity(n - i);
        for item in &raw_items[i..] {
            if let ResItem::Primitive(ref p) = item.value {
                symbols.push(AttrSymbol {
                    key: ResReference::new(parent.pkg_id, ResId::of(item.key), false),
                    value: p.clone(),
                });
            }
        }

        let kind = if (attr_type & ATTR_TYPE_ENUM) != 0 {
            AttrKind::Enum(symbols)
        } else if (attr_type & ATTR_TYPE_FLAGS) != 0 {
            let mut sorted_symbols = symbols.clone();
            sorted_symbols.sort_by(|a, b| {
                let ca = (a.value.data as u32).count_ones();
                let cb = (b.value.data as u32).count_ones();
                cb.cmp(&ca).then_with(|| a.value.data.cmp(&b.value.data))
            });
            AttrKind::Flags {
                symbols,
                sorted_symbols,
            }
        } else {
            log_w!("Invalid attribute type: 0x{:08x}", attr_type);
            AttrKind::Plain
        };

        Self {
            parent: Some(parent),
            attr_type: Arc::new(AtomicU32::new(attr_type)),
            min,
            max,
            l10n,
            kind,
        }
    }

    pub fn add_value_type(&self, value_type: u8) {
        let cur = self.attr_type.load(Ordering::Relaxed);
        if (cur & ATTR_TYPE_ANY) == ATTR_TYPE_ANY {
            return;
        }
        let bit = match value_type {
            TYPE_NULL
            | TYPE_REFERENCE
            | TYPE_DYNAMIC_REFERENCE
            | TYPE_ATTRIBUTE
            | TYPE_DYNAMIC_ATTRIBUTE => ATTR_TYPE_REFERENCE,
            TYPE_STRING => ATTR_TYPE_STRING,
            TYPE_FLOAT => ATTR_TYPE_FLOAT,
            TYPE_DIMENSION => ATTR_TYPE_DIMENSION,
            TYPE_FRACTION => ATTR_TYPE_FRACTION,
            TYPE_INT_BOOLEAN => ATTR_TYPE_BOOLEAN,
            t if (TYPE_FIRST_COLOR_INT..=TYPE_LAST_COLOR_INT).contains(&t) => ATTR_TYPE_COLOR,
            t if (TYPE_FIRST_INT..=TYPE_LAST_INT).contains(&t) => ATTR_TYPE_INTEGER,
            _ => return,
        };
        self.attr_type.fetch_or(bit, Ordering::Relaxed);
    }

    pub fn has_symbols_for_value(&self, value: &ResItem) -> bool {
        let data = match value {
            ResItem::Primitive(p)
                if p.value_type == TYPE_INT_DEC || p.value_type == TYPE_INT_HEX =>
            {
                p.data
            }
            _ => return false,
        };
        match &self.kind {
            AttrKind::Plain => false,
            AttrKind::Enum(syms) => syms.iter().any(|s| s.value.data == data),
            AttrKind::Flags { sorted_symbols, .. } => {
                find_flag_symbols(sorted_symbols, data).is_some()
            }
        }
    }

    pub fn format_as_text_value(&self, value: &ResItem, table: &ResTable) -> Result<String> {
        self.format_value(value, false, table)
    }

    pub fn format_as_attribute_value(&self, value: &ResItem, table: &ResTable) -> Result<String> {
        self.format_value(value, true, table)
    }

    fn format_value(
        &self,
        value: &ResItem,
        as_attr_value: bool,
        table: &ResTable,
    ) -> Result<String> {
        if let Some(formatted) = self.format_from_symbols(value, table)? {
            return Ok(formatted);
        }
        if as_attr_value {
            if let ResItem::String(s) = value {
                let at = self.attr_type.load(Ordering::Relaxed);
                return Ok(encode_attribute_value_with_type(s, at));
            }
            return value.to_xml_attribute_value(table);
        }
        value.to_xml_text_value(table)
    }

    fn format_from_symbols(&self, value: &ResItem, table: &ResTable) -> Result<Option<String>> {
        let data = match value {
            ResItem::Primitive(p)
                if p.value_type == TYPE_INT_DEC || p.value_type == TYPE_INT_HEX =>
            {
                p.data
            }
            _ => return Ok(None),
        };
        match &self.kind {
            AttrKind::Plain => Ok(None),
            AttrKind::Enum(syms) => {
                let mut formatted: Option<String> = None;
                for sym in syms {
                    if sym.value.data != data {
                        continue;
                    }
                    if let Some((_, _, _, name)) = table.resolve_spec_info(sym.key.fixed_id())? {
                        let is_fill_parent = data == -1 && name == "fill_parent";
                        formatted = Some(name);
                        if is_fill_parent {
                            continue;
                        }
                        break;
                    }
                }
                Ok(formatted)
            }
            AttrKind::Flags { sorted_symbols, .. } => {
                let Some(matched) = find_flag_symbols(sorted_symbols, data) else {
                    return Ok(None);
                };
                let mut sb = String::new();
                for sym in matched {
                    if let Some((_, _, _, name)) = table.resolve_spec_info(sym.key.fixed_id())? {
                        if !sb.is_empty() {
                            sb.push('|');
                        }
                        sb.push_str(&name);
                    }
                }
                Ok(Some(sb))
            }
        }
    }

    fn render_format(&self) -> Option<String> {
        let t = self.attr_type.load(Ordering::Relaxed);
        if (t & ATTR_TYPE_ANY) == ATTR_TYPE_ANY {
            return None;
        }
        let mut sb = String::new();
        for (i, &mask) in ATTR_TYPE_MASKS.iter().enumerate() {
            if (t & mask) != 0 {
                if !sb.is_empty() {
                    sb.push('|');
                }
                sb.push_str(ATTR_TYPE_NAMES[i]);
            }
        }
        if sb.is_empty() { None } else { Some(sb) }
    }

    pub fn serialize_to_values_xml(
        &self,
        serial: &mut ResXmlSerializer,
        entry: &ResEntry,
        table: &ResTable,
    ) -> Result<()> {
        serial.start_tag(None, "attr");
        serial.attribute(None, "name", &entry.name);
        if let Some(fmt) = self.render_format() {
            serial.attribute(None, "format", &fmt);
        }
        if self.min != i32::MIN {
            serial.attribute(None, "min", &self.min.to_string());
        }
        if self.max != i32::MAX {
            serial.attribute(None, "max", &self.max.to_string());
        }
        if self.l10n == ATTR_L10N_SUGGESTED {
            serial.attribute(None, "localization", "suggested");
        }
        if let Some(ref flag) = entry.flag {
            serial.attribute(Some(ANDROID_RES_NS), "featureFlag", &flag.to_string());
        }
        match &self.kind {
            AttrKind::Plain => {}
            AttrKind::Enum(syms) => {
                for sym in syms {
                    if let Some((_, _, _, name)) = table.resolve_spec_info(sym.key.fixed_id())? {
                        serial.start_tag(None, "enum");
                        serial.attribute(None, "name", &name);
                        serial.attribute(None, "value", &sym.value.to_xml_text_value());
                        serial.end_tag(None, "enum");
                    }
                }
            }
            AttrKind::Flags { symbols, .. } => {
                for sym in symbols {
                    if let Some((_, _, _, name)) = table.resolve_spec_info(sym.key.fixed_id())? {
                        serial.start_tag(None, "flag");
                        serial.attribute(None, "name", &name);
                        serial.attribute(None, "value", &sym.value.to_xml_text_value());
                        serial.end_tag(None, "flag");
                    }
                }
            }
        }
        serial.end_tag(None, "attr");
        Ok(())
    }
}

fn find_flag_symbols(sorted_symbols: &[AttrSymbol], data: i32) -> Option<Vec<&AttrSymbol>> {
    if data == 0 {
        let matched: Vec<&AttrSymbol> = sorted_symbols
            .iter()
            .filter(|s| s.value.data == 0)
            .collect();
        return Some(matched);
    }
    let mut matched: Vec<&AttrSymbol> = Vec::new();
    let mut mask: i32 = 0;
    for sym in sorted_symbols {
        let flag = sym.value.data;
        if (data & flag) != flag || (mask & flag) == flag {
            continue;
        }
        matched.push(sym);
        mask |= flag;
        if mask == data {
            break;
        }
    }
    if mask != data {
        return None;
    }
    if matched.len() > 2 {
        let mut filtered = Vec::with_capacity(matched.len());
        for i in 0..matched.len() {
            let mut other_mask = 0i32;
            for (j, other) in matched.iter().enumerate() {
                if j != i {
                    other_mask |= other.value.data;
                }
            }
            if (matched[i].value.data & !other_mask) != 0 {
                filtered.push(matched[i]);
            }
        }
        matched = filtered;
    }
    Some(matched)
}

#[derive(Debug, Clone)]
pub struct ResStyleItem {
    pub key: ResReference,
    pub value: ResItem,
}

#[derive(Debug, Clone)]
pub enum ResBag {
    Array {
        parent: ResReference,
        items: Vec<ResItem>,
    },
    Attribute(ResAttribute),
    Plural {
        parent: ResReference,
        items: Vec<BagRawItem>,
    },
    Style {
        parent: ResReference,
        items: Vec<ResStyleItem>,
    },
}

impl ResBag {
    pub fn parse(
        type_name: &str,
        parent: ResReference,
        raw_items: Vec<BagRawItem>,
    ) -> Option<Self> {
        match type_name {
            "array" => {
                let items = raw_items.into_iter().map(|r| r.value).collect();
                Some(ResBag::Array { parent, items })
            }
            "attr" | "^attr-private" => {
                Some(ResBag::Attribute(ResAttribute::parse(parent, &raw_items)))
            }
            "plurals" => Some(ResBag::Plural {
                parent,
                items: raw_items,
            }),
            "style" => {
                let items = raw_items
                    .into_iter()
                    .map(|r| ResStyleItem {
                        key: ResReference::new(parent.pkg_id, ResId::of(r.key), false),
                        value: r.value,
                    })
                    .collect();
                Some(ResBag::Style { parent, items })
            }
            other => {
                log_w!("Unsupported type for bags: {}", other);
                None
            }
        }
    }

    pub fn serialize_to_values_xml(
        &self,
        serial: &mut ResXmlSerializer,
        entry: &ResEntry,
        table: &ResTable,
    ) -> Result<()> {
        match self {
            ResBag::Array { items, .. } => {
                let format = resolve_array_format(items, table);
                let tag_name = match format.as_deref() {
                    Some("string") => "string-array",
                    Some("integer") => "integer-array",
                    _ => "array",
                };
                serial.start_tag(None, tag_name);
                serial.attribute(None, "name", &entry.name);
                if let Some(ref flag) = entry.flag {
                    serial.attribute(Some(ANDROID_RES_NS), "featureFlag", &flag.to_string());
                }
                for val in items {
                    serial.start_tag(None, "item");
                    let body = val.to_xml_text_value(table)?;
                    serial.text(&body);
                    serial.end_tag(None, "item");
                }
                serial.end_tag(None, tag_name);
                Ok(())
            }
            ResBag::Attribute(attr) => attr.serialize_to_values_xml(serial, entry, table),
            ResBag::Plural { items, .. } => {
                serial.start_tag(None, "plurals");
                serial.attribute(None, "name", &entry.name);
                if let Some(ref flag) = entry.flag {
                    serial.attribute(Some(ANDROID_RES_NS), "featureFlag", &flag.to_string());
                }
                for item in items {
                    let quantity = match item.key {
                        ATTR_OTHER => "other",
                        ATTR_ZERO => "zero",
                        ATTR_ONE => "one",
                        ATTR_TWO => "two",
                        ATTR_FEW => "few",
                        ATTR_MANY => "many",
                        k => {
                            log_w!("Invalid plurals key: 0x{:08x}", k);
                            continue;
                        }
                    };
                    let mut body = item.value.to_xml_text_value(table)?;
                    if !body.is_empty() {
                        body = normalize_format_specifiers(&body);
                    }
                    serial.start_tag(None, "item");
                    serial.attribute(None, "quantity", quantity);
                    serial.text(&body);
                    serial.end_tag(None, "item");
                }
                serial.end_tag(None, "plurals");
                Ok(())
            }
            ResBag::Style { parent, items } => {
                serial.start_tag(None, "style");
                serial.attribute(None, "name", &entry.name);
                if !parent.res_id.is_null() && table.resolve_spec_info(parent.fixed_id())?.is_some()
                {
                    let parent_str = parent.to_xml_text_value(table)?;
                    serial.attribute(None, "parent", &parent_str);
                } else if entry.name.contains('.') {
                    serial.attribute(None, "parent", "");
                }
                if let Some(ref flag) = entry.flag {
                    serial.attribute(Some(ANDROID_RES_NS), "featureFlag", &flag.to_string());
                }

                let skip_duplicates = !table.config().analysis_mode;
                let mut processed =
                    FxHashSet::with_capacity_and_hasher(items.len(), Default::default());
                let default_attr = ResAttribute::default_attr();

                for item in items {
                    let key_id = item.key.res_id;
                    let fixed_key = item.key.fixed_id();
                    let Some(resolved_entry) = table.resolve_entry_cloned(fixed_key)? else {
                        continue;
                    };
                    if skip_duplicates && !processed.insert(key_id) {
                        continue;
                    }
                    let include_pkg = parent.pkg_id != resolved_entry.pkg_id;
                    let key_name = if include_pkg {
                        format!("{}:{}", resolved_entry.pkg_name, resolved_entry.name)
                    } else {
                        resolved_entry.name.clone()
                    };
                    let body = match &resolved_entry.value {
                        ResValue::Bag(ResBag::Attribute(attr)) => {
                            attr.format_as_text_value(&item.value, table)?
                        }
                        _ => {
                            log_w!("Unexpected style item key: {:?}", resolved_entry.res_id);
                            default_attr.format_as_text_value(&item.value, table)?
                        }
                    };
                    serial.start_tag(None, "item");
                    serial.attribute(None, "name", &key_name);
                    serial.text(&body);
                    serial.end_tag(None, "item");
                }

                serial.end_tag(None, "style");
                Ok(())
            }
        }
    }
}

fn resolve_array_format(items: &[ResItem], table: &ResTable) -> Option<String> {
    let mut format: Option<String> = None;
    for val in items {
        if val.value_type() == TYPE_NULL {
            continue;
        }
        let item_fmt = match val {
            ResItem::Reference(r) => {
                if r.res_id.is_null() {
                    None
                } else {
                    table
                        .resolve_spec_info(r.fixed_id())
                        .ok()
                        .flatten()
                        .map(|(_, _, type_name, _)| type_name)
                }
            }
            _ => val.format().map(|s| s.to_string()),
        };
        if let Some(f) = item_fmt {
            match format {
                None => format = Some(f),
                Some(ref prev) if prev != &f => {
                    format = None;
                    break;
                }
                _ => {}
            }
        }
    }
    format
}

#[derive(Debug, Clone)]
pub enum ResValue {
    Item(ResItem),
    Bag(ResBag),
    FileReference(String),
    CustomId,
}

impl ResValue {
    pub fn is_values_xml_serializable(&self) -> bool {
        !matches!(self, ResValue::FileReference(_))
    }

    pub fn serialize_to_values_xml(
        &self,
        serial: &mut ResXmlSerializer,
        entry: &ResEntry,
        table: &ResTable,
    ) -> Result<()> {
        match self {
            ResValue::Item(item) => serialize_item_to_values_xml(item, serial, entry, table),
            ResValue::Bag(bag) => bag.serialize_to_values_xml(serial, entry, table),
            ResValue::CustomId => {
                serial.start_tag(None, "id");
                serial.attribute(None, "name", &entry.name);
                if let Some(ref flag) = entry.flag {
                    serial.attribute(Some(ANDROID_RES_NS), "featureFlag", &flag.to_string());
                }
                serial.end_tag(None, "id");
                Ok(())
            }
            ResValue::FileReference(_) => Ok(()),
        }
    }
}

fn serialize_item_to_values_xml(
    item: &ResItem,
    serial: &mut ResXmlSerializer,
    entry: &ResEntry,
    table: &ResTable,
) -> Result<()> {
    let type_name = &entry.type_name;
    let compatible = is_value_compatible_with_type(type_name, item);
    let as_item = !compatible;
    let tag_name = if as_item { "item" } else { type_name.as_str() };

    match item {
        ResItem::Primitive(p) => {
            serial.start_tag(None, tag_name);
            if as_item {
                serial.attribute(None, "type", type_name);
            }
            serial.attribute(None, "name", &entry.name);
            if as_item && let Some(fmt) = p.format() {
                serial.attribute(None, "format", fmt);
            }
            if let Some(ref flag) = entry.flag {
                serial.attribute(Some(ANDROID_RES_NS), "featureFlag", &flag.to_string());
            }
            serial.text(&p.to_xml_text_value());
            serial.end_tag(None, tag_name);
        }
        ResItem::Reference(r) => {
            let resolved = if r.res_id.is_null() {
                None
            } else {
                table.resolve_spec_info(r.fixed_id())?
            };
            let needs_body = resolved.is_some() || type_name == "string";
            serial.start_tag(None, tag_name);
            if as_item {
                serial.attribute(None, "type", type_name);
            }
            serial.attribute(None, "name", &entry.name);
            if let Some(ref flag) = entry.flag {
                serial.attribute(Some(ANDROID_RES_NS), "featureFlag", &flag.to_string());
            }
            if needs_body {
                serial.text(&r.to_xml_text_value(table)?);
            }
            serial.end_tag(None, tag_name);
        }
        ResItem::String(s) => {
            serial.start_tag(None, tag_name);
            if as_item {
                serial.attribute(None, "type", type_name);
            }
            serial.attribute(None, "name", &entry.name);
            if as_item {
                serial.attribute(None, "format", "string");
            }
            if !as_item && !is_string_formatted(s.as_str()) {
                serial.attribute(None, "formatted", "false");
            }
            if let Some(ref flag) = entry.flag {
                serial.attribute(Some(ANDROID_RES_NS), "featureFlag", &flag.to_string());
            }
            let body = encode_text_value(s);
            if !body.is_empty() {
                serial.text(&body);
            }
            serial.end_tag(None, tag_name);
        }
    }
    Ok(())
}

fn is_string_formatted(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let (seq, pos) = find_format_specifiers(s);
    seq.is_empty() || seq.len() + pos.len() <= 1
}

pub fn is_bag_type_name(name: &str) -> bool {
    matches!(
        name,
        "array" | "attr" | "^attr-private" | "plurals" | "style"
    )
}

pub fn is_value_compatible_with_type(type_name: &str, item: &ResItem) -> bool {
    if is_bag_type_name(type_name) {
        return false;
    }
    let Some(fmt) = item.format() else {
        return false;
    };
    if fmt == "reference" {
        return true;
    }
    match type_name {
        "bool" => fmt == "boolean",
        "color" | "drawable" => fmt == "color",
        "dimen" | "fraction" => matches!(fmt, "float" | "fraction" | "dimension"),
        "integer" => fmt == "integer",
        "string" => fmt == "string",
        _ => false,
    }
}

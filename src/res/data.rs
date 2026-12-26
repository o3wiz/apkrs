use std::fmt;
use std::io;

use crate::res::id::ResId;
use crate::util::binary::ByteReader;

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct FeatureFlag {
    pub name: String,
    pub negated: bool,
}

impl FeatureFlag {
    pub fn new(name: String, negated: bool) -> Self {
        Self { name, negated }
    }

    pub fn format(name: &str, negated: bool) -> String {
        if negated {
            format!("!{name}")
        } else {
            name.to_string()
        }
    }
}

impl fmt::Display for FeatureFlag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negated {
            write!(f, "!{}", self.name)
        } else {
            write!(f, "{}", self.name)
        }
    }
}

#[derive(Debug, Clone)]
pub struct NinePatchData {
    pub x_divs: Vec<i32>,
    pub y_divs: Vec<i32>,
    pub padding_left: i32,
    pub padding_right: i32,
    pub padding_top: i32,
    pub padding_bottom: i32,
}

impl NinePatchData {
    pub const MAGIC: u32 = 0x6E70_5463; // npTc
    pub const COLOR_TICK: [u8; 4] = [0x00, 0x00, 0x00, 0xFF]; // solid black (RGBA)

    pub fn read(reader: &mut ByteReader<'_>) -> io::Result<Self> {
        reader.skip(1)?; // wasDeserialized
        let num_x_divs = reader.read_u8()? as usize;
        let num_y_divs = reader.read_u8()? as usize;
        reader.skip(1)?; // numColors
        reader.skip(4)?; // xDivsOffset
        reader.skip(4)?; // yDivsOffset
        let padding_left = reader.read_i32_be()?;
        let padding_right = reader.read_i32_be()?;
        let padding_top = reader.read_i32_be()?;
        let padding_bottom = reader.read_i32_be()?;
        reader.skip(4)?; // colorsOffset
        let x_divs = reader.read_i32_vec_be(num_x_divs)?;
        let y_divs = reader.read_i32_vec_be(num_y_divs)?;
        Ok(Self {
            x_divs,
            y_divs,
            padding_left,
            padding_right,
            padding_top,
            padding_bottom,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LayoutBounds {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl LayoutBounds {
    pub const MAGIC: u32 = 0x6E70_4C62; // npLb
    pub const COLOR_TICK: [u8; 4] = [0xFF, 0x00, 0x00, 0xFF]; // solid red (RGBA)

    pub fn read(reader: &mut ByteReader<'_>) -> io::Result<Self> {
        // Note: LayoutBounds fields are little-endian inside the PNG chunk (matches LayoutBounds.java Integer.reverseBytes on BE stream).
        let left = reader.read_i32_le()?;
        let top = reader.read_i32_le()?;
        let right = reader.read_i32_le()?;
        let bottom = reader.read_i32_le()?;
        Ok(Self {
            left,
            top,
            right,
            bottom,
        })
    }
}

#[derive(Debug, Clone)]
pub struct OverlayablePolicy {
    pub flags: u32,
    pub entries: Vec<ResId>,
}

#[derive(Debug, Clone)]
pub struct ResOverlayable {
    pub name: String,
    pub actor: String,
    pub policies: Vec<OverlayablePolicy>,
}

impl ResOverlayable {
    const FLAG_MASKS: [u32; 9] = [
        1 << 0,
        1 << 1,
        1 << 2,
        1 << 3,
        1 << 4,
        1 << 5,
        1 << 6,
        1 << 7,
        1 << 8,
    ];
    const FLAG_NAMES: [&'static str; 9] = [
        "public",
        "system",
        "vendor",
        "product",
        "signature",
        "odm",
        "oem",
        "actor",
        "config_signature",
    ];

    pub fn new(name: String, actor: String) -> Self {
        Self {
            name,
            actor,
            policies: Vec::new(),
        }
    }

    pub fn add_policy(&mut self, flags: u32, entries: Vec<ResId>) {
        self.policies.push(OverlayablePolicy { flags, entries });
    }

    pub fn render_policy_type(flags: u32) -> Option<String> {
        if flags == 0 {
            return None;
        }
        let mut out = String::new();
        for (i, &mask) in Self::FLAG_MASKS.iter().enumerate() {
            if (flags & mask) != 0 {
                if !out.is_empty() {
                    out.push('|');
                }
                out.push_str(Self::FLAG_NAMES[i]);
            }
        }
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }
}

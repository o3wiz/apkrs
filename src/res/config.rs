use std::fmt;
use std::hash::{Hash, Hasher};

pub const MNC_ZERO: u16 = 0xFFFF;

pub const ORIENTATION_ANY: u8 = 0x00;
pub const ORIENTATION_PORT: u8 = 0x01;
pub const ORIENTATION_LAND: u8 = 0x02;
pub const ORIENTATION_SQUARE: u8 = 0x03;

pub const TOUCHSCREEN_ANY: u8 = 0x00;
pub const TOUCHSCREEN_NOTOUCH: u8 = 0x01;
pub const TOUCHSCREEN_STYLUS: u8 = 0x02;
pub const TOUCHSCREEN_FINGER: u8 = 0x03;

pub const DENSITY_DEFAULT: u16 = 0;
pub const DENSITY_LOW: u16 = 120;
pub const DENSITY_MEDIUM: u16 = 160;
pub const DENSITY_TV: u16 = 213;
pub const DENSITY_HIGH: u16 = 240;
pub const DENSITY_XHIGH: u16 = 320;
pub const DENSITY_XXHIGH: u16 = 480;
pub const DENSITY_XXXHIGH: u16 = 640;
pub const DENSITY_ANY: u16 = 0xFFFE;
pub const DENSITY_NONE: u16 = 0xFFFF;

pub const KEYBOARD_ANY: u8 = 0x00;
pub const KEYBOARD_NOKEYS: u8 = 0x01;
pub const KEYBOARD_QWERTY: u8 = 0x02;
pub const KEYBOARD_12KEY: u8 = 0x03;

pub const NAVIGATION_ANY: u8 = 0x00;
pub const NAVIGATION_NONAV: u8 = 0x01;
pub const NAVIGATION_DPAD: u8 = 0x02;
pub const NAVIGATION_TRACKBALL: u8 = 0x03;
pub const NAVIGATION_WHEEL: u8 = 0x04;

pub const MASK_KEYSHIDDEN: u8 = 0x03;
pub const KEYSHIDDEN_ANY: u8 = 0x00;
pub const KEYSHIDDEN_NO: u8 = 0x01;
pub const KEYSHIDDEN_YES: u8 = 0x02;
pub const KEYSHIDDEN_SOFT: u8 = 0x03;

pub const SHIFT_NAVHIDDEN: u8 = 2;
pub const MASK_NAVHIDDEN: u8 = 0x03 << SHIFT_NAVHIDDEN;
pub const NAVHIDDEN_ANY: u8 = 0x00 << SHIFT_NAVHIDDEN;
pub const NAVHIDDEN_NO: u8 = 0x01 << SHIFT_NAVHIDDEN;
pub const NAVHIDDEN_YES: u8 = 0x02 << SHIFT_NAVHIDDEN;

pub const MASK_GRAMMATICAL_GENDER: u8 = 0x03;
pub const GRAMMATICAL_GENDER_ANY: u8 = 0x00;
pub const GRAMMATICAL_GENDER_NEUTER: u8 = 0x01;
pub const GRAMMATICAL_GENDER_FEMININE: u8 = 0x02;
pub const GRAMMATICAL_GENDER_MASCULINE: u8 = 0x03;

pub const MASK_SCREENSIZE: u8 = 0x0F;
pub const SCREENSIZE_ANY: u8 = 0x00;
pub const SCREENSIZE_SMALL: u8 = 0x01;
pub const SCREENSIZE_NORMAL: u8 = 0x02;
pub const SCREENSIZE_LARGE: u8 = 0x03;
pub const SCREENSIZE_XLARGE: u8 = 0x04;

pub const SHIFT_SCREENLONG: u8 = 4;
pub const MASK_SCREENLONG: u8 = 0x03 << SHIFT_SCREENLONG;
pub const SCREENLONG_ANY: u8 = 0x00 << SHIFT_SCREENLONG;
pub const SCREENLONG_NO: u8 = 0x01 << SHIFT_SCREENLONG;
pub const SCREENLONG_YES: u8 = 0x02 << SHIFT_SCREENLONG;

pub const SHIFT_LAYOUTDIR: u8 = 6;
pub const MASK_LAYOUTDIR: u8 = 0x03 << SHIFT_LAYOUTDIR;
pub const LAYOUTDIR_ANY: u8 = 0x00 << SHIFT_LAYOUTDIR;
pub const LAYOUTDIR_LTR: u8 = 0x01 << SHIFT_LAYOUTDIR;
pub const LAYOUTDIR_RTL: u8 = 0x02 << SHIFT_LAYOUTDIR;

pub const MASK_UI_MODE_TYPE: u8 = 0x0F;
pub const UI_MODE_TYPE_ANY: u8 = 0x00;
pub const UI_MODE_TYPE_NORMAL: u8 = 0x01;
pub const UI_MODE_TYPE_DESK: u8 = 0x02;
pub const UI_MODE_TYPE_CAR: u8 = 0x03;
pub const UI_MODE_TYPE_TELEVISION: u8 = 0x04;
pub const UI_MODE_TYPE_APPLIANCE: u8 = 0x05;
pub const UI_MODE_TYPE_WATCH: u8 = 0x06;
pub const UI_MODE_TYPE_VR_HEADSET: u8 = 0x07;
pub const UI_MODE_TYPE_GODZILLAUI: u8 = 0x0B;
pub const UI_MODE_TYPE_SMALLUI: u8 = 0x0C;
pub const UI_MODE_TYPE_MEDIUMUI: u8 = 0x0D;
pub const UI_MODE_TYPE_LARGEUI: u8 = 0x0E;
pub const UI_MODE_TYPE_HUGEUI: u8 = 0x0F;

pub const SHIFT_UI_MODE_NIGHT: u8 = 4;
pub const MASK_UI_MODE_NIGHT: u8 = 0x03 << SHIFT_UI_MODE_NIGHT;
pub const UI_MODE_NIGHT_ANY: u8 = 0x00 << SHIFT_UI_MODE_NIGHT;
pub const UI_MODE_NIGHT_NO: u8 = 0x01 << SHIFT_UI_MODE_NIGHT;
pub const UI_MODE_NIGHT_YES: u8 = 0x02 << SHIFT_UI_MODE_NIGHT;

pub const MASK_SCREENROUND: u8 = 0x03;
pub const SCREENROUND_ANY: u8 = 0x00;
pub const SCREENROUND_NO: u8 = 0x01;
pub const SCREENROUND_YES: u8 = 0x02;

pub const MASK_COLOR_MODE_WIDECG: u8 = 0x03;
pub const COLOR_MODE_WIDECG_ANY: u8 = 0x00;
pub const COLOR_MODE_WIDECG_NO: u8 = 0x01;
pub const COLOR_MODE_WIDECG_YES: u8 = 0x02;

pub const SHIFT_COLOR_MODE_HDR: u8 = 2;
pub const MASK_COLOR_MODE_HDR: u8 = 0x03 << SHIFT_COLOR_MODE_HDR;
pub const COLOR_MODE_HDR_ANY: u8 = 0x00 << SHIFT_COLOR_MODE_HDR;
pub const COLOR_MODE_HDR_NO: u8 = 0x01 << SHIFT_COLOR_MODE_HDR;
pub const COLOR_MODE_HDR_YES: u8 = 0x02 << SHIFT_COLOR_MODE_HDR;

/// Exact port of `brut.androlib.res.table.ResConfig`.
/// Note: Equality and hashing are defined on `qualifiers` (matching `ResConfig.java`!).
#[derive(Clone, Debug)]
pub struct ResConfig {
    pub qualifiers: String,
    pub is_invalid: bool,
}

impl Default for ResConfig {
    fn default() -> Self {
        Self {
            qualifiers: String::new(),
            is_invalid: false,
        }
    }
}

impl PartialEq for ResConfig {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.qualifiers == other.qualifiers
    }
}

impl Eq for ResConfig {}

impl Hash for ResConfig {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.qualifiers.hash(state);
    }
}

impl fmt::Display for ResConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.qualifiers.is_empty() {
            write!(f, "[DEFAULT]")
        } else {
            write!(f, "[{}]", &self.qualifiers[1..])
        }
    }
}

pub struct ResConfigFields {
    pub mcc: u16,
    pub mnc: u16,
    pub language: String,
    pub region: String,
    pub orientation: u8,
    pub touchscreen: u8,
    pub density: u16,
    pub keyboard: u8,
    pub navigation: u8,
    pub input_flags: u8,
    pub grammatical_inflection: u8,
    pub screen_width: u16,
    pub screen_height: u16,
    pub sdk_version: u16,
    pub minor_version: u16,
    pub screen_layout: u8,
    pub ui_mode: u8,
    pub smallest_screen_width_dp: u16,
    pub screen_width_dp: u16,
    pub screen_height_dp: u16,
    pub locale_script: String,
    pub locale_variant: String,
    pub screen_layout2: u8,
    pub color_mode: u8,
    pub unknown: Option<Vec<u8>>,
}

impl ResConfig {
    pub fn from_fields(f: &ResConfigFields) -> Self {
        use std::fmt::Write;
        let mut sb = String::new();
        let mut is_invalid = false;

        if f.mcc != 0 {
            let _ = write!(sb, "-mcc{:03}", f.mcc);
        }
        if f.mnc != 0 {
            let mnc = if f.mnc == MNC_ZERO { 0 } else { f.mnc };
            let _ = write!(sb, "-mnc{:02}", mnc);
        }
        if !f.language.is_empty() {
            if f.locale_script.is_empty()
                && (f.region.is_empty() || f.region.len() == 2)
                && f.locale_variant.is_empty()
            {
                sb.push('-');
                sb.push_str(&f.language);
                if !f.region.is_empty() {
                    sb.push_str("-r");
                    sb.push_str(&f.region);
                }
            } else {
                sb.push_str("-b+");
                sb.push_str(&f.language);
                if !f.locale_script.is_empty() {
                    sb.push('+');
                    sb.push_str(&f.locale_script);
                }
                if !f.region.is_empty() {
                    sb.push('+');
                    sb.push_str(&f.region);
                }
                if !f.locale_variant.is_empty() {
                    sb.push('+');
                    sb.push_str(&f.locale_variant);
                }
            }
        }
        match f.grammatical_inflection & MASK_GRAMMATICAL_GENDER {
            GRAMMATICAL_GENDER_ANY => {}
            GRAMMATICAL_GENDER_NEUTER => sb.push_str("-neuter"),
            GRAMMATICAL_GENDER_FEMININE => sb.push_str("-feminine"),
            GRAMMATICAL_GENDER_MASCULINE => sb.push_str("-masculine"),
            v => {
                let _ = write!(sb, "-grammaticalGender={v}");
                is_invalid = true;
            }
        }
        match f.screen_layout & MASK_LAYOUTDIR {
            LAYOUTDIR_ANY => {}
            LAYOUTDIR_LTR => sb.push_str("-ldltr"),
            LAYOUTDIR_RTL => sb.push_str("-ldrtl"),
            v => {
                let _ = write!(sb, "-layoutDir={v}");
                is_invalid = true;
            }
        }
        if f.smallest_screen_width_dp != 0 {
            let _ = write!(sb, "-sw{}dp", f.smallest_screen_width_dp);
        }
        if f.screen_width_dp != 0 {
            let _ = write!(sb, "-w{}dp", f.screen_width_dp);
        }
        if f.screen_height_dp != 0 {
            let _ = write!(sb, "-h{}dp", f.screen_height_dp);
        }
        match f.screen_layout & MASK_SCREENSIZE {
            SCREENSIZE_ANY => {}
            SCREENSIZE_SMALL => sb.push_str("-small"),
            SCREENSIZE_NORMAL => sb.push_str("-normal"),
            SCREENSIZE_LARGE => sb.push_str("-large"),
            SCREENSIZE_XLARGE => sb.push_str("-xlarge"),
            v => {
                let _ = write!(sb, "-screenSize={v}");
                is_invalid = true;
            }
        }
        match f.screen_layout & MASK_SCREENLONG {
            SCREENLONG_ANY => {}
            SCREENLONG_NO => sb.push_str("-notlong"),
            SCREENLONG_YES => sb.push_str("-long"),
            v => {
                let _ = write!(sb, "-screenLong={v}");
                is_invalid = true;
            }
        }
        match f.screen_layout2 & MASK_SCREENROUND {
            SCREENROUND_ANY => {}
            SCREENROUND_NO => sb.push_str("-notround"),
            SCREENROUND_YES => sb.push_str("-round"),
            v => {
                let _ = write!(sb, "-screenRound={v}");
                is_invalid = true;
            }
        }
        match f.color_mode & MASK_COLOR_MODE_WIDECG {
            COLOR_MODE_WIDECG_ANY => {}
            COLOR_MODE_WIDECG_NO => sb.push_str("-nowidecg"),
            COLOR_MODE_WIDECG_YES => sb.push_str("-widecg"),
            v => {
                let _ = write!(sb, "-colorModeWideCG={v}");
                is_invalid = true;
            }
        }
        match f.color_mode & MASK_COLOR_MODE_HDR {
            COLOR_MODE_HDR_ANY => {}
            COLOR_MODE_HDR_NO => sb.push_str("-lowdr"),
            COLOR_MODE_HDR_YES => sb.push_str("-highdr"),
            v => {
                let _ = write!(sb, "-colorModeHdr={v}");
                is_invalid = true;
            }
        }
        match f.orientation {
            ORIENTATION_ANY => {}
            ORIENTATION_PORT => sb.push_str("-port"),
            ORIENTATION_LAND => sb.push_str("-land"),
            ORIENTATION_SQUARE => sb.push_str("-square"),
            v => {
                let _ = write!(sb, "-orientation={v}");
                is_invalid = true;
            }
        }
        match f.ui_mode & MASK_UI_MODE_TYPE {
            UI_MODE_TYPE_ANY | UI_MODE_TYPE_NORMAL => {}
            UI_MODE_TYPE_DESK => sb.push_str("-desk"),
            UI_MODE_TYPE_CAR => sb.push_str("-car"),
            UI_MODE_TYPE_TELEVISION => sb.push_str("-television"),
            UI_MODE_TYPE_APPLIANCE => sb.push_str("-appliance"),
            UI_MODE_TYPE_WATCH => sb.push_str("-watch"),
            UI_MODE_TYPE_VR_HEADSET => sb.push_str("-vrheadset"),
            UI_MODE_TYPE_GODZILLAUI => sb.push_str("-godzillaui"),
            UI_MODE_TYPE_SMALLUI => sb.push_str("-smallui"),
            UI_MODE_TYPE_MEDIUMUI => sb.push_str("-mediumui"),
            UI_MODE_TYPE_LARGEUI => sb.push_str("-largeui"),
            UI_MODE_TYPE_HUGEUI => sb.push_str("-hugeui"),
            v => {
                let _ = write!(sb, "-uiModeType={v}");
                is_invalid = true;
            }
        }
        match f.ui_mode & MASK_UI_MODE_NIGHT {
            UI_MODE_NIGHT_ANY => {}
            UI_MODE_NIGHT_NO => sb.push_str("-notnight"),
            UI_MODE_NIGHT_YES => sb.push_str("-night"),
            v => {
                let _ = write!(sb, "-uiModeNight={v}");
                is_invalid = true;
            }
        }
        match f.density {
            DENSITY_DEFAULT => {}
            DENSITY_LOW => sb.push_str("-ldpi"),
            DENSITY_MEDIUM => sb.push_str("-mdpi"),
            DENSITY_TV => sb.push_str("-tvdpi"),
            DENSITY_HIGH => sb.push_str("-hdpi"),
            DENSITY_XHIGH => sb.push_str("-xhdpi"),
            DENSITY_XXHIGH => sb.push_str("-xxhdpi"),
            DENSITY_XXXHIGH => sb.push_str("-xxxhdpi"),
            DENSITY_ANY => sb.push_str("-anydpi"),
            DENSITY_NONE => sb.push_str("-nodpi"),
            d => {
                let _ = write!(sb, "-{d}dpi");
            }
        }
        match f.touchscreen {
            TOUCHSCREEN_ANY => {}
            TOUCHSCREEN_NOTOUCH => sb.push_str("-notouch"),
            TOUCHSCREEN_STYLUS => sb.push_str("-stylus"),
            TOUCHSCREEN_FINGER => sb.push_str("-finger"),
            v => {
                let _ = write!(sb, "-touchscreen={v}");
                is_invalid = true;
            }
        }
        match f.input_flags & MASK_KEYSHIDDEN {
            KEYSHIDDEN_ANY => {}
            KEYSHIDDEN_NO => sb.push_str("-keysexposed"),
            KEYSHIDDEN_YES => sb.push_str("-keyshidden"),
            KEYSHIDDEN_SOFT => sb.push_str("-keyssoft"),
            v => {
                let _ = write!(sb, "-keysHidden={v}");
                is_invalid = true;
            }
        }
        match f.keyboard {
            KEYBOARD_ANY => {}
            KEYBOARD_NOKEYS => sb.push_str("-nokeys"),
            KEYBOARD_QWERTY => sb.push_str("-qwerty"),
            KEYBOARD_12KEY => sb.push_str("-12key"),
            v => {
                let _ = write!(sb, "-keyboard={v}");
                is_invalid = true;
            }
        }
        match f.input_flags & MASK_NAVHIDDEN {
            NAVHIDDEN_ANY => {}
            NAVHIDDEN_NO => sb.push_str("-navexposed"),
            NAVHIDDEN_YES => sb.push_str("-navhidden"),
            v => {
                let _ = write!(sb, "-navHidden={v}");
                is_invalid = true;
            }
        }
        match f.navigation {
            NAVIGATION_ANY => {}
            NAVIGATION_NONAV => sb.push_str("-nonav"),
            NAVIGATION_DPAD => sb.push_str("-dpad"),
            NAVIGATION_TRACKBALL => sb.push_str("-trackball"),
            NAVIGATION_WHEEL => sb.push_str("-wheel"),
            v => {
                let _ = write!(sb, "-navigation={v}");
                is_invalid = true;
            }
        }
        if f.screen_width != 0 && f.screen_height != 0 {
            let _ = write!(sb, "-{}x{}", f.screen_width, f.screen_height);
        }
        if f.sdk_version != 0 {
            let _ = write!(sb, "-v{}", f.sdk_version);
            if f.minor_version != 0 {
                let _ = write!(sb, ".{}", f.minor_version);
            }
        }
        if let Some(ref unk) = f.unknown {
            let hash = java_byte_array_hash(unk);
            let _ = write!(sb, "-unk{:08X}", hash);
            is_invalid = true;
        }
        Self {
            qualifiers: sb,
            is_invalid,
        }
    }

    #[inline]
    pub fn to_qualifiers(&self) -> &str {
        &self.qualifiers
    }

    #[inline]
    pub fn is_invalid(&self) -> bool {
        self.is_invalid
    }
}

/// Java `Arrays.hashCode(byte[])` for identical `-unk%08X` naming.
fn java_byte_array_hash(bytes: &[u8]) -> u32 {
    let mut result: i32 = 1;
    for &b in bytes {
        result = result.wrapping_mul(31).wrapping_add(b as i8 as i32);
    }
    result as u32
}

//! Exact port of `brut.util.TextUtils` for exact XML escaping, color/int/float parsing,
//! and Java identifier validation compatibility.

use std::fmt;

/// Error returned when a resource text value cannot be parsed as a color, integer, or float.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError;

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid resource literal")
    }
}

impl std::error::Error for ParseError {}

const SINGLE_PRECISION_BIAS: i32 = 127;
const SINGLE_PRECISION_EXP_MIN: i32 = -126;
const SINGLE_PRECISION_EXP_MAX: i32 = 127;
const FLOAT_NEGATIVE_MASK: u32 = 0x8000_0000;
const MANTISSA_EXPONENT_ADJUST_VALUE: u32 = 0x00FF_FFFF;
const DENORMAL_EXPONENT_ADJUST_VALUE: u32 = MANTISSA_EXPONENT_ADJUST_VALUE - 1;
const SCALAR_SHIFT_1: u64 = 1u64 << 60;
const SCALAR_SHIFT_2: u64 = 1u64 << 61;
const SCALAR_SHIFT_3: u64 = 1u64 << 62;
const SCALAR_SHIFT_4: u64 = 1u64 << 63;
const DEC_SIGNIFICAND_LEADING_BIT: u64 = 1u64 << 59;
const DEC_SIGNIFICAND_DOWN_SHIFT: u32 = 36;
const ROUND_VALUE: u64 = 1u64 << 35;

const POSITIVE_SIGNIFICANDS: [u64; 39] = [
    0x0800_0000_0000_0000,
    0x0A00_0000_0000_0000,
    0x0C80_0000_0000_0000,
    0x0FA0_0000_0000_0000,
    0x09C4_0000_0000_0000,
    0x0C35_0000_0000_0000,
    0x0F42_4000_0000_0000,
    0x0989_6800_0000_0000,
    0x0BEB_C200_0000_0000,
    0x0EE6_B280_0000_0000,
    0x0950_2F90_0000_0000,
    0x0BA4_3B74_0000_0000,
    0x0E8D_4A51_0000_0000,
    0x0918_4E72_A000_0000,
    0x0B5E_620F_4800_0000,
    0x0E35_FA93_1A00_0000,
    0x08E1_BC9B_F040_0000,
    0x0B1A_2BC2_EC50_0000,
    0x0DE0_B6B3_A764_0000,
    0x08AC_7230_489E_8000,
    0x0AD7_8EBC_5AC6_2000,
    0x0D8D_726B_7177_A800,
    0x0878_6783_26EA_C900,
    0x0A96_8163_F0A5_7B40,
    0x0D3C_21BC_ECCE_DA10,
    0x0845_9516_1401_484A,
    0x0A56_FA5B_9901_9A5C,
    0x0CEC_B8F2_7F42_00F3,
    0x0813_F397_8F89_4098,
    0x0A18_F07D_736B_90BE,
    0x0C9F_2C9C_D046_74ED,
    0x0FC6_F7C4_0458_1229,
    0x09DC_5ADA_82B7_0B59,
    0x0C53_7191_2364_CE30,
    0x0F68_4DF5_6C3E_01BC,
    0x09A1_30B9_63A6_C115,
    0x0C09_7CE7_BC90_715B,
    0x0F0B_DC21_ABB4_8DB2,
    0x0967_6995_0B50_D88F,
];
const POSITIVE_SHIFTS: [i32; 39] = [
    0, 3, 6, 9, 13, 16, 19, 23, 26, 29, 33, 36, 39, 43, 46, 49, 53, 56, 59, 63, 66, 69, 73, 76, 79,
    83, 86, 89, 93, 96, 99, 102, 106, 109, 112, 116, 119, 122, 126,
];
const NEGATIVE_SIGNIFICANDS: [u64; 47] = [
    0x0CCC_CCCC_CCCC_CCCC,
    0x0A3D_70A3_D70A_3D70,
    0x0831_26E9_78D4_FDF3,
    0x0D1B_7175_8E21_9652,
    0x0A7C_5AC4_71B4_7842,
    0x0863_7BD0_5AF6_C69B,
    0x0D6B_F94D_5E57_A42B,
    0x0ABC_C771_1846_1CEF,
    0x0897_05F4_136B_4A59,
    0x0DBE_6FEC_EBDE_DD5B,
    0x0AFE_BFF0_BCB2_4AAF,
    0x08CB_CCC0_96F5_088C,
    0x0E12_E134_24BB_40E1,
    0x0B42_4DC3_5095_CD80,
    0x0901_D7CF_73AB_0ACD,
    0x0E69_594B_EC44_DE15,
    0x0B87_7AA3_236A_4B44,
    0x0939_2EE8_E921_D5D0,
    0x0EC1_E4A7_DB69_561A,
    0x0BCE_5086_4921_11AE,
    0x0971_DA05_074D_A7BE,
    0x0F1C_9008_0BAF_72CB,
    0x0C16_D9A0_0959_28A2,
    0x09AB_E14C_D447_53B5,
    0x0F79_687A_ED3E_EC55,
    0x0C61_2062_5765_89DD,
    0x09E7_4D1B_791E_07E4,
    0x0FD8_7B5F_2830_0CA0,
    0x0CAD_2F7F_5359_A3B3,
    0x0A24_25FF_75E1_4FC3,
    0x081C_EB32_C4B4_3FCF,
    0x0CFB_11EA_D453_994B,
    0x0A62_74BB_DD0F_ADD6,
    0x084E_C3C9_7DA6_24AB,
    0x0D4A_D2DB_FC3D_0778,
    0x0AA2_4249_9697_392D,
    0x0881_CEA1_4545_C757,
    0x0D9C_7DCE_D53C_7225,
    0x0AE3_97D8_AA96_C1B7,
    0x08B6_1313_BBAB_CE2C,
    0x0DF0_1E85_F912_E37A,
    0x0B26_7ED1_940F_1C61,
    0x08EB_98A7_A9A5_B04E,
    0x0E45_C10C_42A2_B3B0,
    0x0B6B_00D6_9BB5_5C8D,
    0x0922_6712_162A_B070,
    0x0E9D_71B6_89DD_E71A,
];
const NEGATIVE_SHIFTS: [i32; 47] = [
    -4, -7, -10, -14, -17, -20, -24, -27, -30, -34, -37, -40, -44, -47, -50, -54, -57, -60, -64,
    -67, -70, -74, -77, -80, -84, -87, -90, -94, -97, -100, -103, -107, -110, -113, -117, -120,
    -123, -127, -130, -133, -137, -140, -143, -147, -150, -153, -157,
];

#[inline]
pub fn is_printable_u16(ch: u16) -> bool {
    (0x20..=0x7E).contains(&ch)
        || (0xA0..=0xD7FF).contains(&ch)
        || (0xE000..=0xFDCF).contains(&ch)
        || (0xFDF0..=0xFFFD).contains(&ch)
}

#[inline]
pub fn is_printable_char(ch: char) -> bool {
    let cp = ch as u32;
    if cp > 0xFFFF {
        return true; // valid supplementary Unicode scalar value (encoded as valid surrogate pair in Java)
    }
    is_printable_u16(cp as u16)
}

#[inline]
pub fn is_java_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}'..='\u{000D}'
            | '\u{001C}'..='\u{0020}'
            | '\u{1680}'
            | '\u{2000}'..='\u{2006}'
            | '\u{2008}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{205F}'
            | '\u{3000}'
    )
}

#[inline]
pub fn is_java_identifier_start(ch: char) -> bool {
    ch == '_' || ch == '$' || ch.is_alphabetic()
}

#[inline]
pub fn is_java_identifier_part(ch: char) -> bool {
    ch == '_' || ch == '$' || ch.is_alphanumeric()
}

#[inline]
pub fn parse_hex(ch: u8) -> i32 {
    match ch {
        b'0'..=b'9' => (ch - b'0') as i32,
        b'A'..=b'F' => (ch - b'A' + 10) as i32,
        b'a'..=b'f' => (ch - b'a' + 10) as i32,
        _ => -1,
    }
}

pub fn match_suffix<'a>(text: &str, suffixes: &[&'a str]) -> Option<&'a str> {
    if text.is_empty() {
        return None;
    }
    suffixes
        .iter()
        .find(|&&suffix| !suffix.is_empty() && text.ends_with(suffix))
        .copied()
        .map(|v| v as _)
}

pub fn parse_color(text: &str) -> Result<u32, ParseError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes[0] != b'#' {
        return Err(ParseError);
    }
    let mut value: u32 = 0;
    match bytes.len() {
        4 => {
            for &b in &bytes[1..] {
                let h = parse_hex(b);
                if h < 0 {
                    return Err(ParseError);
                }
                let h = h as u32;
                value = (value << 8) | (h | (h << 4));
            }
            value |= 0xFF00_0000;
        }
        5 => {
            for &b in &bytes[1..] {
                let h = parse_hex(b);
                if h < 0 {
                    return Err(ParseError);
                }
                let h = h as u32;
                value = (value << 8) | (h | (h << 4));
            }
        }
        7 => {
            for &b in &bytes[1..] {
                let h = parse_hex(b);
                if h < 0 {
                    return Err(ParseError);
                }
                value = (value << 4) | (h as u32);
            }
            value |= 0xFF00_0000;
        }
        9 => {
            for &b in &bytes[1..] {
                let h = parse_hex(b);
                if h < 0 {
                    return Err(ParseError);
                }
                value = (value << 4) | (h as u32);
            }
        }
        _ => return Err(ParseError),
    }
    Ok(value)
}

pub fn parse_int(text: &str) -> Result<i32, ParseError> {
    let bytes = text.as_bytes();
    let end = bytes.len();
    if end == 0 {
        return Err(ParseError);
    }
    let mut i = 0;
    let negative = bytes[i] == b'-';
    if negative || bytes[i] == b'+' {
        i += 1;
        if i == end {
            return Err(ParseError);
        }
    }
    if i + 1 < end && bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
        if negative || i + 2 == end {
            return Err(ParseError);
        }
        let mut value: u64 = 0;
        for &b in &bytes[i + 2..] {
            let h = parse_hex(b);
            if h < 0 {
                return Err(ParseError);
            }
            value = (value << 4) + (h as u64);
            if value > 0xFFFF_FFFF {
                return Err(ParseError);
            }
        }
        return Ok(value as u32 as i32);
    }

    let mut value: i64 = 0;
    for &b in &bytes[i..] {
        if !b.is_ascii_digit() {
            return Err(ParseError);
        }
        value = value * 10 + (b - b'0') as i64;
        if negative {
            if -value < i32::MIN as i64 {
                return Err(ParseError);
            }
        } else if value > i32::MAX as i64 {
            return Err(ParseError);
        }
    }
    Ok(if negative {
        -value as i32
    } else {
        value as i32
    })
}

pub fn parse_float(text: &str) -> Result<f32, ParseError> {
    let bytes = text.as_bytes();
    let end = bytes.len();
    if end == 0 {
        return Err(ParseError);
    }
    let mut i = 0;
    let negative = bytes[i] == b'-';
    if negative || bytes[i] == b'+' {
        i += 1;
        if i == end {
            return Err(ParseError);
        }
    }
    if i + 1 < end && bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
        i += 2;
        if i == end {
            return Err(ParseError);
        }
        return parse_float_hex(bytes, i, end, negative);
    }
    parse_float_dec(bytes, i, end, negative)
}

fn parse_float_dec(
    bytes: &[u8],
    start: usize,
    end: usize,
    negative: bool,
) -> Result<f32, ParseError> {
    let mut i = start;
    let mut significand_begin = i;
    let mut significand_start = false;
    let mut valid_significand = false;
    let mut sub_integer = false;
    let mut most_significant_exponent: i32 = 0;

    while i < end && bytes[i] != b'e' && bytes[i] != b'E' {
        if bytes[i] == b'.' {
            if sub_integer {
                return Err(ParseError);
            }
            sub_integer = true;
            i += 1;
            continue;
        }
        if significand_start && !sub_integer {
            most_significant_exponent += 1;
        } else if !significand_start && sub_integer {
            most_significant_exponent -= 1;
        }
        if !bytes[i].is_ascii_digit() {
            return Err(ParseError);
        }
        valid_significand = true;
        if bytes[i] != b'0' && !significand_start {
            significand_start = true;
            significand_begin = i;
        }
        i += 1;
    }
    if !valid_significand {
        return Err(ParseError);
    }
    let significand_end = i;
    let mut declared_exponent: i32 = 0;
    if i < end {
        if i == end - 1 {
            return Err(ParseError);
        }
        i += 1;
        let negative_exp = bytes[i] == b'-';
        if negative_exp || bytes[i] == b'+' {
            i += 1;
        }
        while i < end {
            if !bytes[i].is_ascii_digit() {
                return Err(ParseError);
            }
            declared_exponent = declared_exponent
                .wrapping_mul(10)
                .wrapping_add((bytes[i] - b'0') as i32);
            i += 1;
        }
        if negative_exp {
            declared_exponent = declared_exponent.wrapping_neg();
        }
    }
    if !significand_start {
        return Ok(if negative { -0.0f32 } else { 0.0f32 });
    }
    most_significant_exponent = most_significant_exponent.wrapping_add(declared_exponent);
    i = significand_begin;
    let mut significand_value = get_value_by_exponent(most_significant_exponent);
    if significand_value == 0 {
        return Err(ParseError);
    }
    let mut base_binary_shift = get_shift_by_exponent(most_significant_exponent);
    significand_value = significand_value.wrapping_mul((bytes[i] - b'0') as u64);
    let significand_scalar_shift = get_scalar_shift_by_value(significand_value);
    significand_value >>= significand_scalar_shift;
    base_binary_shift += significand_scalar_shift as i32;

    let mut current_exponent = most_significant_exponent - 1;
    i += 1;
    while i < significand_end {
        if bytes[i] < b'1' || bytes[i] > b'9' {
            if bytes[i] == b'0' {
                current_exponent -= 1;
            }
            i += 1;
            continue;
        }
        let scalar_value = (bytes[i] - b'0') as u64;
        let mut current_value = get_value_by_exponent(current_exponent).wrapping_mul(scalar_value);
        let mut relative_down_shift = base_binary_shift - get_shift_by_exponent(current_exponent);
        let scalar_shift = get_scalar_shift_by_value(current_value);
        current_value >>= scalar_shift;
        relative_down_shift -= scalar_shift as i32;
        if relative_down_shift > 59 {
            break;
        }
        significand_value = significand_value
            .wrapping_add(current_value >> (relative_down_shift.max(0) as u32 & 63));
        if (significand_value & SCALAR_SHIFT_1) != 0 {
            significand_value >>= 1;
            base_binary_shift += 1;
        }
        current_exponent -= 1;
        i += 1;
    }

    significand_value = significand_value.wrapping_add(ROUND_VALUE);
    if (significand_value & SCALAR_SHIFT_1) != 0 {
        significand_value >>= 1;
        base_binary_shift += 1;
    }
    if !(SINGLE_PRECISION_EXP_MIN..=SINGLE_PRECISION_EXP_MAX).contains(&base_binary_shift) {
        return Err(ParseError);
    }
    let mantissa =
        ((significand_value & !DEC_SIGNIFICAND_LEADING_BIT) >> DEC_SIGNIFICAND_DOWN_SHIFT) as u32;
    let biased_exp = (base_binary_shift + SINGLE_PRECISION_BIAS) as u32;
    let bits = (if negative { FLOAT_NEGATIVE_MASK } else { 0 }) | mantissa | (biased_exp << 23);
    Ok(f32::from_bits(bits))
}

fn parse_float_hex(
    bytes: &[u8],
    start: usize,
    end: usize,
    negative: bool,
) -> Result<f32, ParseError> {
    let mut i = start;
    let mut current_mantissa: u32 = 0;
    let mut current_skew: i32 = 0;
    let mut mantissa_bits: i32 = 0;
    let mut mantissa_start = false;
    let mut sub_integer = false;
    let mut valid_mantissa = false;

    while i < end && bytes[i] != b'p' {
        let idx_val = parse_hex(bytes[i]);
        if idx_val == -1 {
            if bytes[i] != b'.' || sub_integer {
                return Err(ParseError);
            }
            sub_integer = true;
            i += 1;
            continue;
        }
        let idx_val = idx_val as u32;
        valid_mantissa = true;
        if !mantissa_start && idx_val != 0 {
            mantissa_start = true;
            current_mantissa = idx_val;
            if idx_val >= 8 {
                current_skew -= 1;
                mantissa_bits = 3;
            } else if idx_val >= 4 {
                current_skew -= 2;
                mantissa_bits = 2;
            } else if idx_val >= 2 {
                current_skew -= 3;
                mantissa_bits = 1;
            } else {
                current_skew -= 4;
                mantissa_bits = 0;
            }
        } else if mantissa_start && mantissa_bits < 24 {
            current_mantissa = (current_mantissa << 4) + idx_val;
            mantissa_bits += 4;
        }
        if mantissa_start && !sub_integer {
            current_skew += 4;
        } else if !mantissa_start && sub_integer {
            current_skew -= 4;
        }
        i += 1;
    }
    if !valid_mantissa {
        return Err(ParseError);
    }
    let mut declared_exponent: i32 = 0;
    if i < end {
        if i == end - 1 {
            return Err(ParseError);
        }
        i += 1;
        let negative_exp = bytes[i] == b'-';
        if negative_exp || bytes[i] == b'+' {
            i += 1;
        }
        while i < end {
            if !bytes[i].is_ascii_digit() {
                return Err(ParseError);
            }
            declared_exponent = declared_exponent
                .wrapping_mul(10)
                .wrapping_add((bytes[i] - b'0') as i32);
            i += 1;
        }
        if negative_exp {
            declared_exponent = declared_exponent.wrapping_neg();
        }
    }
    if 24 - mantissa_bits < 0 {
        current_mantissa >>= (mantissa_bits - 24) as u32;
    } else {
        current_mantissa <<= (24 - mantissa_bits) as u32;
    }
    current_mantissa &= MANTISSA_EXPONENT_ADJUST_VALUE;

    let exponent;
    if current_mantissa == MANTISSA_EXPONENT_ADJUST_VALUE
        || (current_mantissa == DENORMAL_EXPONENT_ADJUST_VALUE
            && declared_exponent + current_skew + 1 == SINGLE_PRECISION_EXP_MIN)
    {
        current_mantissa = 0;
        exponent = declared_exponent + current_skew + 1;
    } else {
        current_mantissa = (current_mantissa + 1) >> 1;
        exponent = declared_exponent + current_skew;
    }
    if !mantissa_start {
        return Ok(if negative { -0.0f32 } else { 0.0f32 });
    }
    if !(SINGLE_PRECISION_EXP_MIN..=SINGLE_PRECISION_EXP_MAX).contains(&exponent) {
        return Err(ParseError);
    }
    let biased_exp = (exponent + SINGLE_PRECISION_BIAS) as u32;
    let bits =
        (if negative { FLOAT_NEGATIVE_MASK } else { 0 }) | current_mantissa | (biased_exp << 23);
    Ok(f32::from_bits(bits))
}

fn get_value_by_exponent(exp: i32) -> u64 {
    if exp < POSITIVE_SIGNIFICANDS.len() as i32 {
        if exp >= 0 {
            return POSITIVE_SIGNIFICANDS[exp as usize];
        }
        if exp >= -(NEGATIVE_SIGNIFICANDS.len() as i32) {
            return NEGATIVE_SIGNIFICANDS[(-exp - 1) as usize];
        }
    }
    0
}

fn get_shift_by_exponent(exp: i32) -> i32 {
    if exp < POSITIVE_SIGNIFICANDS.len() as i32 {
        if exp >= 0 {
            return POSITIVE_SHIFTS[exp as usize];
        }
        if exp >= -(NEGATIVE_SIGNIFICANDS.len() as i32) {
            return NEGATIVE_SHIFTS[(-exp - 1) as usize];
        }
    }
    0
}

fn get_scalar_shift_by_value(v: u64) -> u32 {
    if (v & SCALAR_SHIFT_4) != 0 {
        4
    } else if (v & SCALAR_SHIFT_3) != 0 {
        3
    } else if (v & SCALAR_SHIFT_2) != 0 {
        2
    } else if (v & SCALAR_SHIFT_1) != 0 {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_colors_ints_and_floats() {
        assert_eq!(parse_color("#fff"), Ok(0xFFFF_FFFF));
        assert_eq!(parse_color("#1234"), Ok(0x1122_3344));
        assert_eq!(parse_color("#112233"), Ok(0xFF11_2233));
        assert_eq!(parse_color("#80112233"), Ok(0x8011_2233));
        assert_eq!(parse_color("112233"), Err(ParseError));
        assert_eq!(parse_color("#12345"), Err(ParseError));

        assert_eq!(parse_int("42"), Ok(42));
        assert_eq!(parse_int("-42"), Ok(-42));
        assert_eq!(parse_int("0xFF"), Ok(255));
        assert_eq!(parse_int(""), Err(ParseError));
        assert_eq!(parse_int("-0x1"), Err(ParseError));

        assert_eq!(parse_float("1.5"), Ok(1.5));
        assert_eq!(parse_float("-0.0"), Ok(-0.0));
        assert_eq!(parse_float("not_a_float"), Err(ParseError));
    }
}

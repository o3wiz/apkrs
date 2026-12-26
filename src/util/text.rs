//! Port of `brut.util.TextUtils` for XML escaping, color/int/float parsing,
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

/// Parses an Android resource float literal (decimal or `0x` hex float).
/// Rejects `NaN`, `inf`, subnormal underflow, and single-precision exponent overflow,
/// matching `brut.util.TextUtils.parseFloat`.
pub fn parse_float(text: &str) -> Result<f32, ParseError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err(ParseError);
    }
    let unsigned = match bytes[0] {
        b'+' | b'-' => &bytes[1..],
        _ => bytes,
    };
    if unsigned.is_empty() {
        return Err(ParseError);
    }

    if unsigned.starts_with(b"0x") || unsigned.starts_with(b"0X") {
        let v = if bytes.iter().any(|&b| b == b'p' || b == b'P') {
            hexf_parse::parse_hexf64(text, false).map_err(|_| ParseError)?
        } else {
            let with_exp = format!("{text}p0");
            hexf_parse::parse_hexf64(&with_exp, false).map_err(|_| ParseError)?
        };
        let f = v as f32;
        if !f.is_finite() || (v != 0.0 && (f == 0.0 || f.is_subnormal())) {
            return Err(ParseError);
        }
        return Ok(f);
    }

    // Reject non-numeric keywords like "NaN" / "inf" / "infinity" and whitespace.
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-' | b'e' | b'E'))
    {
        return Err(ParseError);
    }

    let f = text.parse::<f32>().map_err(|_| ParseError)?;
    if !f.is_finite() {
        return Err(ParseError);
    }
    if f == 0.0 || f.is_subnormal() {
        let sig_end = bytes
            .iter()
            .position(|&b| b == b'e' || b == b'E')
            .unwrap_or(bytes.len());
        let has_nonzero_sig = bytes[..sig_end].iter().any(|&b| matches!(b, b'1'..=b'9'));
        if has_nonzero_sig {
            return Err(ParseError);
        }
    }
    Ok(f)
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
        assert_eq!(parse_float("0x1.8p0"), Ok(1.5));
        assert_eq!(parse_float("0x10"), Ok(16.0));
        assert_eq!(parse_float("-0x0.0p0"), Ok(-0.0));
        assert_eq!(parse_float("1e40"), Err(ParseError));
        assert_eq!(parse_float("1e-50"), Err(ParseError));
        assert_eq!(parse_float("NaN"), Err(ParseError));
        assert_eq!(parse_float("inf"), Err(ParseError));
        assert_eq!(parse_float("not_a_float"), Err(ParseError));
    }
}

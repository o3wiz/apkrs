use std::cmp::Ordering;

/// Reads an unsigned LEB128 integer from `data` at `*pos`.
#[inline]
pub fn read_uleb128(data: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    for _ in 0..5 {
        let b = *data.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

/// Reads an unsigned LEB128p1 (value - 1, where 0 encodes NO_INDEX = -1).
#[inline]
pub fn read_uleb128p1(data: &[u8], pos: &mut usize) -> Option<i32> {
    let v = read_uleb128(data, pos)?;
    Some((v as i32).wrapping_sub(1))
}

/// Reads a signed LEB128 integer from `data` at `*pos`.
#[inline]
pub fn read_sleb128(data: &[u8], pos: &mut usize) -> Option<i32> {
    let mut result: i32 = 0;
    let mut shift: u32 = 0;
    let mut b: u8;
    for _ in 0..5 {
        b = *data.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7F) as i32) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 32 && (b & 0x40) != 0 {
                result |= !0i32 << shift;
            }
            return Some(result);
        }
    }
    None
}

#[inline]
pub fn write_uleb128(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

#[inline]
pub fn write_uleb128p1(out: &mut Vec<u8>, value: i32) {
    write_uleb128(out, value.wrapping_add(1) as u32);
}

#[inline]
pub fn write_sleb128(out: &mut Vec<u8>, mut value: i32) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

/// Returns the number of UTF-16 code units represented by MUTF-8 `bytes` with zero allocation.
#[inline]
pub fn mutf8_utf16_len(mut bytes: &[u8]) -> u32 {
    if let Some(nul) = bytes.iter().position(|&b| b == 0) {
        bytes = &bytes[..nul];
    }
    if bytes.is_ascii() {
        return bytes.len() as u32;
    }
    let mut count = 0u32;
    let mut i = 0;
    let len = bytes.len();
    while i < len {
        let a = bytes[i];
        if a < 0x80 {
            count += 1;
            i += 1;
        } else if (a & 0xE0) == 0xC0 && i + 1 < len {
            count += 1;
            i += 2;
        } else if (a & 0xF0) == 0xE0 && i + 2 < len {
            count += 1;
            i += 3;
        } else if (a & 0xF8) == 0xF0 && i + 3 < len {
            let b = bytes[i + 1];
            let c = bytes[i + 2];
            let d = bytes[i + 3];
            let cp = (((a & 0x07) as u32) << 18)
                | (((b & 0x3F) as u32) << 12)
                | (((c & 0x3F) as u32) << 6)
                | ((d & 0x3F) as u32);
            count += if (0x10000..=0x10FFFF).contains(&cp) {
                2
            } else {
                1
            };
            i += 4;
        } else {
            count += 1;
            i += 1;
        }
    }
    count
}

/// Decodes MUTF-8 bytes (terminated by 0x00 or end of slice) into UTF-16 code units.
pub fn decode_mutf8_to_utf16(mut bytes: &[u8]) -> Vec<u16> {
    if let Some(nul) = bytes.iter().position(|&b| b == 0) {
        bytes = &bytes[..nul];
    }
    let mut units = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let len = bytes.len();
    while i < len {
        let a = bytes[i];
        if a < 0x80 {
            units.push(a as u16);
            i += 1;
        } else if (a & 0xE0) == 0xC0 && i + 1 < len {
            let b = bytes[i + 1];
            let u = (((a & 0x1F) as u16) << 6) | ((b & 0x3F) as u16);
            units.push(u);
            i += 2;
        } else if (a & 0xF0) == 0xE0 && i + 2 < len {
            let b = bytes[i + 1];
            let c = bytes[i + 2];
            let u = (((a & 0x0F) as u16) << 12) | (((b & 0x3F) as u16) << 6) | ((c & 0x3F) as u16);
            units.push(u);
            i += 3;
        } else if (a & 0xF8) == 0xF0 && i + 3 < len {
            // Non-standard 4-byte UTF-8 sequence fallback -> encode as surrogate pair
            let b = bytes[i + 1];
            let c = bytes[i + 2];
            let d = bytes[i + 3];
            let cp = (((a & 0x07) as u32) << 18)
                | (((b & 0x3F) as u32) << 12)
                | (((c & 0x3F) as u32) << 6)
                | ((d & 0x3F) as u32);
            if (0x10000..=0x10FFFF).contains(&cp) {
                let adj = cp - 0x10000;
                units.push((0xD800 + (adj >> 10)) as u16);
                units.push((0xDC00 + (adj & 0x3FF)) as u16);
            } else {
                units.push(0xFFFD);
            }
            i += 4;
        } else {
            units.push(0xFFFD);
            i += 1;
        }
    }
    units
}

/// Decodes MUTF-8 bytes into a Rust `String` (fast path when pure ASCII/UTF-8 without `0xC0 0x80` or surrogates).
pub fn decode_mutf8(mut bytes: &[u8]) -> String {
    if let Some(nul) = bytes.iter().position(|&b| b == 0) {
        bytes = &bytes[..nul];
    }
    if bytes.is_ascii() {
        // Safety: verified ASCII
        return unsafe { std::str::from_utf8_unchecked(bytes) }.to_string();
    }
    let units = decode_mutf8_to_utf16(bytes);
    String::from_utf16_lossy(&units)
}

/// Encodes a slice of UTF-16 code units to MUTF-8 bytes (WITHOUT trailing NUL).
pub fn encode_utf16_to_mutf8(units: &[u16], out: &mut Vec<u8>) {
    for &u in units {
        if u != 0 && u <= 0x7F {
            out.push(u as u8);
        } else if u <= 0x07FF {
            out.push((0xC0 | ((u >> 6) & 0x1F)) as u8);
            out.push((0x80 | (u & 0x3F)) as u8);
        } else {
            out.push((0xE0 | ((u >> 12) & 0x0F)) as u8);
            out.push((0x80 | ((u >> 6) & 0x3F)) as u8);
            out.push((0x80 | (u & 0x3F)) as u8);
        }
    }
}

/// Encodes a Rust `&str` to MUTF-8 bytes (WITHOUT trailing NUL) and returns UTF-16 code unit count.
pub fn encode_str_to_mutf8(s: &str, out: &mut Vec<u8>) -> usize {
    if s.is_ascii() && !s.as_bytes().contains(&0) {
        out.extend_from_slice(s.as_bytes());
        return s.len();
    }
    let mut utf16_len = 0;
    let mut buf = [0u16; 2];
    for ch in s.chars() {
        let slice = ch.encode_utf16(&mut buf);
        utf16_len += slice.len();
        encode_utf16_to_mutf8(slice, out);
    }
    utf16_len
}

/// Compares two MUTF-8 byte slices in DEX canonical order (unsigned UTF-16 code unit order).
/// Fast path: compares ASCII prefixes directly!
pub fn cmp_mutf8_dex_order(a: &[u8], b: &[u8]) -> Ordering {
    let min_len = a.len().min(b.len());
    let mut i = 0;
    while i < min_len {
        let ba = a[i];
        let bb = b[i];
        if ba < 0x80 && bb < 0x80 {
            if ba != bb {
                return ba.cmp(&bb);
            }
            i += 1;
        } else {
            break;
        }
    }
    let ua = decode_mutf8_to_utf16(&a[i..]);
    let ub = decode_mutf8_to_utf16(&b[i..]);
    ua.cmp(&ub)
}

/// Formats MUTF-8 bytes as a quoted smali string literal `"..."`, matching baksmali escaping!
pub fn write_smali_escaped_string(mutf8: &[u8], out: &mut String) {
    out.push('"');
    let units = decode_mutf8_to_utf16(mutf8);
    for &u in &units {
        write_smali_escaped_u16(u, true, out);
    }
    out.push('"');
}

/// Formats a single UTF-16 char as a smali char literal `'...'`.
pub fn write_smali_escaped_char(u: u16, out: &mut String) {
    out.push('\'');
    write_smali_escaped_u16(u, false, out);
    out.push('\'');
}

fn write_smali_escaped_u16(u: u16, is_string: bool, out: &mut String) {
    match u {
        0x08 => out.push_str("\\b"),
        0x09 => out.push_str("\\t"),
        0x0A => out.push_str("\\n"),
        0x0C => out.push_str("\\f"),
        0x0D => out.push_str("\\r"),
        0x22 if is_string => out.push_str("\\\""),
        0x27 if !is_string => out.push_str("\\'"),
        0x5C => out.push_str("\\\\"),
        0x20..=0x7E => out.push(u as u8 as char),
        _ => {
            use std::fmt::Write;
            let _ = write!(out, "\\u{u:04x}");
        }
    }
}

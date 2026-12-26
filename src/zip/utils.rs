use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "CONIN$", "CONOUT$", "PRN", "AUX", "NUL", "COM", "LPT",
];
const WINDOWS_RESERVED_WITH_PORT_INDEX: usize = 6;
const PUA_BASE: u32 = 0xF000;

/// Exact port of `brut.zip.ZipUtils.normalizeForFs`.
/// Normalizes a ZIP entry path for safe extraction onto the local filesystem,
/// rejecting absolute paths, null bytes, `..` traversal segments, and reserved names.
pub fn normalize_for_fs(name: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err("Name is empty.".to_string());
    }
    if is_absolute_path_for_fs(name) {
        return Err("Name represents an absolute path.".to_string());
    }
    let is_windows = cfg!(windows);
    let path_sep = if is_windows { '\\' } else { '/' };

    let chars: Vec<char> = name.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(name.len());
    let mut prev_sep = true; // drop leading slashes
    let mut i = 0;

    while i < len {
        let mut ch = chars[i];
        if ch == '\0' {
            return Err("Name contains a null character.".to_string());
        }
        if ch == '/' {
            if !prev_sep {
                out.push(path_sep);
            }
            prev_sep = true;
            i += 1;
            continue;
        }
        if prev_sep && ch == '.' {
            if i + 1 == len || chars[i + 1] == '/' {
                // drop "." segment
                i += 2;
                continue;
            }
            if chars[i + 1] == '.' && (i + 2 == len || chars[i + 2] == '/') {
                return Err("Name contains a '..' segment.".to_string());
            }
        }
        if is_windows {
            if prev_sep {
                let mut seg_end = i;
                while seg_end < len && chars[seg_end] != '/' {
                    seg_end += 1;
                }
                if is_windows_reserved_device_name(&chars, i, seg_end) {
                    return Err("Name contains a reserved device name.".to_string());
                }
            }
            let cp = ch as u32;
            if (PUA_BASE..PUA_BASE + 0x100).contains(&cp)
                && is_windows_reserved_char(char::from_u32(cp - PUA_BASE).unwrap_or('\0'))
            {
                return Err("Name contains a reserved private-use character.".to_string());
            }
            if is_windows_reserved_char(ch) {
                ch = char::from_u32(PUA_BASE + cp).unwrap();
            }
        }
        out.push(ch);
        prev_sep = false;
        i += 1;
    }

    if out.ends_with(path_sep) {
        out.pop();
    }
    if out.is_empty() {
        return Err("Name is effectively empty.".to_string());
    }
    Ok(out)
}

fn is_absolute_path_for_fs(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes[0] == b'/' {
        return true;
    }
    if cfg!(windows) && bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return true;
    }
    false
}

fn is_windows_reserved_device_name(chars: &[char], start: usize, end: usize) -> bool {
    if start == end {
        return false;
    }
    for (idx, reserved) in WINDOWS_RESERVED_NAMES.iter().enumerate() {
        let rbytes = reserved.as_bytes();
        let rlen = rbytes.len();
        if rlen > end - start {
            continue;
        }
        let mut matched = true;
        for j in 0..rlen {
            let mut ch = chars[start + j];
            if ch.is_ascii_lowercase() {
                ch = ch.to_ascii_uppercase();
            }
            if ch != rbytes[j] as char {
                matched = false;
                break;
            }
        }
        if !matched {
            continue;
        }
        let mut j = start + rlen;
        if idx >= WINDOWS_RESERVED_WITH_PORT_INDEX {
            if j == end {
                continue;
            }
            let ch = chars[j];
            if !(('1'..='9').contains(&ch) || ch == '¹' || ch == '²' || ch == '³') {
                continue;
            }
            j += 1;
        }
        loop {
            if j == end {
                return true;
            }
            let ch = chars[j];
            j += 1;
            if ch == '.' {
                return true;
            }
            if ch != ' ' {
                break;
            }
        }
    }
    false
}

fn is_windows_reserved_char(ch: char) -> bool {
    matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || (ch as u32) < 0x20
}

pub fn normalize_for_zip(name: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err("Name is empty.".to_string());
    }
    if !cfg!(windows) {
        return Ok(name.to_string());
    }
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch == '\\' {
            out.push('/');
        } else {
            let cp = ch as u32;
            if (PUA_BASE..PUA_BASE + 0x100).contains(&cp) {
                let unmapped = char::from_u32(cp - PUA_BASE).unwrap_or(ch);
                if is_windows_reserved_char(unmapped) {
                    out.push(unmapped);
                    continue;
                }
            }
            out.push(ch);
        }
    }
    Ok(out)
}

#[inline]
pub fn compute_crc_bytes(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

pub fn compute_crc_file(path: &Path) -> io::Result<u32> {
    let mut file = File::open(path)?;
    let mut hasher = crc32fast::Hasher::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

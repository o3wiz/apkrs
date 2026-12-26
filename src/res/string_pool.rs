use std::io;
use std::sync::OnceLock;

use rustc_hash::FxHashMap;

use crate::log_d;
use crate::log_w;
use crate::res::chunk::ResChunkPullParser;
use crate::util::binary::ByteReader;

const UTF8_FLAG: u32 = 0x0000_0100;

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct Span {
    pub tag: String,
    /// UTF-16 code unit index (inclusive)
    pub first_char: usize,
    /// UTF-16 code unit index (inclusive)
    pub last_char: usize,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct StyledString {
    pub value: String,
    pub spans: Vec<Span>,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub enum ResText {
    Plain(String),
    Styled(StyledString),
}

impl ResText {
    pub fn as_str(&self) -> &str {
        match self {
            ResText::Plain(s) => s,
            ResText::Styled(s) => &s.value,
        }
    }

    pub fn is_plain(&self) -> bool {
        matches!(self, ResText::Plain(_))
    }

    pub fn is_empty(&self) -> bool {
        self.as_str().is_empty()
    }
}

/// Fast zero-overhead Android `ResStringPool` with UTF-8, CESU-8 surrogate-pair fallback,
/// and UTF-16LE decoding.
pub struct ResStringPool {
    string_offsets: Vec<u32>,
    strings: Vec<u8>,
    style_offsets: Vec<u32>,
    styles: Vec<i32>,
    is_utf8: bool,
    is_loaded: bool,
    decoded_cache: Vec<OnceLock<Option<String>>>,
    string_to_index: OnceLock<FxHashMap<String, usize>>,
}

impl Default for ResStringPool {
    fn default() -> Self {
        Self::new()
    }
}

impl ResStringPool {
    pub fn new() -> Self {
        Self {
            string_offsets: Vec::new(),
            strings: Vec::new(),
            style_offsets: Vec::new(),
            styles: Vec::new(),
            is_utf8: false,
            is_loaded: false,
            decoded_cache: Vec::new(),
            string_to_index: OnceLock::new(),
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.is_loaded
    }

    pub fn reset(&mut self) {
        self.string_offsets.clear();
        self.strings.clear();
        self.style_offsets.clear();
        self.styles.clear();
        self.is_utf8 = false;
        self.is_loaded = false;
        self.decoded_cache.clear();
        self.string_to_index = OnceLock::new();
    }

    pub fn parse(
        &mut self,
        parser: &ResChunkPullParser,
        reader: &mut ByteReader<'_>,
    ) -> io::Result<()> {
        self.reset();

        let string_count = reader.read_u32_le()? as usize;
        let style_count = reader.read_u32_le()? as usize;
        let flags = reader.read_u32_le()?;
        let strings_offset = reader.read_u32_le()? as usize;
        let styles_offset = reader.read_u32_le()? as usize;

        let skipped = parser.skip_header(reader)?;
        if skipped > 0 {
            log_d!(
                "Skipped unknown {} bytes at end of {} chunk header.",
                skipped,
                parser.chunk_name()
            );
        }

        let chunk_start = parser.chunk_start();
        let chunk_size = parser.chunk_size();

        self.string_offsets = read_u32_array_safe(
            reader,
            string_count,
            chunk_start.saturating_add(strings_offset),
        )?;
        self.style_offsets = read_u32_array_safe(
            reader,
            style_count,
            chunk_start.saturating_add(styles_offset),
        )?;

        let mut size = chunk_size.saturating_sub(strings_offset);
        if style_count > 0 {
            size = styles_offset.saturating_sub(strings_offset);
        }
        let avail = size.min(reader.remaining());
        self.strings = reader.read_bytes(avail)?.to_vec();

        if styles_offset > 0 && style_count > 0 {
            size = chunk_size.saturating_sub(styles_offset);
            let int_count = (size / 4).min(reader.remaining() / 4);
            self.styles = reader.read_i32_vec_le(int_count)?;
        }

        let pad = size % 4;
        if pad > 0 && reader.remaining() >= pad {
            let _ = reader.skip(pad);
        }

        self.is_utf8 = (flags & UTF8_FLAG) != 0;
        self.decoded_cache = (0..self.string_offsets.len())
            .map(|_| OnceLock::new())
            .collect();
        self.is_loaded = true;
        Ok(())
    }

    pub fn get_string(&self, index: i32) -> Option<&str> {
        if index < 0 {
            return None;
        }
        let idx = index as usize;
        if idx >= self.string_offsets.len() || self.strings.is_empty() {
            return None;
        }
        let cell = &self.decoded_cache[idx];
        let opt = cell.get_or_init(|| self.decode_at_index(idx));
        opt.as_deref()
    }

    pub fn get_text(&self, index: i32) -> Option<ResText> {
        let s = self.get_string(index)?;
        let style = self.get_style(index);
        match style {
            None => Some(ResText::Plain(s.to_string())),
            Some(triplets) => {
                // Span indices are UTF-16 code unit indices (matching Android & Java String.length()).
                let utf16_len: usize = s.encode_utf16().count();
                let mut spans = Vec::with_capacity(triplets.len() / 3);
                for chunk in triplets.as_chunks::<3>().0 {
                    let tag = match self.get_string(chunk[0]) {
                        Some(t) => t.to_string(),
                        None => continue,
                    };
                    let first = chunk[1];
                    let last = chunk[2];
                    if first < 0
                        || (first as usize) > utf16_len
                        || last < 0
                        || (last as usize) > utf16_len
                    {
                        continue;
                    }
                    spans.push(Span {
                        tag,
                        first_char: first as usize,
                        last_char: last as usize,
                    });
                }
                Some(ResText::Styled(StyledString {
                    value: s.to_string(),
                    spans,
                }))
            }
        }
    }

    pub fn find_string(&self, needle: &str) -> i32 {
        if self.string_offsets.is_empty() || self.strings.is_empty() {
            return -1;
        }
        let map = self.string_to_index.get_or_init(|| {
            let mut m =
                FxHashMap::with_capacity_and_hasher(self.string_offsets.len(), Default::default());
            for i in 0..self.string_offsets.len() {
                if let Some(s) = self.get_string(i as i32) {
                    m.entry(s.to_string()).or_insert(i);
                }
            }
            m
        });
        map.get(needle).map(|&i| i as i32).unwrap_or(-1)
    }

    fn decode_at_index(&self, idx: usize) -> Option<String> {
        let mut offset = self.string_offsets[idx] as usize;
        if offset >= self.strings.len() {
            log_w!("String offset {} extends outside of pool", offset);
            return None;
        }
        let byte_len = if self.is_utf8 {
            let (new_off, len) = get_utf8(&self.strings, offset)?;
            offset = new_off;
            len
        } else {
            let (hdr_len, len) = get_utf16(&self.strings, offset)?;
            offset += hdr_len;
            len
        };
        self.decode_string_slice(offset, byte_len)
    }

    pub fn decode_string_slice(&self, offset: usize, length: usize) -> Option<String> {
        if offset > self.strings.len() || length > self.strings.len() - offset {
            log_w!(
                "String extends outside of pool at {} of length {}",
                offset,
                length
            );
            return None;
        }
        let slice = &self.strings[offset..offset + length];
        if !self.is_utf8 {
            if !length.is_multiple_of(2) {
                log_w!(
                    "Failed to decode UTF-16 string at offset {} of length {}",
                    offset,
                    length
                );
                return None;
            }
            let units: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            match String::from_utf16(&units) {
                Ok(s) => Some(s),
                Err(_) => {
                    log_w!(
                        "Failed to decode a string at offset {} of length {}",
                        offset,
                        length
                    );
                    None
                }
            }
        } else {
            match std::str::from_utf8(slice) {
                Ok(s) => Some(s.to_string()),
                Err(_) => match decode_cesu8(slice) {
                    Some(s) => Some(s),
                    None => {
                        log_w!("Failed to decode a string with CESU-8 decoder.");
                        None
                    }
                },
            }
        }
    }

    fn get_style(&self, index: i32) -> Option<&[i32]> {
        if index < 0 {
            return None;
        }
        let idx = index as usize;
        if idx >= self.style_offsets.len() || self.styles.is_empty() {
            return None;
        }
        let offset = (self.style_offsets[idx] as usize) / 4;
        if offset >= self.styles.len() {
            return None;
        }
        let mut count = 0usize;
        let mut i = offset;
        while i + 2 < self.styles.len() {
            if self.styles[i] < 0 {
                break;
            }
            count += 1;
            i += 3;
        }
        if count == 0 {
            return None;
        }
        Some(&self.styles[offset..offset + count * 3])
    }
}

fn read_u32_array_safe(
    reader: &mut ByteReader<'_>,
    len: usize,
    max_pos: usize,
) -> io::Result<Vec<u32>> {
    let mut arr = vec![0u32; len];
    for item in &mut arr {
        if reader.position() >= max_pos {
            log_d!(
                "Bad string block: string entry is at {}, past end at {}",
                reader.position(),
                max_pos
            );
            return Ok(arr);
        }
        *item = reader.read_u32_le()?;
    }
    Ok(arr)
}

fn get_utf8(array: &[u8], mut offset: usize) -> Option<(usize, usize)> {
    let val = *array.get(offset)?;
    // Skip UTF-16 char length
    if (val & 0x80) != 0 {
        offset += 2;
    } else {
        offset += 1;
    }
    let val2 = *array.get(offset)?;
    offset += 1;
    let length = if (val2 & 0x80) != 0 {
        let low = *array.get(offset)? as usize;
        offset += 1;
        (((val2 & 0x7F) as usize) << 8) | low
    } else {
        val2 as usize
    };
    Some((offset, length))
}

fn get_utf16(array: &[u8], offset: usize) -> Option<(usize, usize)> {
    let b0 = *array.get(offset)? as usize;
    let b1 = *array.get(offset + 1)? as usize;
    let val = (b1 << 8) | b0;
    if (val & 0x8000) != 0 {
        let b2 = *array.get(offset + 2)? as usize;
        let b3 = *array.get(offset + 3)? as usize;
        let len_val = ((val & 0x7FFF) << 16) | (b3 << 8) | b2;
        Some((4, len_val * 2))
    } else {
        Some((2, val * 2))
    }
}

/// Decodes CESU-8 (where supplementary characters U+10000..U+10FFFF are encoded
/// as two 3-byte UTF-8 sequences for the high and low UTF-16 surrogates).
pub fn decode_cesu8(bytes: &[u8]) -> Option<String> {
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    let len = bytes.len();
    while i < len {
        let b0 = bytes[i];
        if b0 < 0x80 {
            out.push(b0 as char);
            i += 1;
        } else if (b0 & 0xE0) == 0xC0 {
            if i + 1 >= len {
                return None;
            }
            let b1 = bytes[i + 1];
            if (b1 & 0xC0) != 0x80 {
                return None;
            }
            let cp = (((b0 & 0x1F) as u32) << 6) | ((b1 & 0x3F) as u32);
            // Allow MUTF-8 0xC0 0x80 for NUL, otherwise reject overlong
            if cp < 0x80 && !(b0 == 0xC0 && b1 == 0x80) {
                return None;
            }
            out.push(char::from_u32(cp)?);
            i += 2;
        } else if (b0 & 0xF0) == 0xE0 {
            if i + 2 >= len {
                return None;
            }
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 {
                return None;
            }
            let cp =
                (((b0 & 0x0F) as u32) << 12) | (((b1 & 0x3F) as u32) << 6) | ((b2 & 0x3F) as u32);
            if (0xD800..=0xDBFF).contains(&cp) {
                // High surrogate: must be followed by 3-byte low surrogate
                if i + 5 >= len || (bytes[i + 3] & 0xF0) != 0xE0 {
                    return None;
                }
                let b3 = bytes[i + 3];
                let b4 = bytes[i + 4];
                let b5 = bytes[i + 5];
                if (b4 & 0xC0) != 0x80 || (b5 & 0xC0) != 0x80 {
                    return None;
                }
                let low = (((b3 & 0x0F) as u32) << 12)
                    | (((b4 & 0x3F) as u32) << 6)
                    | ((b5 & 0x3F) as u32);
                if !(0xDC00..=0xDFFF).contains(&low) {
                    return None;
                }
                let scalar = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                out.push(char::from_u32(scalar)?);
                i += 6;
            } else if (0xDC00..=0xDFFF).contains(&cp) {
                return None;
            } else {
                out.push(char::from_u32(cp)?);
                i += 3;
            }
        } else if (b0 & 0xF8) == 0xF0 {
            if i + 3 >= len {
                return None;
            }
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            let b3 = bytes[i + 3];
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 {
                return None;
            }
            let cp = (((b0 & 0x07) as u32) << 18)
                | (((b1 & 0x3F) as u32) << 12)
                | (((b2 & 0x3F) as u32) << 6)
                | ((b3 & 0x3F) as u32);
            if cp < 0x10000 {
                return None;
            }
            out.push(char::from_u32(cp)?);
            i += 4;
        } else {
            return None;
        }
    }
    Some(out)
}

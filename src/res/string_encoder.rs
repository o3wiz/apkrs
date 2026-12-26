use crate::res::string_pool::{ResText, Span, StyledString};
use crate::res::value::{
    ATTR_TYPE_ANY, ATTR_TYPE_COLOR, ATTR_TYPE_DIMENSION, ATTR_TYPE_FLOAT, ATTR_TYPE_FRACTION,
    ATTR_TYPE_INTEGER,
};
use crate::util::text::{is_printable_u16, match_suffix, parse_color, parse_float, parse_int};

/// Exact port of `brut.androlib.res.xml.ResStringEncoder`.
pub fn encode_text_value(text: &ResText) -> String {
    match text {
        ResText::Styled(styled) => encode_styled_string(styled),
        ResText::Plain(s) => encode_raw_string(s, 0),
    }
}

pub fn encode_attribute_value(text: &ResText) -> String {
    encode_attribute_value_with_type(text, ATTR_TYPE_ANY)
}

pub fn encode_attribute_value_with_type(text: &ResText, attr_type: u32) -> String {
    encode_raw_string(text.as_str(), attr_type)
}

fn encode_styled_string(styled: &StyledString) -> String {
    let units: Vec<u16> = styled.value.encode_utf16().collect();
    let len = units.len();
    let spans = &styled.spans;
    if len == 0 && spans.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(styled.value.len() * 2);
    let mut stack: Vec<&Span> = Vec::new();
    let mut offset: usize = 0;

    for i in 0..=spans.len() {
        let mut prev_offset = offset;
        let span = if i < spans.len() {
            let s = &spans[i];
            offset = s.first_char;
            Some(s)
        } else {
            offset = len;
            None
        };

        while let Some(&top) = stack.last() {
            if top.last_char >= offset {
                break;
            }
            stack.pop();
            let prev_span_end = (top.last_char + 1).min(len);
            if prev_offset < prev_span_end {
                append_escaped_u16(&mut out, &units, prev_offset, prev_span_end, 0, true);
                prev_offset = prev_span_end;
            }
            let prev_tag = &top.tag;
            let prev_tag_end = prev_tag.find(';').unwrap_or(prev_tag.len());
            out.push_str("</");
            out.push_str(&prev_tag[..prev_tag_end]);
            out.push('>');
        }

        if prev_offset > offset {
            continue;
        }
        if prev_offset < offset {
            append_escaped_u16(&mut out, &units, prev_offset, offset.min(len), 0, true);
        }
        let span = match span {
            Some(s) => s,
            None => break,
        };

        let span_end = span.last_char + 1;
        let tag = &span.tag;
        let tag_end = tag.find(';').unwrap_or(tag.len());
        if tag_end == 0 {
            continue;
        }

        out.push('<');
        out.push_str(&tag[..tag_end]);

        if tag_end < tag.len() {
            for attr in split_tag_attrs(&tag[tag_end + 1..]) {
                if attr.is_empty() {
                    continue;
                }
                if let Some(name_end) = attr.find('=') {
                    let value_start = name_end + 1;
                    out.push(' ');
                    out.push_str(&attr[..value_start]);
                    out.push('"');
                    if value_start < attr.len() {
                        append_tag_attribute_value(&mut out, &attr[value_start..]);
                    }
                    out.push('"');
                }
            }
        }

        if offset == span_end {
            out.push_str("/>");
            continue;
        }

        out.push('>');
        stack.push(span);
    }

    out
}

/// Splits on `;(?=[\\p{L}_][\\p{L}\\p{N}_.-]*=)` without regex crate overhead.
fn split_tag_attrs(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b';' && starts_with_attr_assignment(&s[i + 1..]) {
            parts.push(&s[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn starts_with_attr_assignment(s: &str) -> bool {
    let mut chars = s.chars();
    let first = match chars.next() {
        Some(c) => c,
        None => return false,
    };
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    for ch in chars {
        if ch == '=' {
            return true;
        }
        if !(ch.is_alphanumeric() || ch == '_' || ch == '.' || ch == '-') {
            return false;
        }
    }
    false
}

fn encode_raw_string(s: &str, attr_type: u32) -> String {
    if s.is_empty() {
        return String::new();
    }
    let units: Vec<u16> = s.encode_utf16().collect();
    let mut out = String::with_capacity(s.len() * 2);
    append_escaped_u16(&mut out, &units, 0, units.len(), attr_type, false);

    if !out.is_empty() && !out.starts_with('"') && is_ambiguous_string(&out, attr_type) {
        out.insert(0, '\\');
    }
    out
}

fn append_escaped_u16(
    out: &mut String,
    units: &[u16],
    start: usize,
    end: usize,
    attr_type: u32,
    styled: bool,
) {
    let len = units.len();
    let offset = out.len();
    let mut quote = false;
    let mut prev: u16 = 0;
    let mut prev2: u16 = 0;
    let mut i = start;

    while i < end {
        let ch = units[i];
        if ch == b'\n' as u16 {
            if attr_type != 0 {
                out.push_str("\\n");
            } else {
                out.push('\n');
                quote = true;
            }
        } else if ch == b'\t' as u16 {
            out.push_str("\\t");
        } else if is_printable_u16(ch) {
            let c = char::from_u32(ch as u32).unwrap();
            if ch == b'\\' as u16 {
                out.push('\\');
                out.push('\\');
            } else if attr_type == 0 {
                if ch == b' ' as u16 {
                    if prev == b' ' as u16 || (!styled && (i == 0 || i == len - 1)) {
                        quote = true;
                    }
                    out.push(' ');
                } else if ch == b'\'' as u16 {
                    quote = true;
                    out.push('\'');
                } else if ch == b'"' as u16 {
                    out.push_str("\\\"");
                } else if ch == b'&' as u16 {
                    out.push_str("&amp;");
                } else if ch == b'<' as u16 {
                    out.push_str("&lt;");
                } else if ch == b'>' as u16 && prev == b']' as u16 && prev2 == b']' as u16 {
                    out.push_str("&gt;");
                } else {
                    out.push(c);
                }
            } else {
                out.push(c);
            }
        } else if (0xD800..=0xDBFF).contains(&ch) && i + 1 < end {
            let low = units[i + 1];
            if (0xDC00..=0xDFFF).contains(&low) {
                let scalar = 0x10000 + (((ch as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                if let Some(c) = char::from_u32(scalar) {
                    out.push(c);
                }
                prev2 = prev;
                prev = ch;
                i += 2;
                continue;
            } else {
                use std::fmt::Write;
                let _ = write!(out, "\\u{ch:04x}");
            }
        } else {
            if ch == 0 && i == len - 1 {
                break;
            }
            use std::fmt::Write;
            let _ = write!(out, "\\u{ch:04x}");
        }
        prev2 = prev;
        prev = ch;
        i += 1;
    }

    if quote {
        out.insert(offset, '"');
        out.push('"');
    }
}

fn is_ambiguous_string(text: &str, attr_type: u32) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let ch = bytes[0];
    if ch == b'@' {
        if text == "@null" || text == "@empty" {
            return true;
        }
        return text[1..].contains('/');
    }
    if ch == b'?' {
        return bytes.len() > 1;
    }
    if attr_type == 0 {
        return false;
    }
    if ch == b'#' {
        if (attr_type & ATTR_TYPE_COLOR) != 0 && parse_color(text).is_ok() {
            return true;
        }
        return false;
    }
    if (attr_type & ATTR_TYPE_INTEGER) != 0 && parse_int(text).is_ok() {
        return true;
    }
    let check_float = (attr_type & ATTR_TYPE_FLOAT) != 0;
    let check_dimen = (attr_type & ATTR_TYPE_DIMENSION) != 0;
    let check_fraction = (attr_type & ATTR_TYPE_FRACTION) != 0;
    if check_float || check_dimen || check_fraction {
        let mut suffix_len = 0;
        if check_dimen {
            if let Some(suf) = match_suffix(text, &["px", "dp", "dip", "sp", "pt", "in", "mm"]) {
                suffix_len = suf.len();
            }
        }
        if check_fraction && suffix_len == 0 {
            if let Some(suf) = match_suffix(text, &["%", "%p"]) {
                suffix_len = suf.len();
            }
        }
        if (check_float && suffix_len == 0) || suffix_len > 0 {
            if parse_float(&text[..text.len() - suffix_len]).is_ok() {
                return true;
            }
        }
    }
    false
}

fn append_tag_attribute_value(out: &mut String, s: &str) {
    let mut prev = '\0';
    let mut prev2 = '\0';
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            '\t' => out.push_str("&#x9;"),
            '"' => out.push_str("&quot;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' if prev == ']' && prev2 == ']' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
        prev2 = prev;
        prev = ch;
    }
}

pub fn normalize_format_specifiers(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let (sequential, positional) = find_format_specifiers(s);
    if sequential.is_empty() || sequential.len() + positional.len() < 2 {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + sequential.len() * 2);
    let mut i = 0;
    let mut count = 0usize;
    for j in sequential {
        if j == len - 1 {
            break;
        }
        if bytes[j + 1] == b'<' {
            continue;
        }
        let next = j + 1;
        out.push_str(&s[i..next]);
        count += 1;
        use std::fmt::Write;
        let _ = write!(out, "{count}$");
        i = next;
    }
    out.push_str(&s[i..]);
    out
}

/// Returns `(sequential_byte_offsets, positional_byte_offsets)`.
pub fn find_format_specifiers(s: &str) -> (Vec<usize>, Vec<usize>) {
    let mut sequential = Vec::new();
    let mut positional = Vec::new();
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut j = 0;

    while let Some(rel) = bytes[j..].iter().position(|&b| b == b'%') {
        let i = j + rel;
        j = i + 1;
        if j == len {
            sequential.push(i);
            break;
        }
        let mut ch = bytes[j];
        j += 1;
        if ch == b'%' || ch == b'n' {
            continue;
        }
        if ch.is_ascii_digit() && j < len {
            loop {
                ch = bytes[j];
                j += 1;
                if !ch.is_ascii_digit() || j >= len {
                    break;
                }
            }
            if ch == b'$' {
                positional.push(i);
                continue;
            }
        }
        sequential.push(i);
    }

    (sequential, positional)
}

use std::io::Write;

use crate::error::{ApktoolError, Result};
use crate::util::text::{is_java_whitespace, is_printable_u16, parse_hex};

/// Exact port of `brut.yaml.YamlUtils`.
pub fn encode_string(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let first = s.chars().next().unwrap();
    let last = s.chars().next_back().unwrap();
    let mut quote: char = if first == '\''
        || first == '"'
        || is_java_whitespace(first)
        || (s.len() > 1 && is_java_whitespace(last))
    {
        '\''
    } else {
        '\0'
    };

    for ch in s.chars() {
        if ch == '\u{00A0}' || ch == '\u{2028}' || ch == '\u{2029}' {
            quote = '"';
            break;
        }
        let cp = ch as u32;
        if cp <= 0xFFFF && !is_printable_u16(cp as u16) {
            quote = '"';
            break;
        }
    }

    if quote == '\'' {
        let mut out = String::with_capacity(s.len() + 4);
        out.push('\'');
        for ch in s.chars() {
            if ch == '\'' {
                out.push_str("''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        out
    } else if quote == '"' {
        let mut out = String::with_capacity(s.len() + 8);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\0' => out.push_str("\\0"),
                '\u{0007}' => out.push_str("\\a"),
                '\u{0008}' => out.push_str("\\b"),
                '\t' => out.push_str("\\t"),
                '\n' => out.push_str("\\n"),
                '\u{000B}' => out.push_str("\\v"),
                '\u{000C}' => out.push_str("\\f"),
                '\r' => out.push_str("\\r"),
                '\u{001B}' => out.push_str("\\e"),
                '\u{0085}' => out.push_str("\\N"),
                '\u{00A0}' => out.push_str("\\_"),
                '\u{2028}' => out.push_str("\\L"),
                '\u{2029}' => out.push_str("\\P"),
                _ => {
                    let cp = ch as u32;
                    if cp > 0xFFFF || is_printable_u16(cp as u16) {
                        out.push(ch);
                    } else {
                        out.push_str(&format!("\\u{cp:04x}"));
                    }
                }
            }
        }
        out.push('"');
        out
    } else {
        s.to_string()
    }
}

pub fn decode_string(s: &str) -> std::result::Result<String, String> {
    if s.is_empty() {
        return Ok(String::new());
    }
    let chars: Vec<char> = s.chars().collect();
    let quote = chars[0];
    if quote != '\'' && quote != '"' {
        return Ok(s.to_string());
    }
    let len = chars.len();
    if len > 1 {
        let mut out = String::with_capacity(s.len());
        let mut i = 1;
        while i < len {
            let ch = chars[i];
            if quote == '"' && ch == '\\' {
                i += 1;
                if i == len {
                    return Err("Unterminated escape sequence.".to_string());
                }
                match chars[i] {
                    ' ' => out.push(' '),
                    '"' => out.push('"'),
                    '/' => out.push('/'),
                    '\\' => out.push('\\'),
                    '0' => out.push('\0'),
                    'a' => out.push('\u{0007}'),
                    'b' => out.push('\u{0008}'),
                    't' => out.push('\t'),
                    'n' => out.push('\n'),
                    'v' => out.push('\u{000B}'),
                    'f' => out.push('\u{000C}'),
                    'r' => out.push('\r'),
                    'e' => out.push('\u{001B}'),
                    'N' => out.push('\u{0085}'),
                    '_' => out.push('\u{00A0}'),
                    'L' => out.push('\u{2028}'),
                    'P' => out.push('\u{2029}'),
                    'x' => {
                        if i + 2 >= len {
                            return Err("Invalid \\x escape sequence.".to_string());
                        }
                        let v = parse_hex_chars(&chars[i + 1..i + 3])?;
                        out.push(char::from_u32(v).unwrap_or('\u{FFFD}'));
                        i += 2;
                    }
                    'u' => {
                        if i + 4 >= len {
                            return Err("Invalid \\u escape sequence.".to_string());
                        }
                        let v = parse_hex_chars(&chars[i + 1..i + 5])?;
                        // Handle UTF-16 surrogate pairs like \uD83D\uDE00
                        if (0xD800..=0xDBFF).contains(&v)
                            && i + 10 < len
                            && chars[i + 5] == '\\'
                            && chars[i + 6] == 'u'
                        {
                            if let Ok(low) = parse_hex_chars(&chars[i + 7..i + 11]) {
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let cp = 0x10000 + (((v - 0xD800) << 10) | (low - 0xDC00));
                                    out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                                    i += 10;
                                    i += 1;
                                    continue;
                                }
                            }
                        }
                        out.push(char::from_u32(v).unwrap_or('\u{FFFD}'));
                        i += 4;
                    }
                    'U' => {
                        if i + 8 >= len {
                            return Err("Invalid \\U escape sequence.".to_string());
                        }
                        let v = parse_hex_chars(&chars[i + 1..i + 9])?;
                        let cp = char::from_u32(v)
                            .ok_or_else(|| "Invalid Unicode code point.".to_string())?;
                        out.push(cp);
                        i += 8;
                    }
                    other => {
                        return Err(format!("Unknown escape sequence: \\{other}"));
                    }
                }
                i += 1;
                continue;
            }
            if ch != quote {
                out.push(ch);
                i += 1;
                continue;
            }
            if quote == '\'' && i + 1 < len && chars[i + 1] == '\'' {
                out.push('\'');
                i += 2;
                continue;
            }
            if i == len - 1 {
                return Ok(out);
            }
            return Err("Unexpected character after closing quote.".to_string());
        }
    }
    Err("Unterminated quoted string.".to_string())
}

fn parse_hex_chars(slice: &[char]) -> std::result::Result<u32, String> {
    let mut val: u32 = 0;
    for &ch in slice {
        let cp = ch as u32;
        if cp > 0x7F {
            return Err("Invalid hexadecimal escape sequence.".to_string());
        }
        let d = parse_hex(cp as u8);
        if d < 0 {
            return Err("Invalid hexadecimal escape sequence.".to_string());
        }
        val = (val << 4) | (d as u32);
    }
    Ok(val)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockType {
    Map,
    Seq,
}

#[derive(Clone, Copy)]
struct Block {
    indent: usize,
    btype: BlockType,
}

#[derive(Clone)]
struct Entry {
    depth: isize,
    key: Option<String>,
    value: Option<String>,
}

/// Exact port of `brut.yaml.YamlPullParser`.
pub struct YamlPullParser<'a> {
    lines: std::str::Lines<'a>,
    blocks: Vec<Block>,
    depth: isize,
    position: usize,
    current: Option<Entry>,
    lookahead: Option<Entry>,
    ended: bool,
}

impl<'a> YamlPullParser<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            lines: input.lines(),
            blocks: Vec::with_capacity(4),
            depth: -1,
            position: 0,
            current: None,
            lookahead: None,
            ended: false,
        }
    }

    fn syntax_err<S: Into<String>>(&self, msg: S) -> ApktoolError {
        ApktoolError::YamlSyntax {
            line: self.position,
            message: msg.into(),
        }
    }

    fn next_line(&mut self) -> Result<bool> {
        if self.ended {
            return Ok(false);
        }
        if let Some(la) = self.lookahead.take() {
            self.current = Some(la);
            return Ok(true);
        }

        while let Some(raw_line) = self.lines.next() {
            self.position += 1;
            let chars: Vec<char> = raw_line.chars().collect();
            let mut end = chars.len();
            if end == 0 || chars[0] == '#' {
                continue;
            }
            // Strip inline comments.
            let mut quote = '\0';
            for i in 0..end {
                let ch = chars[i];
                if quote != '\0' {
                    if ch == quote {
                        quote = '\0';
                    }
                } else if ch == '"' || ch == '\'' {
                    quote = ch;
                } else if i > 0 && ch == '#' && is_java_whitespace(chars[i - 1]) {
                    end = i;
                    break;
                }
            }
            while end > 0 && is_java_whitespace(chars[end - 1]) {
                end -= 1;
            }
            if end == 0 {
                continue;
            }

            // Indentation & sequence item check.
            let mut indent = 0usize;
            let mut start = 0usize;
            let mut is_item = false;
            for i in 0..end {
                let ch = chars[i];
                if ch != ' ' {
                    if is_java_whitespace(ch) {
                        return Err(self.syntax_err("Only spaces can be used for indentation."));
                    }
                    if ch == '-' && (i == end - 1 || is_java_whitespace(chars[i + 1])) {
                        indent = i + 2;
                        start = indent.min(end);
                        is_item = true;
                    } else {
                        indent = i;
                        start = i;
                    }
                    break;
                }
            }

            let mut depth = self.depth;
            let (block_indent, mut block_type) = if depth == -1 {
                (-1isize, None)
            } else {
                let b = self.blocks[depth as usize];
                (b.indent as isize, Some(b.btype))
            };

            if indent as isize != block_indent {
                if is_item && block_type == Some(BlockType::Seq) {
                    return Err(self.syntax_err("Sequence item indentation is inconsistent."));
                }
                if (indent as isize) > block_indent {
                    if let Some(ref cur) = self.current {
                        if cur.key.is_none() || cur.value.is_some() {
                            return Err(self.syntax_err("Unexpected nested block."));
                        }
                    }
                    if is_item && (indent as isize - 2) < block_indent {
                        return Err(self.syntax_err("Sequence item is shallower than its parent."));
                    }
                    depth += 1;
                    let bt = if is_item {
                        BlockType::Seq
                    } else {
                        BlockType::Map
                    };
                    let b = Block { indent, btype: bt };
                    if (depth as usize) < self.blocks.len() {
                        self.blocks[depth as usize] = b;
                    } else {
                        self.blocks.push(b);
                    }
                    block_type = Some(bt);
                } else {
                    let mut new_depth = -1isize;
                    for i in (0..depth as usize).rev() {
                        if indent == self.blocks[i].indent {
                            new_depth = i as isize;
                            break;
                        }
                    }
                    if new_depth == -1 {
                        return Err(self.syntax_err("Indentation does not match any block."));
                    }
                    self.blocks.truncate((new_depth + 1) as usize);
                    depth = new_depth;
                    block_type = Some(self.blocks[depth as usize].btype);
                }
                self.depth = depth;
            }

            if is_item != (block_type == Some(BlockType::Seq)) {
                return Err(self.syntax_err(if is_item {
                    "Sequence item cannot appear in a mapping block."
                } else {
                    "Mapping entry cannot appear in a sequence block."
                }));
            }

            let slice = &chars[start..end];
            let (key, mut value) = if is_item {
                let s: String = slice.iter().collect();
                (None, s.trim().to_string())
            } else {
                let mut q = '\0';
                let mut key_end: Option<usize> = None;
                for i in 0..slice.len() {
                    let ch = slice[i];
                    if q != '\0' {
                        if ch == q {
                            q = '\0';
                        }
                    } else if ch == '"' || ch == '\'' {
                        q = ch;
                    } else if ch == ':'
                        && (i == slice.len() - 1 || is_java_whitespace(slice[i + 1]))
                    {
                        if key_end.is_none() {
                            key_end = Some(i);
                        } else {
                            return Err(self.syntax_err(
                                "Mapping value looks like another mapping entry.",
                            ));
                        }
                    }
                }
                let ke = match key_end {
                    Some(k) => k,
                    None => return Err(self.syntax_err("Missing key.")),
                };
                let k: String = slice[..ke].iter().collect::<String>().trim().to_string();
                if k.is_empty() {
                    return Err(self.syntax_err("Empty key."));
                }
                let v: String = slice[ke + 1..]
                    .iter()
                    .collect::<String>()
                    .trim()
                    .to_string();
                (Some(k), v)
            };

            let value_opt = if value.is_empty() {
                None
            } else {
                Some(std::mem::take(&mut value))
            };
            self.current = Some(Entry {
                depth,
                key,
                value: value_opt,
            });
            return Ok(true);
        }

        self.ended = true;
        Ok(false)
    }

    pub fn get_key(&self) -> Result<String> {
        let key = self
            .current
            .as_ref()
            .and_then(|c| c.key.as_deref())
            .ok_or_else(|| ApktoolError::msg("YAML parser has no current key"))?;
        decode_string(key).map_err(|m| self.syntax_err(m))
    }

    pub fn get_string(&self) -> Result<Option<String>> {
        let cur = self
            .current
            .as_ref()
            .ok_or_else(|| ApktoolError::msg("YAML parser has no current entry"))?;
        match cur.value.as_deref() {
            None | Some("null") => Ok(None),
            Some(v) => decode_string(v).map(Some).map_err(|m| self.syntax_err(m)),
        }
    }

    pub fn get_int(&self) -> Result<i32> {
        let cur = self
            .current
            .as_ref()
            .ok_or_else(|| ApktoolError::msg("YAML parser has no current entry"))?;
        if let Some(v) = cur.value.as_deref() {
            if let Ok(n) = v.parse::<i32>() {
                return Ok(n);
            }
        }
        Err(self.syntax_err(format!("Invalid integer value: {:?}", cur.value)))
    }

    pub fn get_bool(&self) -> Result<bool> {
        let cur = self
            .current
            .as_ref()
            .ok_or_else(|| ApktoolError::msg("YAML parser has no current entry"))?;
        match cur.value.as_deref() {
            Some("true") => Ok(true),
            Some("false") => Ok(false),
            _ => Err(self.syntax_err(format!("Invalid boolean value: {:?}", cur.value))),
        }
    }

    pub fn read_object<F>(&mut self, mut on_entry: F) -> Result<()>
    where
        F: FnMut(&mut Self) -> Result<()>,
    {
        if self.ended || self.current.as_ref().is_some_and(|c| c.key.is_none()) {
            return Err(ApktoolError::msg("Invalid YAML parser state for read_object"));
        }
        let block_depth = self.depth + 1;
        while self.next_line()? {
            let cur_depth = self.current.as_ref().unwrap().depth;
            if cur_depth < block_depth {
                self.lookahead = self.current.take();
                return Ok(());
            }
            if cur_depth > block_depth {
                continue;
            }
            if self.current.as_ref().unwrap().key.is_none() {
                return Err(self.syntax_err("Expected a mapping entry, found a sequence item."));
            }
            on_entry(self)?;
        }
        Ok(())
    }

    pub fn read_string_seq(&mut self, out: &mut Vec<String>) -> Result<()> {
        if self.ended || self.current.as_ref().is_none_or(|c| c.key.is_none()) {
            return Err(ApktoolError::msg("Invalid YAML parser state for read_string_seq"));
        }
        let block_depth = self.depth + 1;
        while self.next_line()? {
            let cur_depth = self.current.as_ref().unwrap().depth;
            if cur_depth < block_depth {
                self.lookahead = self.current.take();
                return Ok(());
            }
            if cur_depth > block_depth {
                continue;
            }
            if self.current.as_ref().unwrap().key.is_some() {
                return Err(self.syntax_err("Expected a sequence item, found a mapping entry."));
            }
            if let Some(s) = self.get_string()? {
                out.push(s);
            }
        }
        Ok(())
    }

    pub fn read_int_seq(&mut self, out: &mut Vec<i32>) -> Result<()> {
        if self.ended || self.current.as_ref().is_none_or(|c| c.key.is_none()) {
            return Err(ApktoolError::msg("Invalid YAML parser state for read_int_seq"));
        }
        let block_depth = self.depth + 1;
        while self.next_line()? {
            let cur_depth = self.current.as_ref().unwrap().depth;
            if cur_depth < block_depth {
                self.lookahead = self.current.take();
                return Ok(());
            }
            if cur_depth > block_depth {
                continue;
            }
            if self.current.as_ref().unwrap().key.is_some() {
                return Err(self.syntax_err("Expected a sequence item, found a mapping entry."));
            }
            out.push(self.get_int()?);
        }
        Ok(())
    }
}

/// Exact port of `brut.yaml.YamlSerializer`.
pub struct YamlSerializer<W: Write> {
    writer: W,
    depth: usize,
}

impl<W: Write> YamlSerializer<W> {
    pub fn new(writer: W) -> Self {
        Self { writer, depth: 0 }
    }

    fn write_indent(&mut self) -> std::io::Result<()> {
        for _ in 0..self.depth {
            self.writer.write_all(b"  ")?;
        }
        Ok(())
    }

    pub fn write_string(&mut self, key: &str, value: Option<&str>) -> std::io::Result<()> {
        self.write_indent()?;
        write!(
            self.writer,
            "{}: {}\n",
            encode_string(key),
            value.map(encode_string).as_deref().unwrap_or("null")
        )
    }

    pub fn write_int(&mut self, key: &str, value: i32) -> std::io::Result<()> {
        self.write_indent()?;
        writeln!(self.writer, "{}: {}", encode_string(key), value)
    }

    pub fn write_bool(&mut self, key: &str, value: bool) -> std::io::Result<()> {
        self.write_indent()?;
        writeln!(
            self.writer,
            "{}: {}",
            encode_string(key),
            if value { "true" } else { "false" }
        )
    }

    pub fn write_object<F>(&mut self, key: &str, f: F) -> std::io::Result<()>
    where
        F: FnOnce(&mut Self) -> std::io::Result<()>,
    {
        self.write_indent()?;
        writeln!(self.writer, "{}:", encode_string(key))?;
        self.depth += 1;
        f(self)?;
        self.depth -= 1;
        Ok(())
    }

    pub fn write_string_seq<'a, I>(&mut self, key: &str, items: I) -> std::io::Result<()>
    where
        I: IntoIterator<Item = &'a String>,
    {
        self.write_indent()?;
        writeln!(self.writer, "{}:", encode_string(key))?;
        for item in items {
            self.write_indent()?;
            writeln!(self.writer, "- {}", encode_string(item))?;
        }
        Ok(())
    }

    pub fn write_int_seq(&mut self, key: &str, items: &[i32]) -> std::io::Result<()> {
        self.write_indent()?;
        writeln!(self.writer, "{}:", encode_string(key))?;
        for &item in items {
            self.write_indent()?;
            writeln!(self.writer, "- {item}")?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

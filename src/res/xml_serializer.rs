use std::io::{self, Write};

use crate::log_w;
use crate::util::text::is_printable_u16;

pub const XML_PROLOG: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>";
pub const XML_PREFIX: &str = "xml";
pub const XML_URI: &str = "http://www.w3.org/XML/1998/namespace";
pub const XMLNS_PREFIX: &str = "xmlns";
pub const XMLNS_URI: &str = "http://www.w3.org/2000/xmlns/";
pub const ANDROID_RES_NS: &str = "http://schemas.android.com/apk/res/android";
pub const ANDROID_RES_NS_AUTO: &str = "http://schemas.android.com/apk/res-auto";

/// Exact port of `brut.androlib.res.xml.ResXmlSerializer`, writing into a fast byte buffer.
pub struct ResXmlSerializer {
    auto_escape: bool,
    buf: Vec<u8>,
    indent: Vec<bool>,
    // triples: (Option<namespace>, prefix, name)
    element_stack: Vec<(Option<String>, String, String)>,
    namespace_counts: Vec<usize>,
    // pairs: (prefix, uri)
    namespace_stack: Vec<(String, String)>,
    depth: usize,
    pending: bool,
    auto_namespace: usize,
}

impl ResXmlSerializer {
    pub fn new(auto_escape: bool) -> Self {
        let mut s = Self {
            auto_escape,
            buf: Vec::with_capacity(8192),
            indent: vec![true; 8],
            element_stack: Vec::with_capacity(8),
            namespace_counts: Vec::with_capacity(8),
            namespace_stack: Vec::with_capacity(16),
            depth: 0,
            pending: false,
            auto_namespace: 0,
        };
        s.reset();
        s
    }

    pub fn reset(&mut self) {
        self.buf.clear();
        self.depth = 0;
        self.indent.clear();
        self.indent.push(true);
        self.element_stack.clear();
        self.pending = false;
        self.auto_namespace = 0;
        self.namespace_counts.clear();
        self.namespace_counts.push(3);
        self.namespace_counts.push(3);
        self.namespace_stack.clear();
        self.namespace_stack.push((String::new(), String::new()));
        self.namespace_stack
            .push((XML_PREFIX.to_string(), XML_URI.to_string()));
        self.namespace_stack
            .push((XMLNS_PREFIX.to_string(), XMLNS_URI.to_string()));
    }

    pub fn finish_bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    pub fn write_to<W: Write>(&self, out: &mut W) -> io::Result<()> {
        out.write_all(&self.buf)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn start_document(&mut self) {
        self.buf.extend_from_slice(XML_PROLOG.as_bytes());
    }

    pub fn end_document(&mut self) {
        while self.depth > 0 {
            let (ns, _, name) = self.element_stack[self.depth - 1].clone();
            self.end_tag(ns.as_deref(), &name);
        }
        self.buf.push(b'\n');
    }

    pub fn set_prefix(&mut self, prefix: Option<&str>, namespace: Option<&str>) {
        self.check(false);
        let prefix = prefix.unwrap_or("");
        let namespace = namespace.unwrap_or("");

        if (!prefix.is_empty() && namespace.is_empty())
            || prefix == XML_PREFIX
            || prefix == XMLNS_PREFIX
            || namespace == XML_URI
            || namespace == XMLNS_URI
        {
            return;
        }

        let count = self.namespace_counts[self.depth + 1];
        for i in (0..count).rev() {
            if self.namespace_stack[i].0 == prefix {
                if self.namespace_stack[i].1 == namespace {
                    return;
                }
                break;
            }
        }

        self.namespace_counts[self.depth + 1] = count + 1;
        if self.namespace_stack.len() <= count {
            self.namespace_stack
                .push((prefix.to_string(), namespace.to_string()));
        } else {
            self.namespace_stack[count] = (prefix.to_string(), namespace.to_string());
        }
    }

    fn get_prefix(
        &mut self,
        namespace: &str,
        include_default: bool,
        generate_prefix: bool,
    ) -> Option<String> {
        let count = self.namespace_counts[self.depth + 1];
        for i in (0..count).rev() {
            if self.namespace_stack[i].1 == namespace
                && (include_default || !self.namespace_stack[i].0.is_empty())
            {
                let candidate = &self.namespace_stack[i].0;
                let mut shadowed = false;
                for j in (i + 1)..count {
                    if self.namespace_stack[j].0 == *candidate {
                        shadowed = true;
                        break;
                    }
                }
                if !shadowed {
                    return Some(candidate.clone());
                }
            }
        }

        if !generate_prefix {
            return None;
        }

        let prefix = if namespace.is_empty() {
            String::new()
        } else {
            loop {
                let candidate = format!("n{}", self.auto_namespace);
                self.auto_namespace += 1;
                let mut exists = false;
                for i in (0..count).rev() {
                    if self.namespace_stack[i].0 == candidate {
                        exists = true;
                        break;
                    }
                }
                if !exists {
                    break candidate;
                }
            }
        };

        let pending = self.pending;
        self.pending = false;
        self.set_prefix(Some(&prefix), Some(namespace));
        self.pending = pending;
        Some(prefix)
    }

    pub fn start_tag(&mut self, namespace: Option<&str>, name: &str) {
        self.check(false);
        self.write_indent();

        let prefix = match namespace {
            Some(ns) => self.get_prefix(ns, true, true).unwrap_or_default(),
            None => String::new(),
        };

        if self.element_stack.len() <= self.depth {
            self.element_stack.push((
                namespace.map(|s| s.to_string()),
                prefix.clone(),
                name.to_string(),
            ));
        } else {
            self.element_stack[self.depth] = (
                namespace.map(|s| s.to_string()),
                prefix.clone(),
                name.to_string(),
            );
        }

        self.buf.push(b'<');
        if !prefix.is_empty() {
            self.buf.extend_from_slice(prefix.as_bytes());
            self.buf.push(b':');
        }
        self.buf.extend_from_slice(name.as_bytes());

        if self.indent.len() <= self.depth {
            self.indent.resize(self.depth + 4, true);
        }
        self.indent[self.depth] = true;
        self.pending = true;
    }

    pub fn end_tag(&mut self, _namespace: Option<&str>, name: &str) {
        if !self.pending {
            self.depth -= 1;
        }

        if self.pending {
            self.check(true);
            self.depth -= 1;
        } else {
            if self.depth + 1 < self.indent.len() && self.indent[self.depth + 1] {
                self.write_indent();
            }
            self.buf.extend_from_slice(b"</");
            let prefix = &self.element_stack[self.depth].1;
            if !prefix.is_empty() {
                self.buf.extend_from_slice(prefix.as_bytes());
                self.buf.push(b':');
            }
            self.buf.extend_from_slice(name.as_bytes());
            self.buf.push(b'>');
        }

        self.namespace_counts[self.depth + 1] = self.namespace_counts[self.depth];
    }

    pub fn attribute(&mut self, namespace: Option<&str>, name: &str, value: &str) {
        let ns = namespace.unwrap_or("");
        self.buf.push(b' ');
        let prefix = if ns.is_empty() {
            String::new()
        } else {
            self.get_prefix(ns, false, true).unwrap_or_default()
        };
        if !prefix.is_empty() {
            self.buf.extend_from_slice(prefix.as_bytes());
            self.buf.push(b':');
        }
        self.buf.extend_from_slice(name.as_bytes());
        self.buf.extend_from_slice(b"=\"");
        if self.auto_escape {
            self.write_escaped(value, true);
        } else {
            self.buf.extend_from_slice(value.as_bytes());
        }
        self.buf.push(b'"');
    }

    pub fn text(&mut self, text: &str) {
        self.check(false);
        if self.indent.len() <= self.depth {
            self.indent.resize(self.depth + 4, false);
        }
        self.indent[self.depth] = false;
        if self.auto_escape {
            self.write_escaped(text, false);
        } else {
            self.buf.extend_from_slice(text.as_bytes());
        }
    }

    fn check(&mut self, close: bool) {
        if !self.pending {
            return;
        }
        if self.indent[self.depth]
            && self.namespace_counts[self.depth] < self.namespace_counts[self.depth + 1]
        {
            self.write_indent();
            self.buf.push(b' ');
        }

        self.pending = false;
        self.depth += 1;

        if self.indent.len() <= self.depth {
            self.indent.resize(self.depth + 4, true);
        }
        self.indent[self.depth] = self.indent[self.depth - 1];

        let ns_start = self.namespace_counts[self.depth - 1];
        let ns_end = self.namespace_counts[self.depth];
        for i in ns_start..ns_end {
            let prefix = self.namespace_stack[i].0.clone();
            let uri = self.namespace_stack[i].1.clone();
            self.buf.extend_from_slice(b" xmlns");
            if !prefix.is_empty() {
                self.buf.push(b':');
                self.buf.extend_from_slice(prefix.as_bytes());
            }
            self.buf.extend_from_slice(b"=\"");
            if self.auto_escape {
                self.write_escaped(&uri, true);
            } else {
                self.buf.extend_from_slice(uri.as_bytes());
            }
            self.buf.push(b'"');
        }

        if self.namespace_counts.len() <= self.depth + 1 {
            self.namespace_counts.resize(self.depth + 8, 0);
        }
        self.namespace_counts[self.depth + 1] = self.namespace_counts[self.depth];

        if close {
            self.buf.extend_from_slice(b" />");
        } else {
            self.buf.push(b'>');
        }
    }

    fn write_indent(&mut self) {
        self.buf.push(b'\n');
        let spaces = self.depth * 4;
        self.buf.resize(self.buf.len() + spaces, b' ');
    }

    fn write_escaped(&mut self, s: &str, attr: bool) {
        let mut prev = '\0';
        let mut prev2 = '\0';
        for ch in s.chars() {
            match ch {
                '\n' if attr => self.buf.extend_from_slice(b"&#xA;"),
                '\r' if attr => self.buf.extend_from_slice(b"&#xD;"),
                '\t' if attr => self.buf.extend_from_slice(b"&#x9;"),
                '"' if attr => self.buf.extend_from_slice(b"&quot;"),
                '&' => self.buf.extend_from_slice(b"&amp;"),
                '<' => self.buf.extend_from_slice(b"&lt;"),
                '>' if prev == ']' && prev2 == ']' => self.buf.extend_from_slice(b"&gt;"),
                '\n' | '\r' | '\t' | '"' | '>' => {
                    let mut tmp = [0u8; 4];
                    self.buf.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                }
                _ => {
                    let cp = ch as u32;
                    if cp > 0xFFFF || is_printable_u16(cp as u16) {
                        let mut tmp = [0u8; 4];
                        self.buf.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                    } else {
                        log_w!("Illegal character (U+{:04x})", cp);
                    }
                }
            }
            prev2 = prev;
            prev = ch;
        }
    }
}

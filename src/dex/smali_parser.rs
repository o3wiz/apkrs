use crate::dex::mutf8::encode_utf16_to_mutf8;
use crate::dex::opcodes::{
    ACC_STATIC, InstrFormat, OPCODES, RefType, opcode_by_name, parse_access_flag,
    parse_method_handle_type,
};
use crate::dex::reader::{VISIBILITY_BUILD, VISIBILITY_RUNTIME, VISIBILITY_SYSTEM};
use crate::dex::smali_ast::{
    CallSiteRef, FieldRef, InstrOperand, MethodBodyItem, MethodHandleRef, MethodHandleTarget,
    MethodRef, ProtoRef, RegRef, RegisterSpec, SmaliAnnotation, SmaliClass, SmaliField, SmaliInstr,
    SmaliMethod, SmaliParam, SmaliSubAnnotation, SmaliValue, split_param_types,
};
use crate::error::{ApktoolError, Result};

/// Fast, hand-written, zero-copy-slice recursive-descent Smali parser.
pub fn parse_smali(src: &str, file_label: &str) -> Result<SmaliClass> {
    let mut p = Parser::new(src, file_label);
    p.parse_class()
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    file: &'a str,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str, file: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            file,
        }
    }

    fn err(&self, msg: impl Into<String>) -> ApktoolError {
        ApktoolError::msg(format!("{}:{}: {}", self.file, self.line, msg.into()))
    }

    #[inline]
    fn eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// Skips spaces, tabs, newlines, carriage returns, and `#` comments.
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b' ' | b'\t' | b'\r' => self.pos += 1,
                b'\n' => {
                    self.pos += 1;
                    self.line += 1;
                }
                b'#' => {
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    /// Skips horizontal whitespace only (` `, `\t`, `\r`), stopping at `\n` or `#`.
    fn skip_hspace(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn at_eol(&mut self) -> bool {
        self.skip_hspace();
        self.eof() || matches!(self.peek(), Some(b'\n' | b'#'))
    }

    fn starts_with(&self, s: &str) -> bool {
        self.bytes[self.pos..].starts_with(s.as_bytes())
    }

    fn consume_char(&mut self, expected: u8) -> Result<()> {
        self.skip_ws();
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err(format!(
                "Expected '{}', found {:?}",
                expected as char,
                self.peek().map(|b| b as char)
            )))
        }
    }

    fn consume_comma(&mut self) -> Result<()> {
        self.skip_hspace();
        if self.peek() == Some(b',') {
            self.pos += 1;
            Ok(())
        } else {
            // Also tolerate newline before comma if formatted across lines
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
                Ok(())
            } else {
                Err(self.err("Expected ','"))
            }
        }
    }

    /// Reads a whitespace/delimiter-terminated word (for directives, keywords, opcodes, labels, numbers).
    fn read_word(&mut self) -> &'a str {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace()
                || matches!(b, b'#' | b',' | b'{' | b'}' | b'=' | b'(' | b')')
            {
                break;
            }
            self.pos += 1;
        }
        &self.src[start..self.pos]
    }

    fn peek_word(&self) -> &'a str {
        let mut i = self.pos;
        while i < self.bytes.len() {
            match self.bytes[i] {
                b' ' | b'\t' | b'\r' | b'\n' => i += 1,
                b'#' => {
                    while i < self.bytes.len() && self.bytes[i] != b'\n' {
                        i += 1;
                    }
                }
                _ => break,
            }
        }
        let start = i;
        while i < self.bytes.len() {
            let b = self.bytes[i];
            if b.is_ascii_whitespace()
                || matches!(b, b'#' | b',' | b'{' | b'}' | b'=' | b'(' | b')')
            {
                break;
            }
            i += 1;
        }
        &self.src[start..i]
    }

    fn parse_class(&mut self) -> Result<SmaliClass> {
        let mut class_desc: Option<String> = None;
        let mut access_flags: u32 = 0;
        let mut superclass: Option<String> = None;
        let mut source_file: Option<String> = None;
        let mut interfaces = Vec::new();
        let mut annotations = Vec::new();
        let mut fields = Vec::new();
        let mut methods = Vec::new();

        loop {
            self.skip_ws();
            if self.eof() {
                break;
            }
            let dir = self.read_word();
            match dir {
                ".class" => {
                    let (flags, desc) = self.parse_access_and_type()?;
                    access_flags = flags;
                    class_desc = Some(desc);
                }
                ".super" => {
                    superclass = Some(self.parse_type_desc()?);
                }
                ".source" => {
                    let bytes = self.parse_string_literal_mutf8()?;
                    source_file = Some(crate::dex::mutf8::decode_mutf8(&bytes));
                }
                ".implements" => {
                    interfaces.push(self.parse_type_desc()?);
                }
                ".annotation" => {
                    annotations.push(self.parse_annotation()?);
                }
                ".field" => {
                    fields.push(self.parse_field()?);
                }
                ".method" => {
                    methods.push(self.parse_method()?);
                }
                "" => break,
                other => {
                    return Err(self.err(format!("Unexpected top-level token: {other}")));
                }
            }
        }

        let descriptor =
            class_desc.ok_or_else(|| self.err("Missing .class directive in smali file"))?;

        Ok(SmaliClass {
            descriptor,
            access_flags,
            superclass,
            source_file,
            interfaces,
            annotations,
            fields,
            methods,
        })
    }

    fn parse_access_and_type(&mut self) -> Result<(u32, String)> {
        let mut flags = 0u32;
        loop {
            self.skip_ws();
            let save = self.pos;
            let save_line = self.line;
            let w = self.read_word();
            if let Some(f) = parse_access_flag(w) {
                flags |= f;
            } else {
                self.pos = save;
                self.line = save_line;
                break;
            }
        }
        let desc = self.parse_type_desc()?;
        Ok((flags, desc))
    }

    fn parse_field(&mut self) -> Result<SmaliField> {
        let mut flags = 0u32;
        loop {
            self.skip_ws();
            let save = self.pos;
            let save_line = self.line;
            let w = self.read_word();
            if self.peek() != Some(b':')
                && let Some(f) = parse_access_flag(w)
            {
                flags |= f;
                continue;
            }
            self.pos = save;
            self.line = save_line;
            break;
        }

        let name = self.parse_member_name(b':')?;
        self.consume_char(b':')?;
        let descriptor = self.parse_type_desc()?;

        let mut initial_value = None;
        self.skip_hspace();
        if self.peek() == Some(b'=') {
            self.pos += 1;
            initial_value = Some(self.parse_encoded_value()?);
        }

        // Optional annotations followed by .end field
        let mut annotations = Vec::new();
        if self.peek_word() == ".annotation" || self.peek_word() == ".end" {
            loop {
                let w = self.peek_word();
                if w == ".annotation" {
                    let _ = self.read_word();
                    annotations.push(self.parse_annotation()?);
                } else if w == ".end" {
                    let _ = self.read_word();
                    let kind = self.read_word();
                    if kind != "field" {
                        return Err(self.err(format!("Expected '.end field', found '.end {kind}'")));
                    }
                    break;
                } else {
                    break;
                }
            }
        }

        Ok(SmaliField {
            name,
            descriptor,
            access_flags: flags,
            initial_value,
            annotations,
        })
    }

    fn parse_method(&mut self) -> Result<SmaliMethod> {
        let mut flags = 0u32;
        loop {
            self.skip_ws();
            let save = self.pos;
            let save_line = self.line;
            let w = self.read_word();
            if self.peek() != Some(b'(')
                && let Some(f) = parse_access_flag(w)
            {
                flags |= f;
                continue;
            }
            self.pos = save;
            self.line = save_line;
            break;
        }

        let name = self.parse_member_name(b'(')?;
        let proto = self.parse_proto_ref()?;

        let mut register_spec: Option<RegisterSpec> = None;
        let mut param_infos: Vec<SmaliParam> = Vec::new();
        let mut annotations: Vec<SmaliAnnotation> = Vec::new();
        let mut items: Vec<MethodBodyItem> = Vec::new();
        let mut has_code = false;
        let mut legacy_param_idx: u16 = if (flags & ACC_STATIC) != 0 { 0 } else { 1 };
        let mut legacy_param_pos: usize = 0;

        loop {
            self.skip_ws();
            if self.eof() {
                return Err(self.err("Unterminated .method block"));
            }

            if self.peek() == Some(b':') {
                let lbl = self.read_label()?;
                items.push(MethodBodyItem::Label(lbl));
                continue;
            }

            let tok = self.read_word();
            match tok {
                ".end" => {
                    let kind = self.read_word();
                    match kind {
                        "method" => break,
                        "local" => {
                            let reg = self.parse_register()?;
                            items.push(MethodBodyItem::EndLocal(reg));
                        }
                        other => {
                            return Err(
                                self.err(format!("Unexpected '.end {other}' inside method"))
                            );
                        }
                    }
                }
                ".locals" => {
                    let n = self.parse_u32_literal()? as u16;
                    register_spec = Some(RegisterSpec::Locals(n));
                    has_code = true;
                }
                ".registers" => {
                    let n = self.parse_u32_literal()? as u16;
                    register_spec = Some(RegisterSpec::Registers(n));
                    has_code = true;
                }
                ".param" => {
                    let reg = self.parse_register()?;
                    let mut pname = None;
                    self.skip_hspace();
                    if self.peek() == Some(b',') {
                        self.pos += 1;
                        self.skip_hspace();
                        let raw = self.parse_string_literal_mutf8()?;
                        pname = Some(crate::dex::mutf8::decode_mutf8(&raw));
                    }
                    let mut panns = Vec::new();
                    if self.peek_word() == ".annotation" || self.peek_word() == ".end" {
                        loop {
                            let nw = self.peek_word();
                            if nw == ".annotation" {
                                let _ = self.read_word();
                                panns.push(self.parse_annotation()?);
                            } else if nw == ".end" {
                                let save = self.pos;
                                let save_l = self.line;
                                let _ = self.read_word();
                                if self.read_word() == "param" {
                                    break;
                                } else {
                                    self.pos = save;
                                    self.line = save_l;
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                    }
                    param_infos.push(SmaliParam {
                        reg,
                        name: pname,
                        annotations: panns,
                    });
                }
                ".parameter" => {
                    let mut pname = None;
                    if !self.at_eol() && self.peek() == Some(b'"') {
                        let raw = self.parse_string_literal_mutf8()?;
                        pname = Some(crate::dex::mutf8::decode_mutf8(&raw));
                    }
                    let mut panns = Vec::new();
                    if self.peek_word() == ".annotation" || self.peek_word() == ".end" {
                        loop {
                            let nw = self.peek_word();
                            if nw == ".annotation" {
                                let _ = self.read_word();
                                panns.push(self.parse_annotation()?);
                            } else if nw == ".end" {
                                let save = self.pos;
                                let save_l = self.line;
                                let _ = self.read_word();
                                if self.read_word() == "parameter" {
                                    break;
                                } else {
                                    self.pos = save;
                                    self.line = save_l;
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                    }
                    let reg = RegRef::P(legacy_param_idx);
                    if let Some(pt) = proto.params.get(legacy_param_pos) {
                        legacy_param_idx += if pt == "J" || pt == "D" { 2 } else { 1 };
                    } else {
                        legacy_param_idx += 1;
                    }
                    legacy_param_pos += 1;
                    param_infos.push(SmaliParam {
                        reg,
                        name: pname,
                        annotations: panns,
                    });
                }
                ".annotation" => {
                    annotations.push(self.parse_annotation()?);
                }
                ".prologue" => {
                    items.push(MethodBodyItem::Prologue);
                }
                ".epilogue" => {
                    items.push(MethodBodyItem::Epilogue);
                }
                ".line" => {
                    let n = self.parse_u32_literal()?;
                    items.push(MethodBodyItem::Line(n));
                }
                ".source" => {
                    let bytes = self.parse_string_literal_mutf8()?;
                    items.push(MethodBodyItem::SourceFile(bytes));
                }
                ".local" => {
                    let reg = self.parse_register()?;
                    let mut lname = None;
                    let mut ltype = None;
                    let mut lsig = None;
                    self.skip_hspace();
                    if self.peek() == Some(b',') {
                        self.pos += 1;
                        self.skip_hspace();
                        if self.peek() == Some(b'"') {
                            lname = Some(self.parse_string_literal_mutf8()?);
                        } else if self.starts_with("null") {
                            self.pos += 4;
                        } else {
                            let raw_name = self.parse_member_name(b':')?;
                            let mut buf = Vec::new();
                            crate::dex::mutf8::encode_str_to_mutf8(&raw_name, &mut buf);
                            lname = Some(buf);
                        }
                        self.skip_hspace();
                        if self.peek() == Some(b':') {
                            self.pos += 1;
                            ltype = Some(self.parse_type_desc()?);
                        }
                        self.skip_hspace();
                        if self.peek() == Some(b',') {
                            self.pos += 1;
                            self.skip_hspace();
                            if self.peek() == Some(b'"') {
                                lsig = Some(self.parse_string_literal_mutf8()?);
                            }
                        }
                    }
                    items.push(MethodBodyItem::StartLocal {
                        reg,
                        name: lname,
                        type_desc: ltype,
                        sig: lsig,
                    });
                }
                ".restart" => {
                    let kind = self.read_word();
                    if kind != "local" {
                        return Err(self.err(format!(
                            "Expected '.restart local', found '.restart {kind}'"
                        )));
                    }
                    let reg = self.parse_register()?;
                    items.push(MethodBodyItem::RestartLocal(reg));
                }
                ".catch" => {
                    let exc_type = self.parse_type_desc()?;
                    let (start_label, end_label) = self.parse_try_range()?;
                    let handler_label = self.read_label()?;
                    items.push(MethodBodyItem::Catch {
                        exception_type: Some(exc_type),
                        start_label,
                        end_label,
                        handler_label,
                    });
                }
                ".catchall" => {
                    let (start_label, end_label) = self.parse_try_range()?;
                    let handler_label = self.read_label()?;
                    items.push(MethodBodyItem::Catch {
                        exception_type: None,
                        start_label,
                        end_label,
                        handler_label,
                    });
                }
                ".packed-switch" => {
                    let first_key = self.parse_i64_literal()? as i32;
                    let mut targets = Vec::new();
                    loop {
                        self.skip_ws();
                        if self.peek_word() == ".end" {
                            let _ = self.read_word();
                            let k = self.read_word();
                            if k != "packed-switch" {
                                return Err(self.err(format!(
                                    "Expected '.end packed-switch', found '.end {k}'"
                                )));
                            }
                            break;
                        }
                        targets.push(self.read_label()?);
                    }
                    items.push(MethodBodyItem::PackedSwitchPayload { first_key, targets });
                    has_code = true;
                }
                ".sparse-switch" => {
                    let mut entries = Vec::new();
                    loop {
                        self.skip_ws();
                        if self.peek_word() == ".end" {
                            let _ = self.read_word();
                            let k = self.read_word();
                            if k != "sparse-switch" {
                                return Err(self.err(format!(
                                    "Expected '.end sparse-switch', found '.end {k}'"
                                )));
                            }
                            break;
                        }
                        let key = self.parse_i64_literal()? as i32;
                        self.skip_ws();
                        if !self.starts_with("->") {
                            return Err(self.err("Expected '->' in .sparse-switch"));
                        }
                        self.pos += 2;
                        let lbl = self.read_label()?;
                        entries.push((key, lbl));
                    }
                    items.push(MethodBodyItem::SparseSwitchPayload { entries });
                    has_code = true;
                }
                ".array-data" => {
                    let width = self.parse_u32_literal()? as u16;
                    let mut bytes = Vec::new();
                    loop {
                        self.skip_ws();
                        if self.peek_word() == ".end" {
                            let _ = self.read_word();
                            let k = self.read_word();
                            if k != "array-data" {
                                return Err(self
                                    .err(format!("Expected '.end array-data', found '.end {k}'")));
                            }
                            break;
                        }
                        self.parse_array_data_element(width, &mut bytes)?;
                    }
                    items.push(MethodBodyItem::ArrayDataPayload {
                        element_width: width,
                        bytes,
                    });
                    has_code = true;
                }
                mnemonic => {
                    let instr = self.parse_instruction(mnemonic)?;
                    items.push(MethodBodyItem::Instruction(instr));
                    has_code = true;
                }
            }
        }

        Ok(SmaliMethod {
            name,
            params: proto.params,
            return_type: proto.return_type,
            access_flags: flags,
            register_spec,
            param_infos,
            annotations,
            items,
            has_code,
        })
    }

    fn parse_array_data_element(&mut self, width: u16, out: &mut Vec<u8>) -> Result<()> {
        let w = self.read_word();
        if w.is_empty() {
            return Err(self.err("Unexpected EOF in .array-data"));
        }
        // Check explicit byte/short/long/float/double suffix first
        let last = *w.as_bytes().last().unwrap();
        if last == b't' || last == b'T' {
            let v = parse_signed_int(&w[..w.len() - 1]).map_err(|m| self.err(m))? as i8;
            out.push(v as u8);
            return Ok(());
        }
        if last == b's' || last == b'S' {
            let v = parse_signed_int(&w[..w.len() - 1]).map_err(|m| self.err(m))? as i16;
            out.extend_from_slice(&v.to_le_bytes());
            return Ok(());
        }
        if last == b'l' || last == b'L' {
            let v = parse_signed_int(&w[..w.len() - 1]).map_err(|m| self.err(m))?;
            out.extend_from_slice(&v.to_le_bytes());
            return Ok(());
        }
        if (last == b'f' || last == b'F')
            && !w.starts_with("0x")
            && !w.starts_with("-0x")
            && !w.starts_with("+0x")
        {
            let f = parse_float_str(&w[..w.len() - 1]).map_err(|m| self.err(m))?;
            out.extend_from_slice(&f.to_bits().to_le_bytes());
            return Ok(());
        }
        if (last == b'd' || last == b'D')
            && !w.starts_with("0x")
            && !w.starts_with("-0x")
            && !w.starts_with("+0x")
        {
            let d = parse_double_str(&w[..w.len() - 1]).map_err(|m| self.err(m))?;
            out.extend_from_slice(&d.to_bits().to_le_bytes());
            return Ok(());
        }
        let val = parse_signed_int(w).map_err(|m| self.err(m))?;
        match width {
            1 => out.push(val as u8),
            2 => out.extend_from_slice(&(val as i16).to_le_bytes()),
            4 => out.extend_from_slice(&(val as i32).to_le_bytes()),
            8 => out.extend_from_slice(&val.to_le_bytes()),
            _ => out.push(val as u8),
        }
        Ok(())
    }

    fn parse_try_range(&mut self) -> Result<(String, String)> {
        self.consume_char(b'{')?;
        let start = self.read_label()?;
        self.skip_ws();
        if !self.starts_with("..") {
            return Err(self.err("Expected '..' in catch range"));
        }
        self.pos += 2;
        let end = self.read_label()?;
        self.consume_char(b'}')?;
        Ok((start, end))
    }

    fn parse_instruction(&mut self, mnemonic: &str) -> Result<SmaliInstr> {
        let Some(op) = opcode_by_name(mnemonic) else {
            return Err(self.err(format!(
                "Unknown smali instruction or directive: {mnemonic}"
            )));
        };
        let info = &OPCODES[op as usize];
        let operand = match info.format {
            InstrFormat::F10x => InstrOperand::None,
            InstrFormat::F11x => InstrOperand::Reg1(self.parse_register()?),
            InstrFormat::F12x | InstrFormat::F22x | InstrFormat::F32x => {
                let r1 = self.parse_register()?;
                self.consume_comma()?;
                let r2 = self.parse_register()?;
                InstrOperand::Reg2(r1, r2)
            }
            InstrFormat::F23x => {
                let r1 = self.parse_register()?;
                self.consume_comma()?;
                let r2 = self.parse_register()?;
                self.consume_comma()?;
                let r3 = self.parse_register()?;
                InstrOperand::Reg3(r1, r2, r3)
            }
            InstrFormat::F11n
            | InstrFormat::F21s
            | InstrFormat::F21h
            | InstrFormat::F31i
            | InstrFormat::F51l => {
                let r1 = self.parse_register()?;
                self.consume_comma()?;
                let lit = self.parse_const_literal(op)?;
                InstrOperand::RegLit(r1, lit)
            }
            InstrFormat::F22b | InstrFormat::F22s => {
                let r1 = self.parse_register()?;
                self.consume_comma()?;
                let r2 = self.parse_register()?;
                self.consume_comma()?;
                let lit = self.parse_i64_literal()? as i32;
                InstrOperand::Reg2Lit(r1, r2, lit)
            }
            InstrFormat::F10t | InstrFormat::F20t | InstrFormat::F30t => {
                InstrOperand::Label(self.read_label()?)
            }
            InstrFormat::F21t | InstrFormat::F31t => {
                let r1 = self.parse_register()?;
                self.consume_comma()?;
                let lbl = self.read_label()?;
                InstrOperand::RegLabel(r1, lbl)
            }
            InstrFormat::F22t => {
                let r1 = self.parse_register()?;
                self.consume_comma()?;
                let r2 = self.parse_register()?;
                self.consume_comma()?;
                let lbl = self.read_label()?;
                InstrOperand::Reg2Label(r1, r2, lbl)
            }
            InstrFormat::F21c | InstrFormat::F31c => {
                let r1 = self.parse_register()?;
                self.consume_comma()?;
                match info.ref_type {
                    RefType::String => {
                        let s = self.parse_string_literal_mutf8()?;
                        InstrOperand::RegString(r1, s)
                    }
                    RefType::Type => InstrOperand::RegType(r1, self.parse_type_desc()?),
                    RefType::Field => InstrOperand::RegField(r1, self.parse_field_ref()?),
                    RefType::Proto => InstrOperand::RegProto(r1, self.parse_proto_ref()?),
                    RefType::MethodHandle => {
                        InstrOperand::RegMethodHandle(r1, self.parse_method_handle_ref()?)
                    }
                    _ => return Err(self.err("Unexpected ref_type for 21c/31c")),
                }
            }
            InstrFormat::F22c => {
                let r1 = self.parse_register()?;
                self.consume_comma()?;
                let r2 = self.parse_register()?;
                self.consume_comma()?;
                match info.ref_type {
                    RefType::Type => InstrOperand::Reg2Type(r1, r2, self.parse_type_desc()?),
                    RefType::Field => InstrOperand::Reg2Field(r1, r2, self.parse_field_ref()?),
                    _ => return Err(self.err("Unexpected ref_type for 22c")),
                }
            }
            InstrFormat::F35c => {
                let regs = self.parse_register_list()?;
                self.consume_comma()?;
                match info.ref_type {
                    RefType::Type => InstrOperand::RegListType(regs, self.parse_type_desc()?),
                    RefType::Method => InstrOperand::RegListMethod(regs, self.parse_method_ref()?),
                    RefType::CallSite => {
                        InstrOperand::RegListCallSite(regs, self.parse_call_site_ref()?)
                    }
                    _ => return Err(self.err("Unexpected ref_type for 35c")),
                }
            }
            InstrFormat::F3rc => {
                let range = self.parse_register_range()?;
                self.consume_comma()?;
                match info.ref_type {
                    RefType::Type => InstrOperand::RegRangeType(range, self.parse_type_desc()?),
                    RefType::Method => {
                        InstrOperand::RegRangeMethod(range, self.parse_method_ref()?)
                    }
                    RefType::CallSite => {
                        InstrOperand::RegRangeCallSite(range, self.parse_call_site_ref()?)
                    }
                    _ => return Err(self.err("Unexpected ref_type for 3rc")),
                }
            }
            InstrFormat::F45cc => {
                let regs = self.parse_register_list()?;
                self.consume_comma()?;
                let mref = self.parse_method_ref()?;
                self.consume_comma()?;
                let proto = self.parse_proto_ref()?;
                InstrOperand::RegListMethodProto(regs, mref, proto)
            }
            InstrFormat::F4rcc => {
                let range = self.parse_register_range()?;
                self.consume_comma()?;
                let mref = self.parse_method_ref()?;
                self.consume_comma()?;
                let proto = self.parse_proto_ref()?;
                InstrOperand::RegRangeMethodProto(range, mref, proto)
            }
            InstrFormat::Unused => return Err(self.err("Unused opcode")),
        };
        Ok(SmaliInstr {
            opcode: op,
            operand,
        })
    }

    fn parse_const_literal(&mut self, opcode: u8) -> Result<i64> {
        self.skip_ws();
        if self.peek() == Some(b'\'') {
            return Ok(self.parse_char_literal()? as i64);
        }
        let w = self.read_word();
        let is_wide = matches!(opcode, 0x16..=0x19);
        let bytes = w.as_bytes();
        if bytes.is_empty() {
            return Err(self.err("Expected numeric literal"));
        }
        let last = bytes[bytes.len() - 1];
        let is_hex = w.starts_with("0x")
            || w.starts_with("-0x")
            || w.starts_with("+0x")
            || w.starts_with("0X")
            || w.starts_with("-0X")
            || w.starts_with("+0X");

        if !is_hex && (last == b'f' || last == b'F') {
            let f = parse_float_str(&w[..w.len() - 1]).map_err(|m| self.err(m))?;
            return Ok(f.to_bits() as i32 as i64);
        }
        if !is_hex
            && (last == b'd'
                || last == b'D'
                || w.contains('.')
                || w == "NaN"
                || w == "Infinity"
                || w == "-Infinity")
        {
            let d = parse_double_str(w.trim_end_matches(['d', 'D'])).map_err(|m| self.err(m))?;
            if is_wide {
                return Ok(d.to_bits() as i64);
            } else {
                return Ok((d as f32).to_bits() as i32 as i64);
            }
        }
        let clean = if matches!(last, b'l' | b'L' | b's' | b'S' | b't' | b'T') {
            &w[..w.len() - 1]
        } else {
            w
        };
        parse_signed_int(clean).map_err(|m| self.err(m))
    }

    fn parse_register(&mut self) -> Result<RegRef> {
        self.skip_ws();
        let w = self.read_word();
        if let Some(rest) = w.strip_prefix('v') {
            let n: u16 = rest
                .parse()
                .map_err(|_| self.err(format!("Invalid register: {w}")))?;
            Ok(RegRef::V(n))
        } else if let Some(rest) = w.strip_prefix('p') {
            let n: u16 = rest
                .parse()
                .map_err(|_| self.err(format!("Invalid register: {w}")))?;
            Ok(RegRef::P(n))
        } else {
            Err(self.err(format!("Expected register (vN/pN), found '{w}'")))
        }
    }

    fn parse_register_list(&mut self) -> Result<Vec<RegRef>> {
        self.consume_char(b'{')?;
        let mut regs = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(regs);
        }
        loop {
            regs.push(self.parse_register()?);
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            } else {
                return Err(self.err("Expected ',' or '}' in register list"));
            }
        }
        Ok(regs)
    }

    fn parse_register_range(&mut self) -> Result<Option<(RegRef, RegRef)>> {
        self.consume_char(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(None);
        }
        let start = self.parse_register()?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Some((start, start)));
        }
        if !self.starts_with("..") {
            return Err(self.err("Expected '..' in register range"));
        }
        self.pos += 2;
        let end = self.parse_register()?;
        self.consume_char(b'}')?;
        Ok(Some((start, end)))
    }

    fn read_label(&mut self) -> Result<String> {
        self.skip_ws();
        if self.peek() != Some(b':') {
            return Err(self.err("Expected label starting with ':'"));
        }
        let start = self.pos;
        self.pos += 1;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() || matches!(b, b'#' | b',' | b'}' | b'.') {
                break;
            }
            self.pos += 1;
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_type_desc(&mut self) -> Result<String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] == b'[' {
            self.pos += 1;
        }
        if self.eof() {
            return Err(self.err("Unexpected EOF while parsing type descriptor"));
        }
        match self.bytes[self.pos] {
            b'V' | b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D' => {
                self.pos += 1;
                Ok(self.src[start..self.pos].to_string())
            }
            b'L' => {
                self.pos += 1;
                let mut in_backtick = false;
                while self.pos < self.bytes.len() {
                    let b = self.bytes[self.pos];
                    if b == b'`' {
                        in_backtick = !in_backtick;
                        self.pos += 1;
                        continue;
                    }
                    if !in_backtick && b == b';' {
                        self.pos += 1;
                        let raw = &self.src[start..self.pos];
                        return Ok(if raw.contains('`') {
                            raw.replace('`', "")
                        } else {
                            raw.to_string()
                        });
                    }
                    self.pos += 1;
                }
                Err(self.err("Unterminated class descriptor"))
            }
            other => Err(self.err(format!(
                "Invalid type descriptor starting with '{}'",
                other as char
            ))),
        }
    }

    fn parse_member_name(&mut self, stop_byte: u8) -> Result<String> {
        self.skip_ws();
        if self.peek() == Some(b'`') {
            self.pos += 1;
            let start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos] != b'`' {
                self.pos += 1;
            }
            if self.eof() {
                return Err(self.err("Unterminated backtick identifier"));
            }
            let name = self.src[start..self.pos].to_string();
            self.pos += 1; // closing `
            return Ok(name);
        }
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == stop_byte || b.is_ascii_whitespace() || b == b'#' {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.err("Expected member name"));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_proto_ref(&mut self) -> Result<ProtoRef> {
        self.consume_char(b'(')?;
        let params_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b')' {
            self.pos += 1;
        }
        if self.eof() {
            return Err(self.err("Unterminated parameter list in proto"));
        }
        let params_raw = &self.src[params_start..self.pos];
        self.pos += 1; // ')'
        let clean_params = if params_raw.contains('`') {
            params_raw.replace('`', "")
        } else {
            params_raw.to_string()
        };
        let params = split_param_types(&clean_params).map_err(|m| self.err(m))?;
        let return_type = self.parse_type_desc()?;
        Ok(ProtoRef {
            params,
            return_type,
        })
    }

    fn parse_field_ref(&mut self) -> Result<FieldRef> {
        let class_desc = self.parse_type_desc()?;
        self.skip_hspace();
        if !self.starts_with("->") {
            return Err(self.err("Expected '->' in field reference"));
        }
        self.pos += 2;
        let name = self.parse_member_name(b':')?;
        self.consume_char(b':')?;
        let type_desc = self.parse_type_desc()?;
        Ok(FieldRef {
            class_desc,
            name,
            type_desc,
        })
    }

    fn parse_method_ref(&mut self) -> Result<MethodRef> {
        let class_desc = self.parse_type_desc()?;
        self.skip_hspace();
        if !self.starts_with("->") {
            return Err(self.err("Expected '->' in method reference"));
        }
        self.pos += 2;
        let name = self.parse_member_name(b'(')?;
        let proto = self.parse_proto_ref()?;
        Ok(MethodRef {
            class_desc,
            name,
            params: proto.params,
            return_type: proto.return_type,
        })
    }

    fn parse_method_handle_ref(&mut self) -> Result<MethodHandleRef> {
        self.skip_ws();
        let kind_str = self.parse_member_name(b'@')?;
        let kind = parse_method_handle_type(&kind_str)
            .ok_or_else(|| self.err(format!("Unknown method handle type: {kind_str}")))?;
        self.consume_char(b'@')?;
        let target = if kind <= 0x03 {
            MethodHandleTarget::Field(self.parse_field_ref()?)
        } else {
            MethodHandleTarget::Method(self.parse_method_ref()?)
        };
        Ok(MethodHandleRef { kind, target })
    }

    fn parse_call_site_ref(&mut self) -> Result<CallSiteRef> {
        self.skip_ws();
        let name = self.parse_member_name(b'(')?;
        self.consume_char(b'(')?;
        let method_name = self.parse_string_literal_mutf8()?;
        self.consume_comma()?;
        let method_type = self.parse_proto_ref()?;
        let mut extra_args = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            self.consume_comma()?;
            extra_args.push(self.parse_encoded_value()?);
        }
        self.consume_char(b'@')?;
        // Optional handle kind prefix like `invoke-static@Lcls;->...` or directly `Lcls;->...`
        let save = self.pos;
        let save_l = self.line;
        let maybe_kind = self.parse_member_name(b'@');
        let (bootstrap_kind, bootstrap_method) = if let Ok(kstr) = maybe_kind {
            if self.peek() == Some(b'@') {
                if let Some(k) = parse_method_handle_type(&kstr) {
                    self.pos += 1;
                    (k, self.parse_method_ref()?)
                } else {
                    self.pos = save;
                    self.line = save_l;
                    (0x04, self.parse_method_ref()?)
                }
            } else {
                self.pos = save;
                self.line = save_l;
                (0x04, self.parse_method_ref()?)
            }
        } else {
            self.pos = save;
            self.line = save_l;
            (0x04, self.parse_method_ref()?)
        };
        Ok(CallSiteRef {
            name,
            method_name,
            method_type,
            extra_args,
            bootstrap_kind,
            bootstrap_method,
        })
    }

    fn parse_annotation(&mut self) -> Result<SmaliAnnotation> {
        let vis_word = self.read_word();
        let visibility = match vis_word {
            "build" => VISIBILITY_BUILD,
            "runtime" => VISIBILITY_RUNTIME,
            "system" => VISIBILITY_SYSTEM,
            other => {
                return Err(self.err(format!("Unknown annotation visibility: {other}")));
            }
        };
        let type_desc = self.parse_type_desc()?;
        let elements = self.parse_annotation_elements("annotation")?;
        Ok(SmaliAnnotation {
            visibility,
            type_desc,
            elements,
        })
    }

    fn parse_subannotation(&mut self) -> Result<SmaliSubAnnotation> {
        let type_desc = self.parse_type_desc()?;
        let elements = self.parse_annotation_elements("subannotation")?;
        Ok(SmaliSubAnnotation {
            type_desc,
            elements,
        })
    }

    fn parse_annotation_elements(&mut self, end_kind: &str) -> Result<Vec<(String, SmaliValue)>> {
        let mut elements = Vec::new();
        loop {
            self.skip_ws();
            if self.eof() {
                return Err(self.err(format!("Unterminated .{end_kind}")));
            }
            if self.peek_word() == ".end" {
                let _ = self.read_word();
                let k = self.read_word();
                if k != end_kind {
                    return Err(self.err(format!("Expected '.end {end_kind}', found '.end {k}'")));
                }
                break;
            }
            let name = self.parse_member_name(b'=')?;
            self.consume_char(b'=')?;
            let val = self.parse_encoded_value()?;
            elements.push((name, val));
        }
        Ok(elements)
    }

    fn parse_encoded_value(&mut self) -> Result<SmaliValue> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.err("Unexpected EOF while parsing encoded value"));
        };
        match b {
            b'"' => Ok(SmaliValue::String(self.parse_string_literal_mutf8()?)),
            b'\'' => Ok(SmaliValue::Char(self.parse_char_literal()?)),
            b'{' => {
                self.pos += 1;
                let mut vals = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(SmaliValue::Array(vals));
                }
                loop {
                    vals.push(self.parse_encoded_value()?);
                    self.skip_ws();
                    if self.peek() == Some(b',') {
                        self.pos += 1;
                        self.skip_ws();
                        if self.peek() == Some(b'}') {
                            self.pos += 1;
                            break;
                        }
                    } else if self.peek() == Some(b'}') {
                        self.pos += 1;
                        break;
                    } else {
                        return Err(self.err("Expected ',' or '}' in array literal"));
                    }
                }
                Ok(SmaliValue::Array(vals))
            }
            b'(' => Ok(SmaliValue::MethodType(self.parse_proto_ref()?)),
            b'.' => {
                let dir = self.read_word();
                match dir {
                    ".enum" => Ok(SmaliValue::Enum(self.parse_field_ref()?)),
                    ".subannotation" => Ok(SmaliValue::Annotation(self.parse_subannotation()?)),
                    other => {
                        Err(self.err(format!("Unexpected directive in encoded value: {other}")))
                    }
                }
            }
            _ => {
                // Could be: true, false, null, number/float/double, method handle (kind@...),
                // type descriptor (I, Z, L...;, [...), field ref (L...;->f:T), method ref (L...;->m(...)R)
                let save = self.pos;
                let save_line = self.line;
                let w = self.read_word();
                match w {
                    "true" => return Ok(SmaliValue::Boolean(true)),
                    "false" => return Ok(SmaliValue::Boolean(false)),
                    "null" => return Ok(SmaliValue::Null),
                    "NaNf" | "nanf" => return Ok(SmaliValue::Float(f32::NAN)),
                    "Infinityf" | "+Infinityf" => return Ok(SmaliValue::Float(f32::INFINITY)),
                    "-Infinityf" => return Ok(SmaliValue::Float(f32::NEG_INFINITY)),
                    "NaN" | "nan" | "NaNd" => return Ok(SmaliValue::Double(f64::NAN)),
                    "Infinity" | "+Infinity" | "Infinityd" => {
                        return Ok(SmaliValue::Double(f64::INFINITY));
                    }
                    "-Infinity" | "-Infinityd" => {
                        return Ok(SmaliValue::Double(f64::NEG_INFINITY));
                    }
                    _ => {}
                }

                // Check method handle (e.g. invoke-static@...)
                if let Some(at_pos) = w.find('@')
                    && parse_method_handle_type(&w[..at_pos]).is_some()
                {
                    self.pos = save;
                    self.line = save_line;
                    return Ok(SmaliValue::MethodHandle(self.parse_method_handle_ref()?));
                }

                // Check type / field / method reference
                if matches!(w.as_bytes()[0], b'L' | b'[')
                    || (w.len() == 1
                        && matches!(
                            w.as_bytes()[0],
                            b'V' | b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D'
                        ))
                {
                    self.pos = save;
                    self.line = save_line;
                    let ty = self.parse_type_desc()?;
                    if self.starts_with("->") {
                        self.pos += 2;
                        let save_m = self.pos;
                        let save_ml = self.line;
                        // Determine if field (has ':') or method (has '(')
                        let mut scan = self.pos;
                        let mut in_bt = false;
                        let mut is_method = false;
                        while scan < self.bytes.len() {
                            let ch = self.bytes[scan];
                            if ch == b'`' {
                                in_bt = !in_bt;
                            } else if !in_bt {
                                if ch == b'(' {
                                    is_method = true;
                                    break;
                                }
                                if ch == b':' {
                                    is_method = false;
                                    break;
                                }
                            }
                            scan += 1;
                        }
                        self.pos = save_m;
                        self.line = save_ml;
                        if is_method {
                            let name = self.parse_member_name(b'(')?;
                            let proto = self.parse_proto_ref()?;
                            return Ok(SmaliValue::Method(MethodRef {
                                class_desc: ty,
                                name,
                                params: proto.params,
                                return_type: proto.return_type,
                            }));
                        } else {
                            let name = self.parse_member_name(b':')?;
                            self.consume_char(b':')?;
                            let ftype = self.parse_type_desc()?;
                            return Ok(SmaliValue::Field(FieldRef {
                                class_desc: ty,
                                name,
                                type_desc: ftype,
                            }));
                        }
                    } else {
                        return Ok(SmaliValue::Type(ty));
                    }
                }

                // Numeric literal
                let last = *w.as_bytes().last().unwrap();
                let is_hex = w.starts_with("0x")
                    || w.starts_with("-0x")
                    || w.starts_with("+0x")
                    || w.starts_with("0X")
                    || w.starts_with("-0X")
                    || w.starts_with("+0X");
                if last == b't' || last == b'T' {
                    let v = parse_signed_int(&w[..w.len() - 1]).map_err(|m| self.err(m))?;
                    return Ok(SmaliValue::Byte(v as i8));
                }
                if last == b's' || last == b'S' {
                    let v = parse_signed_int(&w[..w.len() - 1]).map_err(|m| self.err(m))?;
                    return Ok(SmaliValue::Short(v as i16));
                }
                if last == b'l' || last == b'L' {
                    let v = parse_signed_int(&w[..w.len() - 1]).map_err(|m| self.err(m))?;
                    return Ok(SmaliValue::Long(v));
                }
                if !is_hex && (last == b'f' || last == b'F') {
                    let f = parse_float_str(&w[..w.len() - 1]).map_err(|m| self.err(m))?;
                    return Ok(SmaliValue::Float(f));
                }
                if !is_hex
                    && (last == b'd'
                        || last == b'D'
                        || w.contains('.')
                        || w.contains('e')
                        || w.contains('E'))
                {
                    let clean = w.trim_end_matches(['d', 'D']);
                    let d = parse_double_str(clean).map_err(|m| self.err(m))?;
                    return Ok(SmaliValue::Double(d));
                }
                let v = parse_signed_int(w).map_err(|m| self.err(m))?;
                Ok(SmaliValue::Int(v as i32))
            }
        }
    }

    fn parse_string_literal_mutf8(&mut self) -> Result<Vec<u8>> {
        self.consume_char(b'"')?;
        let mut units: Vec<u16> = Vec::new();
        while !self.eof() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                let mut out = Vec::with_capacity(units.len());
                encode_utf16_to_mutf8(&units, &mut out);
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let u = self.parse_escape_u16()?;
                units.push(u);
            } else if b < 0x80 {
                if b == b'\n' {
                    self.line += 1;
                }
                units.push(b as u16);
                self.pos += 1;
            } else {
                let ch = self.src[self.pos..].chars().next().unwrap();
                self.pos += ch.len_utf8();
                let mut buf = [0u16; 2];
                let slice: &[u16] = ch.encode_utf16(&mut buf);
                for &u in slice {
                    units.push(u);
                }
            }
        }
        Err(self.err("Unterminated string literal"))
    }

    fn parse_char_literal(&mut self) -> Result<u16> {
        self.consume_char(b'\'')?;
        if self.eof() {
            return Err(self.err("Unterminated char literal"));
        }
        let u = if self.bytes[self.pos] == b'\\' {
            self.pos += 1;
            self.parse_escape_u16()?
        } else {
            let ch = self.src[self.pos..].chars().next().unwrap();
            self.pos += ch.len_utf8();
            ch as u16
        };
        if self.peek() != Some(b'\'') {
            return Err(self.err("Expected closing '\'' in char literal"));
        }
        self.pos += 1;
        Ok(u)
    }

    fn parse_escape_u16(&mut self) -> Result<u16> {
        let Some(esc) = self.peek() else {
            return Err(self.err("Unterminated escape sequence"));
        };
        self.pos += 1;
        Ok(match esc {
            b'b' => 0x08,
            b't' => 0x09,
            b'n' => 0x0A,
            b'f' => 0x0C,
            b'r' => 0x0D,
            b'"' => 0x22,
            b'\'' => 0x27,
            b'\\' => 0x5C,
            b'u' => {
                if self.pos + 4 > self.bytes.len() {
                    return Err(self.err("Invalid \\u escape"));
                }
                let hex = &self.src[self.pos..self.pos + 4];
                self.pos += 4;
                u16::from_str_radix(hex, 16)
                    .map_err(|_| self.err(format!("Invalid \\u escape: \\u{hex}")))?
            }
            other => other as u16,
        })
    }

    fn parse_u32_literal(&mut self) -> Result<u32> {
        let v = self.parse_i64_literal()?;
        Ok(v as u32)
    }

    fn parse_i64_literal(&mut self) -> Result<i64> {
        let w = self.read_word();
        let clean = w.trim_end_matches(['l', 'L', 's', 'S', 't', 'T']);
        parse_signed_int(clean).map_err(|m| self.err(m))
    }
}

fn parse_signed_int(s: &str) -> std::result::Result<i64, String> {
    if s.is_empty() {
        return Err("Empty integer literal".to_string());
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let mag: u64 = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex literal: {s}"))?
    } else {
        rest.parse::<u64>()
            .map_err(|_| format!("Invalid integer literal: {s}"))?
    };
    Ok(if neg {
        (mag as i64).wrapping_neg()
    } else {
        mag as i64
    })
}

fn parse_float_str(s: &str) -> std::result::Result<f32, String> {
    match s {
        "NaN" | "nan" => Ok(f32::NAN),
        "Infinity" | "+Infinity" => Ok(f32::INFINITY),
        "-Infinity" => Ok(f32::NEG_INFINITY),
        _ => s
            .parse::<f32>()
            .map_err(|_| format!("Invalid float literal: {s}")),
    }
}

fn parse_double_str(s: &str) -> std::result::Result<f64, String> {
    match s {
        "NaN" | "nan" => Ok(f64::NAN),
        "Infinity" | "+Infinity" => Ok(f64::INFINITY),
        "-Infinity" => Ok(f64::NEG_INFINITY),
        _ => s
            .parse::<f64>()
            .map_err(|_| format!("Invalid double literal: {s}")),
    }
}

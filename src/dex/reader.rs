use crate::dex::mutf8::{decode_mutf8, read_sleb128, read_uleb128, read_uleb128p1};
use crate::error::{ApktoolError, Result};

pub const NO_INDEX: u32 = 0xFFFF_FFFF;

// EncodedValue types
pub const VALUE_BYTE: u8 = 0x00;
pub const VALUE_SHORT: u8 = 0x02;
pub const VALUE_CHAR: u8 = 0x03;
pub const VALUE_INT: u8 = 0x04;
pub const VALUE_LONG: u8 = 0x06;
pub const VALUE_FLOAT: u8 = 0x10;
pub const VALUE_DOUBLE: u8 = 0x11;
pub const VALUE_METHOD_TYPE: u8 = 0x15;
pub const VALUE_METHOD_HANDLE: u8 = 0x16;
pub const VALUE_STRING: u8 = 0x17;
pub const VALUE_TYPE: u8 = 0x18;
pub const VALUE_FIELD: u8 = 0x19;
pub const VALUE_METHOD: u8 = 0x1a;
pub const VALUE_ENUM: u8 = 0x1b;
pub const VALUE_ARRAY: u8 = 0x1c;
pub const VALUE_ANNOTATION: u8 = 0x1d;
pub const VALUE_NULL: u8 = 0x1e;
pub const VALUE_BOOLEAN: u8 = 0x1f;

// Annotation visibility
pub const VISIBILITY_BUILD: u8 = 0x00;
pub const VISIBILITY_RUNTIME: u8 = 0x01;
pub const VISIBILITY_SYSTEM: u8 = 0x02;

// Map item types
pub const TYPE_CALL_SITE_ID_ITEM: u16 = 0x0007;
pub const TYPE_METHOD_HANDLE_ITEM: u16 = 0x0008;

#[derive(Debug, Clone, Copy)]
pub struct DexHeader {
    pub version: u32,
    pub file_size: u32,
    pub header_size: u32,
    pub map_off: u32,
    pub string_ids_size: u32,
    pub string_ids_off: u32,
    pub type_ids_size: u32,
    pub type_ids_off: u32,
    pub proto_ids_size: u32,
    pub proto_ids_off: u32,
    pub field_ids_size: u32,
    pub field_ids_off: u32,
    pub method_ids_size: u32,
    pub method_ids_off: u32,
    pub class_defs_size: u32,
    pub class_defs_off: u32,
    pub call_site_ids_size: u32,
    pub call_site_ids_off: u32,
    pub method_handles_size: u32,
    pub method_handles_off: u32,
    pub container_size: u32,
    pub header_offset: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct ClassDef {
    pub class_idx: u32,
    pub access_flags: u32,
    pub superclass_idx: u32,
    pub interfaces_off: u32,
    pub source_file_idx: u32,
    pub annotations_off: u32,
    pub class_data_off: u32,
    pub static_values_off: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct FieldId {
    pub class_idx: u16,
    pub type_idx: u16,
    pub name_idx: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct MethodId {
    pub class_idx: u16,
    pub proto_idx: u16,
    pub name_idx: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct ProtoId {
    pub shorty_idx: u32,
    pub return_type_idx: u32,
    pub parameters_off: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct MethodHandleItem {
    pub kind: u16,
    pub field_or_method_id: u16,
}

#[derive(Debug, Clone)]
pub struct EncodedField {
    pub field_idx: u32,
    pub access_flags: u32,
}

#[derive(Debug, Clone)]
pub struct EncodedMethod {
    pub method_idx: u32,
    pub access_flags: u32,
    pub code_off: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ClassData {
    pub static_fields: Vec<EncodedField>,
    pub instance_fields: Vec<EncodedField>,
    pub direct_methods: Vec<EncodedMethod>,
    pub virtual_methods: Vec<EncodedMethod>,
}

#[derive(Debug, Clone)]
pub struct TryItem {
    pub start_addr: u32,
    pub insn_count: u16,
    pub handler_idx: usize,
}

#[derive(Debug, Clone)]
pub struct CatchHandler {
    pub handlers: Vec<(u32, u32)>, // (type_idx, addr)
    pub catch_all_addr: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct CodeItem {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub debug_info_off: u32,
    pub insns: Vec<u16>,
    pub tries: Vec<TryItem>,
    pub handlers: Vec<CatchHandler>,
}

#[derive(Debug, Clone)]
pub struct AnnotationElement {
    pub name_idx: u32,
    pub value: EncodedValue,
}

#[derive(Debug, Clone)]
pub struct EncodedAnnotation {
    pub type_idx: u32,
    pub elements: Vec<AnnotationElement>,
}

#[derive(Debug, Clone)]
pub struct AnnotationItem {
    pub visibility: u8,
    pub annotation: EncodedAnnotation,
}

#[derive(Debug, Clone)]
pub enum EncodedValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    MethodType(u32),
    MethodHandle(u32),
    String(u32),
    Type(u32),
    Field(u32),
    Method(u32),
    Enum(u32),
    Array(Vec<EncodedValue>),
    Annotation(EncodedAnnotation),
    Null,
    Boolean(bool),
}

#[derive(Debug, Clone, Default)]
pub struct AnnotationsDirectory {
    pub class_annotations: Vec<AnnotationItem>,
    pub field_annotations: Vec<(u32, Vec<AnnotationItem>)>,
    pub method_annotations: Vec<(u32, Vec<AnnotationItem>)>,
    pub param_annotations: Vec<(u32, Vec<Vec<AnnotationItem>>)>,
}

#[derive(Debug, Clone)]
pub enum DebugEvent {
    Line(u32),
    PrologueEnd,
    EpilogueBegin,
    SetFile(Option<u32>),
    StartLocal {
        reg: u16,
        name_idx: Option<u32>,
        type_idx: Option<u32>,
        sig_idx: Option<u32>,
    },
    EndLocal {
        reg: u16,
    },
    RestartLocal {
        reg: u16,
    },
}

#[derive(Debug, Clone, Default)]
pub struct DebugInfo {
    pub parameter_names: Vec<Option<u32>>,
    pub events: Vec<(u32, DebugEvent)>, // (code_addr, event)
}

/// Zero-copy DEX 035-041 reader (supports single DEX and v041 multi-DEX containers).
pub struct DexFile<'a> {
    /// Full container slice (in DEX v041 containers, all offsets are relative to the container start!).
    pub data: &'a [u8],
    pub header: DexHeader,
}

impl<'a> DexFile<'a> {
    /// Parses one or more DEX files from a raw buffer (handles DEX v041 multi-DEX containers!).
    pub fn parse_container(data: &'a [u8]) -> Result<Vec<Self>> {
        if data.len() < 8 {
            return Err(ApktoolError::msg("Invalid DEX file: too small"));
        }
        if &data[0..4] == b"dey\n" {
            return Err(ApktoolError::msg(
                "Cannot disassemble an odex file without deodexing it",
            ));
        }

        let mut files = Vec::new();
        let mut header_off = 0usize;

        while header_off < data.len() {
            let dex = Self::parse_at(data, header_off)?;
            let next_off = if dex.header.version >= 41 && dex.header.container_size as usize > 0 {
                header_off + dex.header.file_size as usize
            } else {
                data.len()
            };
            files.push(dex);
            if next_off <= header_off || next_off >= data.len() {
                break;
            }
            header_off = next_off;
        }
        Ok(files)
    }

    pub fn parse_at(data: &'a [u8], header_off: usize) -> Result<Self> {
        if header_off + 0x70 > data.len() {
            return Err(ApktoolError::msg("Invalid DEX header: truncated"));
        }
        let magic = &data[header_off..header_off + 8];
        if &magic[0..4] != b"dex\n" || magic[7] != 0 {
            return Err(ApktoolError::msg("Invalid DEX magic"));
        }
        let ver_str = std::str::from_utf8(&magic[4..7])
            .map_err(|_| ApktoolError::msg("Invalid DEX version"))?;
        let version: u32 = ver_str
            .parse()
            .map_err(|_| ApktoolError::msg(format!("Invalid DEX version: {ver_str}")))?;

        let endian_tag = read_u32(data, header_off + 40);
        if endian_tag != 0x1234_5678 {
            return Err(ApktoolError::msg(format!(
                "Unsupported DEX endian tag: 0x{endian_tag:08x}"
            )));
        }

        let file_size = read_u32(data, header_off + 32);
        let header_size = read_u32(data, header_off + 36);
        let map_off = read_u32(data, header_off + 52);
        let string_ids_size = read_u32(data, header_off + 56);
        let string_ids_off = read_u32(data, header_off + 60);
        let type_ids_size = read_u32(data, header_off + 64);
        let type_ids_off = read_u32(data, header_off + 68);
        let proto_ids_size = read_u32(data, header_off + 72);
        let proto_ids_off = read_u32(data, header_off + 76);
        let field_ids_size = read_u32(data, header_off + 80);
        let field_ids_off = read_u32(data, header_off + 84);
        let method_ids_size = read_u32(data, header_off + 88);
        let method_ids_off = read_u32(data, header_off + 92);
        let class_defs_size = read_u32(data, header_off + 96);
        let class_defs_off = read_u32(data, header_off + 100);

        let (container_size, header_offset) =
            if version >= 41 && header_size >= 0x78 && header_off + 0x78 <= data.len() {
                (
                    read_u32(data, header_off + 112),
                    read_u32(data, header_off + 116),
                )
            } else {
                (file_size, header_off as u32)
            };

        // Locate call_site_ids & method_handles from map_list if present
        let mut call_site_ids_size = 0;
        let mut call_site_ids_off = 0;
        let mut method_handles_size = 0;
        let mut method_handles_off = 0;
        if map_off != 0 && (map_off as usize) + 4 <= data.len() {
            let map_count = read_u32(data, map_off as usize) as usize;
            let mut mp = map_off as usize + 4;
            for _ in 0..map_count {
                if mp + 12 > data.len() {
                    break;
                }
                let item_type = read_u16(data, mp);
                let size = read_u32(data, mp + 4);
                let off = read_u32(data, mp + 8);
                match item_type {
                    TYPE_CALL_SITE_ID_ITEM => {
                        call_site_ids_size = size;
                        call_site_ids_off = off;
                    }
                    TYPE_METHOD_HANDLE_ITEM => {
                        method_handles_size = size;
                        method_handles_off = off;
                    }
                    _ => {}
                }
                mp += 12;
            }
        }

        Ok(Self {
            data,
            header: DexHeader {
                version,
                file_size,
                header_size,
                map_off,
                string_ids_size,
                string_ids_off,
                type_ids_size,
                type_ids_off,
                proto_ids_size,
                proto_ids_off,
                field_ids_size,
                field_ids_off,
                method_ids_size,
                method_ids_off,
                class_defs_size,
                class_defs_off,
                call_site_ids_size,
                call_site_ids_off,
                method_handles_size,
                method_handles_off,
                container_size,
                header_offset,
            },
        })
    }

    /// Maps DEX version to Android API level (matching `dexlib2` `Opcodes.forDexVersion`).
    pub fn inferred_api_level(&self) -> u32 {
        match self.header.version {
            35 => 15,
            37 => 24,
            38 => 26,
            39 => 28,
            40 => 30,
            41 => 35,
            _ => 15,
        }
    }

    pub fn string_mutf8(&self, idx: u32) -> &'a [u8] {
        if idx >= self.header.string_ids_size {
            return b"";
        }
        let off_pos = self.header.string_ids_off as usize + (idx as usize) * 4;
        if off_pos + 4 > self.data.len() {
            return b"";
        }
        let mut pos = read_u32(self.data, off_pos) as usize;
        if pos >= self.data.len() {
            return b"";
        }
        let _utf16_len = read_uleb128(self.data, &mut pos);
        let start = pos;
        let end = self.data[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|rel| start + rel)
            .unwrap_or(self.data.len());
        &self.data[start..end]
    }

    pub fn string(&self, idx: u32) -> String {
        decode_mutf8(self.string_mutf8(idx))
    }

    pub fn type_name(&self, idx: u32) -> String {
        if idx >= self.header.type_ids_size {
            return String::new();
        }
        let pos = self.header.type_ids_off as usize + (idx as usize) * 4;
        if pos + 4 > self.data.len() {
            return String::new();
        }
        let str_idx = read_u32(self.data, pos);
        self.string(str_idx)
    }

    pub fn proto_id(&self, idx: u32) -> Option<ProtoId> {
        if idx >= self.header.proto_ids_size {
            return None;
        }
        let pos = self.header.proto_ids_off as usize + (idx as usize) * 12;
        if pos + 12 > self.data.len() {
            return None;
        }
        Some(ProtoId {
            shorty_idx: read_u32(self.data, pos),
            return_type_idx: read_u32(self.data, pos + 4),
            parameters_off: read_u32(self.data, pos + 8),
        })
    }

    pub fn type_list(&self, off: u32) -> Vec<u16> {
        if off == 0 || (off as usize) + 4 > self.data.len() {
            return Vec::new();
        }
        let count = read_u32(self.data, off as usize) as usize;
        let start = off as usize + 4;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let p = start + i * 2;
            if p + 2 > self.data.len() {
                break;
            }
            out.push(read_u16(self.data, p));
        }
        out
    }

    pub fn format_proto(&self, proto_idx: u32) -> String {
        let Some(p) = self.proto_id(proto_idx) else {
            return "()V".to_string();
        };
        let mut out = String::with_capacity(32);
        out.push('(');
        for t in self.type_list(p.parameters_off) {
            out.push_str(&self.type_name(t as u32));
        }
        out.push(')');
        out.push_str(&self.type_name(p.return_type_idx));
        out
    }

    pub fn field_id(&self, idx: u32) -> Option<FieldId> {
        if idx >= self.header.field_ids_size {
            return None;
        }
        let pos = self.header.field_ids_off as usize + (idx as usize) * 8;
        if pos + 8 > self.data.len() {
            return None;
        }
        Some(FieldId {
            class_idx: read_u16(self.data, pos),
            type_idx: read_u16(self.data, pos + 2),
            name_idx: read_u32(self.data, pos + 4),
        })
    }

    pub fn format_field(&self, idx: u32) -> String {
        let Some(f) = self.field_id(idx) else {
            return String::new();
        };
        format!(
            "{}->{}:{}",
            self.type_name(f.class_idx as u32),
            self.string(f.name_idx),
            self.type_name(f.type_idx as u32)
        )
    }

    pub fn method_id(&self, idx: u32) -> Option<MethodId> {
        if idx >= self.header.method_ids_size {
            return None;
        }
        let pos = self.header.method_ids_off as usize + (idx as usize) * 8;
        if pos + 8 > self.data.len() {
            return None;
        }
        Some(MethodId {
            class_idx: read_u16(self.data, pos),
            proto_idx: read_u16(self.data, pos + 2),
            name_idx: read_u32(self.data, pos + 4),
        })
    }

    pub fn format_method(&self, idx: u32) -> String {
        let Some(m) = self.method_id(idx) else {
            return String::new();
        };
        format!(
            "{}->{}{}",
            self.type_name(m.class_idx as u32),
            self.string(m.name_idx),
            self.format_proto(m.proto_idx as u32)
        )
    }

    pub fn method_handle(&self, idx: u32) -> Option<MethodHandleItem> {
        if idx >= self.header.method_handles_size {
            return None;
        }
        let pos = self.header.method_handles_off as usize + (idx as usize) * 8;
        if pos + 8 > self.data.len() {
            return None;
        }
        Some(MethodHandleItem {
            kind: read_u16(self.data, pos),
            field_or_method_id: read_u16(self.data, pos + 4),
        })
    }

    pub fn call_site(&self, idx: u32) -> Option<Vec<EncodedValue>> {
        if idx >= self.header.call_site_ids_size {
            return None;
        }
        let pos = self.header.call_site_ids_off as usize + (idx as usize) * 4;
        if pos + 4 > self.data.len() {
            return None;
        }
        let off = read_u32(self.data, pos);
        self.read_encoded_array(off).ok()
    }

    pub fn class_def(&self, idx: u32) -> Option<ClassDef> {
        if idx >= self.header.class_defs_size {
            return None;
        }
        let pos = self.header.class_defs_off as usize + (idx as usize) * 32;
        if pos + 32 > self.data.len() {
            return None;
        }
        Some(ClassDef {
            class_idx: read_u32(self.data, pos),
            access_flags: read_u32(self.data, pos + 4),
            superclass_idx: read_u32(self.data, pos + 8),
            interfaces_off: read_u32(self.data, pos + 12),
            source_file_idx: read_u32(self.data, pos + 16),
            annotations_off: read_u32(self.data, pos + 20),
            class_data_off: read_u32(self.data, pos + 24),
            static_values_off: read_u32(self.data, pos + 28),
        })
    }

    pub fn read_class_data(&self, off: u32) -> Result<ClassData> {
        if off == 0 {
            return Ok(ClassData::default());
        }
        let mut pos = off as usize;
        let static_fields_size = read_uleb128(self.data, &mut pos)
            .ok_or_else(|| ApktoolError::msg("Truncated class_data"))?
            as usize;
        let instance_fields_size = read_uleb128(self.data, &mut pos)
            .ok_or_else(|| ApktoolError::msg("Truncated class_data"))?
            as usize;
        let direct_methods_size = read_uleb128(self.data, &mut pos)
            .ok_or_else(|| ApktoolError::msg("Truncated class_data"))?
            as usize;
        let virtual_methods_size = read_uleb128(self.data, &mut pos)
            .ok_or_else(|| ApktoolError::msg("Truncated class_data"))?
            as usize;

        let read_fields = |count: usize, pos: &mut usize| -> Result<Vec<EncodedField>> {
            let mut out = Vec::with_capacity(count);
            let mut idx = 0u32;
            for _ in 0..count {
                let diff = read_uleb128(self.data, pos)
                    .ok_or_else(|| ApktoolError::msg("Truncated encoded_field"))?;
                let flags = read_uleb128(self.data, pos)
                    .ok_or_else(|| ApktoolError::msg("Truncated encoded_field"))?;
                idx = idx.wrapping_add(diff);
                out.push(EncodedField {
                    field_idx: idx,
                    access_flags: flags,
                });
            }
            Ok(out)
        };

        let read_methods = |count: usize, pos: &mut usize| -> Result<Vec<EncodedMethod>> {
            let mut out = Vec::with_capacity(count);
            let mut idx = 0u32;
            for _ in 0..count {
                let diff = read_uleb128(self.data, pos)
                    .ok_or_else(|| ApktoolError::msg("Truncated encoded_method"))?;
                let flags = read_uleb128(self.data, pos)
                    .ok_or_else(|| ApktoolError::msg("Truncated encoded_method"))?;
                let code_off = read_uleb128(self.data, pos)
                    .ok_or_else(|| ApktoolError::msg("Truncated encoded_method"))?;
                idx = idx.wrapping_add(diff);
                out.push(EncodedMethod {
                    method_idx: idx,
                    access_flags: flags,
                    code_off,
                });
            }
            Ok(out)
        };

        let static_fields = read_fields(static_fields_size, &mut pos)?;
        let instance_fields = read_fields(instance_fields_size, &mut pos)?;
        let direct_methods = read_methods(direct_methods_size, &mut pos)?;
        let virtual_methods = read_methods(virtual_methods_size, &mut pos)?;

        Ok(ClassData {
            static_fields,
            instance_fields,
            direct_methods,
            virtual_methods,
        })
    }

    pub fn read_code_item(&self, off: u32) -> Result<CodeItem> {
        let p = off as usize;
        if p + 16 > self.data.len() {
            return Err(ApktoolError::msg("Truncated code_item"));
        }
        let registers_size = read_u16(self.data, p);
        let ins_size = read_u16(self.data, p + 2);
        let outs_size = read_u16(self.data, p + 4);
        let tries_size = read_u16(self.data, p + 6) as usize;
        let debug_info_off = read_u32(self.data, p + 8);
        let insns_size = read_u32(self.data, p + 12) as usize;

        let insns_start = p + 16;
        let insns_end = insns_start + insns_size * 2;
        if insns_end > self.data.len() {
            return Err(ApktoolError::msg("Truncated code_item insns"));
        }
        let mut insns = Vec::with_capacity(insns_size);
        for chunk in self.data[insns_start..insns_end].as_chunks::<2>().0 {
            insns.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }

        let mut tries = Vec::new();
        let mut handlers = Vec::new();
        if tries_size > 0 {
            let mut tries_pos = insns_end;
            if insns_size % 2 == 1 {
                tries_pos += 2; // 4-byte padding
            }
            let handlers_base = tries_pos + tries_size * 8;
            if handlers_base > self.data.len() {
                return Err(ApktoolError::msg("Truncated try_items"));
            }

            // Parse encoded_catch_handler_list and map relative byte offsets -> handler index
            let mut hpos = handlers_base;
            let handlers_count = read_uleb128(self.data, &mut hpos).unwrap_or(0) as usize;
            let mut offset_to_idx: Vec<(usize, usize)> = Vec::with_capacity(handlers_count);
            for idx in 0..handlers_count {
                let rel_off = hpos - handlers_base;
                offset_to_idx.push((rel_off, idx));
                let size = read_sleb128(self.data, &mut hpos).unwrap_or(0);
                let abs_size = size.unsigned_abs() as usize;
                let mut pairs = Vec::with_capacity(abs_size);
                for _ in 0..abs_size {
                    let type_idx = read_uleb128(self.data, &mut hpos).unwrap_or(0);
                    let addr = read_uleb128(self.data, &mut hpos).unwrap_or(0);
                    pairs.push((type_idx, addr));
                }
                let catch_all_addr = if size <= 0 {
                    read_uleb128(self.data, &mut hpos)
                } else {
                    None
                };
                handlers.push(CatchHandler {
                    handlers: pairs,
                    catch_all_addr,
                });
            }

            for i in 0..tries_size {
                let tp = tries_pos + i * 8;
                let start_addr = read_u32(self.data, tp);
                let insn_count = read_u16(self.data, tp + 4);
                let handler_off = read_u16(self.data, tp + 6) as usize;
                if let Some(&(_, h_idx)) = offset_to_idx.iter().find(|&&(o, _)| o == handler_off) {
                    tries.push(TryItem {
                        start_addr,
                        insn_count,
                        handler_idx: h_idx,
                    });
                }
            }
        }

        Ok(CodeItem {
            registers_size,
            ins_size,
            outs_size,
            debug_info_off,
            insns,
            tries,
            handlers,
        })
    }

    pub fn read_debug_info(&self, off: u32) -> DebugInfo {
        let mut info = DebugInfo::default();
        if off == 0 || (off as usize) >= self.data.len() {
            return info;
        }
        let mut pos = off as usize;
        let Some(mut line) = read_uleb128(self.data, &mut pos) else {
            return info;
        };
        let Some(params_size) = read_uleb128(self.data, &mut pos) else {
            return info;
        };
        for _ in 0..params_size {
            let idx = read_uleb128p1(self.data, &mut pos).unwrap_or(-1);
            info.parameter_names
                .push(if idx < 0 { None } else { Some(idx as u32) });
        }

        let mut addr: u32 = 0;
        while pos < self.data.len() {
            let op = self.data[pos];
            pos += 1;
            match op {
                0x00 => break, // DBG_END_SEQUENCE
                0x01 => {
                    // DBG_ADVANCE_PC
                    if let Some(d) = read_uleb128(self.data, &mut pos) {
                        addr = addr.wrapping_add(d);
                    }
                }
                0x02 => {
                    // DBG_ADVANCE_LINE
                    if let Some(d) = read_sleb128(self.data, &mut pos) {
                        line = line.wrapping_add(d as u32);
                    }
                }
                0x03 => {
                    // DBG_START_LOCAL
                    let reg = read_uleb128(self.data, &mut pos).unwrap_or(0) as u16;
                    let name_idx = read_uleb128p1(self.data, &mut pos).unwrap_or(-1);
                    let type_idx = read_uleb128p1(self.data, &mut pos).unwrap_or(-1);
                    info.events.push((
                        addr,
                        DebugEvent::StartLocal {
                            reg,
                            name_idx: (name_idx >= 0).then_some(name_idx as u32),
                            type_idx: (type_idx >= 0).then_some(type_idx as u32),
                            sig_idx: None,
                        },
                    ));
                }
                0x04 => {
                    // DBG_START_LOCAL_EXTENDED
                    let reg = read_uleb128(self.data, &mut pos).unwrap_or(0) as u16;
                    let name_idx = read_uleb128p1(self.data, &mut pos).unwrap_or(-1);
                    let type_idx = read_uleb128p1(self.data, &mut pos).unwrap_or(-1);
                    let sig_idx = read_uleb128p1(self.data, &mut pos).unwrap_or(-1);
                    info.events.push((
                        addr,
                        DebugEvent::StartLocal {
                            reg,
                            name_idx: (name_idx >= 0).then_some(name_idx as u32),
                            type_idx: (type_idx >= 0).then_some(type_idx as u32),
                            sig_idx: (sig_idx >= 0).then_some(sig_idx as u32),
                        },
                    ));
                }
                0x05 => {
                    // DBG_END_LOCAL
                    let reg = read_uleb128(self.data, &mut pos).unwrap_or(0) as u16;
                    info.events.push((addr, DebugEvent::EndLocal { reg }));
                }
                0x06 => {
                    // DBG_RESTART_LOCAL
                    let reg = read_uleb128(self.data, &mut pos).unwrap_or(0) as u16;
                    info.events.push((addr, DebugEvent::RestartLocal { reg }));
                }
                0x07 => {
                    // DBG_SET_PROLOGUE_END
                    info.events.push((addr, DebugEvent::PrologueEnd));
                }
                0x08 => {
                    // DBG_SET_EPILOGUE_BEGIN
                    info.events.push((addr, DebugEvent::EpilogueBegin));
                }
                0x09 => {
                    // DBG_SET_FILE
                    let name_idx = read_uleb128p1(self.data, &mut pos).unwrap_or(-1);
                    info.events.push((
                        addr,
                        DebugEvent::SetFile((name_idx >= 0).then_some(name_idx as u32)),
                    ));
                }
                special => {
                    let adj = (special - 0x0a) as i32;
                    line = line.wrapping_add((-4 + (adj % 15)) as u32);
                    addr = addr.wrapping_add((adj / 15) as u32);
                    info.events.push((addr, DebugEvent::Line(line)));
                }
            }
        }
        info
    }

    pub fn read_encoded_array(&self, off: u32) -> Result<Vec<EncodedValue>> {
        if off == 0 {
            return Ok(Vec::new());
        }
        let mut pos = off as usize;
        self.parse_encoded_array(&mut pos)
    }

    fn parse_encoded_array(&self, pos: &mut usize) -> Result<Vec<EncodedValue>> {
        let size = read_uleb128(self.data, pos)
            .ok_or_else(|| ApktoolError::msg("Truncated encoded_array"))?
            as usize;
        let mut vals = Vec::with_capacity(size);
        for _ in 0..size {
            vals.push(self.parse_encoded_value(pos)?);
        }
        Ok(vals)
    }

    fn parse_encoded_annotation(&self, pos: &mut usize) -> Result<EncodedAnnotation> {
        let type_idx = read_uleb128(self.data, pos)
            .ok_or_else(|| ApktoolError::msg("Truncated encoded_annotation"))?;
        let size = read_uleb128(self.data, pos)
            .ok_or_else(|| ApktoolError::msg("Truncated encoded_annotation"))?
            as usize;
        let mut elements = Vec::with_capacity(size);
        for _ in 0..size {
            let name_idx = read_uleb128(self.data, pos)
                .ok_or_else(|| ApktoolError::msg("Truncated annotation_element"))?;
            let value = self.parse_encoded_value(pos)?;
            elements.push(AnnotationElement { name_idx, value });
        }
        Ok(EncodedAnnotation { type_idx, elements })
    }

    fn parse_encoded_value(&self, pos: &mut usize) -> Result<EncodedValue> {
        let header = *self
            .data
            .get(*pos)
            .ok_or_else(|| ApktoolError::msg("Truncated encoded_value"))?;
        *pos += 1;
        let val_type = header & 0x1F;
        let val_arg = (header >> 5) as usize;
        let byte_count = val_arg + 1;

        Ok(match val_type {
            VALUE_BYTE => {
                let b = *self
                    .data
                    .get(*pos)
                    .ok_or_else(|| ApktoolError::msg("Truncated VALUE_BYTE"))?;
                *pos += 1;
                EncodedValue::Byte(b as i8)
            }
            VALUE_SHORT => EncodedValue::Short(self.read_signed_int(pos, byte_count)? as i16),
            VALUE_CHAR => EncodedValue::Char(self.read_unsigned_int(pos, byte_count)? as u16),
            VALUE_INT => EncodedValue::Int(self.read_signed_int(pos, byte_count)? as i32),
            VALUE_LONG => EncodedValue::Long(self.read_signed_int(pos, byte_count)?),
            VALUE_FLOAT => {
                let bits = self.read_right_zero_extended_u32(pos, byte_count)?;
                EncodedValue::Float(f32::from_bits(bits))
            }
            VALUE_DOUBLE => {
                let bits = self.read_right_zero_extended_u64(pos, byte_count)?;
                EncodedValue::Double(f64::from_bits(bits))
            }
            VALUE_METHOD_TYPE => {
                EncodedValue::MethodType(self.read_unsigned_int(pos, byte_count)? as u32)
            }
            VALUE_METHOD_HANDLE => {
                EncodedValue::MethodHandle(self.read_unsigned_int(pos, byte_count)? as u32)
            }
            VALUE_STRING => EncodedValue::String(self.read_unsigned_int(pos, byte_count)? as u32),
            VALUE_TYPE => EncodedValue::Type(self.read_unsigned_int(pos, byte_count)? as u32),
            VALUE_FIELD => EncodedValue::Field(self.read_unsigned_int(pos, byte_count)? as u32),
            VALUE_METHOD => EncodedValue::Method(self.read_unsigned_int(pos, byte_count)? as u32),
            VALUE_ENUM => EncodedValue::Enum(self.read_unsigned_int(pos, byte_count)? as u32),
            VALUE_ARRAY => EncodedValue::Array(self.parse_encoded_array(pos)?),
            VALUE_ANNOTATION => EncodedValue::Annotation(self.parse_encoded_annotation(pos)?),
            VALUE_NULL => EncodedValue::Null,
            VALUE_BOOLEAN => EncodedValue::Boolean(val_arg != 0),
            other => {
                return Err(ApktoolError::msg(format!(
                    "Unknown DEX encoded_value type: 0x{other:02x}"
                )));
            }
        })
    }

    fn read_signed_int(&self, pos: &mut usize, count: usize) -> Result<i64> {
        if *pos + count > self.data.len() || count > 8 {
            return Err(ApktoolError::msg("Truncated signed encoded_value"));
        }
        let mut val: u64 = 0;
        for i in 0..count {
            val |= (self.data[*pos + i] as u64) << (i * 8);
        }
        *pos += count;
        // Sign-extend from count*8 bits
        let shift = 64 - count * 8;
        Ok(((val << shift) as i64) >> shift)
    }

    fn read_unsigned_int(&self, pos: &mut usize, count: usize) -> Result<u64> {
        if *pos + count > self.data.len() || count > 8 {
            return Err(ApktoolError::msg("Truncated unsigned encoded_value"));
        }
        let mut val: u64 = 0;
        for i in 0..count {
            val |= (self.data[*pos + i] as u64) << (i * 8);
        }
        *pos += count;
        Ok(val)
    }

    fn read_right_zero_extended_u32(&self, pos: &mut usize, count: usize) -> Result<u32> {
        if *pos + count > self.data.len() || count > 4 {
            return Err(ApktoolError::msg("Truncated float encoded_value"));
        }
        let mut bytes = [0u8; 4];
        bytes[4 - count..].copy_from_slice(&self.data[*pos..*pos + count]);
        *pos += count;
        Ok(u32::from_le_bytes(bytes))
    }

    fn read_right_zero_extended_u64(&self, pos: &mut usize, count: usize) -> Result<u64> {
        if *pos + count > self.data.len() || count > 8 {
            return Err(ApktoolError::msg("Truncated double encoded_value"));
        }
        let mut bytes = [0u8; 8];
        bytes[8 - count..].copy_from_slice(&self.data[*pos..*pos + count]);
        *pos += count;
        Ok(u64::from_le_bytes(bytes))
    }

    pub fn read_annotations_directory(&self, off: u32) -> Result<AnnotationsDirectory> {
        let mut dir = AnnotationsDirectory::default();
        if off == 0 || (off as usize) + 16 > self.data.len() {
            return Ok(dir);
        }
        let p = off as usize;
        let class_ann_off = read_u32(self.data, p);
        let fields_size = read_u32(self.data, p + 4) as usize;
        let methods_size = read_u32(self.data, p + 8) as usize;
        let params_size = read_u32(self.data, p + 12) as usize;

        if class_ann_off != 0 {
            dir.class_annotations = self.read_annotation_set(class_ann_off)?;
        }

        let mut cur = p + 16;
        for _ in 0..fields_size {
            if cur + 8 > self.data.len() {
                break;
            }
            let fid = read_u32(self.data, cur);
            let aoff = read_u32(self.data, cur + 4);
            cur += 8;
            dir.field_annotations
                .push((fid, self.read_annotation_set(aoff)?));
        }
        for _ in 0..methods_size {
            if cur + 8 > self.data.len() {
                break;
            }
            let mid = read_u32(self.data, cur);
            let aoff = read_u32(self.data, cur + 4);
            cur += 8;
            dir.method_annotations
                .push((mid, self.read_annotation_set(aoff)?));
        }
        for _ in 0..params_size {
            if cur + 8 > self.data.len() {
                break;
            }
            let mid = read_u32(self.data, cur);
            let ref_list_off = read_u32(self.data, cur + 4);
            cur += 8;
            if ref_list_off != 0 && (ref_list_off as usize) + 4 <= self.data.len() {
                let rp = ref_list_off as usize;
                let count = read_u32(self.data, rp) as usize;
                let mut sets = Vec::with_capacity(count);
                for i in 0..count {
                    let item_off = rp + 4 + i * 4;
                    if item_off + 4 > self.data.len() {
                        break;
                    }
                    let set_off = read_u32(self.data, item_off);
                    sets.push(self.read_annotation_set(set_off)?);
                }
                dir.param_annotations.push((mid, sets));
            }
        }
        Ok(dir)
    }

    fn read_annotation_set(&self, off: u32) -> Result<Vec<AnnotationItem>> {
        if off == 0 || (off as usize) + 4 > self.data.len() {
            return Ok(Vec::new());
        }
        let p = off as usize;
        let size = read_u32(self.data, p) as usize;
        let mut out = Vec::with_capacity(size);
        for i in 0..size {
            let entry_pos = p + 4 + i * 4;
            if entry_pos + 4 > self.data.len() {
                break;
            }
            let item_off = read_u32(self.data, entry_pos) as usize;
            if item_off >= self.data.len() {
                continue;
            }
            let visibility = self.data[item_off];
            let mut apos = item_off + 1;
            let annotation = self.parse_encoded_annotation(&mut apos)?;
            out.push(AnnotationItem {
                visibility,
                annotation,
            });
        }
        Ok(out)
    }
}

#[inline]
fn read_u16(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

#[inline]
fn read_u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

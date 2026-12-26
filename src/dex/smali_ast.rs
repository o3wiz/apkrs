/// Intermediate representation (IR) for parsed `.smali` classes, consumed by `DexWriter`.

#[derive(Debug, Clone)]
pub struct SmaliClass {
    pub descriptor: String,
    pub access_flags: u32,
    pub superclass: Option<String>,
    pub source_file: Option<String>,
    pub interfaces: Vec<String>,
    pub annotations: Vec<SmaliAnnotation>,
    pub fields: Vec<SmaliField>,
    pub methods: Vec<SmaliMethod>,
}

#[derive(Debug, Clone)]
pub struct SmaliField {
    pub name: String,
    pub descriptor: String,
    pub access_flags: u32,
    pub initial_value: Option<SmaliValue>,
    pub annotations: Vec<SmaliAnnotation>,
}

#[derive(Debug, Clone)]
pub struct SmaliMethod {
    pub name: String,
    pub params: Vec<String>,
    pub return_type: String,
    pub access_flags: u32,
    pub register_spec: Option<RegisterSpec>,
    pub param_infos: Vec<SmaliParam>,
    pub annotations: Vec<SmaliAnnotation>,
    pub items: Vec<MethodBodyItem>,
    pub has_code: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum RegisterSpec {
    Locals(u16),
    Registers(u16),
}

#[derive(Debug, Clone)]
pub struct SmaliParam {
    pub reg: RegRef,
    pub name: Option<String>,
    pub annotations: Vec<SmaliAnnotation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegRef {
    V(u16),
    P(u16),
}

#[derive(Debug, Clone)]
pub struct SmaliAnnotation {
    pub visibility: u8,
    pub type_desc: String,
    pub elements: Vec<(String, SmaliValue)>,
}

#[derive(Debug, Clone)]
pub struct SmaliSubAnnotation {
    pub type_desc: String,
    pub elements: Vec<(String, SmaliValue)>,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct FieldRef {
    pub class_desc: String,
    pub name: String,
    pub type_desc: String,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct MethodRef {
    pub class_desc: String,
    pub name: String,
    pub params: Vec<String>,
    pub return_type: String,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct ProtoRef {
    pub params: Vec<String>,
    pub return_type: String,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub enum MethodHandleTarget {
    Field(FieldRef),
    Method(MethodRef),
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct MethodHandleRef {
    pub kind: u16,
    pub target: MethodHandleTarget,
}

#[derive(Debug, Clone)]
pub struct CallSiteRef {
    pub name: String,
    pub method_name: Vec<u8>, // MUTF-8
    pub method_type: ProtoRef,
    pub extra_args: Vec<SmaliValue>,
    pub bootstrap_kind: u16,
    pub bootstrap_method: MethodRef,
}

#[derive(Debug, Clone)]
pub enum SmaliValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    MethodType(ProtoRef),
    MethodHandle(MethodHandleRef),
    /// MUTF-8 bytes (without NUL terminator)
    String(Vec<u8>),
    Type(String),
    Field(FieldRef),
    Method(MethodRef),
    Enum(FieldRef),
    Array(Vec<SmaliValue>),
    Annotation(SmaliSubAnnotation),
    Null,
    Boolean(bool),
}

#[derive(Debug, Clone)]
pub enum MethodBodyItem {
    Label(String),
    Instruction(SmaliInstr),
    PackedSwitchPayload {
        first_key: i32,
        targets: Vec<String>,
    },
    SparseSwitchPayload {
        entries: Vec<(i32, String)>,
    },
    ArrayDataPayload {
        element_width: u16,
        bytes: Vec<u8>,
    },
    Catch {
        exception_type: Option<String>, // None = .catchall
        start_label: String,
        end_label: String,
        handler_label: String,
    },
    Line(u32),
    Prologue,
    Epilogue,
    SourceFile(Vec<u8>),
    StartLocal {
        reg: RegRef,
        name: Option<Vec<u8>>,
        type_desc: Option<String>,
        sig: Option<Vec<u8>>,
    },
    EndLocal(RegRef),
    RestartLocal(RegRef),
}

#[derive(Debug, Clone)]
pub enum InstrOperand {
    None,
    Reg1(RegRef),
    Reg2(RegRef, RegRef),
    Reg3(RegRef, RegRef, RegRef),
    RegLit(RegRef, i64),
    Reg2Lit(RegRef, RegRef, i32),
    Label(String),
    RegLabel(RegRef, String),
    Reg2Label(RegRef, RegRef, String),
    RegString(RegRef, Vec<u8>),
    RegType(RegRef, String),
    Reg2Type(RegRef, RegRef, String),
    RegField(RegRef, FieldRef),
    Reg2Field(RegRef, RegRef, FieldRef),
    RegProto(RegRef, ProtoRef),
    RegMethodHandle(RegRef, MethodHandleRef),
    RegListType(Vec<RegRef>, String),
    RegRangeType(Option<(RegRef, RegRef)>, String),
    RegListMethod(Vec<RegRef>, MethodRef),
    RegRangeMethod(Option<(RegRef, RegRef)>, MethodRef),
    RegListMethodProto(Vec<RegRef>, MethodRef, ProtoRef),
    RegRangeMethodProto(Option<(RegRef, RegRef)>, MethodRef, ProtoRef),
    RegListCallSite(Vec<RegRef>, CallSiteRef),
    RegRangeCallSite(Option<(RegRef, RegRef)>, CallSiteRef),
}

#[derive(Debug, Clone)]
pub struct SmaliInstr {
    pub opcode: u8,
    pub operand: InstrOperand,
}

/// Computes `ins_size` (number of incoming argument register words) for a method.
pub fn compute_ins_size(params: &[String], is_static: bool) -> u16 {
    let mut ins = if is_static { 0u16 } else { 1u16 };
    for p in params {
        ins += if p == "J" || p == "D" { 2 } else { 1 };
    }
    ins
}

/// Splits a DEX parameter descriptor list like `ILjava/lang/String;[I` into individual type descriptors.
pub fn split_param_types(params_str: &str) -> Result<Vec<String>, String> {
    let bytes = params_str.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i] == b'[' {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(format!("Truncated array type descriptor in: {params_str}"));
        }
        match bytes[i] {
            b'Z' | b'B' | b'S' | b'C' | b'I' | b'J' | b'F' | b'D' | b'V' => {
                i += 1;
            }
            b'L' => {
                let Some(semi_rel) = bytes[i..].iter().position(|&b| b == b';') else {
                    return Err(format!(
                        "Unterminated class type descriptor in: {params_str}"
                    ));
                };
                i += semi_rel + 1;
            }
            other => {
                return Err(format!(
                    "Invalid type descriptor char '{}' in: {params_str}",
                    other as char
                ));
            }
        }
        out.push(params_str[start..i].to_string());
    }
    Ok(out)
}

/// Computes the DEX shorty descriptor for a proto (e.g. `([Ljava/lang/String;)V` -> `"VL"`).
pub fn proto_shorty(params: &[String], return_type: &str) -> String {
    let mut s = String::with_capacity(1 + params.len());
    s.push(type_to_shorty(return_type));
    for p in params {
        s.push(type_to_shorty(p));
    }
    s
}

#[inline]
fn type_to_shorty(desc: &str) -> char {
    match desc.as_bytes().first().copied().unwrap_or(b'V') {
        b'[' | b'L' => 'L',
        b => b as char,
    }
}

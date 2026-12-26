use std::collections::BTreeMap;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::dex::mutf8::{write_smali_escaped_char, write_smali_escaped_string};
use crate::dex::opcodes::{
    ACC_STATIC, AccessContext, InstrFormat, OPCODES, RefType, method_handle_type_name,
    write_access_flags,
};
use crate::dex::reader::{
    AnnotationItem, ClassDef, CodeItem, DebugEvent, DexFile, EncodedAnnotation, EncodedValue,
    NO_INDEX, VISIBILITY_BUILD, VISIBILITY_RUNTIME, VISIBILITY_SYSTEM,
};
use crate::error::Result;

/// Disassembles all classes in `dex` into `smali_dir` in parallel using Rayon!
pub fn disassemble_dex_file(dex: &DexFile<'_>, smali_dir: &Path, debug_mode: bool) -> Result<()> {
    fs::create_dir_all(smali_dir)?;

    let class_count = dex.header.class_defs_size;
    if class_count == 0 {
        return Ok(());
    }

    // Pre-compute deterministic, case-insensitive-safe file paths (handles macOS/Windows ProGuard collisions like La/a; vs La/A;)
    // and collect unique parent directories to create once.
    let mut seen_lower: FxHashSet<String> =
        FxHashSet::with_capacity_and_hasher(class_count as usize, Default::default());
    let mut dirs_to_create: FxHashSet<PathBuf> = FxHashSet::default();
    let mut tasks: Vec<(ClassDef, PathBuf)> = Vec::with_capacity(class_count as usize);

    for idx in 0..class_count {
        let Some(cdef) = dex.class_def(idx) else {
            continue;
        };
        let desc = dex.type_name(cdef.class_idx);
        let rel_path = class_descriptor_to_rel_path(&desc, &mut seen_lower);
        let full_path = smali_dir.join(&rel_path);
        if let Some(parent) = full_path.parent() {
            dirs_to_create.insert(parent.to_path_buf());
        }
        tasks.push((cdef, full_path));
    }

    for dir in dirs_to_create {
        fs::create_dir_all(&dir)?;
    }

    // Disassemble and write every class IN PARALLEL across all Rayon workers with reused buffers!
    tasks.into_par_iter().try_for_each_init(
        || String::with_capacity(16384),
        |buf, (cdef, out_path)| -> Result<()> {
            buf.clear();
            disassemble_class_into(dex, &cdef, debug_mode, buf)?;
            fs::write(&out_path, buf.as_bytes())?;
            Ok(())
        },
    )?;

    Ok(())
}

fn class_descriptor_to_rel_path(desc: &str, seen_lower: &mut FxHashSet<String>) -> PathBuf {
    let trimmed = desc
        .strip_prefix('L')
        .unwrap_or(desc)
        .strip_suffix(';')
        .unwrap_or(desc);

    let mut sanitized_parts: Vec<String> = Vec::new();
    for part in trimmed.split('/') {
        let clean = if part.is_empty() || part == "." || part == ".." {
            format!("_{part}_")
        } else {
            part.replace(['\\', ':', '*', '?', '"', '<', '>', '|', '\0'], "_")
        };
        sanitized_parts.push(clean);
    }
    if sanitized_parts.is_empty() {
        sanitized_parts.push("Unnamed".to_string());
    }

    let base_rel = sanitized_parts.join("/");
    let candidate = format!("{base_rel}.smali");
    let lower = candidate.to_ascii_lowercase();
    if seen_lower.insert(lower) {
        return PathBuf::from(candidate);
    }
    let mut n = 1u32;
    loop {
        let alt = format!("{base_rel}.{n}.smali");
        let alt_lower = alt.to_ascii_lowercase();
        if seen_lower.insert(alt_lower) {
            return PathBuf::from(alt);
        }
        n += 1;
    }
}

pub fn disassemble_class(dex: &DexFile<'_>, cdef: &ClassDef, debug_mode: bool) -> Result<String> {
    let mut out = String::with_capacity(2048);
    disassemble_class_into(dex, cdef, debug_mode, &mut out)?;
    Ok(out)
}

pub fn disassemble_class_into(
    dex: &DexFile<'_>,
    cdef: &ClassDef,
    debug_mode: bool,
    out: &mut String,
) -> Result<()> {
    // .class
    out.push_str(".class ");
    write_access_flags(cdef.access_flags, AccessContext::Class, out);
    out.push_str(&dex.type_name(cdef.class_idx));
    out.push('\n');

    // .super
    if cdef.superclass_idx != NO_INDEX {
        out.push_str(".super ");
        out.push_str(&dex.type_name(cdef.superclass_idx));
        out.push('\n');
    }

    // .source (only emitted when debug_mode is enabled, matching baksmali!)
    if debug_mode && cdef.source_file_idx != NO_INDEX {
        out.push_str(".source ");
        write_smali_escaped_string(dex.string_mutf8(cdef.source_file_idx), out);
        out.push('\n');
    }

    // .implements
    let ifaces = dex.type_list(cdef.interfaces_off);
    if !ifaces.is_empty() {
        out.push_str("\n# interfaces\n");
        for iface in ifaces {
            out.push_str(".implements ");
            out.push_str(&dex.type_name(iface as u32));
            out.push('\n');
        }
    }

    // Annotations directory
    let ann_dir = dex.read_annotations_directory(cdef.annotations_off)?;
    let mut field_anns: FxHashMap<u32, &[AnnotationItem]> = FxHashMap::default();
    for (fid, list) in &ann_dir.field_annotations {
        field_anns.insert(*fid, list.as_slice());
    }
    let mut method_anns: FxHashMap<u32, &[AnnotationItem]> = FxHashMap::default();
    for (mid, list) in &ann_dir.method_annotations {
        method_anns.insert(*mid, list.as_slice());
    }
    let mut param_anns: FxHashMap<u32, &[Vec<AnnotationItem>]> = FxHashMap::default();
    for (mid, list) in &ann_dir.param_annotations {
        param_anns.insert(*mid, list.as_slice());
    }

    if !ann_dir.class_annotations.is_empty() {
        out.push_str("\n# annotations\n");
        for (i, ann) in ann_dir.class_annotations.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            write_annotation_item(dex, ann, "", out);
        }
    }

    // Class data & static values
    let class_data = dex.read_class_data(cdef.class_data_off)?;
    let static_values = dex.read_encoded_array(cdef.static_values_off)?;

    // Collect static fields written via sput* in <clinit> (matching baksmali ClassDefinition)
    let clinit_written_fields = collect_clinit_sput_fields(dex, &class_data.direct_methods);

    // Static fields
    if !class_data.static_fields.is_empty() {
        out.push_str("\n\n# static fields\n");
        for (i, f) in class_data.static_fields.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let init_val = static_values.get(i).filter(|val| {
                // Match baksmali: omit default static_value if static final field is assigned in <clinit>
                let is_final = (f.access_flags & crate::dex::opcodes::ACC_FINAL) != 0;
                !(is_final
                    && clinit_written_fields.contains(&f.field_idx)
                    && is_default_encoded_value(val))
            });
            let anns = field_anns.get(&f.field_idx).copied().unwrap_or(&[]);
            write_field(dex, f.field_idx, f.access_flags, init_val, anns, out);
        }
    }

    // Instance fields
    if !class_data.instance_fields.is_empty() {
        out.push_str("\n\n# instance fields\n");
        for (i, f) in class_data.instance_fields.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let anns = field_anns.get(&f.field_idx).copied().unwrap_or(&[]);
            write_field(dex, f.field_idx, f.access_flags, None, anns, out);
        }
    }

    // Direct methods
    if !class_data.direct_methods.is_empty() {
        out.push_str("\n\n# direct methods\n");
        for (i, m) in class_data.direct_methods.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let anns = method_anns.get(&m.method_idx).copied().unwrap_or(&[]);
            let panns = param_anns.get(&m.method_idx).copied().unwrap_or(&[]);
            write_method(
                dex,
                m.method_idx,
                m.access_flags,
                m.code_off,
                anns,
                panns,
                debug_mode,
                out,
            )?;
        }
    }

    // Virtual methods
    if !class_data.virtual_methods.is_empty() {
        out.push_str("\n\n# virtual methods\n");
        for (i, m) in class_data.virtual_methods.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let anns = method_anns.get(&m.method_idx).copied().unwrap_or(&[]);
            let panns = param_anns.get(&m.method_idx).copied().unwrap_or(&[]);
            write_method(
                dex,
                m.method_idx,
                m.access_flags,
                m.code_off,
                anns,
                panns,
                debug_mode,
                out,
            )?;
        }
    }

    Ok(())
}

fn collect_clinit_sput_fields(
    dex: &DexFile<'_>,
    direct_methods: &[crate::dex::reader::EncodedMethod],
) -> FxHashSet<u32> {
    let mut set = FxHashSet::default();
    for m in direct_methods {
        if m.code_off == 0 {
            continue;
        }
        let Some(mid) = dex.method_id(m.method_idx) else {
            continue;
        };
        if dex.string(mid.name_idx) != "<clinit>" {
            continue;
        }
        let Ok(code) = dex.read_code_item(m.code_off) else {
            continue;
        };
        let insns = &code.insns;
        let mut pc = 0;
        while pc < insns.len() {
            let unit = insns[pc];
            if (unit == 0x0100 || unit == 0x0200 || unit == 0x0300)
                && let Some(len) = payload_code_units(insns, pc)
            {
                pc += len;
                continue;
            }
            let op = (unit & 0xFF) as u8;
            let width = OPCODES[op as usize].format.code_units();
            if pc + width > insns.len() {
                break;
            }
            // sput..sput-short are opcodes 0x67..=0x6d (format 21c, field_idx in insns[pc+1])
            if (0x67..=0x6d).contains(&op) {
                set.insert(insns[pc + 1] as u32);
            }
            pc += width;
        }
    }
    set
}

fn is_default_encoded_value(val: &EncodedValue) -> bool {
    match val {
        EncodedValue::Byte(0)
        | EncodedValue::Short(0)
        | EncodedValue::Char(0)
        | EncodedValue::Int(0)
        | EncodedValue::Long(0)
        | EncodedValue::Null
        | EncodedValue::Boolean(false) => true,
        EncodedValue::Float(f) => f.to_bits() == 0,
        EncodedValue::Double(d) => d.to_bits() == 0,
        _ => false,
    }
}

fn write_field(
    dex: &DexFile<'_>,
    field_idx: u32,
    access_flags: u32,
    init_val: Option<&EncodedValue>,
    anns: &[AnnotationItem],
    out: &mut String,
) {
    let Some(fid) = dex.field_id(field_idx) else {
        return;
    };
    out.push_str(".field ");
    write_access_flags(access_flags, AccessContext::Field, out);
    out.push_str(&dex.string(fid.name_idx));
    out.push(':');
    out.push_str(&dex.type_name(fid.type_idx as u32));
    if let Some(val) = init_val {
        out.push_str(" = ");
        write_encoded_value(dex, val, "", out);
    }
    out.push('\n');
    if !anns.is_empty() {
        for ann in anns {
            write_annotation_item(dex, ann, "    ", out);
        }
        out.push_str(".end field\n");
    }
}

#[allow(clippy::too_many_arguments)]
fn write_method(
    dex: &DexFile<'_>,
    method_idx: u32,
    access_flags: u32,
    code_off: u32,
    anns: &[AnnotationItem],
    param_anns: &[Vec<AnnotationItem>],
    debug_mode: bool,
    out: &mut String,
) -> Result<()> {
    let Some(mid) = dex.method_id(method_idx) else {
        return Ok(());
    };
    out.push_str(".method ");
    write_access_flags(access_flags, AccessContext::Method, out);
    out.push_str(&dex.string(mid.name_idx));
    out.push_str(&dex.format_proto(mid.proto_idx as u32));
    out.push('\n');

    let code = if code_off != 0 {
        Some(dex.read_code_item(code_off)?)
    } else {
        None
    };

    let debug_info = if debug_mode {
        code.as_ref().map(|c| dex.read_debug_info(c.debug_info_off))
    } else {
        None
    };

    if let Some(ref c) = code {
        let locals = c.registers_size.saturating_sub(c.ins_size);
        let _ = writeln!(out, "    .locals {locals}");
    }

    // Parameter names & parameter annotations (.param)
    let param_types: Vec<String> = dex
        .proto_id(mid.proto_idx as u32)
        .map(|p| {
            dex.type_list(p.parameters_off)
                .into_iter()
                .map(|t| dex.type_name(t as u32))
                .collect()
        })
        .unwrap_or_default();

    let is_static = (access_flags & ACC_STATIC) != 0;
    let mut param_reg: u16 = if is_static { 0 } else { 1 };
    for (i, ptype) in param_types.iter().enumerate() {
        let pname_idx = debug_info
            .as_ref()
            .and_then(|d| d.parameter_names.get(i).copied().flatten());
        let pann_list = param_anns.get(i).map(|v| v.as_slice()).unwrap_or(&[]);
        if pname_idx.is_some() || !pann_list.is_empty() {
            let _ = write!(out, "    .param p{param_reg}");
            if let Some(sidx) = pname_idx {
                out.push_str(", ");
                write_smali_escaped_string(dex.string_mutf8(sidx), out);
            }
            let _ = writeln!(out, "    # {ptype}");
            if !pann_list.is_empty() {
                for ann in pann_list {
                    write_annotation_item(dex, ann, "        ", out);
                }
                out.push_str("    .end param\n");
            }
        }
        param_reg += if ptype == "J" || ptype == "D" { 2 } else { 1 };
    }

    // Method annotations
    for ann in anns {
        write_annotation_item(dex, ann, "    ", out);
    }

    if let Some(ref c) = code {
        write_code_body(dex, c, debug_info.as_ref(), out)?;
    }

    out.push_str(".end method\n");
    Ok(())
}

#[derive(Debug, Clone)]
enum PayloadKind {
    PackedSwitch { first_key: i32, targets: Vec<usize> },
    SparseSwitch { entries: Vec<(i32, usize)> },
    ArrayData { element_width: u16, bytes: Vec<u8> },
}

type CatchHandlers = Vec<(Option<u32>, String)>;
type TryEndEntry = (String, CatchHandlers);

struct Labels {
    cond: BTreeMap<usize, String>,
    goto: BTreeMap<usize, String>,
    pswitch: BTreeMap<usize, String>,
    sswitch: BTreeMap<usize, String>,
    pswitch_data: BTreeMap<usize, String>,
    sswitch_data: BTreeMap<usize, String>,
    array_data: BTreeMap<usize, String>,
    try_start: BTreeMap<usize, Vec<String>>,
    try_end: BTreeMap<usize, Vec<TryEndEntry>>,
    catch_label: BTreeMap<usize, String>,
    catchall_label: BTreeMap<usize, String>,
}

fn write_code_body(
    dex: &DexFile<'_>,
    code: &CodeItem,
    debug_info: Option<&crate::dex::reader::DebugInfo>,
    out: &mut String,
) -> Result<()> {
    let insns = &code.insns;
    let first_param = code.registers_size.saturating_sub(code.ins_size);

    // Pass 1: discover all payloads, branch targets, switch targets, and try/catch labels.
    let mut cond_pcs: BTreeMap<usize, ()> = BTreeMap::new();
    let mut goto_pcs: BTreeMap<usize, ()> = BTreeMap::new();
    let mut pswitch_pcs: BTreeMap<usize, ()> = BTreeMap::new();
    let mut sswitch_pcs: BTreeMap<usize, ()> = BTreeMap::new();
    let mut pswitch_data_pcs: BTreeMap<usize, usize> = BTreeMap::new(); // payload_pc -> switch_pc
    let mut sswitch_data_pcs: BTreeMap<usize, usize> = BTreeMap::new();
    let mut array_data_pcs: BTreeMap<usize, ()> = BTreeMap::new();

    // First find which PCs are payloads referenced by 31t instructions
    let mut pc = 0usize;
    while pc < insns.len() {
        let unit = insns[pc];
        if (unit == 0x0100 || unit == 0x0200 || unit == 0x0300)
            && let Some(len) = payload_code_units(insns, pc)
        {
            pc += len;
            continue;
        }
        let op = (unit & 0xFF) as u8;
        let info = &OPCODES[op as usize];
        let width = info.format.code_units();
        if pc + width > insns.len() {
            break;
        }
        match info.format {
            InstrFormat::F10t => {
                let off = (unit >> 8) as u8 as i8 as isize;
                let target = (pc as isize + off) as usize;
                goto_pcs.insert(target, ());
            }
            InstrFormat::F20t => {
                let off = insns[pc + 1] as i16 as isize;
                let target = (pc as isize + off) as usize;
                goto_pcs.insert(target, ());
            }
            InstrFormat::F30t => {
                let off = read_i32_units(insns, pc + 1) as isize;
                let target = (pc as isize + off) as usize;
                goto_pcs.insert(target, ());
            }
            InstrFormat::F21t | InstrFormat::F22t => {
                let off = insns[pc + 1] as i16 as isize;
                let target = (pc as isize + off) as usize;
                cond_pcs.insert(target, ());
            }
            InstrFormat::F31t => {
                let off = read_i32_units(insns, pc + 1) as isize;
                let target = (pc as isize + off) as usize;
                match op {
                    0x26 => {
                        array_data_pcs.insert(target, ());
                    }
                    0x2b => {
                        pswitch_data_pcs.insert(target, pc);
                    }
                    0x2c => {
                        sswitch_data_pcs.insert(target, pc);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        pc += width;
    }

    // Parse payload contents & collect switch case target PCs
    let mut payloads: FxHashMap<usize, PayloadKind> = FxHashMap::default();
    for (&payload_pc, &switch_pc) in &pswitch_data_pcs {
        if payload_pc + 4 <= insns.len() && insns[payload_pc] == 0x0100 {
            let size = insns[payload_pc + 1] as usize;
            let first_key = read_i32_units(insns, payload_pc + 2);
            let mut targets = Vec::with_capacity(size);
            for i in 0..size {
                if payload_pc + 4 + i * 2 + 2 <= insns.len() {
                    let rel = read_i32_units(insns, payload_pc + 4 + i * 2) as isize;
                    let tgt = (switch_pc as isize + rel) as usize;
                    pswitch_pcs.insert(tgt, ());
                    targets.push(tgt);
                }
            }
            payloads.insert(payload_pc, PayloadKind::PackedSwitch { first_key, targets });
        }
    }
    for (&payload_pc, &switch_pc) in &sswitch_data_pcs {
        if payload_pc + 2 <= insns.len() && insns[payload_pc] == 0x0200 {
            let size = insns[payload_pc + 1] as usize;
            let keys_start = payload_pc + 2;
            let tgts_start = keys_start + size * 2;
            let mut entries = Vec::with_capacity(size);
            for i in 0..size {
                if tgts_start + i * 2 + 2 <= insns.len() {
                    let key = read_i32_units(insns, keys_start + i * 2);
                    let rel = read_i32_units(insns, tgts_start + i * 2) as isize;
                    let tgt = (switch_pc as isize + rel) as usize;
                    sswitch_pcs.insert(tgt, ());
                    entries.push((key, tgt));
                }
            }
            payloads.insert(payload_pc, PayloadKind::SparseSwitch { entries });
        }
    }
    for &payload_pc in array_data_pcs.keys() {
        if payload_pc + 4 <= insns.len() && insns[payload_pc] == 0x0300 {
            let element_width = insns[payload_pc + 1];
            let size = read_u32_units(insns, payload_pc + 2) as usize;
            let total_bytes = size * (element_width as usize);
            let mut bytes = Vec::with_capacity(total_bytes);
            let units_needed = total_bytes.div_ceil(2);
            for i in 0..units_needed {
                if payload_pc + 4 + i < insns.len() {
                    let u = insns[payload_pc + 4 + i];
                    bytes.push((u & 0xFF) as u8);
                    if bytes.len() < total_bytes {
                        bytes.push((u >> 8) as u8);
                    }
                }
            }
            payloads.insert(
                payload_pc,
                PayloadKind::ArrayData {
                    element_width,
                    bytes,
                },
            );
        }
    }

    // Assign sequential labels in ascending PC order
    let mut labels = Labels {
        cond: BTreeMap::new(),
        goto: BTreeMap::new(),
        pswitch: BTreeMap::new(),
        sswitch: BTreeMap::new(),
        pswitch_data: BTreeMap::new(),
        sswitch_data: BTreeMap::new(),
        array_data: BTreeMap::new(),
        try_start: BTreeMap::new(),
        try_end: BTreeMap::new(),
        catch_label: BTreeMap::new(),
        catchall_label: BTreeMap::new(),
    };

    for (idx, &p) in cond_pcs.keys().enumerate() {
        labels.cond.insert(p, format!(":cond_{idx}"));
    }
    for (idx, &p) in goto_pcs.keys().enumerate() {
        labels.goto.insert(p, format!(":goto_{idx}"));
    }
    for (idx, &p) in pswitch_pcs.keys().enumerate() {
        labels.pswitch.insert(p, format!(":pswitch_{idx}"));
    }
    for (idx, &p) in sswitch_pcs.keys().enumerate() {
        labels.sswitch.insert(p, format!(":sswitch_{idx}"));
    }
    for (idx, &p) in pswitch_data_pcs.keys().enumerate() {
        labels
            .pswitch_data
            .insert(p, format!(":pswitch_data_{idx}"));
    }
    for (idx, &p) in sswitch_data_pcs.keys().enumerate() {
        labels
            .sswitch_data
            .insert(p, format!(":sswitch_data_{idx}"));
    }
    for (idx, &p) in array_data_pcs.keys().enumerate() {
        labels.array_data.insert(p, format!(":array_{idx}"));
    }

    // Try/catch labels
    let mut catch_pcs: BTreeMap<usize, ()> = BTreeMap::new();
    let mut catchall_pcs: BTreeMap<usize, ()> = BTreeMap::new();
    for t in &code.tries {
        let h = &code.handlers[t.handler_idx];
        for &(_, addr) in &h.handlers {
            catch_pcs.insert(addr as usize, ());
        }
        if let Some(addr) = h.catch_all_addr {
            catchall_pcs.insert(addr as usize, ());
        }
    }
    for (idx, &p) in catch_pcs.keys().enumerate() {
        labels.catch_label.insert(p, format!(":catch_{idx}"));
    }
    for (idx, &p) in catchall_pcs.keys().enumerate() {
        labels.catchall_label.insert(p, format!(":catchall_{idx}"));
    }
    for (idx, t) in code.tries.iter().enumerate() {
        let start = t.start_addr as usize;
        let end = start + t.insn_count as usize;
        let start_lbl = format!(":try_start_{idx}");
        let end_lbl = format!(":try_end_{idx}");
        labels.try_start.entry(start).or_default().push(start_lbl);

        let h = &code.handlers[t.handler_idx];
        let mut catches = Vec::new();
        for &(type_idx, addr) in &h.handlers {
            if let Some(lbl) = labels.catch_label.get(&(addr as usize)) {
                catches.push((Some(type_idx), lbl.clone()));
            }
        }
        if let Some(addr) = h.catch_all_addr
            && let Some(lbl) = labels.catchall_label.get(&(addr as usize))
        {
            catches.push((None, lbl.clone()));
        }
        labels
            .try_end
            .entry(end)
            .or_default()
            .push((end_lbl, catches));
    }

    // Group debug events by code address
    let mut debug_by_pc: FxHashMap<usize, Vec<&DebugEvent>> = FxHashMap::default();
    if let Some(dbg) = debug_info {
        for (addr, ev) in &dbg.events {
            debug_by_pc.entry(*addr as usize).or_default().push(ev);
        }
    }

    // Pass 2: emit method body!
    let mut pc = 0usize;
    let mut need_blank_before_first = true;
    while pc < insns.len() {
        if need_blank_before_first {
            out.push('\n');
            need_blank_before_first = false;
        }
        emit_pc_annotations(dex, pc, first_param, &labels, &debug_by_pc, out);

        // Check if this PC is a payload
        let unit = insns[pc];
        if (unit == 0x0100 || unit == 0x0200 || unit == 0x0300)
            && let Some(len) = payload_code_units(insns, pc)
        {
            if let Some(payload) = payloads.get(&pc) {
                emit_payload(payload, &labels, out);
            } else {
                // Unreferenced payload -> emit nop(s) or skip cleanly
                out.push_str("    nop\n");
            }
            pc += len;
            if pc < insns.len() {
                out.push('\n');
            }
            continue;
        }

        let op = (unit & 0xFF) as u8;
        let info = &OPCODES[op as usize];
        let width = info.format.code_units();
        if pc + width > insns.len() {
            break;
        }

        emit_instruction(dex, insns, pc, first_param, &labels, out)?;

        pc += width;
        if pc < insns.len() {
            out.push('\n');
        }
    }

    // Emit any labels / try_ends / debug events anchored at insns.len()
    emit_pc_annotations(dex, insns.len(), first_param, &labels, &debug_by_pc, out);

    Ok(())
}

fn emit_pc_annotations(
    dex: &DexFile<'_>,
    pc: usize,
    first_param: u16,
    labels: &Labels,
    debug_by_pc: &FxHashMap<usize, Vec<&DebugEvent>>,
    out: &mut String,
) {
    // 1. try_end + .catch / .catchall
    if let Some(ends) = labels.try_end.get(&pc) {
        for (end_lbl, catches) in ends {
            let start_lbl = end_lbl.replace(":try_end_", ":try_start_");
            let _ = writeln!(out, "    {end_lbl}");
            for (type_idx, handler_lbl) in catches {
                match type_idx {
                    Some(tid) => {
                        let _ = writeln!(
                            out,
                            "    .catch {} {{{start_lbl} .. {end_lbl}}} {handler_lbl}",
                            dex.type_name(*tid)
                        );
                    }
                    None => {
                        let _ = writeln!(
                            out,
                            "    .catchall {{{start_lbl} .. {end_lbl}}} {handler_lbl}"
                        );
                    }
                }
            }
        }
    }

    // 2. try_start
    if let Some(starts) = labels.try_start.get(&pc) {
        for s in starts {
            let _ = writeln!(out, "    {s}");
        }
    }

    // 3. Regular branch/catch/payload labels
    if let Some(l) = labels.cond.get(&pc) {
        let _ = writeln!(out, "    {l}");
    }
    if let Some(l) = labels.goto.get(&pc) {
        let _ = writeln!(out, "    {l}");
    }
    if let Some(l) = labels.pswitch.get(&pc) {
        let _ = writeln!(out, "    {l}");
    }
    if let Some(l) = labels.sswitch.get(&pc) {
        let _ = writeln!(out, "    {l}");
    }
    if let Some(l) = labels.catch_label.get(&pc) {
        let _ = writeln!(out, "    {l}");
    }
    if let Some(l) = labels.catchall_label.get(&pc) {
        let _ = writeln!(out, "    {l}");
    }
    if let Some(l) = labels.pswitch_data.get(&pc) {
        let _ = writeln!(out, "    {l}");
    }
    if let Some(l) = labels.sswitch_data.get(&pc) {
        let _ = writeln!(out, "    {l}");
    }
    if let Some(l) = labels.array_data.get(&pc) {
        let _ = writeln!(out, "    {l}");
    }

    // 4. Debug info directives
    if let Some(events) = debug_by_pc.get(&pc) {
        for ev in events {
            match ev {
                DebugEvent::PrologueEnd => out.push_str("    .prologue\n"),
                DebugEvent::EpilogueBegin => out.push_str("    .epilogue\n"),
                DebugEvent::Line(line) => {
                    let _ = writeln!(out, "    .line {line}");
                }
                DebugEvent::SetFile(Some(sidx)) => {
                    out.push_str("    .source ");
                    write_smali_escaped_string(dex.string_mutf8(*sidx), out);
                    out.push('\n');
                }
                DebugEvent::SetFile(None) => {}
                DebugEvent::StartLocal {
                    reg,
                    name_idx,
                    type_idx,
                    sig_idx,
                } => {
                    out.push_str("    .local ");
                    write_reg(*reg, first_param, out);
                    if let (Some(n), Some(t)) = (name_idx, type_idx) {
                        out.push_str(", ");
                        write_smali_escaped_string(dex.string_mutf8(*n), out);
                        out.push(':');
                        out.push_str(&dex.type_name(*t));
                        if let Some(sig) = sig_idx {
                            out.push_str(", ");
                            write_smali_escaped_string(dex.string_mutf8(*sig), out);
                        }
                    }
                    out.push('\n');
                }
                DebugEvent::EndLocal { reg } => {
                    out.push_str("    .end local ");
                    write_reg(*reg, first_param, out);
                    out.push('\n');
                }
                DebugEvent::RestartLocal { reg } => {
                    out.push_str("    .restart local ");
                    write_reg(*reg, first_param, out);
                    out.push('\n');
                }
            }
        }
    }
}

fn emit_payload(payload: &PayloadKind, labels: &Labels, out: &mut String) {
    match payload {
        PayloadKind::PackedSwitch {
            first_key, targets, ..
        } => {
            out.push_str("    .packed-switch ");
            write_hex_i32(*first_key, out);
            out.push('\n');
            for tgt in targets {
                if let Some(lbl) = labels.pswitch.get(tgt) {
                    let _ = writeln!(out, "        {lbl}");
                }
            }
            out.push_str("    .end packed-switch\n");
        }
        PayloadKind::SparseSwitch { entries, .. } => {
            out.push_str("    .sparse-switch\n");
            for (k, tgt) in entries {
                if let Some(lbl) = labels.sswitch.get(tgt) {
                    out.push_str("        ");
                    write_hex_i32(*k, out);
                    let _ = writeln!(out, " -> {lbl}");
                }
            }
            out.push_str("    .end sparse-switch\n");
        }
        PayloadKind::ArrayData {
            element_width,
            bytes,
        } => {
            let _ = writeln!(out, "    .array-data {element_width}");
            match *element_width {
                1 => {
                    for &b in bytes {
                        out.push_str("        ");
                        write_hex_i8_t(b as i8, out);
                        out.push('\n');
                    }
                }
                2 => {
                    for chunk in bytes.as_chunks::<2>().0 {
                        let v = i16::from_le_bytes([chunk[0], chunk[1]]);
                        out.push_str("        ");
                        write_hex_i16_s(v, out);
                        out.push('\n');
                    }
                }
                4 => {
                    for chunk in bytes.as_chunks::<4>().0 {
                        let v = i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                        out.push_str("        ");
                        write_hex_i32(v, out);
                        out.push('\n');
                    }
                }
                8 => {
                    for chunk in bytes.as_chunks::<8>().0 {
                        let v = i64::from_le_bytes([
                            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                            chunk[7],
                        ]);
                        out.push_str("        ");
                        write_hex_i64_l(v, out);
                        out.push('\n');
                    }
                }
                _ => {
                    for &b in bytes {
                        out.push_str("        ");
                        write_hex_i8_t(b as i8, out);
                        out.push('\n');
                    }
                }
            }
            out.push_str("    .end array-data\n");
        }
    }
}

fn emit_instruction(
    dex: &DexFile<'_>,
    insns: &[u16],
    pc: usize,
    first_param: u16,
    labels: &Labels,
    out: &mut String,
) -> Result<()> {
    let unit = insns[pc];
    let op = (unit & 0xFF) as u8;
    let info = &OPCODES[op as usize];

    out.push_str("    ");
    out.push_str(info.name);

    match info.format {
        InstrFormat::Unused | InstrFormat::F10x => {}
        InstrFormat::F12x => {
            let a = (unit >> 8) & 0xF;
            let b = (unit >> 12) & 0xF;
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_reg(b, first_param, out);
        }
        InstrFormat::F11n => {
            let a = (unit >> 8) & 0xF;
            let raw_b = ((unit >> 12) & 0xF) as i32;
            let b = (raw_b << 28) >> 28; // sign-extend 4-bit
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_hex_i32(b, out);
        }
        InstrFormat::F11x => {
            let a = (unit >> 8) & 0xFF;
            out.push(' ');
            write_reg(a, first_param, out);
        }
        InstrFormat::F10t => {
            let off = (unit >> 8) as u8 as i8 as isize;
            let target = (pc as isize + off) as usize;
            out.push(' ');
            out.push_str(
                labels
                    .goto
                    .get(&target)
                    .map(|s| s.as_str())
                    .unwrap_or(":goto_0"),
            );
        }
        InstrFormat::F20t => {
            let off = insns[pc + 1] as i16 as isize;
            let target = (pc as isize + off) as usize;
            out.push(' ');
            out.push_str(
                labels
                    .goto
                    .get(&target)
                    .map(|s| s.as_str())
                    .unwrap_or(":goto_0"),
            );
        }
        InstrFormat::F30t => {
            let off = read_i32_units(insns, pc + 1) as isize;
            let target = (pc as isize + off) as usize;
            out.push(' ');
            out.push_str(
                labels
                    .goto
                    .get(&target)
                    .map(|s| s.as_str())
                    .unwrap_or(":goto_0"),
            );
        }
        InstrFormat::F22x => {
            let a = (unit >> 8) & 0xFF;
            let b = insns[pc + 1];
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_reg(b, first_param, out);
        }
        InstrFormat::F32x => {
            let a = insns[pc + 1];
            let b = insns[pc + 2];
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_reg(b, first_param, out);
        }
        InstrFormat::F21t => {
            let a = (unit >> 8) & 0xFF;
            let off = insns[pc + 1] as i16 as isize;
            let target = (pc as isize + off) as usize;
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            out.push_str(
                labels
                    .cond
                    .get(&target)
                    .map(|s| s.as_str())
                    .unwrap_or(":cond_0"),
            );
        }
        InstrFormat::F22t => {
            let a = (unit >> 8) & 0xF;
            let b = (unit >> 12) & 0xF;
            let off = insns[pc + 1] as i16 as isize;
            let target = (pc as isize + off) as usize;
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_reg(b, first_param, out);
            out.push_str(", ");
            out.push_str(
                labels
                    .cond
                    .get(&target)
                    .map(|s| s.as_str())
                    .unwrap_or(":cond_0"),
            );
        }
        InstrFormat::F21s => {
            let a = (unit >> 8) & 0xFF;
            let b = insns[pc + 1] as i16;
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            if op == 0x16 {
                write_hex_i64_l(b as i64, out);
            } else {
                write_hex_i32(b as i32, out);
            }
        }
        InstrFormat::F21h => {
            let a = (unit >> 8) & 0xFF;
            let b = insns[pc + 1];
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            if op == 0x19 {
                // const-wide/high16
                let shifted = ((b as u64) << 48) as i64;
                write_hex_i64_l(shifted, out);
            } else {
                // const/high16
                let shifted = ((b as u32) << 16) as i32;
                write_hex_i32(shifted, out);
            }
        }
        InstrFormat::F21c => {
            let a = (unit >> 8) & 0xFF;
            let idx = insns[pc + 1] as u32;
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_ref(dex, info.ref_type, idx, out);
        }
        InstrFormat::F31c => {
            let a = (unit >> 8) & 0xFF;
            let idx = read_u32_units(insns, pc + 1);
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_ref(dex, info.ref_type, idx, out);
        }
        InstrFormat::F23x => {
            let a = (unit >> 8) & 0xFF;
            let b = insns[pc + 1] & 0xFF;
            let c = (insns[pc + 1] >> 8) & 0xFF;
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_reg(b, first_param, out);
            out.push_str(", ");
            write_reg(c, first_param, out);
        }
        InstrFormat::F22b => {
            let a = (unit >> 8) & 0xFF;
            let b = insns[pc + 1] & 0xFF;
            let c = ((insns[pc + 1] >> 8) as u8) as i8 as i32;
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_reg(b, first_param, out);
            out.push_str(", ");
            write_hex_i32(c, out);
        }
        InstrFormat::F22s => {
            let a = (unit >> 8) & 0xF;
            let b = (unit >> 12) & 0xF;
            let c = insns[pc + 1] as i16 as i32;
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_reg(b, first_param, out);
            out.push_str(", ");
            write_hex_i32(c, out);
        }
        InstrFormat::F22c => {
            let a = (unit >> 8) & 0xF;
            let b = (unit >> 12) & 0xF;
            let idx = insns[pc + 1] as u32;
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_reg(b, first_param, out);
            out.push_str(", ");
            write_ref(dex, info.ref_type, idx, out);
        }
        InstrFormat::F31i => {
            let a = (unit >> 8) & 0xFF;
            let b = read_i32_units(insns, pc + 1);
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            if op == 0x17 {
                write_hex_i64_l(b as i64, out);
            } else {
                write_hex_i32(b, out);
            }
        }
        InstrFormat::F31t => {
            let a = (unit >> 8) & 0xFF;
            let off = read_i32_units(insns, pc + 1) as isize;
            let target = (pc as isize + off) as usize;
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            let lbl = match op {
                0x26 => labels
                    .array_data
                    .get(&target)
                    .map(|s| s.as_str())
                    .unwrap_or(":array_0"),
                0x2b => labels
                    .pswitch_data
                    .get(&target)
                    .map(|s| s.as_str())
                    .unwrap_or(":pswitch_data_0"),
                0x2c => labels
                    .sswitch_data
                    .get(&target)
                    .map(|s| s.as_str())
                    .unwrap_or(":sswitch_data_0"),
                _ => ":unknown",
            };
            out.push_str(lbl);
        }
        InstrFormat::F35c => {
            let reg_count = ((unit >> 12) & 0xF) as usize;
            let g = (unit >> 8) & 0xF;
            let idx = insns[pc + 1] as u32;
            let u2 = insns[pc + 2];
            let regs = [
                u2 & 0xF,
                (u2 >> 4) & 0xF,
                (u2 >> 8) & 0xF,
                (u2 >> 12) & 0xF,
                g,
            ];
            out.push_str(" {");
            for (i, &r) in regs.iter().take(reg_count.min(5)).enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_reg(r, first_param, out);
            }
            out.push_str("}, ");
            write_ref(dex, info.ref_type, idx, out);
        }
        InstrFormat::F3rc => {
            let reg_count = (unit >> 8) & 0xFF;
            let idx = insns[pc + 1] as u32;
            let start_reg = insns[pc + 2];
            out.push_str(" {");
            if reg_count > 0 {
                write_reg(start_reg, first_param, out);
                out.push_str(" .. ");
                write_reg(start_reg + reg_count - 1, first_param, out);
            }
            out.push_str("}, ");
            write_ref(dex, info.ref_type, idx, out);
        }
        InstrFormat::F45cc => {
            let reg_count = ((unit >> 12) & 0xF) as usize;
            let g = (unit >> 8) & 0xF;
            let method_idx = insns[pc + 1] as u32;
            let u2 = insns[pc + 2];
            let proto_idx = insns[pc + 3] as u32;
            let regs = [
                u2 & 0xF,
                (u2 >> 4) & 0xF,
                (u2 >> 8) & 0xF,
                (u2 >> 12) & 0xF,
                g,
            ];
            out.push_str(" {");
            for (i, &r) in regs.iter().take(reg_count.min(5)).enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_reg(r, first_param, out);
            }
            out.push_str("}, ");
            out.push_str(&dex.format_method(method_idx));
            out.push_str(", ");
            out.push_str(&dex.format_proto(proto_idx));
        }
        InstrFormat::F4rcc => {
            let reg_count = (unit >> 8) & 0xFF;
            let method_idx = insns[pc + 1] as u32;
            let start_reg = insns[pc + 2];
            let proto_idx = insns[pc + 3] as u32;
            out.push_str(" {");
            if reg_count > 0 {
                write_reg(start_reg, first_param, out);
                out.push_str(" .. ");
                write_reg(start_reg + reg_count - 1, first_param, out);
            }
            out.push_str("}, ");
            out.push_str(&dex.format_method(method_idx));
            out.push_str(", ");
            out.push_str(&dex.format_proto(proto_idx));
        }
        InstrFormat::F51l => {
            let a = (unit >> 8) & 0xFF;
            let lo = read_u32_units(insns, pc + 1) as u64;
            let hi = read_u32_units(insns, pc + 3) as u64;
            let val = ((hi << 32) | lo) as i64;
            out.push(' ');
            write_reg(a, first_param, out);
            out.push_str(", ");
            write_hex_i64_l(val, out);
        }
    }

    out.push('\n');
    Ok(())
}

fn write_ref(dex: &DexFile<'_>, ref_type: RefType, idx: u32, out: &mut String) {
    match ref_type {
        RefType::String => write_smali_escaped_string(dex.string_mutf8(idx), out),
        RefType::Type => out.push_str(&dex.type_name(idx)),
        RefType::Field => out.push_str(&dex.format_field(idx)),
        RefType::Method => out.push_str(&dex.format_method(idx)),
        RefType::Proto => out.push_str(&dex.format_proto(idx)),
        RefType::MethodHandle => write_method_handle(dex, idx, out),
        RefType::CallSite => write_call_site(dex, idx, out),
        RefType::None | RefType::MethodAndProto => {}
    }
}

fn write_method_handle(dex: &DexFile<'_>, idx: u32, out: &mut String) {
    let Some(mh) = dex.method_handle(idx) else {
        return;
    };
    out.push_str(method_handle_type_name(mh.kind));
    out.push('@');
    if mh.kind <= 0x03 {
        out.push_str(&dex.format_field(mh.field_or_method_id as u32));
    } else {
        out.push_str(&dex.format_method(mh.field_or_method_id as u32));
    }
}

fn write_call_site(dex: &DexFile<'_>, idx: u32, out: &mut String) {
    let _ = write!(out, "call_site_{idx}(");
    if let Some(vals) = dex.call_site(idx) {
        // vals[0] = MethodHandle (bootstrap), vals[1] = method_name (String), vals[2] = method_type (Proto), vals[3..] = extra args
        if vals.len() >= 3 {
            write_encoded_value(dex, &vals[1], "", out);
            out.push_str(", ");
            write_encoded_value(dex, &vals[2], "", out);
            for extra in &vals[3..] {
                out.push_str(", ");
                write_encoded_value(dex, extra, "", out);
            }
            out.push_str(")@");
            if let EncodedValue::MethodHandle(mh_idx) = vals[0]
                && let Some(mh) = dex.method_handle(mh_idx)
            {
                out.push_str(&dex.format_method(mh.field_or_method_id as u32));
            }
            return;
        }
    }
    out.push(')');
}

fn write_annotation_item(dex: &DexFile<'_>, ann: &AnnotationItem, indent: &str, out: &mut String) {
    let vis = match ann.visibility {
        VISIBILITY_BUILD => "build",
        VISIBILITY_RUNTIME => "runtime",
        VISIBILITY_SYSTEM => "system",
        _ => "runtime",
    };
    let _ = writeln!(
        out,
        "{indent}.annotation {vis} {}",
        dex.type_name(ann.annotation.type_idx)
    );
    let inner_indent = format!("{indent}    ");
    for el in &ann.annotation.elements {
        let _ = write!(out, "{inner_indent}{} = ", dex.string(el.name_idx));
        write_encoded_value(dex, &el.value, &inner_indent, out);
        out.push('\n');
    }
    let _ = writeln!(out, "{indent}.end annotation");
}

fn write_encoded_annotation(
    dex: &DexFile<'_>,
    ann: &EncodedAnnotation,
    indent: &str,
    out: &mut String,
) {
    let _ = writeln!(out, ".subannotation {}", dex.type_name(ann.type_idx));
    let inner_indent = format!("{indent}    ");
    for el in &ann.elements {
        let _ = write!(out, "{inner_indent}{} = ", dex.string(el.name_idx));
        write_encoded_value(dex, &el.value, &inner_indent, out);
        out.push('\n');
    }
    let _ = write!(out, "{indent}.end subannotation");
}

fn write_encoded_value(dex: &DexFile<'_>, val: &EncodedValue, indent: &str, out: &mut String) {
    match val {
        EncodedValue::Byte(v) => write_hex_i8_t(*v, out),
        EncodedValue::Short(v) => write_hex_i16_s(*v, out),
        EncodedValue::Char(v) => write_smali_escaped_char(*v, out),
        EncodedValue::Int(v) => write_hex_i32(*v, out),
        EncodedValue::Long(v) => write_hex_i64_l(*v, out),
        EncodedValue::Float(v) => {
            write_java_float(*v, out);
            out.push('f');
        }
        EncodedValue::Double(v) => {
            write_java_double(*v, out);
        }
        EncodedValue::MethodType(idx) => out.push_str(&dex.format_proto(*idx)),
        EncodedValue::MethodHandle(idx) => write_method_handle(dex, *idx, out),
        EncodedValue::String(idx) => write_smali_escaped_string(dex.string_mutf8(*idx), out),
        EncodedValue::Type(idx) => out.push_str(&dex.type_name(*idx)),
        EncodedValue::Field(idx) => out.push_str(&dex.format_field(*idx)),
        EncodedValue::Method(idx) => out.push_str(&dex.format_method(*idx)),
        EncodedValue::Enum(idx) => {
            out.push_str(".enum ");
            out.push_str(&dex.format_field(*idx));
        }
        EncodedValue::Array(vals) => {
            if vals.is_empty() {
                out.push_str("{}");
            } else {
                out.push_str("{\n");
                let inner_indent = format!("{indent}    ");
                for (i, item) in vals.iter().enumerate() {
                    out.push_str(&inner_indent);
                    write_encoded_value(dex, item, &inner_indent, out);
                    if i + 1 < vals.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(indent);
                out.push('}');
            }
        }
        EncodedValue::Annotation(ann) => write_encoded_annotation(dex, ann, indent, out),
        EncodedValue::Null => out.push_str("null"),
        EncodedValue::Boolean(b) => out.push_str(if *b { "true" } else { "false" }),
    }
}

#[inline]
fn write_java_float(v: f32, out: &mut String) {
    if v.is_nan() {
        out.push_str("NaN");
    } else if v.is_infinite() {
        out.push_str(if v.is_sign_negative() {
            "-Infinity"
        } else {
            "Infinity"
        });
    } else if v == 0.0 {
        out.push_str(if v.is_sign_negative() { "-0.0" } else { "0.0" });
    } else {
        let abs = v.abs();
        if !(1e-3..1e7).contains(&abs) {
            let s = format!("{v:E}");
            if let Some(e_pos) = s.find('E') {
                let mant = &s[..e_pos];
                if !mant.contains('.') {
                    out.push_str(mant);
                    out.push_str(".0");
                    out.push_str(&s[e_pos..]);
                    return;
                }
            }
            out.push_str(&s);
        } else {
            let s = v.to_string();
            out.push_str(&s);
            if !s.contains('.') {
                out.push_str(".0");
            }
        }
    }
}

#[inline]
fn write_java_double(v: f64, out: &mut String) {
    if v.is_nan() {
        out.push_str("NaN");
    } else if v.is_infinite() {
        out.push_str(if v.is_sign_negative() {
            "-Infinity"
        } else {
            "Infinity"
        });
    } else if v == 0.0 {
        out.push_str(if v.is_sign_negative() { "-0.0" } else { "0.0" });
    } else {
        let abs = v.abs();
        if !(1e-3..1e7).contains(&abs) {
            let s = format!("{v:E}");
            if let Some(e_pos) = s.find('E') {
                let mant = &s[..e_pos];
                if !mant.contains('.') {
                    out.push_str(mant);
                    out.push_str(".0");
                    out.push_str(&s[e_pos..]);
                    return;
                }
            }
            out.push_str(&s);
        } else {
            let s = v.to_string();
            out.push_str(&s);
            if !s.contains('.') {
                out.push_str(".0");
            }
        }
    }
}

#[inline]
fn write_reg(reg: u16, first_param: u16, out: &mut String) {
    if reg >= first_param {
        let _ = write!(out, "p{}", reg - first_param);
    } else {
        let _ = write!(out, "v{reg}");
    }
}

#[inline]
fn write_hex_i8_t(v: i8, out: &mut String) {
    if v < 0 {
        let _ = write!(out, "-0x{:x}t", (v as i16).unsigned_abs());
    } else {
        let _ = write!(out, "0x{:x}t", v as u8);
    }
}

#[inline]
fn write_hex_i16_s(v: i16, out: &mut String) {
    if v < 0 {
        let _ = write!(out, "-0x{:x}s", (v as i32).unsigned_abs());
    } else {
        let _ = write!(out, "0x{:x}s", v as u16);
    }
}

#[inline]
fn write_hex_i32(v: i32, out: &mut String) {
    if v < 0 {
        let _ = write!(out, "-0x{:x}", (v as i64).unsigned_abs());
    } else {
        let _ = write!(out, "0x{:x}", v as u32);
    }
}

#[inline]
fn write_hex_i64_l(v: i64, out: &mut String) {
    if v < 0 {
        let _ = write!(out, "-0x{:x}L", v.unsigned_abs());
    } else {
        let _ = write!(out, "0x{:x}L", v as u64);
    }
}

#[inline]
fn read_u32_units(insns: &[u16], idx: usize) -> u32 {
    (insns[idx] as u32) | ((insns[idx + 1] as u32) << 16)
}

#[inline]
fn read_i32_units(insns: &[u16], idx: usize) -> i32 {
    read_u32_units(insns, idx) as i32
}

fn payload_code_units(insns: &[u16], pc: usize) -> Option<usize> {
    match insns[pc] {
        0x0100 => {
            if pc + 2 > insns.len() {
                return None;
            }
            let size = insns[pc + 1] as usize;
            let len = size * 2 + 4;
            (pc + len <= insns.len()).then_some(len)
        }
        0x0200 => {
            if pc + 2 > insns.len() {
                return None;
            }
            let size = insns[pc + 1] as usize;
            let len = size * 4 + 2;
            (pc + len <= insns.len()).then_some(len)
        }
        0x0300 => {
            if pc + 4 > insns.len() {
                return None;
            }
            let width = insns[pc + 1] as usize;
            let size = read_u32_units(insns, pc + 2) as usize;
            let len = (size * width).div_ceil(2) + 4;
            (pc + len <= insns.len()).then_some(len)
        }
        _ => None,
    }
}

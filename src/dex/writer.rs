use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::dex::mutf8::{
    cmp_mutf8_dex_order, encode_str_to_mutf8, mutf8_utf16_len, write_sleb128, write_uleb128,
    write_uleb128p1,
};
use crate::dex::opcodes::{ACC_CONSTRUCTOR, ACC_PRIVATE, ACC_STATIC, InstrFormat, OPCODES};
use crate::dex::reader::{
    NO_INDEX, VALUE_ANNOTATION, VALUE_ARRAY, VALUE_BOOLEAN, VALUE_BYTE, VALUE_CHAR, VALUE_DOUBLE,
    VALUE_ENUM, VALUE_FIELD, VALUE_FLOAT, VALUE_INT, VALUE_LONG, VALUE_METHOD, VALUE_METHOD_HANDLE,
    VALUE_METHOD_TYPE, VALUE_NULL, VALUE_SHORT, VALUE_STRING, VALUE_TYPE,
};
use crate::dex::smali_ast::{
    CallSiteRef, FieldRef, InstrOperand, MethodBodyItem, MethodHandleRef, MethodHandleTarget,
    MethodRef, ProtoRef, RegRef, RegisterSpec, SmaliAnnotation, SmaliClass, SmaliField,
    SmaliMethod, SmaliSubAnnotation, SmaliValue, compute_ins_size, proto_shorty,
};
use crate::error::{ApktoolError, Result};

// DEX map_item types
const MAP_HEADER_ITEM: u16 = 0x0000;
const MAP_STRING_ID_ITEM: u16 = 0x0001;
const MAP_TYPE_ID_ITEM: u16 = 0x0002;
const MAP_PROTO_ID_ITEM: u16 = 0x0003;
const MAP_FIELD_ID_ITEM: u16 = 0x0004;
const MAP_METHOD_ID_ITEM: u16 = 0x0005;
const MAP_CLASS_DEF_ITEM: u16 = 0x0006;
const MAP_CALL_SITE_ID_ITEM: u16 = 0x0007;
const MAP_METHOD_HANDLE_ITEM: u16 = 0x0008;
const MAP_MAP_LIST: u16 = 0x1000;
const MAP_TYPE_LIST: u16 = 0x1001;
const MAP_ANNOTATION_SET_REF_LIST: u16 = 0x1002;
const MAP_ANNOTATION_SET_ITEM: u16 = 0x1003;
const MAP_CLASS_DATA_ITEM: u16 = 0x2000;
const MAP_CODE_ITEM: u16 = 0x2001;
const MAP_STRING_DATA_ITEM: u16 = 0x2002;
const MAP_DEBUG_INFO_ITEM: u16 = 0x2003;
const MAP_ANNOTATION_ITEM: u16 = 0x2004;
const MAP_ENCODED_ARRAY_ITEM: u16 = 0x2005;
const MAP_ANNOTATIONS_DIRECTORY_ITEM: u16 = 0x2006;

#[derive(Default)]
struct PoolCollector {
    strings: FxHashSet<Vec<u8>>,
    types: FxHashSet<String>,
    protos: FxHashSet<ProtoRef>,
    fields: FxHashSet<FieldRef>,
    methods: FxHashSet<MethodRef>,
    method_handles: Vec<MethodHandleRef>,
    method_handle_set: FxHashMap<MethodHandleRef, usize>,
    call_sites: Vec<CallSiteRef>,
    min_dex_version: u32,
}

impl PoolCollector {
    fn add_str(&mut self, s: &str) {
        if s.is_ascii() {
            if !self.strings.contains(s.as_bytes()) {
                self.strings.insert(s.as_bytes().to_vec());
            }
            return;
        }
        let mut buf = Vec::with_capacity(s.len());
        encode_str_to_mutf8(s, &mut buf);
        if !self.strings.contains(&buf) {
            self.strings.insert(buf);
        }
    }

    fn add_mutf8(&mut self, b: &[u8]) {
        if !self.strings.contains(b) {
            self.strings.insert(b.to_vec());
        }
    }

    fn add_type(&mut self, desc: &str) {
        if self.types.contains(desc) {
            return;
        }
        self.add_str(desc);
        self.types.insert(desc.to_string());
    }

    fn add_proto(&mut self, p: &ProtoRef) {
        if self.protos.contains(p) {
            return;
        }
        let shorty = proto_shorty(&p.params, &p.return_type);
        self.add_str(&shorty);
        self.add_type(&p.return_type);
        for param in &p.params {
            self.add_type(param);
        }
        self.protos.insert(p.clone());
    }

    fn add_field(&mut self, f: &FieldRef) {
        if self.fields.contains(f) {
            return;
        }
        self.add_type(&f.class_desc);
        self.add_type(&f.type_desc);
        self.add_str(&f.name);
        self.fields.insert(f.clone());
    }

    fn add_method(&mut self, m: &MethodRef) {
        if self.methods.contains(m) {
            return;
        }
        self.add_type(&m.class_desc);
        self.add_str(&m.name);
        self.add_proto(&ProtoRef {
            params: m.params.clone(),
            return_type: m.return_type.clone(),
        });
        self.methods.insert(m.clone());
    }

    fn add_method_handle(&mut self, mh: &MethodHandleRef) {
        self.min_dex_version = self.min_dex_version.max(39);
        match &mh.target {
            MethodHandleTarget::Field(f) => self.add_field(f),
            MethodHandleTarget::Method(m) => self.add_method(m),
        }
        if !self.method_handle_set.contains_key(mh) {
            let idx = self.method_handles.len();
            self.method_handle_set.insert(mh.clone(), idx);
            self.method_handles.push(mh.clone());
        }
    }

    fn add_call_site(&mut self, cs: &CallSiteRef) {
        self.min_dex_version = self.min_dex_version.max(38);
        let mh = MethodHandleRef {
            kind: cs.bootstrap_kind,
            target: MethodHandleTarget::Method(cs.bootstrap_method.clone()),
        };
        self.add_method_handle(&mh);
        self.add_mutf8(&cs.method_name);
        self.add_proto(&cs.method_type);
        for v in &cs.extra_args {
            self.add_value(v);
        }
        self.call_sites.push(cs.clone());
    }

    fn add_value(&mut self, v: &SmaliValue) {
        match v {
            SmaliValue::String(b) => self.add_mutf8(b),
            SmaliValue::Type(t) => self.add_type(t),
            SmaliValue::Field(f) | SmaliValue::Enum(f) => self.add_field(f),
            SmaliValue::Method(m) => self.add_method(m),
            SmaliValue::MethodType(p) => {
                self.min_dex_version = self.min_dex_version.max(39);
                self.add_proto(p);
            }
            SmaliValue::MethodHandle(mh) => self.add_method_handle(mh),
            SmaliValue::Array(items) => {
                for it in items {
                    self.add_value(it);
                }
            }
            SmaliValue::Annotation(sub) => self.add_subannotation(sub),
            _ => {}
        }
    }

    fn add_annotation(&mut self, ann: &SmaliAnnotation) {
        self.add_type(&ann.type_desc);
        for (k, v) in &ann.elements {
            self.add_str(k);
            self.add_value(v);
        }
    }

    fn add_subannotation(&mut self, ann: &SmaliSubAnnotation) {
        self.add_type(&ann.type_desc);
        for (k, v) in &ann.elements {
            self.add_str(k);
            self.add_value(v);
        }
    }

    fn collect_class(&mut self, cls: &SmaliClass) {
        self.add_type(&cls.descriptor);
        if let Some(ref sup) = cls.superclass {
            self.add_type(sup);
        }
        if let Some(ref sf) = cls.source_file {
            self.add_str(sf);
        }
        for iface in &cls.interfaces {
            self.add_type(iface);
        }
        for ann in &cls.annotations {
            self.add_annotation(ann);
        }
        for f in &cls.fields {
            self.add_field(&FieldRef {
                class_desc: cls.descriptor.clone(),
                name: f.name.clone(),
                type_desc: f.descriptor.clone(),
            });
            if let Some(ref iv) = f.initial_value {
                self.add_value(iv);
            }
            for ann in &f.annotations {
                self.add_annotation(ann);
            }
        }
        for m in &cls.methods {
            self.add_method(&MethodRef {
                class_desc: cls.descriptor.clone(),
                name: m.name.clone(),
                params: m.params.clone(),
                return_type: m.return_type.clone(),
            });
            for ann in &m.annotations {
                self.add_annotation(ann);
            }
            for p in &m.param_infos {
                if let Some(ref pn) = p.name {
                    self.add_str(pn);
                }
                for ann in &p.annotations {
                    self.add_annotation(ann);
                }
            }
            for item in &m.items {
                match item {
                    MethodBodyItem::Catch {
                        exception_type: Some(et),
                        ..
                    } => self.add_type(et),
                    MethodBodyItem::SourceFile(b) => self.add_mutf8(b),
                    MethodBodyItem::StartLocal {
                        name,
                        type_desc,
                        sig,
                        ..
                    } => {
                        if let Some(n) = name {
                            self.add_mutf8(n);
                        }
                        if let Some(t) = type_desc {
                            self.add_type(t);
                        }
                        if let Some(s) = sig {
                            self.add_mutf8(s);
                        }
                    }
                    MethodBodyItem::Instruction(instr) => {
                        if matches!(instr.opcode, 0xfa..=0xfd) {
                            self.min_dex_version = self.min_dex_version.max(38);
                        }
                        if matches!(instr.opcode, 0xfe | 0xff) {
                            self.min_dex_version = self.min_dex_version.max(39);
                        }
                        match &instr.operand {
                            InstrOperand::RegString(_, b) => self.add_mutf8(b),
                            InstrOperand::RegType(_, t)
                            | InstrOperand::Reg2Type(_, _, t)
                            | InstrOperand::RegListType(_, t)
                            | InstrOperand::RegRangeType(_, t) => self.add_type(t),
                            InstrOperand::RegField(_, f) | InstrOperand::Reg2Field(_, _, f) => {
                                self.add_field(f)
                            }
                            InstrOperand::RegProto(_, p) => self.add_proto(p),
                            InstrOperand::RegMethodHandle(_, mh) => self.add_method_handle(mh),
                            InstrOperand::RegListMethod(_, mr)
                            | InstrOperand::RegRangeMethod(_, mr) => self.add_method(mr),
                            InstrOperand::RegListMethodProto(_, mr, pr)
                            | InstrOperand::RegRangeMethodProto(_, mr, pr) => {
                                self.add_method(mr);
                                self.add_proto(pr);
                            }
                            InstrOperand::RegListCallSite(_, cs)
                            | InstrOperand::RegRangeCallSite(_, cs) => self.add_call_site(cs),
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

struct Pools {
    strings: Vec<Vec<u8>>,
    string_map: FxHashMap<Vec<u8>, u32>,
    types: Vec<u32>, // string_idx
    type_map: FxHashMap<String, u32>,
    protos: Vec<(u32, u32, Vec<u16>)>, // (shorty_str_idx, ret_type_idx, param_type_idxs)
    proto_map: FxHashMap<ProtoRef, u32>,
    fields: Vec<(u16, u16, u32)>, // (class_type_idx, type_idx, name_str_idx)
    field_map: FxHashMap<FieldRef, u32>,
    methods: Vec<(u16, u16, u32)>, // (class_type_idx, proto_idx, name_str_idx)
    method_map: FxHashMap<MethodRef, u32>,
    method_handles: Vec<(u16, u16)>, // (kind, field_or_method_id)
    method_handle_map: FxHashMap<MethodHandleRef, u32>,
    call_sites: Vec<CallSiteRef>,
}

impl Pools {
    #[inline]
    fn str_idx(&self, s: &str) -> u32 {
        if s.is_ascii() {
            return *self.string_map.get(s.as_bytes()).expect("interned string");
        }
        let mut buf = Vec::with_capacity(s.len());
        encode_str_to_mutf8(s, &mut buf);
        *self.string_map.get(&buf).expect("interned string")
    }

    fn mutf8_idx(&self, b: &[u8]) -> u32 {
        *self.string_map.get(b).expect("interned mutf8")
    }

    fn type_idx(&self, desc: &str) -> u32 {
        *self.type_map.get(desc).expect("interned type")
    }

    fn proto_idx(&self, p: &ProtoRef) -> u32 {
        *self.proto_map.get(p).expect("interned proto")
    }

    fn field_idx(&self, f: &FieldRef) -> u32 {
        *self.field_map.get(f).expect("interned field")
    }

    fn method_idx(&self, m: &MethodRef) -> u32 {
        *self.method_map.get(m).expect("interned method")
    }

    fn method_handle_idx(&self, mh: &MethodHandleRef) -> u32 {
        *self
            .method_handle_map
            .get(mh)
            .expect("interned method_handle")
    }
}

/// Assembles a slice of parsed `SmaliClass`es into a complete, valid, spec-compliant binary DEX file.
pub fn write_dex(classes: Vec<SmaliClass>, api_level: u32) -> Result<Vec<u8>> {
    // 1. Topologically sort classes first (superclasses & interfaces before subclasses) so
    //    call_site collection order matches assembly order deterministically.
    let ordered_classes = topo_sort_classes(classes);

    // 2. Collect all referenced pool items + per-class call_site base offsets for parallel assembly
    let mut collector = PoolCollector {
        min_dex_version: dex_version_for_api(api_level),
        ..Default::default()
    };
    let mut class_call_site_bases = Vec::with_capacity(ordered_classes.len());
    for cls in &ordered_classes {
        class_call_site_bases.push(collector.call_sites.len());
        collector.collect_class(cls);
    }

    let dex_version = collector.min_dex_version;

    // 3. Build canonically sorted pools (parallelized via Rayon)
    let mut strings: Vec<Vec<u8>> = collector.strings.into_iter().collect();
    strings.par_sort_by(|a, b| cmp_mutf8_dex_order(a, b));
    let mut string_map = FxHashMap::with_capacity_and_hasher(strings.len(), Default::default());
    for (i, s) in strings.iter().enumerate() {
        string_map.insert(s.clone(), i as u32);
    }

    let mut type_pairs: Vec<(u32, String)> = collector
        .types
        .into_iter()
        .map(|t| {
            let sidx = if t.is_ascii() {
                *string_map.get(t.as_bytes()).unwrap()
            } else {
                let mut buf = Vec::with_capacity(t.len());
                encode_str_to_mutf8(&t, &mut buf);
                *string_map.get(&buf).unwrap()
            };
            (sidx, t)
        })
        .collect();
    type_pairs.par_sort_unstable_by_key(|(sidx, _)| *sidx);
    let types: Vec<u32> = type_pairs.iter().map(|(s, _)| *s).collect();
    let mut type_map = FxHashMap::with_capacity_and_hasher(types.len(), Default::default());
    for (i, (_, t)) in type_pairs.into_iter().enumerate() {
        type_map.insert(t, i as u32);
    }

    let mut proto_entries: Vec<(u32, Vec<u16>, u32, ProtoRef)> = collector
        .protos
        .into_iter()
        .map(|p| {
            let shorty = proto_shorty(&p.params, &p.return_type);
            let shorty_idx = *string_map.get(shorty.as_bytes()).unwrap();
            let ret_idx = *type_map.get(&p.return_type).unwrap();
            let param_idxs: Vec<u16> = p
                .params
                .iter()
                .map(|pt| *type_map.get(pt).unwrap() as u16)
                .collect();
            (ret_idx, param_idxs, shorty_idx, p)
        })
        .collect();
    proto_entries.par_sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut protos = Vec::with_capacity(proto_entries.len());
    let mut proto_map =
        FxHashMap::with_capacity_and_hasher(proto_entries.len(), Default::default());
    for (i, (ret_idx, param_idxs, shorty_idx, pref)) in proto_entries.into_iter().enumerate() {
        protos.push((shorty_idx, ret_idx, param_idxs));
        proto_map.insert(pref, i as u32);
    }

    let mut field_entries: Vec<(u16, u32, u16, FieldRef)> = collector
        .fields
        .into_iter()
        .map(|f| {
            let cidx = *type_map.get(&f.class_desc).unwrap() as u16;
            let tidx = *type_map.get(&f.type_desc).unwrap() as u16;
            let nidx = if f.name.is_ascii() {
                *string_map.get(f.name.as_bytes()).unwrap()
            } else {
                let mut nbuf = Vec::new();
                encode_str_to_mutf8(&f.name, &mut nbuf);
                *string_map.get(&nbuf).unwrap()
            };
            (cidx, nidx, tidx, f)
        })
        .collect();
    field_entries.par_sort_unstable_by_key(|(c, n, t, _)| (*c, *n, *t));
    let mut fields = Vec::with_capacity(field_entries.len());
    let mut field_map =
        FxHashMap::with_capacity_and_hasher(field_entries.len(), Default::default());
    for (i, (cidx, nidx, tidx, fref)) in field_entries.into_iter().enumerate() {
        fields.push((cidx, tidx, nidx));
        field_map.insert(fref, i as u32);
    }

    let mut method_entries: Vec<(u16, u32, u16, MethodRef)> = collector
        .methods
        .into_iter()
        .map(|m| {
            let cidx = *type_map.get(&m.class_desc).unwrap() as u16;
            let pidx = *proto_map
                .get(&ProtoRef {
                    params: m.params.clone(),
                    return_type: m.return_type.clone(),
                })
                .unwrap() as u16;
            let nidx = if m.name.is_ascii() {
                *string_map.get(m.name.as_bytes()).unwrap()
            } else {
                let mut nbuf = Vec::new();
                encode_str_to_mutf8(&m.name, &mut nbuf);
                *string_map.get(&nbuf).unwrap()
            };
            (cidx, nidx, pidx, m)
        })
        .collect();
    method_entries.par_sort_unstable_by_key(|(c, n, p, _)| (*c, *n, *p));
    let mut methods = Vec::with_capacity(method_entries.len());
    let mut method_map =
        FxHashMap::with_capacity_and_hasher(method_entries.len(), Default::default());
    for (i, (cidx, nidx, pidx, mref)) in method_entries.into_iter().enumerate() {
        methods.push((cidx, pidx, nidx));
        method_map.insert(mref, i as u32);
    }

    let mut method_handles = Vec::with_capacity(collector.method_handles.len());
    let mut method_handle_map =
        FxHashMap::with_capacity_and_hasher(collector.method_handles.len(), Default::default());
    for (i, mh) in collector.method_handles.into_iter().enumerate() {
        let target_id = match &mh.target {
            MethodHandleTarget::Field(f) => *field_map.get(f).unwrap() as u16,
            MethodHandleTarget::Method(m) => *method_map.get(m).unwrap() as u16,
        };
        method_handles.push((mh.kind, target_id));
        method_handle_map.insert(mh, i as u32);
    }

    let pools = Pools {
        strings,
        string_map,
        types,
        type_map,
        protos,
        proto_map,
        fields,
        field_map,
        methods,
        method_map,
        method_handles,
        method_handle_map,
        call_sites: collector.call_sites,
    };

    // 4. Compute fixed header + ID table offsets
    let header_size: usize = 0x70;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + pools.strings.len() * 4;
    let proto_ids_off = type_ids_off + pools.types.len() * 4;
    let field_ids_off = proto_ids_off + pools.protos.len() * 12;
    let method_ids_off = field_ids_off + pools.fields.len() * 8;
    let class_defs_off = method_ids_off + pools.methods.len() * 8;
    let call_site_ids_off = class_defs_off + ordered_classes.len() * 32;
    let method_handles_off = call_site_ids_off + pools.call_sites.len() * 4;
    let data_off = method_handles_off + pools.method_handles.len() * 8;

    let mut out = Vec::with_capacity(data_off * 3);
    out.resize(data_off, 0u8);
    let mut map_items: Vec<(u16, u32, u32)> = Vec::new();

    map_items.push((MAP_HEADER_ITEM, 1, 0));
    if !pools.strings.is_empty() {
        map_items.push((
            MAP_STRING_ID_ITEM,
            pools.strings.len() as u32,
            string_ids_off as u32,
        ));
    }
    if !pools.types.is_empty() {
        map_items.push((
            MAP_TYPE_ID_ITEM,
            pools.types.len() as u32,
            type_ids_off as u32,
        ));
    }
    if !pools.protos.is_empty() {
        map_items.push((
            MAP_PROTO_ID_ITEM,
            pools.protos.len() as u32,
            proto_ids_off as u32,
        ));
    }
    if !pools.fields.is_empty() {
        map_items.push((
            MAP_FIELD_ID_ITEM,
            pools.fields.len() as u32,
            field_ids_off as u32,
        ));
    }
    if !pools.methods.is_empty() {
        map_items.push((
            MAP_METHOD_ID_ITEM,
            pools.methods.len() as u32,
            method_ids_off as u32,
        ));
    }
    if !ordered_classes.is_empty() {
        map_items.push((
            MAP_CLASS_DEF_ITEM,
            ordered_classes.len() as u32,
            class_defs_off as u32,
        ));
    }
    if !pools.call_sites.is_empty() {
        map_items.push((
            MAP_CALL_SITE_ID_ITEM,
            pools.call_sites.len() as u32,
            call_site_ids_off as u32,
        ));
    }
    if !pools.method_handles.is_empty() {
        map_items.push((
            MAP_METHOD_HANDLE_ITEM,
            pools.method_handles.len() as u32,
            method_handles_off as u32,
        ));
    }

    // 5. Write type_lists (4-byte aligned, deduplicated)
    let mut type_list_offsets: FxHashMap<Vec<u16>, u32> = FxHashMap::default();
    let mut needed_type_lists: Vec<Vec<u16>> = Vec::new();
    for (_, _, params) in &pools.protos {
        if !params.is_empty() && !type_list_offsets.contains_key(params) {
            type_list_offsets.insert(params.clone(), 0);
            needed_type_lists.push(params.clone());
        }
    }
    for cls in &ordered_classes {
        if !cls.interfaces.is_empty() {
            let list: Vec<u16> = cls
                .interfaces
                .iter()
                .map(|i| pools.type_idx(i) as u16)
                .collect();
            if !type_list_offsets.contains_key(&list) {
                type_list_offsets.insert(list.clone(), 0);
                needed_type_lists.push(list);
            }
        }
    }
    if !needed_type_lists.is_empty() {
        align4(&mut out);
        let section_start = out.len() as u32;
        for list in &needed_type_lists {
            align4(&mut out);
            let off = out.len() as u32;
            type_list_offsets.insert(list.clone(), off);
            out.extend_from_slice(&(list.len() as u32).to_le_bytes());
            for &t in list {
                out.extend_from_slice(&t.to_le_bytes());
            }
        }
        map_items.push((MAP_TYPE_LIST, needed_type_lists.len() as u32, section_start));
    }

    // 6. Write string_data_items (1-byte aligned)
    let mut string_data_offsets = Vec::with_capacity(pools.strings.len());
    if !pools.strings.is_empty() {
        let section_start = out.len() as u32;
        for s in &pools.strings {
            let off = out.len() as u32;
            string_data_offsets.push(off);
            let utf16_len = mutf8_utf16_len(s);
            write_uleb128(&mut out, utf16_len);
            out.extend_from_slice(s);
            out.push(0);
        }
        map_items.push((
            MAP_STRING_DATA_ITEM,
            pools.strings.len() as u32,
            section_start,
        ));
    }

    // 7. Assemble all method code_items + debug_info_items IN PARALLEL across Rayon workers!
    let mut class_assembled_methods: Vec<Vec<(u32, u32, Option<AssembledMethodOut>)>> =
        ordered_classes
            .par_iter()
            .enumerate()
            .map(
                |(ci, cls)| -> Result<Vec<(u32, u32, Option<AssembledMethodOut>)>> {
                    let mut cs_counter = class_call_site_bases[ci];
                    let mut method_list = Vec::with_capacity(cls.methods.len());
                    for m in &cls.methods {
                        let midx = pools.method_idx(&MethodRef {
                            class_desc: cls.descriptor.clone(),
                            name: m.name.clone(),
                            params: m.params.clone(),
                            return_type: m.return_type.clone(),
                        });
                        let assembled = if m.has_code {
                            Some(assemble_method(m, &pools, &mut cs_counter)?)
                        } else {
                            None
                        };
                        method_list.push((midx, m.access_flags, assembled));
                    }
                    Ok(method_list)
                },
            )
            .collect::<Result<Vec<_>>>()?;

    // Write debug_info_items
    let mut debug_info_count = 0u32;
    let mut debug_info_start = 0u32;
    let mut method_debug_offs: Vec<Vec<u32>> = Vec::with_capacity(ordered_classes.len());
    for mlist in &class_assembled_methods {
        let mut doffs = Vec::with_capacity(mlist.len());
        for (_, _, assembled) in mlist {
            if let Some(am) = assembled {
                if let Some(ref dbytes) = am.debug_bytes {
                    if debug_info_count == 0 {
                        debug_info_start = out.len() as u32;
                    }
                    let off = out.len() as u32;
                    out.extend_from_slice(dbytes);
                    debug_info_count += 1;
                    doffs.push(off);
                } else {
                    doffs.push(0);
                }
            } else {
                doffs.push(0);
            }
        }
        method_debug_offs.push(doffs);
    }
    if debug_info_count > 0 {
        map_items.push((MAP_DEBUG_INFO_ITEM, debug_info_count, debug_info_start));
    }

    // Write code_items (4-byte aligned)
    let mut code_item_count = 0u32;
    let mut code_item_start = 0u32;
    let mut method_code_offs: Vec<Vec<u32>> = Vec::with_capacity(ordered_classes.len());
    for (ci, mlist) in class_assembled_methods.iter_mut().enumerate() {
        let mut coffs = Vec::with_capacity(mlist.len());
        for (mi, (_, _, assembled)) in mlist.iter_mut().enumerate() {
            if let Some(am) = assembled {
                align4(&mut out);
                if code_item_count == 0 {
                    code_item_start = out.len() as u32;
                }
                let off = out.len() as u32;
                let dbg_off = method_debug_offs[ci][mi];
                am.code_bytes[am.debug_off_patch_pos..am.debug_off_patch_pos + 4]
                    .copy_from_slice(&dbg_off.to_le_bytes());
                out.extend_from_slice(&am.code_bytes);
                code_item_count += 1;
                coffs.push(off);
            } else {
                coffs.push(0);
            }
        }
        method_code_offs.push(coffs);
    }
    if code_item_count > 0 {
        map_items.push((MAP_CODE_ITEM, code_item_count, code_item_start));
    }

    // 8. Write annotation_items, annotation_set_items, annotation_set_ref_lists, annotations_directory_items
    // Collect all annotation items first so each section is contiguous in `out` (valid map_list!)
    let mut encoded_ann_items: Vec<Vec<u8>> = Vec::new();
    let mut ann_item_offsets: Vec<u32> = Vec::new();
    let mut ann_sets: Vec<Vec<usize>> = Vec::new(); // each set = list of indices into encoded_ann_items (sorted by type_idx)
    let mut ann_set_ref_lists: Vec<Vec<Option<usize>>> = Vec::new(); // each ref_list = list of Optional indices into ann_sets

    struct ClassAnnSpec {
        class_set: Option<usize>,
        field_sets: Vec<(u32, usize)>,
        method_sets: Vec<(u32, usize)>,
        param_ref_lists: Vec<(u32, usize)>,
    }
    let mut class_ann_specs: Vec<Option<ClassAnnSpec>> = Vec::with_capacity(ordered_classes.len());

    let mut register_ann_set = |anns: &[SmaliAnnotation]| -> Option<usize> {
        if anns.is_empty() {
            return None;
        }
        let mut sorted: Vec<(u32, &SmaliAnnotation)> = anns
            .iter()
            .map(|a| (pools.type_idx(&a.type_desc), a))
            .collect();
        sorted.sort_by_key(|(t, _)| *t);
        let mut idxs = Vec::with_capacity(sorted.len());
        for (_, ann) in sorted {
            let mut bytes = Vec::new();
            bytes.push(ann.visibility);
            write_encoded_annotation(&ann.type_desc, &ann.elements, &pools, &mut bytes);
            let idx = encoded_ann_items.len();
            encoded_ann_items.push(bytes);
            idxs.push(idx);
        }
        let set_idx = ann_sets.len();
        ann_sets.push(idxs);
        Some(set_idx)
    };

    for (ci, cls) in ordered_classes.iter().enumerate() {
        let class_set = register_ann_set(&cls.annotations);
        let mut field_sets: Vec<(u32, usize)> = Vec::new();
        for f in &cls.fields {
            if let Some(sidx) = register_ann_set(&f.annotations) {
                let fid = pools.field_idx(&FieldRef {
                    class_desc: cls.descriptor.clone(),
                    name: f.name.clone(),
                    type_desc: f.descriptor.clone(),
                });
                field_sets.push((fid, sidx));
            }
        }
        field_sets.sort_unstable_by_key(|(id, _)| *id);

        let mut method_sets: Vec<(u32, usize)> = Vec::new();
        let mut param_ref_lists: Vec<(u32, usize)> = Vec::new();
        for (mi, m) in cls.methods.iter().enumerate() {
            let mid = class_assembled_methods[ci][mi].0;
            if let Some(sidx) = register_ann_set(&m.annotations) {
                method_sets.push((mid, sidx));
            }
            let has_param_anns = m.param_infos.iter().any(|p| !p.annotations.is_empty());
            if has_param_anns {
                let is_static = (m.access_flags & ACC_STATIC) != 0;
                let mut reg_to_param_idx: FxHashMap<u16, usize> = FxHashMap::default();
                let mut cur_p: u16 = if is_static { 0 } else { 1 };
                for (pi, pt) in m.params.iter().enumerate() {
                    reg_to_param_idx.insert(cur_p, pi);
                    cur_p += if pt == "J" || pt == "D" { 2 } else { 1 };
                }
                let mut param_sets: Vec<Option<usize>> = vec![None; m.params.len()];
                for pinfo in &m.param_infos {
                    if !pinfo.annotations.is_empty()
                        && let RegRef::P(pn) = pinfo.reg
                        && let Some(&pi) = reg_to_param_idx.get(&pn)
                    {
                        param_sets[pi] = register_ann_set(&pinfo.annotations);
                    }
                }
                let rl_idx = ann_set_ref_lists.len();
                ann_set_ref_lists.push(param_sets);
                param_ref_lists.push((mid, rl_idx));
            }
        }
        method_sets.sort_unstable_by_key(|(id, _)| *id);
        param_ref_lists.sort_unstable_by_key(|(id, _)| *id);

        if class_set.is_some()
            || !field_sets.is_empty()
            || !method_sets.is_empty()
            || !param_ref_lists.is_empty()
        {
            class_ann_specs.push(Some(ClassAnnSpec {
                class_set,
                field_sets,
                method_sets,
                param_ref_lists,
            }));
        } else {
            class_ann_specs.push(None);
        }
    }

    // Emit annotation_items (1-byte aligned)
    if !encoded_ann_items.is_empty() {
        let start = out.len() as u32;
        for bytes in &encoded_ann_items {
            ann_item_offsets.push(out.len() as u32);
            out.extend_from_slice(bytes);
        }
        map_items.push((MAP_ANNOTATION_ITEM, encoded_ann_items.len() as u32, start));
    }

    // Emit annotation_set_items (4-byte aligned)
    let mut ann_set_offsets = Vec::with_capacity(ann_sets.len());
    if !ann_sets.is_empty() {
        align4(&mut out);
        let start = out.len() as u32;
        for set in &ann_sets {
            align4(&mut out);
            ann_set_offsets.push(out.len() as u32);
            out.extend_from_slice(&(set.len() as u32).to_le_bytes());
            for &item_idx in set {
                out.extend_from_slice(&ann_item_offsets[item_idx].to_le_bytes());
            }
        }
        map_items.push((MAP_ANNOTATION_SET_ITEM, ann_sets.len() as u32, start));
    }

    // Emit annotation_set_ref_lists (4-byte aligned)
    let mut ann_set_ref_list_offsets = Vec::with_capacity(ann_set_ref_lists.len());
    if !ann_set_ref_lists.is_empty() {
        align4(&mut out);
        let start = out.len() as u32;
        for rl in &ann_set_ref_lists {
            align4(&mut out);
            ann_set_ref_list_offsets.push(out.len() as u32);
            out.extend_from_slice(&(rl.len() as u32).to_le_bytes());
            for opt_set in rl {
                let off = opt_set.map(|s| ann_set_offsets[s]).unwrap_or(0);
                out.extend_from_slice(&off.to_le_bytes());
            }
        }
        map_items.push((
            MAP_ANNOTATION_SET_REF_LIST,
            ann_set_ref_lists.len() as u32,
            start,
        ));
    }

    // Emit annotations_directory_items (4-byte aligned)
    let mut class_ann_dir_offsets = vec![0u32; ordered_classes.len()];
    let mut ann_dir_count = 0u32;
    let mut ann_dir_start = 0u32;
    for (ci, spec_opt) in class_ann_specs.iter().enumerate() {
        let Some(spec) = spec_opt else {
            continue;
        };
        align4(&mut out);
        if ann_dir_count == 0 {
            ann_dir_start = out.len() as u32;
        }
        class_ann_dir_offsets[ci] = out.len() as u32;
        let cls_off = spec.class_set.map(|s| ann_set_offsets[s]).unwrap_or(0);
        out.extend_from_slice(&cls_off.to_le_bytes());
        out.extend_from_slice(&(spec.field_sets.len() as u32).to_le_bytes());
        out.extend_from_slice(&(spec.method_sets.len() as u32).to_le_bytes());
        out.extend_from_slice(&(spec.param_ref_lists.len() as u32).to_le_bytes());
        for &(fid, sidx) in &spec.field_sets {
            out.extend_from_slice(&fid.to_le_bytes());
            out.extend_from_slice(&ann_set_offsets[sidx].to_le_bytes());
        }
        for &(mid, sidx) in &spec.method_sets {
            out.extend_from_slice(&mid.to_le_bytes());
            out.extend_from_slice(&ann_set_offsets[sidx].to_le_bytes());
        }
        for &(mid, rl_idx) in &spec.param_ref_lists {
            out.extend_from_slice(&mid.to_le_bytes());
            out.extend_from_slice(&ann_set_ref_list_offsets[rl_idx].to_le_bytes());
        }
        ann_dir_count += 1;
    }
    if ann_dir_count > 0 {
        map_items.push((MAP_ANNOTATIONS_DIRECTORY_ITEM, ann_dir_count, ann_dir_start));
    }

    // 9. Write encoded_array_items (static_values + call_sites) (1-byte aligned)
    let mut encoded_array_count = 0u32;
    let mut encoded_array_start = 0u32;
    let mut class_static_values_offs = vec![0u32; ordered_classes.len()];
    let mut call_site_array_offs = Vec::with_capacity(pools.call_sites.len());

    for (ci, cls) in ordered_classes.iter().enumerate() {
        let mut statics: Vec<(u32, &SmaliField)> = cls
            .fields
            .iter()
            .filter(|f| (f.access_flags & ACC_STATIC) != 0)
            .map(|f| {
                let fid = pools.field_idx(&FieldRef {
                    class_desc: cls.descriptor.clone(),
                    name: f.name.clone(),
                    type_desc: f.descriptor.clone(),
                });
                (fid, f)
            })
            .collect();
        statics.sort_unstable_by_key(|(id, _)| *id);

        if let Some(last_idx) = statics.iter().rposition(|(_, f)| f.initial_value.is_some()) {
            if encoded_array_count == 0 {
                encoded_array_start = out.len() as u32;
            }
            class_static_values_offs[ci] = out.len() as u32;
            let count = last_idx + 1;
            write_uleb128(&mut out, count as u32);
            for (_, f) in &statics[..count] {
                match &f.initial_value {
                    Some(val) => write_encoded_value(val, &pools, &mut out),
                    None => {
                        let def = default_value_for_type(&f.descriptor);
                        write_encoded_value(&def, &pools, &mut out);
                    }
                }
            }
            encoded_array_count += 1;
        }
    }

    for cs in &pools.call_sites {
        if encoded_array_count == 0 {
            encoded_array_start = out.len() as u32;
        }
        call_site_array_offs.push(out.len() as u32);
        let mh = MethodHandleRef {
            kind: cs.bootstrap_kind,
            target: MethodHandleTarget::Method(cs.bootstrap_method.clone()),
        };
        let total = 3 + cs.extra_args.len();
        write_uleb128(&mut out, total as u32);
        write_encoded_value(&SmaliValue::MethodHandle(mh), &pools, &mut out);
        write_encoded_value(
            &SmaliValue::String(cs.method_name.clone()),
            &pools,
            &mut out,
        );
        write_encoded_value(
            &SmaliValue::MethodType(cs.method_type.clone()),
            &pools,
            &mut out,
        );
        for arg in &cs.extra_args {
            write_encoded_value(arg, &pools, &mut out);
        }
        encoded_array_count += 1;
    }

    if encoded_array_count > 0 {
        map_items.push((
            MAP_ENCODED_ARRAY_ITEM,
            encoded_array_count,
            encoded_array_start,
        ));
    }

    // 10. Write class_data_items (1-byte aligned)
    let mut class_data_offs = vec![0u32; ordered_classes.len()];
    let mut class_data_count = 0u32;
    let mut class_data_start = 0u32;

    for (ci, cls) in ordered_classes.iter().enumerate() {
        if cls.fields.is_empty() && cls.methods.is_empty() {
            continue;
        }
        if class_data_count == 0 {
            class_data_start = out.len() as u32;
        }
        class_data_offs[ci] = out.len() as u32;

        let mut static_fields: Vec<(u32, u32)> = Vec::new();
        let mut instance_fields: Vec<(u32, u32)> = Vec::new();
        for f in &cls.fields {
            let fid = pools.field_idx(&FieldRef {
                class_desc: cls.descriptor.clone(),
                name: f.name.clone(),
                type_desc: f.descriptor.clone(),
            });
            if (f.access_flags & ACC_STATIC) != 0 {
                static_fields.push((fid, f.access_flags));
            } else {
                instance_fields.push((fid, f.access_flags));
            }
        }
        static_fields.sort_unstable_by_key(|(id, _)| *id);
        instance_fields.sort_unstable_by_key(|(id, _)| *id);

        let mut direct_methods: Vec<(u32, u32, u32)> = Vec::new();
        let mut virtual_methods: Vec<(u32, u32, u32)> = Vec::new();
        for (mi, (mid, flags, _)) in class_assembled_methods[ci].iter().enumerate() {
            let coff = method_code_offs[ci][mi];
            let is_direct = (flags & (ACC_STATIC | ACC_PRIVATE | ACC_CONSTRUCTOR)) != 0;
            if is_direct {
                direct_methods.push((*mid, *flags, coff));
            } else {
                virtual_methods.push((*mid, *flags, coff));
            }
        }
        direct_methods.sort_unstable_by_key(|(id, _, _)| *id);
        virtual_methods.sort_unstable_by_key(|(id, _, _)| *id);

        write_uleb128(&mut out, static_fields.len() as u32);
        write_uleb128(&mut out, instance_fields.len() as u32);
        write_uleb128(&mut out, direct_methods.len() as u32);
        write_uleb128(&mut out, virtual_methods.len() as u32);

        let write_field_list = |list: &[(u32, u32)], out: &mut Vec<u8>| {
            let mut prev = 0u32;
            for &(fid, flags) in list {
                write_uleb128(out, fid - prev);
                write_uleb128(out, flags);
                prev = fid;
            }
        };
        let write_method_list = |list: &[(u32, u32, u32)], out: &mut Vec<u8>| {
            let mut prev = 0u32;
            for &(mid, flags, coff) in list {
                write_uleb128(out, mid - prev);
                write_uleb128(out, flags);
                write_uleb128(out, coff);
                prev = mid;
            }
        };

        write_field_list(&static_fields, &mut out);
        write_field_list(&instance_fields, &mut out);
        write_method_list(&direct_methods, &mut out);
        write_method_list(&virtual_methods, &mut out);
        class_data_count += 1;
    }
    if class_data_count > 0 {
        map_items.push((MAP_CLASS_DATA_ITEM, class_data_count, class_data_start));
    }

    // 11. Write map_list (4-byte aligned)
    align4(&mut out);
    let map_off = out.len() as u32;
    map_items.push((MAP_MAP_LIST, 1, map_off));
    map_items.sort_unstable_by_key(|&(_, _, off)| off);
    out.extend_from_slice(&(map_items.len() as u32).to_le_bytes());
    for (item_type, size, offset) in &map_items {
        out.extend_from_slice(&item_type.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
    }

    let file_size = out.len() as u32;
    let data_size = file_size - data_off as u32;

    // 12. Patch all ID tables
    // string_ids
    for (i, &off) in string_data_offsets.iter().enumerate() {
        patch_u32(&mut out, string_ids_off + i * 4, off);
    }
    // type_ids
    for (i, &sidx) in pools.types.iter().enumerate() {
        patch_u32(&mut out, type_ids_off + i * 4, sidx);
    }
    // proto_ids
    for (i, (shorty_idx, ret_idx, params)) in pools.protos.iter().enumerate() {
        let p = proto_ids_off + i * 12;
        patch_u32(&mut out, p, *shorty_idx);
        patch_u32(&mut out, p + 4, *ret_idx);
        let poff = if params.is_empty() {
            0
        } else {
            *type_list_offsets.get(params).unwrap()
        };
        patch_u32(&mut out, p + 8, poff);
    }
    // field_ids
    for (i, &(cidx, tidx, nidx)) in pools.fields.iter().enumerate() {
        let p = field_ids_off + i * 8;
        patch_u16(&mut out, p, cidx);
        patch_u16(&mut out, p + 2, tidx);
        patch_u32(&mut out, p + 4, nidx);
    }
    // method_ids
    for (i, &(cidx, pidx, nidx)) in pools.methods.iter().enumerate() {
        let p = method_ids_off + i * 8;
        patch_u16(&mut out, p, cidx);
        patch_u16(&mut out, p + 2, pidx);
        patch_u32(&mut out, p + 4, nidx);
    }
    // class_defs
    for (i, cls) in ordered_classes.iter().enumerate() {
        let p = class_defs_off + i * 32;
        patch_u32(&mut out, p, pools.type_idx(&cls.descriptor));
        patch_u32(&mut out, p + 4, cls.access_flags);
        let sup_idx = cls
            .superclass
            .as_deref()
            .map(|s| pools.type_idx(s))
            .unwrap_or(NO_INDEX);
        patch_u32(&mut out, p + 8, sup_idx);
        let ifaces_off = if cls.interfaces.is_empty() {
            0
        } else {
            let list: Vec<u16> = cls
                .interfaces
                .iter()
                .map(|x| pools.type_idx(x) as u16)
                .collect();
            *type_list_offsets.get(&list).unwrap()
        };
        patch_u32(&mut out, p + 12, ifaces_off);
        let sf_idx = cls
            .source_file
            .as_deref()
            .map(|s| pools.str_idx(s))
            .unwrap_or(NO_INDEX);
        patch_u32(&mut out, p + 16, sf_idx);
        patch_u32(&mut out, p + 20, class_ann_dir_offsets[i]);
        patch_u32(&mut out, p + 24, class_data_offs[i]);
        patch_u32(&mut out, p + 28, class_static_values_offs[i]);
    }
    // call_site_ids
    for (i, &off) in call_site_array_offs.iter().enumerate() {
        patch_u32(&mut out, call_site_ids_off + i * 4, off);
    }
    // method_handles
    for (i, &(kind, id)) in pools.method_handles.iter().enumerate() {
        let p = method_handles_off + i * 8;
        patch_u16(&mut out, p, kind);
        patch_u16(&mut out, p + 2, 0);
        patch_u16(&mut out, p + 4, id);
        patch_u16(&mut out, p + 6, 0);
    }

    // 13. Fill DEX header
    let magic = format!("dex\n{:03}\0", dex_version);
    out[0..8].copy_from_slice(magic.as_bytes());
    patch_u32(&mut out, 32, file_size);
    patch_u32(&mut out, 36, header_size as u32);
    patch_u32(&mut out, 40, 0x1234_5678); // endian_tag
    patch_u32(&mut out, 52, map_off);
    patch_u32(&mut out, 56, pools.strings.len() as u32);
    patch_u32(
        &mut out,
        60,
        if pools.strings.is_empty() {
            0
        } else {
            string_ids_off as u32
        },
    );
    patch_u32(&mut out, 64, pools.types.len() as u32);
    patch_u32(
        &mut out,
        68,
        if pools.types.is_empty() {
            0
        } else {
            type_ids_off as u32
        },
    );
    patch_u32(&mut out, 72, pools.protos.len() as u32);
    patch_u32(
        &mut out,
        76,
        if pools.protos.is_empty() {
            0
        } else {
            proto_ids_off as u32
        },
    );
    patch_u32(&mut out, 80, pools.fields.len() as u32);
    patch_u32(
        &mut out,
        84,
        if pools.fields.is_empty() {
            0
        } else {
            field_ids_off as u32
        },
    );
    patch_u32(&mut out, 88, pools.methods.len() as u32);
    patch_u32(
        &mut out,
        92,
        if pools.methods.is_empty() {
            0
        } else {
            method_ids_off as u32
        },
    );
    patch_u32(&mut out, 96, ordered_classes.len() as u32);
    patch_u32(
        &mut out,
        100,
        if ordered_classes.is_empty() {
            0
        } else {
            class_defs_off as u32
        },
    );
    patch_u32(&mut out, 104, data_size);
    patch_u32(&mut out, 108, data_off as u32);

    // 14. Compute SHA-1 signature (bytes 32..) and SIMD Adler-32 checksum (bytes 12..)
    let mut sha = sha1_smol::Sha1::new();
    sha.update(&out[32..]);
    let sig = sha.digest().bytes();
    out[12..32].copy_from_slice(&sig);

    let checksum = simd_adler32::adler32(&&out[12..]);
    patch_u32(&mut out, 8, checksum);

    Ok(out)
}

fn dex_version_for_api(api_level: u32) -> u32 {
    if api_level >= 28 {
        39
    } else if api_level >= 26 {
        38
    } else if api_level >= 24 {
        37
    } else {
        35
    }
}

fn topo_sort_classes(classes: Vec<SmaliClass>) -> Vec<SmaliClass> {
    let mut by_desc: FxHashMap<String, usize> =
        FxHashMap::with_capacity_and_hasher(classes.len(), Default::default());
    for (i, c) in classes.iter().enumerate() {
        by_desc.insert(c.descriptor.clone(), i);
    }

    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut state = vec![0u8; classes.len()];
    let mut order = Vec::with_capacity(classes.len());

    fn dfs(
        idx: usize,
        classes: &[SmaliClass],
        by_desc: &FxHashMap<String, usize>,
        state: &mut [u8],
        order: &mut Vec<usize>,
    ) {
        if state[idx] != 0 {
            return;
        }
        state[idx] = 1;
        if let Some(ref sup) = classes[idx].superclass
            && let Some(&sidx) = by_desc.get(sup)
        {
            dfs(sidx, classes, by_desc, state, order);
        }
        for iface in &classes[idx].interfaces {
            if let Some(&iidx) = by_desc.get(iface) {
                dfs(iidx, classes, by_desc, state, order);
            }
        }
        state[idx] = 2;
        order.push(idx);
    }

    for i in 0..classes.len() {
        dfs(i, &classes, &by_desc, &mut state, &mut order);
    }

    let mut slots: Vec<Option<SmaliClass>> = classes.into_iter().map(Some).collect();
    order
        .into_iter()
        .map(|i| slots[i].take().unwrap())
        .collect()
}

struct AssembledMethodOut {
    code_bytes: Vec<u8>,
    debug_bytes: Option<Vec<u8>>,
    debug_off_patch_pos: usize,
}

fn assemble_method(
    m: &SmaliMethod,
    pools: &Pools,
    call_site_counter: &mut usize,
) -> Result<AssembledMethodOut> {
    let is_static = (m.access_flags & ACC_STATIC) != 0;
    let ins_size = compute_ins_size(&m.params, is_static);
    let registers_size = match m.register_spec {
        Some(RegisterSpec::Locals(l)) => l + ins_size,
        Some(RegisterSpec::Registers(r)) => r,
        None => ins_size,
    };
    let first_param = registers_size.saturating_sub(ins_size);
    let resolve_reg = |r: RegRef| -> u16 {
        match r {
            RegRef::V(n) => n,
            RegRef::P(n) => first_param + n,
        }
    };

    // Clone instructions so we can widen goto / const-string in-place during layout
    let mut opcodes: Vec<u8> = m
        .items
        .iter()
        .map(|it| match it {
            MethodBodyItem::Instruction(ins) => {
                // Immediately widen const-string to const-string/jumbo if string_idx > 0xFFFF
                if ins.opcode == 0x1a
                    && let InstrOperand::RegString(_, ref bytes) = ins.operand
                    && pools.mutf8_idx(bytes) > 0xFFFF
                {
                    return 0x1b;
                }
                ins.opcode
            }
            _ => 0,
        })
        .collect();

    // Pre-assign call_site indices for invoke-custom instructions in deterministic order
    let mut item_call_site_idx: FxHashMap<usize, u32> = FxHashMap::default();
    for (idx, it) in m.items.iter().enumerate() {
        if let MethodBodyItem::Instruction(ins) = it
            && matches!(
                ins.operand,
                InstrOperand::RegListCallSite(_, _) | InstrOperand::RegRangeCallSite(_, _)
            )
        {
            item_call_site_idx.insert(idx, *call_site_counter as u32);
            *call_site_counter += 1;
        }
    }

    // Fixed-point layout loop to assign PCs, align payloads on even code units, and widen branches
    let mut item_pcs = vec![0usize; m.items.len()];
    let mut label_pcs: FxHashMap<String, usize> = FxHashMap::default();
    let mut total_units: usize;

    loop {
        label_pcs.clear();
        let mut pc = 0usize;
        for (idx, it) in m.items.iter().enumerate() {
            match it {
                MethodBodyItem::Label(lbl) => {
                    item_pcs[idx] = pc;
                    label_pcs.insert(lbl.clone(), pc);
                }
                MethodBodyItem::Instruction(_) => {
                    item_pcs[idx] = pc;
                    pc += OPCODES[opcodes[idx] as usize].format.code_units();
                }
                MethodBodyItem::PackedSwitchPayload { targets, .. } => {
                    if pc % 2 == 1 {
                        pc += 1; // 4-byte alignment nop
                    }
                    item_pcs[idx] = pc;
                    pc += targets.len() * 2 + 4;
                }
                MethodBodyItem::SparseSwitchPayload { entries } => {
                    if pc % 2 == 1 {
                        pc += 1;
                    }
                    item_pcs[idx] = pc;
                    pc += entries.len() * 4 + 2;
                }
                MethodBodyItem::ArrayDataPayload { bytes, .. } => {
                    if pc % 2 == 1 {
                        pc += 1;
                    }
                    item_pcs[idx] = pc;
                    pc += bytes.len().div_ceil(2) + 4;
                }
                _ => {
                    item_pcs[idx] = pc;
                }
            }
        }
        total_units = pc;

        // Check if any goto needs widening
        let mut changed = false;
        for (idx, it) in m.items.iter().enumerate() {
            if let MethodBodyItem::Instruction(ins) = it {
                let cur_op = opcodes[idx];
                if (cur_op == 0x28 || cur_op == 0x29)
                    && let InstrOperand::Label(ref lbl) = ins.operand
                {
                    let tgt = *label_pcs.get(lbl).ok_or_else(|| {
                        ApktoolError::msg(format!("Undefined label {lbl} in method {}", m.name))
                    })?;
                    let diff = tgt as isize - item_pcs[idx] as isize;
                    if cur_op == 0x28 && !(i8::MIN as isize..=i8::MAX as isize).contains(&diff) {
                        opcodes[idx] = 0x29;
                        changed = true;
                    } else if cur_op == 0x29
                        && !(i16::MIN as isize..=i16::MAX as isize).contains(&diff)
                    {
                        opcodes[idx] = 0x2a;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Map each switch payload PC -> referencing switch instruction PC
    let mut payload_to_switch_pc: FxHashMap<usize, usize> = FxHashMap::default();
    for (idx, it) in m.items.iter().enumerate() {
        if let MethodBodyItem::Instruction(ins) = it
            && (ins.opcode == 0x2b || ins.opcode == 0x2c)
            && let InstrOperand::RegLabel(_, ref lbl) = ins.operand
            && let Some(&payload_pc) = label_pcs.get(lbl)
        {
            payload_to_switch_pc.insert(payload_pc, item_pcs[idx]);
        }
    }

    // Emit code units & compute outs_size
    let mut insns: Vec<u16> = Vec::with_capacity(total_units);
    let mut outs_size: u16 = 0;

    for (idx, it) in m.items.iter().enumerate() {
        match it {
            MethodBodyItem::Instruction(ins) => {
                let op = opcodes[idx];
                let pc = item_pcs[idx];
                let info = &OPCODES[op as usize];
                let is_invoke = matches!(
                    op,
                    0x6e..=0x78 | 0xfa..=0xfd
                );
                emit_assembled_instr(
                    op,
                    info.format,
                    &ins.operand,
                    pc,
                    idx,
                    resolve_reg,
                    pools,
                    &label_pcs,
                    &item_call_site_idx,
                    is_invoke,
                    &mut outs_size,
                    &mut insns,
                )?;
            }
            MethodBodyItem::PackedSwitchPayload { first_key, targets } => {
                if insns.len() % 2 == 1 {
                    insns.push(0x0000); // nop alignment
                }
                let payload_pc = insns.len();
                let switch_pc = payload_to_switch_pc
                    .get(&payload_pc)
                    .copied()
                    .unwrap_or(payload_pc);
                insns.push(0x0100);
                insns.push(targets.len() as u16);
                push_i32_units(&mut insns, *first_key);
                for lbl in targets {
                    let tgt = *label_pcs.get(lbl).ok_or_else(|| {
                        ApktoolError::msg(format!("Undefined label {lbl} in packed-switch"))
                    })?;
                    push_i32_units(&mut insns, (tgt as isize - switch_pc as isize) as i32);
                }
            }
            MethodBodyItem::SparseSwitchPayload { entries } => {
                if insns.len() % 2 == 1 {
                    insns.push(0x0000);
                }
                let payload_pc = insns.len();
                let switch_pc = payload_to_switch_pc
                    .get(&payload_pc)
                    .copied()
                    .unwrap_or(payload_pc);
                // Sparse switch keys MUST be sorted in ascending signed order!
                let mut sorted: Vec<(i32, &str)> =
                    entries.iter().map(|(k, l)| (*k, l.as_str())).collect();
                sorted.sort_by_key(|(k, _)| *k);
                insns.push(0x0200);
                insns.push(sorted.len() as u16);
                for (k, _) in &sorted {
                    push_i32_units(&mut insns, *k);
                }
                for (_, lbl) in &sorted {
                    let tgt = *label_pcs.get(*lbl).ok_or_else(|| {
                        ApktoolError::msg(format!("Undefined label {lbl} in sparse-switch"))
                    })?;
                    push_i32_units(&mut insns, (tgt as isize - switch_pc as isize) as i32);
                }
            }
            MethodBodyItem::ArrayDataPayload {
                element_width,
                bytes,
            } => {
                if insns.len() % 2 == 1 {
                    insns.push(0x0000);
                }
                let elem_count = if *element_width == 0 {
                    0
                } else {
                    (bytes.len() / (*element_width as usize)) as u32
                };
                insns.push(0x0300);
                insns.push(*element_width);
                push_u32_units(&mut insns, elem_count);
                let mut i = 0;
                while i < bytes.len() {
                    let lo = bytes[i] as u16;
                    let hi = if i + 1 < bytes.len() {
                        bytes[i + 1] as u16
                    } else {
                        0
                    };
                    insns.push(lo | (hi << 8));
                    i += 2;
                }
            }
            _ => {}
        }
    }

    // Build non-overlapping sorted try_items and encoded_catch_handler_list
    let (tries, handler_bytes) = build_tries_and_handlers(m, pools, &label_pcs)?;

    // Build code_item bytes
    let mut code_bytes =
        Vec::with_capacity(16 + insns.len() * 2 + tries.len() * 8 + handler_bytes.len());
    code_bytes.extend_from_slice(&registers_size.to_le_bytes());
    code_bytes.extend_from_slice(&ins_size.to_le_bytes());
    code_bytes.extend_from_slice(&outs_size.to_le_bytes());
    code_bytes.extend_from_slice(&(tries.len() as u16).to_le_bytes());
    let debug_off_patch_pos = code_bytes.len();
    code_bytes.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off patched later
    code_bytes.extend_from_slice(&(insns.len() as u32).to_le_bytes());
    for u in &insns {
        code_bytes.extend_from_slice(&u.to_le_bytes());
    }
    if !tries.is_empty() {
        if insns.len() % 2 == 1 {
            code_bytes.extend_from_slice(&0u16.to_le_bytes()); // 4-byte padding
        }
        for (start_addr, insn_count, handler_off) in &tries {
            code_bytes.extend_from_slice(&start_addr.to_le_bytes());
            code_bytes.extend_from_slice(&insn_count.to_le_bytes());
            code_bytes.extend_from_slice(&handler_off.to_le_bytes());
        }
        code_bytes.extend_from_slice(&handler_bytes);
    }

    // Build debug_info_item if method has any debug items or parameter names
    let debug_bytes = build_debug_info(m, &item_pcs, resolve_reg, pools);

    Ok(AssembledMethodOut {
        code_bytes,
        debug_bytes,
        debug_off_patch_pos,
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_assembled_instr<F>(
    op: u8,
    fmt: InstrFormat,
    operand: &InstrOperand,
    pc: usize,
    item_idx: usize,
    resolve_reg: F,
    pools: &Pools,
    label_pcs: &FxHashMap<String, usize>,
    item_call_site_idx: &FxHashMap<usize, u32>,
    is_invoke: bool,
    outs_size: &mut u16,
    insns: &mut Vec<u16>,
) -> Result<()>
where
    F: Fn(RegRef) -> u16,
{
    let op_u16 = op as u16;
    match fmt {
        InstrFormat::F10x => insns.push(op_u16),
        InstrFormat::F11x => {
            let InstrOperand::Reg1(r) = *operand else {
                unreachable!()
            };
            let a = resolve_reg(r);
            insns.push(op_u16 | (a << 8));
        }
        InstrFormat::F12x => {
            let InstrOperand::Reg2(r1, r2) = *operand else {
                unreachable!()
            };
            let a = resolve_reg(r1);
            let b = resolve_reg(r2);
            insns.push(op_u16 | ((a & 0xF) << 8) | ((b & 0xF) << 12));
        }
        InstrFormat::F11n => {
            let InstrOperand::RegLit(r1, lit) = *operand else {
                unreachable!()
            };
            let a = resolve_reg(r1);
            insns.push(op_u16 | ((a & 0xF) << 8) | (((lit as u16) & 0xF) << 12));
        }
        InstrFormat::F10t => {
            let InstrOperand::Label(ref lbl) = *operand else {
                unreachable!()
            };
            let tgt = *label_pcs
                .get(lbl)
                .ok_or_else(|| ApktoolError::msg(format!("Undefined label {lbl}")))?;
            let off = (tgt as isize - pc as isize) as i8 as u8 as u16;
            insns.push(op_u16 | (off << 8));
        }
        InstrFormat::F20t => {
            let InstrOperand::Label(ref lbl) = *operand else {
                unreachable!()
            };
            let tgt = *label_pcs
                .get(lbl)
                .ok_or_else(|| ApktoolError::msg(format!("Undefined label {lbl}")))?;
            let off = (tgt as isize - pc as isize) as i16 as u16;
            insns.push(op_u16);
            insns.push(off);
        }
        InstrFormat::F30t => {
            let InstrOperand::Label(ref lbl) = *operand else {
                unreachable!()
            };
            let tgt = *label_pcs
                .get(lbl)
                .ok_or_else(|| ApktoolError::msg(format!("Undefined label {lbl}")))?;
            let off = (tgt as isize - pc as isize) as i32;
            insns.push(op_u16);
            push_i32_units(insns, off);
        }
        InstrFormat::F22x => {
            let InstrOperand::Reg2(r1, r2) = *operand else {
                unreachable!()
            };
            insns.push(op_u16 | (resolve_reg(r1) << 8));
            insns.push(resolve_reg(r2));
        }
        InstrFormat::F32x => {
            let InstrOperand::Reg2(r1, r2) = *operand else {
                unreachable!()
            };
            insns.push(op_u16);
            insns.push(resolve_reg(r1));
            insns.push(resolve_reg(r2));
        }
        InstrFormat::F21t => {
            let InstrOperand::RegLabel(r1, ref lbl) = *operand else {
                unreachable!()
            };
            let tgt = *label_pcs
                .get(lbl)
                .ok_or_else(|| ApktoolError::msg(format!("Undefined label {lbl}")))?;
            let off = (tgt as isize - pc as isize) as i16 as u16;
            insns.push(op_u16 | (resolve_reg(r1) << 8));
            insns.push(off);
        }
        InstrFormat::F22t => {
            let InstrOperand::Reg2Label(r1, r2, ref lbl) = *operand else {
                unreachable!()
            };
            let tgt = *label_pcs
                .get(lbl)
                .ok_or_else(|| ApktoolError::msg(format!("Undefined label {lbl}")))?;
            let off = (tgt as isize - pc as isize) as i16 as u16;
            insns.push(op_u16 | ((resolve_reg(r1) & 0xF) << 8) | ((resolve_reg(r2) & 0xF) << 12));
            insns.push(off);
        }
        InstrFormat::F21s => {
            let InstrOperand::RegLit(r1, lit) = *operand else {
                unreachable!()
            };
            insns.push(op_u16 | (resolve_reg(r1) << 8));
            insns.push(lit as i16 as u16);
        }
        InstrFormat::F21h => {
            let InstrOperand::RegLit(r1, lit) = *operand else {
                unreachable!()
            };
            let hi = if op == 0x19 {
                ((lit as u64) >> 48) as u16
            } else {
                ((lit as u32) >> 16) as u16
            };
            insns.push(op_u16 | (resolve_reg(r1) << 8));
            insns.push(hi);
        }
        InstrFormat::F21c => {
            let (r1, idx) = match operand {
                InstrOperand::RegString(r, b) => (*r, pools.mutf8_idx(b)),
                InstrOperand::RegType(r, t) => (*r, pools.type_idx(t)),
                InstrOperand::RegField(r, f) => (*r, pools.field_idx(f)),
                InstrOperand::RegProto(r, p) => (*r, pools.proto_idx(p)),
                InstrOperand::RegMethodHandle(r, mh) => (*r, pools.method_handle_idx(mh)),
                _ => unreachable!(),
            };
            insns.push(op_u16 | (resolve_reg(r1) << 8));
            insns.push(idx as u16);
        }
        InstrFormat::F31c => {
            let InstrOperand::RegString(r1, ref b) = *operand else {
                unreachable!()
            };
            let idx = pools.mutf8_idx(b);
            insns.push(op_u16 | (resolve_reg(r1) << 8));
            push_u32_units(insns, idx);
        }
        InstrFormat::F23x => {
            let InstrOperand::Reg3(r1, r2, r3) = *operand else {
                unreachable!()
            };
            insns.push(op_u16 | (resolve_reg(r1) << 8));
            insns.push((resolve_reg(r2) & 0xFF) | ((resolve_reg(r3) & 0xFF) << 8));
        }
        InstrFormat::F22b => {
            let InstrOperand::Reg2Lit(r1, r2, lit) = *operand else {
                unreachable!()
            };
            insns.push(op_u16 | (resolve_reg(r1) << 8));
            insns.push((resolve_reg(r2) & 0xFF) | (((lit as i8 as u8) as u16) << 8));
        }
        InstrFormat::F22s => {
            let InstrOperand::Reg2Lit(r1, r2, lit) = *operand else {
                unreachable!()
            };
            insns.push(op_u16 | ((resolve_reg(r1) & 0xF) << 8) | ((resolve_reg(r2) & 0xF) << 12));
            insns.push(lit as i16 as u16);
        }
        InstrFormat::F22c => {
            let (r1, r2, idx) = match operand {
                InstrOperand::Reg2Type(a, b, t) => (*a, *b, pools.type_idx(t)),
                InstrOperand::Reg2Field(a, b, f) => (*a, *b, pools.field_idx(f)),
                _ => unreachable!(),
            };
            insns.push(op_u16 | ((resolve_reg(r1) & 0xF) << 8) | ((resolve_reg(r2) & 0xF) << 12));
            insns.push(idx as u16);
        }
        InstrFormat::F31i => {
            let InstrOperand::RegLit(r1, lit) = *operand else {
                unreachable!()
            };
            insns.push(op_u16 | (resolve_reg(r1) << 8));
            push_i32_units(insns, lit as i32);
        }
        InstrFormat::F31t => {
            let InstrOperand::RegLabel(r1, ref lbl) = *operand else {
                unreachable!()
            };
            let tgt = *label_pcs
                .get(lbl)
                .ok_or_else(|| ApktoolError::msg(format!("Undefined label {lbl}")))?;
            let off = (tgt as isize - pc as isize) as i32;
            insns.push(op_u16 | (resolve_reg(r1) << 8));
            push_i32_units(insns, off);
        }
        InstrFormat::F35c => {
            let (regs, idx) = match operand {
                InstrOperand::RegListType(r, t) => (r, pools.type_idx(t)),
                InstrOperand::RegListMethod(r, m) => (r, pools.method_idx(m)),
                InstrOperand::RegListCallSite(r, _) => {
                    (r, *item_call_site_idx.get(&item_idx).unwrap())
                }
                _ => unreachable!(),
            };
            let count = regs.len() as u16;
            if is_invoke && count > *outs_size {
                *outs_size = count;
            }
            let mut r = [0u16; 5];
            for (i, &rr) in regs.iter().take(5).enumerate() {
                r[i] = resolve_reg(rr) & 0xF;
            }
            insns.push(op_u16 | (r[4] << 8) | (count << 12));
            insns.push(idx as u16);
            insns.push(r[0] | (r[1] << 4) | (r[2] << 8) | (r[3] << 12));
        }
        InstrFormat::F3rc => {
            let (range, idx) = match operand {
                InstrOperand::RegRangeType(r, t) => (*r, pools.type_idx(t)),
                InstrOperand::RegRangeMethod(r, m) => (*r, pools.method_idx(m)),
                InstrOperand::RegRangeCallSite(r, _) => {
                    (*r, *item_call_site_idx.get(&item_idx).unwrap())
                }
                _ => unreachable!(),
            };
            let (start, count) = match range {
                None => (0u16, 0u16),
                Some((s, e)) => {
                    let sr = resolve_reg(s);
                    let er = resolve_reg(e);
                    (sr, er.saturating_sub(sr) + 1)
                }
            };
            if is_invoke && count > *outs_size {
                *outs_size = count;
            }
            insns.push(op_u16 | (count << 8));
            insns.push(idx as u16);
            insns.push(start);
        }
        InstrFormat::F45cc => {
            let InstrOperand::RegListMethodProto(ref regs, ref mr, ref pr) = *operand else {
                unreachable!()
            };
            let count = regs.len() as u16;
            if is_invoke && count > *outs_size {
                *outs_size = count;
            }
            let mut r = [0u16; 5];
            for (i, &rr) in regs.iter().take(5).enumerate() {
                r[i] = resolve_reg(rr) & 0xF;
            }
            insns.push(op_u16 | (r[4] << 8) | (count << 12));
            insns.push(pools.method_idx(mr) as u16);
            insns.push(r[0] | (r[1] << 4) | (r[2] << 8) | (r[3] << 12));
            insns.push(pools.proto_idx(pr) as u16);
        }
        InstrFormat::F4rcc => {
            let InstrOperand::RegRangeMethodProto(range, ref mr, ref pr) = *operand else {
                unreachable!()
            };
            let (start, count) = match range {
                None => (0u16, 0u16),
                Some((s, e)) => {
                    let sr = resolve_reg(s);
                    let er = resolve_reg(e);
                    (sr, er.saturating_sub(sr) + 1)
                }
            };
            if is_invoke && count > *outs_size {
                *outs_size = count;
            }
            insns.push(op_u16 | (count << 8));
            insns.push(pools.method_idx(mr) as u16);
            insns.push(start);
            insns.push(pools.proto_idx(pr) as u16);
        }
        InstrFormat::F51l => {
            let InstrOperand::RegLit(r1, lit) = *operand else {
                unreachable!()
            };
            let bits = lit as u64;
            insns.push(op_u16 | (resolve_reg(r1) << 8));
            push_u32_units(insns, bits as u32);
            push_u32_units(insns, (bits >> 32) as u32);
        }
        InstrFormat::Unused => {}
    }
    Ok(())
}

type TryItemEntry = (u32, u16, u16);
type TriesAndHandlers = (Vec<TryItemEntry>, Vec<u8>);

/// Splits potentially overlapping `.catch`/`.catchall` directives into DEX-legal non-overlapping
/// sorted `try_item`s and an `encoded_catch_handler_list`.
fn build_tries_and_handlers(
    m: &SmaliMethod,
    pools: &Pools,
    label_pcs: &FxHashMap<String, usize>,
) -> Result<TriesAndHandlers> {
    struct RawCatch {
        start: usize,
        end: usize,
        exc_type: Option<u32>,
        handler_addr: u32,
    }
    let mut catches = Vec::new();
    let mut boundaries = BTreeSet::new();

    for it in &m.items {
        if let MethodBodyItem::Catch {
            exception_type,
            start_label,
            end_label,
            handler_label,
        } = it
        {
            let s = *label_pcs.get(start_label).ok_or_else(|| {
                ApktoolError::msg(format!("Undefined try start label {start_label}"))
            })?;
            let e = *label_pcs
                .get(end_label)
                .ok_or_else(|| ApktoolError::msg(format!("Undefined try end label {end_label}")))?;
            let h = *label_pcs.get(handler_label).ok_or_else(|| {
                ApktoolError::msg(format!("Undefined catch handler label {handler_label}"))
            })? as u32;
            if s < e {
                boundaries.insert(s);
                boundaries.insert(e);
                catches.push(RawCatch {
                    start: s,
                    end: e,
                    exc_type: exception_type.as_deref().map(|t| pools.type_idx(t)),
                    handler_addr: h,
                });
            }
        }
    }

    if catches.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let pts: Vec<usize> = boundaries.into_iter().collect();
    // Deduplicate handler specs
    type HandlerSpec = (Vec<(u32, u32)>, Option<u32>);
    let mut unique_handlers: Vec<HandlerSpec> = Vec::new();
    let mut handler_index_map: FxHashMap<HandlerSpec, usize> = FxHashMap::default();
    let mut raw_tries: Vec<(u32, u16, usize)> = Vec::new();

    for win in pts.windows(2) {
        let seg_start = win[0];
        let seg_end = win[1];
        let mut typed: Vec<(u32, u32)> = Vec::new();
        let mut seen_types: FxHashSet<u32> = FxHashSet::default();
        let mut catch_all: Option<u32> = None;

        for c in &catches {
            if c.start <= seg_start && c.end >= seg_end {
                match c.exc_type {
                    Some(tid) => {
                        if catch_all.is_none() && seen_types.insert(tid) {
                            typed.push((tid, c.handler_addr));
                        }
                    }
                    None => {
                        if catch_all.is_none() {
                            catch_all = Some(c.handler_addr);
                        }
                    }
                }
            }
        }
        if typed.is_empty() && catch_all.is_none() {
            continue;
        }
        let spec: HandlerSpec = (typed, catch_all);
        let h_idx = if let Some(&existing) = handler_index_map.get(&spec) {
            existing
        } else {
            let idx = unique_handlers.len();
            handler_index_map.insert(spec.clone(), idx);
            unique_handlers.push(spec);
            idx
        };

        // Merge adjacent tries with identical handler_idx
        if let Some(last) = raw_tries.last_mut()
            && last.0 + last.1 as u32 == seg_start as u32
            && last.2 == h_idx
            && (last.1 as usize + (seg_end - seg_start)) <= u16::MAX as usize
        {
            last.1 += (seg_end - seg_start) as u16;
            continue;
        }
        raw_tries.push((seg_start as u32, (seg_end - seg_start) as u16, h_idx));
    }

    // Encode encoded_catch_handler_list
    let mut hbuf = Vec::new();
    write_uleb128(&mut hbuf, unique_handlers.len() as u32);
    let mut h_offsets = Vec::with_capacity(unique_handlers.len());
    for (typed, catch_all) in &unique_handlers {
        h_offsets.push(hbuf.len() as u16);
        let count = typed.len() as i32;
        if catch_all.is_some() {
            write_sleb128(&mut hbuf, -count);
        } else {
            write_sleb128(&mut hbuf, count);
        }
        for &(tid, addr) in typed {
            write_uleb128(&mut hbuf, tid);
            write_uleb128(&mut hbuf, addr);
        }
        if let Some(ca) = catch_all {
            write_uleb128(&mut hbuf, *ca);
        }
    }

    let tries: Vec<(u32, u16, u16)> = raw_tries
        .into_iter()
        .map(|(s, c, hidx)| (s, c, h_offsets[hidx]))
        .collect();
    Ok((tries, hbuf))
}

fn build_debug_info<F>(
    m: &SmaliMethod,
    item_pcs: &[usize],
    resolve_reg: F,
    pools: &Pools,
) -> Option<Vec<u8>>
where
    F: Fn(RegRef) -> u16,
{
    let is_static = (m.access_flags & ACC_STATIC) != 0;
    let mut reg_to_param_idx: FxHashMap<u16, usize> = FxHashMap::default();
    let mut cur_p: u16 = if is_static { 0 } else { 1 };
    for (pi, pt) in m.params.iter().enumerate() {
        reg_to_param_idx.insert(cur_p, pi);
        cur_p += if pt == "J" || pt == "D" { 2 } else { 1 };
    }

    let mut param_names: Vec<Option<u32>> = vec![None; m.params.len()];
    let mut has_param_name = false;
    for pinfo in &m.param_infos {
        if let Some(ref pn) = pinfo.name
            && let RegRef::P(pn_reg) = pinfo.reg
            && let Some(&pi) = reg_to_param_idx.get(&pn_reg)
        {
            param_names[pi] = Some(pools.str_idx(pn));
            has_param_name = true;
        }
    }

    let mut has_events = false;
    let mut first_line: Option<u32> = None;
    for it in &m.items {
        match it {
            MethodBodyItem::Line(l) => {
                has_events = true;
                if first_line.is_none() {
                    first_line = Some(*l);
                }
            }
            MethodBodyItem::Prologue
            | MethodBodyItem::Epilogue
            | MethodBodyItem::SourceFile(_)
            | MethodBodyItem::StartLocal { .. }
            | MethodBodyItem::EndLocal(_)
            | MethodBodyItem::RestartLocal(_) => {
                has_events = true;
            }
            _ => {}
        }
    }

    if !has_param_name && !has_events {
        return None;
    }

    let line_start = first_line.unwrap_or(1);
    let mut buf = Vec::with_capacity(64);
    write_uleb128(&mut buf, line_start);
    write_uleb128(&mut buf, param_names.len() as u32);
    for pn in &param_names {
        write_uleb128p1(&mut buf, pn.map(|i| i as i32).unwrap_or(-1));
    }

    let mut cur_addr: u32 = 0;
    let mut cur_line: i32 = line_start as i32;

    let advance_pc = |target_addr: u32, cur_addr: &mut u32, buf: &mut Vec<u8>| {
        if target_addr > *cur_addr {
            buf.push(0x01); // DBG_ADVANCE_PC
            write_uleb128(buf, target_addr - *cur_addr);
            *cur_addr = target_addr;
        }
    };

    for (idx, it) in m.items.iter().enumerate() {
        let addr = item_pcs[idx] as u32;
        match it {
            MethodBodyItem::Line(line) => {
                let addr_diff = addr.saturating_sub(cur_addr) as i32;
                let mut line_diff = (*line as i32) - cur_line;
                if !(-4..=10).contains(&line_diff) {
                    buf.push(0x02); // DBG_ADVANCE_LINE
                    write_sleb128(&mut buf, line_diff);
                    line_diff = 0;
                }
                let mut special = 0x0a + (line_diff + 4) + addr_diff * 15;
                if !(0x0a..=0xFF).contains(&special) {
                    advance_pc(addr, &mut cur_addr, &mut buf);
                    special = 0x0a + (line_diff + 4);
                } else {
                    cur_addr = addr;
                }
                cur_line = *line as i32;
                buf.push(special as u8);
            }
            MethodBodyItem::Prologue => {
                advance_pc(addr, &mut cur_addr, &mut buf);
                buf.push(0x07);
            }
            MethodBodyItem::Epilogue => {
                advance_pc(addr, &mut cur_addr, &mut buf);
                buf.push(0x08);
            }
            MethodBodyItem::SourceFile(b) => {
                advance_pc(addr, &mut cur_addr, &mut buf);
                buf.push(0x09);
                write_uleb128p1(&mut buf, pools.mutf8_idx(b) as i32);
            }
            MethodBodyItem::StartLocal {
                reg,
                name,
                type_desc,
                sig,
            } => {
                advance_pc(addr, &mut cur_addr, &mut buf);
                let r = resolve_reg(*reg) as u32;
                let nidx = name
                    .as_deref()
                    .map(|b| pools.mutf8_idx(b) as i32)
                    .unwrap_or(-1);
                let tidx = type_desc
                    .as_deref()
                    .map(|t| pools.type_idx(t) as i32)
                    .unwrap_or(-1);
                if let Some(s) = sig {
                    buf.push(0x04); // DBG_START_LOCAL_EXTENDED
                    write_uleb128(&mut buf, r);
                    write_uleb128p1(&mut buf, nidx);
                    write_uleb128p1(&mut buf, tidx);
                    write_uleb128p1(&mut buf, pools.mutf8_idx(s) as i32);
                } else {
                    buf.push(0x03); // DBG_START_LOCAL
                    write_uleb128(&mut buf, r);
                    write_uleb128p1(&mut buf, nidx);
                    write_uleb128p1(&mut buf, tidx);
                }
            }
            MethodBodyItem::EndLocal(reg) => {
                advance_pc(addr, &mut cur_addr, &mut buf);
                buf.push(0x05);
                write_uleb128(&mut buf, resolve_reg(*reg) as u32);
            }
            MethodBodyItem::RestartLocal(reg) => {
                advance_pc(addr, &mut cur_addr, &mut buf);
                buf.push(0x06);
                write_uleb128(&mut buf, resolve_reg(*reg) as u32);
            }
            _ => {}
        }
    }

    buf.push(0x00); // DBG_END_SEQUENCE
    Some(buf)
}

fn default_value_for_type(desc: &str) -> SmaliValue {
    match desc.as_bytes().first().copied().unwrap_or(b'L') {
        b'Z' => SmaliValue::Boolean(false),
        b'B' => SmaliValue::Byte(0),
        b'S' => SmaliValue::Short(0),
        b'C' => SmaliValue::Char(0),
        b'I' => SmaliValue::Int(0),
        b'J' => SmaliValue::Long(0),
        b'F' => SmaliValue::Float(0.0),
        b'D' => SmaliValue::Double(0.0),
        _ => SmaliValue::Null,
    }
}

fn write_encoded_annotation(
    type_desc: &str,
    elements: &[(String, SmaliValue)],
    pools: &Pools,
    out: &mut Vec<u8>,
) {
    write_uleb128(out, pools.type_idx(type_desc));
    // Elements must be sorted by name_idx
    let mut sorted: BTreeMap<u32, &SmaliValue> = BTreeMap::new();
    for (k, v) in elements {
        sorted.insert(pools.str_idx(k), v);
    }
    write_uleb128(out, sorted.len() as u32);
    for (nidx, val) in sorted {
        write_uleb128(out, nidx);
        write_encoded_value(val, pools, out);
    }
}

fn write_encoded_value(val: &SmaliValue, pools: &Pools, out: &mut Vec<u8>) {
    match val {
        SmaliValue::Byte(v) => {
            out.push(VALUE_BYTE);
            out.push(*v as u8);
        }
        SmaliValue::Short(v) => write_signed_encoded(VALUE_SHORT, *v as i64, out),
        SmaliValue::Char(v) => write_unsigned_encoded(VALUE_CHAR, *v as u64, out),
        SmaliValue::Int(v) => write_signed_encoded(VALUE_INT, *v as i64, out),
        SmaliValue::Long(v) => write_signed_encoded(VALUE_LONG, *v, out),
        SmaliValue::Float(v) => write_right_zero_encoded_u32(VALUE_FLOAT, v.to_bits(), out),
        SmaliValue::Double(v) => write_right_zero_encoded_u64(VALUE_DOUBLE, v.to_bits(), out),
        SmaliValue::MethodType(p) => {
            write_unsigned_encoded(VALUE_METHOD_TYPE, pools.proto_idx(p) as u64, out)
        }
        SmaliValue::MethodHandle(mh) => {
            write_unsigned_encoded(VALUE_METHOD_HANDLE, pools.method_handle_idx(mh) as u64, out)
        }
        SmaliValue::String(b) => {
            write_unsigned_encoded(VALUE_STRING, pools.mutf8_idx(b) as u64, out)
        }
        SmaliValue::Type(t) => write_unsigned_encoded(VALUE_TYPE, pools.type_idx(t) as u64, out),
        SmaliValue::Field(f) => write_unsigned_encoded(VALUE_FIELD, pools.field_idx(f) as u64, out),
        SmaliValue::Method(m) => {
            write_unsigned_encoded(VALUE_METHOD, pools.method_idx(m) as u64, out)
        }
        SmaliValue::Enum(f) => write_unsigned_encoded(VALUE_ENUM, pools.field_idx(f) as u64, out),
        SmaliValue::Array(items) => {
            out.push(VALUE_ARRAY);
            write_uleb128(out, items.len() as u32);
            for it in items {
                write_encoded_value(it, pools, out);
            }
        }
        SmaliValue::Annotation(sub) => {
            out.push(VALUE_ANNOTATION);
            write_encoded_annotation(&sub.type_desc, &sub.elements, pools, out);
        }
        SmaliValue::Null => out.push(VALUE_NULL),
        SmaliValue::Boolean(b) => out.push(VALUE_BOOLEAN | if *b { 1 << 5 } else { 0 }),
    }
}

fn write_signed_encoded(val_type: u8, v: i64, out: &mut Vec<u8>) {
    // Minimal byte count (1..=8) preserving sign
    let required_bits = if v < 0 {
        65 - (!v).leading_zeros()
    } else {
        65 - v.leading_zeros()
    };
    let mut byte_count = required_bits.div_ceil(8).max(1) as usize;
    if byte_count > 8 {
        byte_count = 8;
    }
    out.push(val_type | (((byte_count - 1) as u8) << 5));
    let bytes = v.to_le_bytes();
    out.extend_from_slice(&bytes[..byte_count]);
}

fn write_unsigned_encoded(val_type: u8, v: u64, out: &mut Vec<u8>) {
    let required_bits = 64 - v.leading_zeros();
    let byte_count = required_bits.div_ceil(8).max(1) as usize;
    out.push(val_type | (((byte_count - 1) as u8) << 5));
    let bytes = v.to_le_bytes();
    out.extend_from_slice(&bytes[..byte_count]);
}

fn write_right_zero_encoded_u32(val_type: u8, bits: u32, out: &mut Vec<u8>) {
    let bytes = bits.to_le_bytes();
    let mut start = 0;
    while start < 3 && bytes[start] == 0 {
        start += 1;
    }
    let count = 4 - start;
    out.push(val_type | (((count - 1) as u8) << 5));
    out.extend_from_slice(&bytes[start..]);
}

fn write_right_zero_encoded_u64(val_type: u8, bits: u64, out: &mut Vec<u8>) {
    let bytes = bits.to_le_bytes();
    let mut start = 0;
    while start < 7 && bytes[start] == 0 {
        start += 1;
    }
    let count = 8 - start;
    out.push(val_type | (((count - 1) as u8) << 5));
    out.extend_from_slice(&bytes[start..]);
}

#[inline]
fn align4(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

#[inline]
fn patch_u16(buf: &mut [u8], pos: usize, val: u16) {
    buf[pos..pos + 2].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn patch_u32(buf: &mut [u8], pos: usize, val: u32) {
    buf[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn push_u32_units(insns: &mut Vec<u16>, v: u32) {
    insns.push((v & 0xFFFF) as u16);
    insns.push((v >> 16) as u16);
}

#[inline]
fn push_i32_units(insns: &mut Vec<u16>, v: i32) {
    push_u32_units(insns, v as u32);
}

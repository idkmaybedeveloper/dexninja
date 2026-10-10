//! Dex file parser. Strings decoded as MUTF-8 via `crate::encoding`.
//! ref: https://source.android.com/devices/tech/dalvik/dex-format

use std::collections::HashMap;

use crate::encoding::{parse_mutf8, parse_sleb128, parse_uleb128};

pub const NO_INDEX: u32 = 0xffff_ffff;

// access_flags, method context subset is enough for function naming
const ACC_PUBLIC: u32 = 0x1;
const ACC_PRIVATE: u32 = 0x2;
const ACC_PROTECTED: u32 = 0x4;
const ACC_STATIC: u32 = 0x8;
const ACC_FINAL: u32 = 0x10;
const ACC_SYNCHRONIZED: u32 = 0x20;
const ACC_BRIDGE: u32 = 0x40;
const ACC_VARARGS: u32 = 0x80;
const ACC_NATIVE: u32 = 0x100;
const ACC_ABSTRACT: u32 = 0x400;
const ACC_STRICT: u32 = 0x800;
const ACC_SYNTHETIC: u32 = 0x1000;
const ACC_CONSTRUCTOR: u32 = 0x1_0000;
const ACC_DECLARED_SYNCHRONIZED: u32 = 0x2_0000;

pub struct ProtoId {
    pub return_type_idx: u32,
    pub params: Vec<u32>,
}

pub struct FieldId {
    pub class_idx: u16,
    pub type_idx: u16,
    pub name_idx: u32,
}

pub struct MethodId {
    pub class_idx: u16,
    pub proto_idx: u16,
    pub name_idx: u32,
}

pub struct TryItem {
    pub start_addr: u32,
    pub insn_count: u16,
    pub handler: String,
}

pub struct CodeItem {
    pub insns_off: u64,
    pub insns_size: u32,
    pub tries: Vec<TryItem>,
}

pub struct EncodedMethod {
    pub method_idx: u32,
    pub access_flags: u32,
    pub code: Option<CodeItem>,
}

pub struct ClassDef {
    pub direct_methods: Vec<EncodedMethod>,
    pub virtual_methods: Vec<EncodedMethod>,
}

pub struct DexFile {
    pub strings: Vec<String>,
    pub types: Vec<u32>,
    pub protos: Vec<ProtoId>,
    pub fields: Vec<FieldId>,
    pub methods: Vec<MethodId>,
    pub classes: Vec<ClassDef>,
    /// method index -> absolute file offset of its bytecode
    pub method_code_off: HashMap<u32, u64>,
    /// full file bytes; switch payloads are read back by file offset (== binja address)
    pub raw: Vec<u8>,
}

fn u16le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(data[off..off + 2].try_into().unwrap())
}

fn u32le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
}

fn uleb(data: &[u8], off: &mut usize) -> u32 {
    let (val, len) = parse_uleb128(&data[*off..]);
    *off += len;
    val as u32
}

fn sleb(data: &[u8], off: &mut usize) -> i32 {
    let (val, len) = parse_sleb128(&data[*off..]);
    *off += len;
    val as i32
}

impl DexFile {
    pub fn type_str(&self, idx: u32) -> &str {
        if idx == NO_INDEX {
            return "V";
        }
        self.types
            .get(idx as usize)
            .and_then(|&s| self.strings.get(s as usize))
            .map(String::as_str)
            .unwrap_or("?")
    }

    pub fn string(&self, idx: u32) -> &str {
        self.strings
            .get(idx as usize)
            .map(String::as_str)
            .unwrap_or("?")
    }

    /// e.g. `public static Lfoo/Bar;->baz(I)V`
    pub fn method_signature(&self, method_idx: u32, access_flags: u32) -> String {
        let m = &self.methods[method_idx as usize];
        let class = self.type_str(m.class_idx as u32);
        let name = self.string(m.name_idx);
        let proto = &self.protos[m.proto_idx as usize];
        let params: String = proto.params.iter().map(|&i| self.type_str(i)).collect();
        let ret = self.type_str(proto.return_type_idx);
        let flags = method_access_flags_str(access_flags);
        format!("{flags}{class}->{name}({params}){ret}")
    }

    /// Absolute case-target addresses of a packed/sparse switch. `rel_offset`
    /// is the switch's branch operand (16-bit code units) pointing at the payload.
    pub fn switch_case_targets(&self, switch_addr: u64, rel_offset: i32) -> Vec<u64> {
        let payload = (switch_addr as i64 + rel_offset as i64 * 2) as usize;
        let raw = &self.raw;
        if payload + 4 > raw.len() || raw[payload] != 0 {
            return Vec::new();
        }
        let u16at = |o: usize| u16::from_le_bytes([raw[o], raw[o + 1]]);
        let i32at = |o: usize| i32::from_le_bytes(raw[o..o + 4].try_into().unwrap());
        let ident = raw[payload + 1];
        let size = u16at(payload + 2) as usize;

        let targets_off = match ident {
            1 => payload + 8,            // packed: skip ident,size,first_key
            2 => payload + 4 + size * 4, // sparse: skip ident,size,keys[]
            _ => return Vec::new(),
        };
        if targets_off + size * 4 > raw.len() {
            return Vec::new();
        }
        (0..size)
            .map(|i| (switch_addr as i64 + i32at(targets_off + i * 4) as i64 * 2) as u64)
            .collect()
    }
}

/// order matches dexgen / baksmali for the method context
fn method_access_flags_str(mut val: u32) -> String {
    if val == 0 {
        return String::new();
    }
    let mut parts: Vec<&str> = Vec::new();
    let take = |bit: u32, name: &'static str, parts: &mut Vec<&'static str>, val: &mut u32| {
        if *val & bit != 0 {
            parts.push(name);
            *val &= !bit;
        }
    };
    take(ACC_PUBLIC, "public", &mut parts, &mut val);
    take(ACC_PRIVATE, "private", &mut parts, &mut val);
    take(ACC_PROTECTED, "protected", &mut parts, &mut val);
    take(ACC_STATIC, "static", &mut parts, &mut val);
    take(ACC_FINAL, "final", &mut parts, &mut val);
    take(ACC_SYNCHRONIZED, "synchronized", &mut parts, &mut val);
    take(ACC_BRIDGE, "bridge", &mut parts, &mut val);
    take(ACC_VARARGS, "varargs", &mut parts, &mut val);
    take(ACC_NATIVE, "native", &mut parts, &mut val);
    take(ACC_ABSTRACT, "abstract", &mut parts, &mut val);
    take(ACC_STRICT, "strictfp", &mut parts, &mut val);
    take(ACC_SYNTHETIC, "synthetic", &mut parts, &mut val);
    take(ACC_CONSTRUCTOR, "constructor", &mut parts, &mut val);
    take(
        ACC_DECLARED_SYNCHRONIZED,
        "declared_synchronized",
        &mut parts,
        &mut val,
    );
    // leftover bits (interface/enum/annotation etc.) are not meaningful for a method name
    if parts.is_empty() {
        return String::new();
    }
    let mut s = parts.join(" ");
    s.push(' ');
    s
}

fn parse_strings(data: &[u8], ids_off: usize, count: usize) -> Vec<String> {
    let mut strings = Vec::with_capacity(count);
    for i in 0..count {
        let str_data_off = u32le(data, ids_off + i * 4) as usize;
        let mut off = str_data_off;
        let _utf16_len = uleb(data, &mut off);
        let (s, _) = parse_mutf8(&data[off..]);
        strings.push(s);
    }
    strings
}

fn parse_types(data: &[u8], ids_off: usize, count: usize) -> Vec<u32> {
    (0..count).map(|i| u32le(data, ids_off + i * 4)).collect()
}

fn parse_type_list(data: &[u8], off: usize) -> Vec<u32> {
    if off == 0 {
        return vec![];
    }
    let size = u32le(data, off) as usize;
    (0..size)
        .map(|i| u16le(data, off + 4 + i * 2) as u32)
        .collect()
}

fn parse_protos(data: &[u8], ids_off: usize, count: usize) -> Vec<ProtoId> {
    (0..count)
        .map(|i| {
            let base = ids_off + i * 12;
            ProtoId {
                return_type_idx: u32le(data, base + 4),
                params: parse_type_list(data, u32le(data, base + 8) as usize),
            }
        })
        .collect()
}

fn parse_fields(data: &[u8], ids_off: usize, count: usize) -> Vec<FieldId> {
    (0..count)
        .map(|i| {
            let base = ids_off + i * 8;
            FieldId {
                class_idx: u16le(data, base),
                type_idx: u16le(data, base + 2),
                name_idx: u32le(data, base + 4),
            }
        })
        .collect()
}

fn parse_methods(data: &[u8], ids_off: usize, count: usize) -> Vec<MethodId> {
    (0..count)
        .map(|i| {
            let base = ids_off + i * 8;
            MethodId {
                class_idx: u16le(data, base),
                proto_idx: u16le(data, base + 2),
                name_idx: u32le(data, base + 4),
            }
        })
        .collect()
}

/// encoded_catch_handler_list -> map of (offset within list) -> description.
fn parse_handler_list(
    data: &[u8],
    list_off: usize,
    types: &[u32],
    strings: &[String],
) -> HashMap<usize, String> {
    let type_name = |idx: u32| -> String {
        types
            .get(idx as usize)
            .and_then(|&s| strings.get(s as usize))
            .cloned()
            .unwrap_or_else(|| "?".into())
    };

    let mut out = HashMap::new();
    let mut cursor = list_off;
    let size = uleb(data, &mut cursor);
    for _ in 0..size {
        let handler_off = cursor - list_off;
        let encoded_size = sleb(data, &mut cursor);
        let mut descr: Vec<String> = Vec::new();
        for _ in 0..encoded_size.unsigned_abs() {
            let type_idx = uleb(data, &mut cursor);
            let addr = uleb(data, &mut cursor);
            descr.push(format!("{} -> :{addr:x}", type_name(type_idx)));
        }
        if encoded_size <= 0 {
            let catch_all = uleb(data, &mut cursor);
            descr.push(format!("<any> -> :{catch_all:x}"));
        }
        out.insert(handler_off, descr.join(", "));
    }
    out
}

fn parse_code_item(data: &[u8], off: usize, types: &[u32], strings: &[String]) -> CodeItem {
    let tries_size = u16le(data, off + 6) as usize;
    let insns_size = u32le(data, off + 12);
    let insns_off = (off + 16) as u64;

    let mut tries: Vec<TryItem> = Vec::new();
    if tries_size > 0 {
        // tries follow the insns, padded to a 4-byte boundary
        let mut p = off + 16 + insns_size as usize * 2;
        if insns_size % 2 == 1 {
            p += 2;
        }
        let tries_off = p;
        let handler_list_off = tries_off + tries_size * 8;
        let handlers = parse_handler_list(data, handler_list_off, types, strings);

        for t in 0..tries_size {
            let base = tries_off + t * 8;
            let start_addr = u32le(data, base);
            let insn_count = u16le(data, base + 4);
            let handler_rel = u16le(data, base + 6) as usize;
            let handler = handlers.get(&handler_rel).cloned().unwrap_or_default();
            tries.push(TryItem {
                start_addr,
                insn_count,
                handler,
            });
        }
    }

    CodeItem {
        insns_off,
        insns_size,
        tries,
    }
}

fn parse_class_data(
    data: &[u8],
    off: usize,
    types: &[u32],
    strings: &[String],
    method_code_off: &mut HashMap<u32, u64>,
) -> (Vec<EncodedMethod>, Vec<EncodedMethod>) {
    let mut cursor = off;
    let static_fields_size = uleb(data, &mut cursor) as usize;
    let instance_fields_size = uleb(data, &mut cursor) as usize;
    let direct_methods_size = uleb(data, &mut cursor) as usize;
    let virtual_methods_size = uleb(data, &mut cursor) as usize;

    let mut parse_methods_enc = |cur: &mut usize, count: usize| -> Vec<EncodedMethod> {
        let mut out = Vec::with_capacity(count);
        let mut idx = 0u32;
        for _ in 0..count {
            idx += uleb(data, cur);
            let access_flags = uleb(data, cur);
            let code_off = uleb(data, cur) as usize;
            let code = if code_off != 0 {
                let ci = parse_code_item(data, code_off, types, strings);
                method_code_off.insert(idx, ci.insns_off);
                Some(ci)
            } else {
                None
            };
            out.push(EncodedMethod {
                method_idx: idx,
                access_flags,
                code,
            });
        }
        out
    };

    for _ in 0..(static_fields_size + instance_fields_size) * 2 {
        uleb(data, &mut cursor);
    }
    let dm = parse_methods_enc(&mut cursor, direct_methods_size);
    let vm = parse_methods_enc(&mut cursor, virtual_methods_size);
    (dm, vm)
}

fn parse_classes(
    data: &[u8],
    defs_off: usize,
    count: usize,
    types: &[u32],
    strings: &[String],
    method_code_off: &mut HashMap<u32, u64>,
) -> Vec<ClassDef> {
    let mut classes = Vec::with_capacity(count);
    for i in 0..count {
        let base = defs_off + i * 32;
        let class_data_off = u32le(data, base + 24) as usize;

        let (direct_methods, virtual_methods) = if class_data_off != 0 {
            parse_class_data(data, class_data_off, types, strings, method_code_off)
        } else {
            (vec![], vec![])
        };

        classes.push(ClassDef {
            direct_methods,
            virtual_methods,
        });
    }
    classes
}

/// Takes ownership of `bytes`; it is kept as `DexFile::raw` (no extra copy).
pub fn parse(bytes: Vec<u8>) -> Result<DexFile, String> {
    let data: &[u8] = &bytes;
    if data.len() < 112 {
        return Err("dex too short".into());
    }
    if &data[0..4] != b"dex\n" {
        return Err("bad dex magic".into());
    }

    let string_ids_size = u32le(data, 56) as usize;
    let string_ids_off = u32le(data, 60) as usize;
    let type_ids_size = u32le(data, 64) as usize;
    let type_ids_off = u32le(data, 68) as usize;
    let proto_ids_size = u32le(data, 72) as usize;
    let proto_ids_off = u32le(data, 76) as usize;
    let field_ids_size = u32le(data, 80) as usize;
    let field_ids_off = u32le(data, 84) as usize;
    let method_ids_size = u32le(data, 88) as usize;
    let method_ids_off = u32le(data, 92) as usize;
    let class_defs_size = u32le(data, 96) as usize;
    let class_defs_off = u32le(data, 100) as usize;

    let strings = parse_strings(data, string_ids_off, string_ids_size);
    let types = parse_types(data, type_ids_off, type_ids_size);
    let protos = parse_protos(data, proto_ids_off, proto_ids_size);
    let fields = parse_fields(data, field_ids_off, field_ids_size);
    let methods = parse_methods(data, method_ids_off, method_ids_size);

    let mut method_code_off = HashMap::new();
    let classes = parse_classes(
        data,
        class_defs_off,
        class_defs_size,
        &types,
        &strings,
        &mut method_code_off,
    );

    Ok(DexFile {
        strings,
        types,
        protos,
        fields,
        methods,
        classes,
        method_code_off,
        raw: bytes,
    })
}

/// Resolves metadata (method/field/type/string names) for instruction rendering.
impl dalvik::PrettyPrint for DexFile {
    fn method(&self, index: u16) -> (String, String, String, String) {
        let m = &self.methods[index as usize];
        let class = self.type_str(m.class_idx as u32).to_owned();
        let name = self.string(m.name_idx).to_owned();
        let proto = &self.protos[m.proto_idx as usize];
        let ret = self.type_str(proto.return_type_idx).to_owned();
        let params: String = proto.params.iter().map(|&i| self.type_str(i)).collect();
        (class, name, params, ret)
    }

    fn field(&self, index: u16) -> (String, String, String) {
        let f = &self.fields[index as usize];
        let class = self.type_str(f.class_idx as u32).to_owned();
        let name = self.string(f.name_idx).to_owned();
        let typ = self.type_str(f.type_idx as u32).to_owned();
        (class, name, typ)
    }

    fn string(&self, index: u32) -> String {
        self.strings
            .get(index as usize)
            .cloned()
            .unwrap_or_default()
    }

    fn type_name(&self, index: u16) -> String {
        self.type_str(index as u32).to_owned()
    }
}
#[cfg(test)]
mod ittest {
    use super::*;
    use dalvik::PrettyPrint;

    // run with: DEXNINJA_TEST_DEX=/path/to/classes.dex cargo test --release -- --ignored --nocapture
    #[test]
    #[ignore]
    fn parse_real_dex() {
        let path = std::env::var("DEXNINJA_TEST_DEX").expect("set DEXNINJA_TEST_DEX");
        let df = parse(std::fs::read(&path).unwrap()).unwrap();
        println!(
            "strings={} types={} protos={} fields={} methods={} classes={} coded_methods={}",
            df.strings.len(),
            df.types.len(),
            df.protos.len(),
            df.fields.len(),
            df.methods.len(),
            df.classes.len(),
            df.method_code_off.len(),
        );
        assert!(!df.classes.is_empty());

        // decode every method, tally DEX 038+ and undecodable opcodes
        use dalvik::Instruction::*;
        let (mut total, mut poly, mut custom, mut cmh, mut cmt, mut unknown) =
            (0u64, 0, 0, 0, 0, 0);
        let mut sample: Option<String> = None;
        for class in &df.classes {
            for m in class
                .direct_methods
                .iter()
                .chain(class.virtual_methods.iter())
            {
                let Some(code) = &m.code else { continue };
                let start = code.insns_off as usize;
                let end = start + code.insns_size as usize * 2;
                let words: Vec<u16> = df.raw[start..end]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                let mut cur = words.as_slice();
                while !cur.is_empty() {
                    // skip inline payloads before decoding, like the plugin does
                    let w0 = cur[0];
                    if w0 & 0xff == 0 && (w0 >> 8) != 0 {
                        let ident = w0 >> 8;
                        let plen = match ident {
                            1 => 4 + 2 * cur[1] as usize,
                            2 => 2 + 4 * cur[1] as usize,
                            3 => {
                                let ew = cur[1] as usize;
                                let sz = cur[2] as usize | ((cur[3] as usize) << 16);
                                4 + (ew * sz).div_ceil(2)
                            }
                            _ => 1,
                        };
                        cur = cur.get(plen..).unwrap_or(&[]);
                        continue;
                    }
                    match dalvik::decode::decode_one(&mut cur) {
                        Ok(inst) => {
                            total += 1;
                            match &inst {
                                InvokePolymorphic { .. } | InvokePolymorphicRange { .. } => {
                                    poly += 1
                                }
                                InvokeCustom { .. } | InvokeCustomRange { .. } => {
                                    custom += 1;
                                    if sample.is_none() {
                                        sample = Some(df.print(&inst));
                                    }
                                }
                                ConstMethodHandle(..) => cmh += 1,
                                ConstMethodType(..) => cmt += 1,
                                _ => {}
                            }
                        }
                        Err(dalvik::decode::Error::Metadata { length }) => {
                            cur = cur.get(length..).unwrap_or(&[]);
                        }
                        Err(_) => {
                            unknown += 1;
                            cur = cur.get(1..).unwrap_or(&[]);
                        }
                    }
                }
            }
        }
        println!(
            "decoded {total} insns | invoke-polymorphic={poly} invoke-custom={custom} const-method-handle={cmh} const-method-type={cmt} | undecodable={unknown}"
        );
        if let Some(s) = sample {
            println!("sample invoke-custom: {s}");
        }
    }
}

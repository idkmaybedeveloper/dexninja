use std::borrow::Cow;

use binaryninja::Endianness;
use binaryninja::architecture::{
    Architecture, BranchKind, CoreArchitecture, CustomArchitectureHandle, ImplicitRegisterExtend,
    InstructionInfo, Register as RegisterTrait, RegisterId, RegisterInfo, UnusedFlag,
    UnusedIntrinsic, UnusedRegisterStack,
};
use binaryninja::disassembly::{InstructionTextToken, InstructionTextTokenKind};
use binaryninja::low_level_il::LowLevelILMutableFunction;
use dalvik::{ControlFlow, Instruction, PrettyPrint};

use crate::dex::DexFile;
use crate::registry;

const NUM_VREGS: u32 = 256;
const REG_PC: u32 = NUM_VREGS;
const REG_FP: u32 = NUM_VREGS + 1;
const REG_SP: u32 = NUM_VREGS + 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SmaliReg(pub u32);

impl RegisterTrait for SmaliReg {
    type InfoType = Self;

    fn name(&self) -> Cow<'_, str> {
        match self.0 {
            REG_PC => "pc".into(),
            REG_FP => "fp".into(),
            REG_SP => "sp".into(),
            v => format!("v{v}").into(),
        }
    }

    fn info(&self) -> Self::InfoType {
        *self
    }

    fn id(&self) -> RegisterId {
        RegisterId(self.0)
    }
}

impl From<SmaliReg> for binaryninja::low_level_il::LowLevelILRegisterKind<SmaliReg> {
    fn from(r: SmaliReg) -> Self {
        binaryninja::low_level_il::LowLevelILRegisterKind::Arch(r)
    }
}

impl RegisterInfo for SmaliReg {
    type RegType = Self;

    fn parent(&self) -> Option<Self> {
        None
    }

    fn size(&self) -> usize {
        4
    }

    fn offset(&self) -> usize {
        0
    }

    fn implicit_extend(&self) -> ImplicitRegisterExtend {
        ImplicitRegisterExtend::NoExtend
    }
}

#[derive(Debug)]
pub struct Smali {
    handle: CoreArchitecture,
    custom_handle: CustomArchitectureHandle<Smali>,
}

impl Smali {
    pub fn new(handle: CoreArchitecture, custom_handle: CustomArchitectureHandle<Smali>) -> Self {
        Smali {
            handle,
            custom_handle,
        }
    }
}

impl AsRef<CoreArchitecture> for Smali {
    fn as_ref(&self) -> &CoreArchitecture {
        &self.handle
    }
}

/// bytes -> u16 code units (little-endian), floor on odd lengths
fn to_words(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

/// Total size in bytes of a `00 ident ...` pseudo payload, or `None`.
fn payload_size(data: &[u8]) -> Option<usize> {
    if data.len() < 2 || data[0] != 0 || data[1] == 0 {
        return None;
    }
    let ident = data[1];
    let u16at = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]) as usize;
    let size = match ident {
        // packed-switch-payload
        1 => size_or(data, 4, || u16at(2) * 4 + 8),
        // sparse-switch-payload
        2 => size_or(data, 4, || u16at(2) * 8 + 4),
        // fill-array-data-payload
        3 => size_or(data, 8, || {
            let ew = u16at(2);
            let n = u16at(4) + (u16at(6) << 16);
            (ew * n).div_ceil(2) * 2 + 8
        }),
        // unknown pseudo op
        _ => 2,
    };
    Some(size)
}

fn size_or(data: &[u8], need: usize, f: impl FnOnce() -> usize) -> usize {
    if data.len() >= need { f() } else { 2 }
}

/// Absolute file offset of an invoke's target bytecode, for a call edge.
fn invoke_target(inst: &Instruction) -> Option<u64> {
    let method_idx = match inst {
        Instruction::InvokeVirtual { method, .. }
        | Instruction::InvokeSuper { method, .. }
        | Instruction::InvokeDirect { method, .. }
        | Instruction::InvokeStatic { method, .. }
        | Instruction::InvokeInterface { method, .. }
        | Instruction::InvokeVirtualRange { method, .. }
        | Instruction::InvokeSuperRange { method, .. }
        | Instruction::InvokeDirectRange { method, .. }
        | Instruction::InvokeStaticRange { method, .. }
        | Instruction::InvokeInterfaceRange { method, .. }
        | Instruction::InvokePolymorphic { method, .. }
        | Instruction::InvokePolymorphicRange { method, .. } => *method as u32,
        _ => return None,
    };
    registry::current()?
        .method_code_off
        .get(&method_idx)
        .copied()
}

fn reg(n: impl Into<u64>) -> InstructionTextToken {
    InstructionTextToken::new(format!("v{}", n.into()), InstructionTextTokenKind::Register)
}

fn txt(s: impl Into<String>) -> InstructionTextToken {
    InstructionTextToken::new(s.into(), InstructionTextTokenKind::Text)
}

fn addr_tok(target: u64) -> InstructionTextToken {
    InstructionTextToken::new(
        format!("{target:#x}"),
        InstructionTextTokenKind::PossibleAddress {
            value: target,
            size: Some(4),
            operand: None,
        },
    )
}

/// Method reference; the name becomes a clickable address token when resolvable.
fn method_ref(df: &DexFile, method_idx: u16, out: &mut Vec<InstructionTextToken>) {
    let (class, name, params, ret) = df.method(method_idx);
    out.push(txt(class));
    out.push(txt("->"));
    match df.method_code_off.get(&(method_idx as u32)) {
        Some(&off) => out.push(InstructionTextToken::new(
            name,
            InstructionTextTokenKind::PossibleAddress {
                value: off,
                size: Some(4),
                operand: None,
            },
        )),
        None => out.push(txt(name)),
    }
    out.push(txt(format!("({params}){ret}")));
}

fn reg_list(regs: &[u16], out: &mut Vec<InstructionTextToken>) {
    out.push(txt("{"));
    for (i, r) in regs.iter().enumerate() {
        if i != 0 {
            out.push(InstructionTextToken::new(
                ", ",
                InstructionTextTokenKind::OperandSeparator,
            ));
        }
        out.push(reg(*r));
    }
    out.push(txt("}"));
}

/// Rich token stream for the instructions where clickability matters; the rest
/// fall back to dalvik's PrettyPrint/Display text.
fn build_tokens(inst: &Instruction, addr: u64, df: Option<&DexFile>) -> Vec<InstructionTextToken> {
    use Instruction::*;
    let mut t: Vec<InstructionTextToken> = Vec::new();
    let mnem = |t: &mut Vec<InstructionTextToken>, m: &str| {
        t.push(InstructionTextToken::new(
            m.to_string(),
            InstructionTextTokenKind::Instruction,
        ));
        t.push(txt(" "));
    };
    let rel = |off: i64| (addr as i64 + off * 2) as u64;

    match inst {
        Goto(o) => {
            mnem(&mut t, "goto");
            t.push(addr_tok(rel(*o as i64)));
        }
        Goto16(o) => {
            mnem(&mut t, "goto/16");
            t.push(addr_tok(rel(*o as i64)));
        }
        Goto32(o) => {
            mnem(&mut t, "goto/32");
            t.push(addr_tok(rel(*o as i64)));
        }
        IfEq(a, b, o)
        | IfNe(a, b, o)
        | IfLt(a, b, o)
        | IfGe(a, b, o)
        | IfGt(a, b, o)
        | IfLe(a, b, o) => {
            let m = match inst {
                IfEq(..) => "if-eq",
                IfNe(..) => "if-ne",
                IfLt(..) => "if-lt",
                IfGe(..) => "if-ge",
                IfGt(..) => "if-gt",
                _ => "if-le",
            };
            mnem(&mut t, m);
            t.push(reg(*a));
            t.push(txt(", "));
            t.push(reg(*b));
            t.push(txt(", "));
            t.push(addr_tok(rel(*o as i64)));
        }
        IfEqz(a, o) | IfNez(a, o) | IfLtz(a, o) | IfGez(a, o) | IfGtz(a, o) | IfLez(a, o) => {
            let m = match inst {
                IfEqz(..) => "if-eqz",
                IfNez(..) => "if-nez",
                IfLtz(..) => "if-ltz",
                IfGez(..) => "if-gez",
                IfGtz(..) => "if-gtz",
                _ => "if-lez",
            };
            mnem(&mut t, m);
            t.push(reg(*a));
            t.push(txt(", "));
            t.push(addr_tok(rel(*o as i64)));
        }
        PackedSwitch(a, o) | SparseSwitch(a, o) => {
            mnem(
                &mut t,
                if matches!(inst, PackedSwitch(..)) {
                    "packed-switch"
                } else {
                    "sparse-switch"
                },
            );
            t.push(reg(*a));
            t.push(txt(", "));
            t.push(addr_tok(rel(*o as i64)));
        }
        FillArrayData(a, o) => {
            mnem(&mut t, "fill-array-data");
            t.push(reg(*a));
            t.push(txt(", "));
            t.push(addr_tok(rel(*o as i64)));
        }
        ConstString(dst, idx) => {
            mnem(&mut t, "const-string");
            t.push(reg(*dst));
            t.push(txt(", "));
            let s = df
                .map(|d| d.string(*idx as u32).to_string())
                .unwrap_or_default();
            t.push(InstructionTextToken::new(
                format!("\"{}\"", s.escape_default()),
                InstructionTextTokenKind::String { value: *idx as u64 },
            ));
        }
        ConstStringJumbo(dst, idx) => {
            mnem(&mut t, "const-string/jumbo");
            t.push(reg(*dst));
            t.push(txt(", "));
            let s = df.map(|d| d.string(*idx).to_string()).unwrap_or_default();
            t.push(InstructionTextToken::new(
                format!("\"{}\"", s.escape_default()),
                InstructionTextTokenKind::String { value: *idx as u64 },
            ));
        }
        InvokeVirtual {
            method,
            nargs,
            args,
        }
        | InvokeSuper {
            method,
            nargs,
            args,
        }
        | InvokeDirect {
            method,
            nargs,
            args,
        }
        | InvokeStatic {
            method,
            nargs,
            args,
        }
        | InvokeInterface {
            method,
            nargs,
            args,
        } => {
            let m = match inst {
                InvokeVirtual { .. } => "invoke-virtual",
                InvokeSuper { .. } => "invoke-super",
                InvokeDirect { .. } => "invoke-direct",
                InvokeStatic { .. } => "invoke-static",
                _ => "invoke-interface",
            };
            mnem(&mut t, m);
            let regs: Vec<u16> = args[..*nargs as usize].iter().map(|&r| r as u16).collect();
            reg_list(&regs, &mut t);
            t.push(txt(", "));
            match df {
                Some(d) => method_ref(d, *method, &mut t),
                None => t.push(txt(format!("method@{method:#x}"))),
            }
        }
        InvokeVirtualRange { method, args }
        | InvokeSuperRange { method, args }
        | InvokeDirectRange { method, args }
        | InvokeStaticRange { method, args }
        | InvokeInterfaceRange { method, args } => {
            let m = match inst {
                InvokeVirtualRange { .. } => "invoke-virtual/range",
                InvokeSuperRange { .. } => "invoke-super/range",
                InvokeDirectRange { .. } => "invoke-direct/range",
                InvokeStaticRange { .. } => "invoke-static/range",
                _ => "invoke-interface/range",
            };
            mnem(&mut t, m);
            reg_list(args, &mut t);
            t.push(txt(", "));
            match df {
                Some(d) => method_ref(d, *method, &mut t),
                None => t.push(txt(format!("method@{method:#x}"))),
            }
        }
        // DEX 038+ invokes
        InvokePolymorphic {
            method,
            proto,
            nargs,
            args,
        } => {
            mnem(&mut t, "invoke-polymorphic");
            let regs: Vec<u16> = args[..*nargs as usize].iter().map(|&r| r as u16).collect();
            reg_list(&regs, &mut t);
            t.push(txt(", "));
            match df {
                Some(d) => method_ref(d, *method, &mut t),
                None => t.push(txt(format!("method@{method:#x}"))),
            }
            t.push(txt(format!(", proto@{proto:#x}")));
        }
        InvokePolymorphicRange {
            method,
            proto,
            args,
        } => {
            mnem(&mut t, "invoke-polymorphic/range");
            reg_list(args, &mut t);
            t.push(txt(", "));
            match df {
                Some(d) => method_ref(d, *method, &mut t),
                None => t.push(txt(format!("method@{method:#x}"))),
            }
            t.push(txt(format!(", proto@{proto:#x}")));
        }
        InvokeCustom {
            call_site,
            nargs,
            args,
        } => {
            mnem(&mut t, "invoke-custom");
            let regs: Vec<u16> = args[..*nargs as usize].iter().map(|&r| r as u16).collect();
            reg_list(&regs, &mut t);
            t.push(txt(format!(", call_site@{call_site:#x}")));
        }
        InvokeCustomRange { call_site, args } => {
            mnem(&mut t, "invoke-custom/range");
            reg_list(args, &mut t);
            t.push(txt(format!(", call_site@{call_site:#x}")));
        }
        ConstMethodHandle(dst, idx) => {
            mnem(&mut t, "const-method-handle");
            t.push(reg(*dst));
            t.push(txt(format!(", method_handle@{idx:#x}")));
        }
        ConstMethodType(dst, idx) => {
            mnem(&mut t, "const-method-type");
            t.push(reg(*dst));
            t.push(txt(format!(", proto@{idx:#x}")));
        }
        // fall back to dalviks' own rendering for the rest
        _ => {
            let rendered = match df {
                Some(d) => d.print(inst),
                None => inst.to_string(),
            };
            match rendered.split_once(' ') {
                Some((m, rest)) => {
                    t.push(InstructionTextToken::new(
                        m.to_string(),
                        InstructionTextTokenKind::Instruction,
                    ));
                    t.push(txt(" "));
                    t.push(txt(rest.to_string()));
                }
                None => t.push(InstructionTextToken::new(
                    rendered,
                    InstructionTextTokenKind::Instruction,
                )),
            }
        }
    }
    t
}

impl Architecture for Smali {
    type Handle = CustomArchitectureHandle<Self>;
    type RegisterStackInfo = Self::RegisterStack;
    type RegisterStack = UnusedRegisterStack<Self::Register>;
    type Register = SmaliReg;
    type RegisterInfo = SmaliReg;
    type Flag = UnusedFlag;
    type FlagWrite = UnusedFlag;
    type FlagClass = UnusedFlag;
    type FlagGroup = UnusedFlag;
    type Intrinsic = UnusedIntrinsic;

    fn endianness(&self) -> Endianness {
        Endianness::LittleEndian
    }

    fn address_size(&self) -> usize {
        4
    }

    fn default_integer_size(&self) -> usize {
        4
    }

    fn instruction_alignment(&self) -> usize {
        2
    }

    fn max_instr_len(&self) -> usize {
        256
    }

    fn opcode_display_len(&self) -> usize {
        8
    }

    fn associated_arch_by_addr(&self, _addr: u64) -> CoreArchitecture {
        self.handle
    }

    fn instruction_info(&self, data: &[u8], addr: u64) -> Option<InstructionInfo> {
        if let Some(size) = payload_size(data) {
            let mut info = InstructionInfo::new(size, 0);
            // payloads are data, not code; stop analysis from walking into them
            info.add_branch(BranchKind::FunctionReturn);
            return Some(info);
        }

        let words = to_words(data);
        let mut cursor = words.as_slice();
        let inst = dalvik::decode::decode_one(&mut cursor).ok()?;
        let len = inst.len() * 2;
        let mut info = InstructionInfo::new(len, 0);

        match inst.control_flow() {
            ControlFlow::Terminate => {
                if matches!(inst, Instruction::Throw(_)) {
                    info.add_branch(BranchKind::Exception);
                } else {
                    info.add_branch(BranchKind::FunctionReturn);
                }
            }
            ControlFlow::GoTo(t) => {
                let target = (addr as i64 + t as i64 * 2) as u64;
                info.add_branch(BranchKind::Unconditional(target));
            }
            ControlFlow::Branch(t) => {
                let target = (addr as i64 + t as i64 * 2) as u64;
                info.add_branch(BranchKind::True(target));
                info.add_branch(BranchKind::False(addr + len as u64));
            }
            ControlFlow::FallThrough => match &inst {
                // resolve switch case targets from the payload
                Instruction::PackedSwitch(_, off) | Instruction::SparseSwitch(_, off) => {
                    let targets = registry::current()
                        .map(|df| df.switch_case_targets(addr, *off))
                        .unwrap_or_default();
                    if targets.is_empty() {
                        info.add_branch(BranchKind::Unresolved);
                    } else {
                        for t in targets {
                            info.add_branch(BranchKind::Unconditional(t));
                        }
                        // key-not-matched falls through to the next instruction
                        info.add_branch(BranchKind::Unconditional(addr + len as u64));
                    }
                }
                _ => {
                    if let Some(target) = invoke_target(&inst) {
                        info.add_branch(BranchKind::Call(target));
                    }
                }
            },
        }

        Some(info)
    }

    fn instruction_text(
        &self,
        data: &[u8],
        addr: u64,
    ) -> Option<(usize, Vec<InstructionTextToken>)> {
        if let Some(size) = payload_size(data) {
            let text = match data[1] {
                1 => ".packed-switch-payload",
                2 => ".sparse-switch-payload",
                3 => ".array-data-payload",
                _ => ".payload",
            };
            let tokens = vec![InstructionTextToken::new(
                text,
                InstructionTextTokenKind::Instruction,
            )];
            return Some((size, tokens));
        }

        let words = to_words(data);
        let mut cursor = words.as_slice();
        let inst = dalvik::decode::decode_one(&mut cursor).ok()?;
        let len = inst.len() * 2;
        let df = registry::current();
        let tokens = build_tokens(&inst, addr, df.as_deref());
        Some((len, tokens))
    }

    fn instruction_llil(
        &self,
        data: &[u8],
        addr: u64,
        il: &LowLevelILMutableFunction,
    ) -> Option<(usize, bool)> {
        if let Some(size) = payload_size(data) {
            il.undefined().append();
            return Some((size, true));
        }
        let words = to_words(data);
        let mut cursor = words.as_slice();
        let inst = dalvik::decode::decode_one(&mut cursor).ok()?;
        let len = inst.len() * 2;
        crate::lift::lift(&inst, addr, len, il);
        Some((len, true))
    }

    fn registers_all(&self) -> Vec<Self::Register> {
        let mut regs: Vec<SmaliReg> = (0..NUM_VREGS).map(SmaliReg).collect();
        regs.push(SmaliReg(REG_PC));
        regs.push(SmaliReg(REG_FP));
        regs.push(SmaliReg(REG_SP));
        regs
    }

    fn registers_full_width(&self) -> Vec<Self::Register> {
        self.registers_all()
    }

    fn stack_pointer_reg(&self) -> Option<Self::Register> {
        Some(SmaliReg(REG_SP))
    }

    fn register_from_id(&self, id: RegisterId) -> Option<Self::Register> {
        if id.0 <= REG_SP {
            Some(SmaliReg(id.0))
        } else {
            None
        }
    }

    fn handle(&self) -> Self::Handle {
        self.custom_handle
    }
}

//! LLIL lifting for the Smali architecture (core subset).
//! Registers are 32-bit; wide ops lift at size 8 on the base reg (no pair tracking).

use binaryninja::low_level_il::LowLevelILMutableFunction;
use binaryninja::low_level_il::lifting::LowLevelILLabel;
use dalvik::Instruction;

use crate::arch::SmaliReg;

const W: usize = 8; // wide
const N: usize = 4; // normal

/// Lift one instruction. Always appends at least one IL expression.
pub fn lift(inst: &Instruction, addr: u64, len: usize, il: &LowLevelILMutableFunction) {
    if try_lift(inst, addr, len, il).is_none() {
        il.undefined().append();
    }
}

/// `v{n}` register, or `None` when the index exceeds the declared 0..=255.
fn r(n: impl Into<u32>) -> Option<SmaliReg> {
    let n = n.into();
    (n <= 255).then_some(SmaliReg(n))
}

/// Resolve a method index to the absolute file offset of its bytecode.
fn call_target(method_idx: u16) -> Option<u64> {
    crate::registry::current()?
        .method_code_off
        .get(&(method_idx as u32))
        .copied()
}

fn try_lift(
    inst: &Instruction,
    addr: u64,
    len: usize,
    il: &LowLevelILMutableFunction,
) -> Option<()> {
    use Instruction::*;

    // unconditional jump, preferring an in-function label
    let jump_to = |target: u64| {
        if let Some(mut label) = il.label_for_address(target) {
            il.goto(&mut label).append();
        } else {
            il.jump(il.const_ptr(target)).append();
        }
    };

    let rel = |off: i64| (addr as i64 + off * 2) as u64;

    // conditional branch with the binja label dance
    macro_rules! branch {
        ($cond:expr, $taddr:expr, $faddr:expr) => {{
            let (true_addr, false_addr) = ($taddr, $faddr);
            let mut new_true = false;
            let mut new_false = false;
            let mut true_label = il.label_for_address(true_addr).unwrap_or_else(|| {
                new_true = true;
                LowLevelILLabel::new()
            });
            let mut false_label = il.label_for_address(false_addr).unwrap_or_else(|| {
                new_false = true;
                LowLevelILLabel::new()
            });
            il.if_expr($cond, &mut true_label, &mut false_label)
                .append();
            if new_true {
                il.mark_label(&mut true_label);
                il.jump(il.const_ptr(true_addr)).append();
            }
            if new_false {
                il.mark_label(&mut false_label);
            }
        }};
    }

    macro_rules! set {
        ($sz:expr, $d:expr, $e:expr) => {
            il.set_reg($sz, r($d)?, $e).append()
        };
    }
    // binary op over two registers, result into d
    macro_rules! bin {
        ($sz:expr, $d:expr, $a:expr, $b:expr, $op:ident) => {{
            let (d, a, b) = (r($d)?, r($a)?, r($b)?);
            il.set_reg($sz, d, il.$op($sz, il.reg($sz, a), il.reg($sz, b)))
                .append()
        }};
    }
    // binary op with an immediate literal
    macro_rules! binlit {
        ($sz:expr, $d:expr, $a:expr, $lit:expr, $op:ident) => {{
            let (d, a) = (r($d)?, r($a)?);
            il.set_reg(
                $sz,
                d,
                il.$op($sz, il.reg($sz, a), il.const_int($sz, $lit as i64 as u64)),
            )
            .append()
        }};
    }
    // unary op
    macro_rules! un {
        ($sz:expr, $d:expr, $s:expr, $op:ident) => {{
            let (d, s) = (r($d)?, r($s)?);
            il.set_reg($sz, d, il.$op($sz, il.reg($sz, s))).append()
        }};
    }
    // conditional: cmp two regs, branch
    macro_rules! ifcc {
        ($a:expr, $b:expr, $o:expr, $cmp:ident) => {{
            let (a, b) = (r($a)?, r($b)?);
            let cond = il.$cmp(N, il.reg(N, a), il.reg(N, b));
            branch!(cond, rel($o as i64), addr + len as u64);
        }};
    }
    // conditional vs zero
    macro_rules! ifz {
        ($a:expr, $o:expr, $cmp:ident) => {{
            let a = r($a)?;
            let cond = il.$cmp(N, il.reg(N, a), il.const_int(N, 0));
            branch!(cond, rel($o as i64), addr + len as u64);
        }};
    }
    // size-changing unary conversion: dst(dsz) = op(dsz, src(ssz))
    macro_rules! conv {
        ($dsz:expr, $d:expr, $ssz:expr, $s:expr, $op:ident) => {{
            let (d, s) = (r($d)?, r($s)?);
            il.set_reg($dsz, d, il.$op($dsz, il.reg($ssz, s))).append()
        }};
    }
    // array element access address: base + index * scale
    macro_rules! aelem {
        ($base:expr, $index:expr, $scale:expr) => {{
            let (b, i) = (r($base)?, r($index)?);
            il.add(
                N,
                il.reg(N, b),
                il.mul(N, il.reg(N, i), il.const_int(N, $scale)),
            )
        }};
    }

    match inst {
        Nop => il.nop().append(),

        // moves
        Move(d, s) | MoveObject(d, s) => set!(N, *d, il.reg(N, r(*s)?)),
        MoveFrom16(d, s) | MoveObjectFrom16(d, s) => set!(N, *d, il.reg(N, r(*s)?)),
        Move16(d, s) | MoveObject16(d, s) => set!(N, *d, il.reg(N, r(*s)?)),
        MoveWide(d, s) => set!(W, *d, il.reg(W, r(*s)?)),
        MoveWideFrom16(d, s) => set!(W, *d, il.reg(W, r(*s)?)),
        MoveWide16(d, s) => set!(W, *d, il.reg(W, r(*s)?)),
        // result/exception of previous op is modeled as an unknown value
        MoveResult(d) | MoveResultObject(d) | MoveException(d) => set!(N, *d, il.undefined()),
        MoveResultWide(d) => set!(W, *d, il.undefined()),

        // consts
        Const4(d, v) => set!(N, *d, il.const_int(N, *v as i64 as u64)),
        Const16(d, v) => set!(N, *d, il.const_int(N, *v as i64 as u64)),
        Const(d, v) => set!(N, *d, il.const_int(N, *v as u64)),
        ConstHigh16(d, v) => set!(N, *d, il.const_int(N, ((*v as i32) << 16) as i64 as u64)),
        ConstWide16(d, v) => set!(W, *d, il.const_int(W, *v as i64 as u64)),
        ConstWide32(d, v) => set!(W, *d, il.const_int(W, *v as i32 as i64 as u64)),
        ConstWide(d, v) => set!(W, *d, il.const_int(W, *v)),
        ConstWideHigh16(d, v) => set!(W, *d, il.const_int(W, (*v as u64) << 48)),

        // returns
        ReturnVoid | Return(_) | ReturnWide(_) | ReturnObject(_) => {
            il.ret(il.const_ptr(0)).append()
        }

        // unconditional jumps
        Goto(o) => jump_to(rel(*o as i64)),
        Goto16(o) => jump_to(rel(*o as i64)),
        Goto32(o) => jump_to(rel(*o as i64)),

        // conditional jumps
        IfEq(a, b, o) => ifcc!(*a, *b, *o, cmp_e),
        IfNe(a, b, o) => ifcc!(*a, *b, *o, cmp_ne),
        IfLt(a, b, o) => ifcc!(*a, *b, *o, cmp_slt),
        IfGe(a, b, o) => ifcc!(*a, *b, *o, cmp_sge),
        IfGt(a, b, o) => ifcc!(*a, *b, *o, cmp_sgt),
        IfLe(a, b, o) => ifcc!(*a, *b, *o, cmp_sle),
        IfEqz(a, o) => ifz!(*a, *o, cmp_e),
        IfNez(a, o) => ifz!(*a, *o, cmp_ne),
        IfLtz(a, o) => ifz!(*a, *o, cmp_slt),
        IfGez(a, o) => ifz!(*a, *o, cmp_sge),
        IfGtz(a, o) => ifz!(*a, *o, cmp_sgt),
        IfLez(a, o) => ifz!(*a, *o, cmp_sle),

        // int arithmetic (3-reg)
        AddInt(d, a, b) => bin!(N, *d, *a, *b, add),
        SubInt(d, a, b) => bin!(N, *d, *a, *b, sub),
        MulInt(d, a, b) => bin!(N, *d, *a, *b, mul),
        DivInt(d, a, b) => bin!(N, *d, *a, *b, divs),
        RemInt(d, a, b) => bin!(N, *d, *a, *b, mods),
        AndInt(d, a, b) => bin!(N, *d, *a, *b, and),
        OrInt(d, a, b) => bin!(N, *d, *a, *b, or),
        XorInt(d, a, b) => bin!(N, *d, *a, *b, xor),
        ShlInt(d, a, b) => bin!(N, *d, *a, *b, lsl),
        ShrInt(d, a, b) => bin!(N, *d, *a, *b, asr),
        UshrInt(d, a, b) => bin!(N, *d, *a, *b, lsr),

        // int arithmetic (2-reg, in place)
        AddInt2(a, b) => bin!(N, *a, *a, *b, add),
        SubInt2(a, b) => bin!(N, *a, *a, *b, sub),
        MulInt2(a, b) => bin!(N, *a, *a, *b, mul),
        DivInt2(a, b) => bin!(N, *a, *a, *b, divs),
        RemInt2(a, b) => bin!(N, *a, *a, *b, mods),
        AndInt2(a, b) => bin!(N, *a, *a, *b, and),
        OrInt2(a, b) => bin!(N, *a, *a, *b, or),
        XorInt2(a, b) => bin!(N, *a, *a, *b, xor),
        ShlInt2(a, b) => bin!(N, *a, *a, *b, lsl),
        ShrInt2(a, b) => bin!(N, *a, *a, *b, asr),
        UShrInt2(a, b) => bin!(N, *a, *a, *b, lsr),

        // int arithmetic with literal
        AddInt16(d, a, l) => binlit!(N, *d, *a, *l, add),
        MulInt16(d, a, l) => binlit!(N, *d, *a, *l, mul),
        DivInt16(d, a, l) => binlit!(N, *d, *a, *l, divs),
        RemInt16(d, a, l) => binlit!(N, *d, *a, *l, mods),
        AndInt16(d, a, l) => binlit!(N, *d, *a, *l, and),
        OrInt16(d, a, l) => binlit!(N, *d, *a, *l, or),
        XorInt16(d, a, l) => binlit!(N, *d, *a, *l, xor),
        RsubInt16(d, a, l) => {
            let (d, a) = (r(*d)?, r(*a)?);
            il.set_reg(
                N,
                d,
                il.sub(N, il.const_int(N, *l as i64 as u64), il.reg(N, a)),
            )
            .append()
        }
        AddInt8(d, a, l) => binlit!(N, *d, *a, *l, add),
        MulInt8(d, a, l) => binlit!(N, *d, *a, *l, mul),
        DivInt8(d, a, l) => binlit!(N, *d, *a, *l, divs),
        RemInt8(d, a, l) => binlit!(N, *d, *a, *l, mods),
        AndInt8(d, a, l) => binlit!(N, *d, *a, *l, and),
        OrInt8(d, a, l) => binlit!(N, *d, *a, *l, or),
        XorInt8(d, a, l) => binlit!(N, *d, *a, *l, xor),
        ShlInt8(d, a, l) => binlit!(N, *d, *a, *l, lsl),
        ShrInt8(d, a, l) => binlit!(N, *d, *a, *l, asr),
        UshrInt8(d, a, l) => binlit!(N, *d, *a, *l, lsr),
        RsubInt8(d, a, l) => {
            let (d, a) = (r(*d)?, r(*a)?);
            il.set_reg(
                N,
                d,
                il.sub(N, il.const_int(N, *l as i64 as u64), il.reg(N, a)),
            )
            .append()
        }

        // unary int
        NegInt(d, s) => un!(N, *d, *s, neg),
        NotInt(d, s) => un!(N, *d, *s, not),

        // long arithmetic (3-reg, size 8)
        AddLong(d, a, b) => bin!(W, *d, *a, *b, add),
        SubLong(d, a, b) => bin!(W, *d, *a, *b, sub),
        MulLong(d, a, b) => bin!(W, *d, *a, *b, mul),
        DivLong(d, a, b) => bin!(W, *d, *a, *b, divs),
        RemLong(d, a, b) => bin!(W, *d, *a, *b, mods),
        AndLong(d, a, b) => bin!(W, *d, *a, *b, and),
        OrLong(d, a, b) => bin!(W, *d, *a, *b, or),
        XorLong(d, a, b) => bin!(W, *d, *a, *b, xor),
        ShlLong(d, a, b) => bin!(W, *d, *a, *b, lsl),
        ShrLong(d, a, b) => bin!(W, *d, *a, *b, asr),
        UshrLong(d, a, b) => bin!(W, *d, *a, *b, lsr),

        // long arithmetic (2-reg, size 8)
        AddLong2(a, b) => bin!(W, *a, *a, *b, add),
        SubLong2(a, b) => bin!(W, *a, *a, *b, sub),
        MulLong2(a, b) => bin!(W, *a, *a, *b, mul),
        DivLong2(a, b) => bin!(W, *a, *a, *b, divs),
        RemLong2(a, b) => bin!(W, *a, *a, *b, mods),
        AndLong2(a, b) => bin!(W, *a, *a, *b, and),
        OrLong2(a, b) => bin!(W, *a, *a, *b, or),
        XorLong2(a, b) => bin!(W, *a, *a, *b, xor),
        ShlLong2(a, b) => bin!(W, *a, *a, *b, lsl),
        ShrLong2(a, b) => bin!(W, *a, *a, *b, asr),
        UShrLong2(a, b) => bin!(W, *a, *a, *b, lsr),

        NegLong(d, s) => un!(W, *d, *s, neg),
        NotLong(d, s) => un!(W, *d, *s, not),

        // float / double arithmetic (3-reg)
        AddFloat(d, a, b) => bin!(N, *d, *a, *b, fadd),
        SubFloat(d, a, b) => bin!(N, *d, *a, *b, fsub),
        MulFloat(d, a, b) => bin!(N, *d, *a, *b, fmul),
        DivFloat(d, a, b) => bin!(N, *d, *a, *b, fdiv),
        AddDouble(d, a, b) => bin!(W, *d, *a, *b, fadd),
        SubDouble(d, a, b) => bin!(W, *d, *a, *b, fsub),
        MulDouble(d, a, b) => bin!(W, *d, *a, *b, fmul),
        DivDouble(d, a, b) => bin!(W, *d, *a, *b, fdiv),
        // float / double arithmetic (2-reg, in place)
        AddFloat2(a, b) => bin!(N, *a, *a, *b, fadd),
        SubFloat2(a, b) => bin!(N, *a, *a, *b, fsub),
        MulFloat2(a, b) => bin!(N, *a, *a, *b, fmul),
        DivFloat2(a, b) => bin!(N, *a, *a, *b, fdiv),
        AddDouble2(a, b) => bin!(W, *a, *a, *b, fadd),
        SubDouble2(a, b) => bin!(W, *a, *a, *b, fsub),
        MulDouble2(a, b) => bin!(W, *a, *a, *b, fmul),
        DivDouble2(a, b) => bin!(W, *a, *a, *b, fdiv),
        NegFloat(d, s) => un!(N, *d, *s, fneg),
        NegDouble(d, s) => un!(W, *d, *s, fneg),

        // numeric conversions
        IntToLong(d, s) => conv!(W, *d, N, *s, sx),
        IntToFloat(d, s) => conv!(N, *d, N, *s, int_to_float),
        IntToDouble(d, s) => conv!(W, *d, N, *s, int_to_float),
        LongToInt(d, s) => conv!(N, *d, W, *s, low_part),
        LongToFloat(d, s) => conv!(N, *d, W, *s, int_to_float),
        LongToDouble(d, s) => conv!(W, *d, W, *s, int_to_float),
        FloatToInt(d, s) => conv!(N, *d, N, *s, float_to_int),
        FloatToLong(d, s) => conv!(W, *d, N, *s, float_to_int),
        FloatToDouble(d, s) => conv!(W, *d, N, *s, float_conv),
        DoubleToInt(d, s) => conv!(N, *d, W, *s, float_to_int),
        DoubleToLong(d, s) => conv!(W, *d, W, *s, float_to_int),
        DoubleToFloat(d, s) => conv!(N, *d, W, *s, float_conv),
        IntTobyte(d, s) => {
            let (d, s) = (r(*d)?, r(*s)?);
            il.set_reg(N, d, il.sx(N, il.low_part(1, il.reg(N, s))))
                .append()
        }
        IntTochar(d, s) => {
            let (d, s) = (r(*d)?, r(*s)?);
            il.set_reg(N, d, il.zx(N, il.low_part(2, il.reg(N, s))))
                .append()
        }
        IntToshort(d, s) => {
            let (d, s) = (r(*d)?, r(*s)?);
            il.set_reg(N, d, il.sx(N, il.low_part(2, il.reg(N, s))))
                .append()
        }

        // array load/store (address modeled as base + index*element_size)
        AGet(d, b, i) => set!(N, *d, il.load(N, aelem!(*b, *i, 4))),
        AGetObject(d, b, i) => set!(N, *d, il.load(N, aelem!(*b, *i, 4))),
        AGetWide(d, b, i) => set!(W, *d, il.load(W, aelem!(*b, *i, 8))),
        AGetBoolean(d, b, i) | AGetByte(d, b, i) => set!(N, *d, il.load(1, aelem!(*b, *i, 1))),
        AGetChar(d, b, i) | AGetShort(d, b, i) => set!(N, *d, il.load(2, aelem!(*b, *i, 2))),
        APut(s, b, i) | APutObject(s, b, i) => {
            let addr = aelem!(*b, *i, 4);
            let v = r(*s)?;
            il.store(N, addr, il.reg(N, v)).append()
        }
        APutWide(s, b, i) => {
            let addr = aelem!(*b, *i, 8);
            let v = r(*s)?;
            il.store(W, addr, il.reg(W, v)).append()
        }
        APutBoolean(s, b, i) | APutByte(s, b, i) => {
            let addr = aelem!(*b, *i, 1);
            let v = r(*s)?;
            il.store(1, addr, il.reg(N, v)).append()
        }
        APutChar(s, b, i) | APutShort(s, b, i) => {
            let addr = aelem!(*b, *i, 2);
            let v = r(*s)?;
            il.store(2, addr, il.reg(N, v)).append()
        }

        // instance fields: object reg as base pointer (offset unknown, fields alias)
        IGet(d, o, _) | IGetObject(d, o, _) => set!(N, *d, il.load(N, il.reg(N, r(*o)?))),
        IGetWide(d, o, _) => set!(W, *d, il.load(W, il.reg(N, r(*o)?))),
        IGetBoolean(d, o, _) | IGetByte(d, o, _) => set!(N, *d, il.load(1, il.reg(N, r(*o)?))),
        IGetChar(d, o, _) | IGetShort(d, o, _) => set!(N, *d, il.load(2, il.reg(N, r(*o)?))),
        IPut(s, o, _) | IPutObject(s, o, _) => {
            let (s, o) = (r(*s)?, r(*o)?);
            il.store(N, il.reg(N, o), il.reg(N, s)).append()
        }
        IPutWide(s, o, _) => {
            let (s, o) = (r(*s)?, r(*o)?);
            il.store(W, il.reg(N, o), il.reg(W, s)).append()
        }
        IPutBoolean(s, o, _) | IPutByte(s, o, _) => {
            let (s, o) = (r(*s)?, r(*o)?);
            il.store(1, il.reg(N, o), il.reg(N, s)).append()
        }
        IPutChar(s, o, _) | IPutShort(s, o, _) => {
            let (s, o) = (r(*s)?, r(*o)?);
            il.store(2, il.reg(N, o), il.reg(N, s)).append()
        }

        // invoke -> call to the resolved method bytecode, if known
        InvokeDirect { method, .. }
        | InvokeStatic { method, .. }
        | InvokeVirtual { method, .. }
        | InvokeSuper { method, .. }
        | InvokeInterface { method, .. }
        | InvokeDirectRange { method, .. }
        | InvokeStaticRange { method, .. }
        | InvokeVirtualRange { method, .. }
        | InvokeSuperRange { method, .. }
        | InvokeInterfaceRange { method, .. }
        | InvokePolymorphic { method, .. }
        | InvokePolymorphicRange { method, .. } => match call_target(*method) {
            Some(target) => il.call(il.const_ptr(target)).append(),
            None => il.undefined().append(),
        },

        // monitors, casts and bulk fills have no useful register effect
        MonitorEnter(_)
        | MonitorExit(_)
        | CheckCast(..)
        | FillArrayData(..)
        | FilledNewArray { .. }
        | FilledNewArrayRange { .. } => il.nop().append(),

        // defined-but-opaque results
        InstanceOf(d, _, _)
        | ArrayLength(d, _)
        | NewInstance(d, _)
        | NewArray(d, _, _)
        | ConstString(d, _)
        | ConstStringJumbo(d, _)
        | ConstClass(d, _) => {
            set!(N, *d, il.undefined())
        }

        // static field get yields an opaque value; put has no modeled effect
        SGet(d, _)
        | SGetObject(d, _)
        | SGetBoolean(d, _)
        | SGetByte(d, _)
        | SGetChar(d, _)
        | SGetShort(d, _) => set!(N, *d, il.undefined()),
        SGetWide(d, _) => set!(W, *d, il.undefined()),
        SPut(..) | SPutWide(..) | SPutObject(..) | SPutBoolean(..) | SPutByte(..)
        | SPutChar(..) | SPutShort(..) => il.nop().append(),

        // everything else (cmp-long/float, rem-float/double, throw, ...) -> undefined
        _ => return None,
    }

    Some(())
}

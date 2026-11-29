pub(crate) const SCRIPT_SIZE_MAX: usize = 10_000;

const ELEMENT_SIZE_MAX: usize = 520;

const OPS_COUNT_MAX: usize = 201;

const STACK_COUNT_MAX: usize = 1000;

const STACK_GROWTH_MAX: usize = 3;

const SCRIPT_NUM_SIZE_MAX: usize = 4;

const SCRIPT_NUM_OPERAND_MAX: i64 = (1 << (8 * SCRIPT_NUM_SIZE_MAX - 1)) - 1;

const SCRIPT_NUM_RESULT_MAX: i64 = 2 * SCRIPT_NUM_OPERAND_MAX;

const P2SH_SCRIPT_SIZE: usize = 23;

const P2SH_HASH_SIZE: u8 = 20;

const _: () = assert!(SCRIPT_NUM_OPERAND_MAX == 2_147_483_647);
const _: () = assert!(SCRIPT_NUM_RESULT_MAX < 1 << (8 * SCRIPT_NUM_SIZE_MAX));
const _: () = assert!(ELEMENT_SIZE_MAX <= SCRIPT_SIZE_MAX);
const _: () = assert!(SCRIPT_NUM_SIZE_MAX < ELEMENT_SIZE_MAX);
const _: () = assert!(ELEMENT_SIZE_MAX <= STACK_COUNT_MAX);
const _: () = assert!(STACK_COUNT_MAX <= u16::MAX as usize);
const _: () = assert!(STACK_COUNT_MAX as i64 <= SCRIPT_NUM_RESULT_MAX);
const _: () = assert!(P2SH_SCRIPT_SIZE == 1 + 1 + P2SH_HASH_SIZE as usize + 1);
const _: () = assert!(P2SH_SCRIPT_SIZE <= SCRIPT_SIZE_MAX);

pub(crate) const OP_0: u8 = 0x00;

pub(crate) const OP_PUSHDATA1: u8 = 0x4c;

pub(crate) const OP_PUSHDATA2: u8 = 0x4d;

pub(crate) const OP_PUSHDATA4: u8 = 0x4e;

const OP_1NEGATE: u8 = 0x4f;

pub(crate) const OP_1_OFFSET: u8 = 0x50;

pub(crate) const OP_1: u8 = 0x51;

pub(crate) const OP_16: u8 = 0x60;

const OP_NOP: u8 = 0x61;

const OP_IF: u8 = 0x63;

const OP_NOTIF: u8 = 0x64;

const OP_VERIF: u8 = 0x65;

const OP_VERNOTIF: u8 = 0x66;

const OP_ELSE: u8 = 0x67;

const OP_ENDIF: u8 = 0x68;

const OP_VERIFY: u8 = 0x69;

pub(crate) const OP_RETURN: u8 = 0x6a;

const OP_TOALTSTACK: u8 = 0x6b;

const OP_FROMALTSTACK: u8 = 0x6c;

const OP_2DROP: u8 = 0x6d;

const OP_2DUP: u8 = 0x6e;

const OP_3DUP: u8 = 0x6f;

const OP_2OVER: u8 = 0x70;

const OP_2ROT: u8 = 0x71;

const OP_2SWAP: u8 = 0x72;

const OP_IFDUP: u8 = 0x73;

const OP_DEPTH: u8 = 0x74;

const OP_DROP: u8 = 0x75;

const OP_DUP: u8 = 0x76;

const OP_NIP: u8 = 0x77;

const OP_OVER: u8 = 0x78;

const OP_PICK: u8 = 0x79;

const OP_ROLL: u8 = 0x7a;

const OP_ROT: u8 = 0x7b;

const OP_SWAP: u8 = 0x7c;

const OP_TUCK: u8 = 0x7d;

const OP_CAT: u8 = 0x7e;

const OP_SUBSTR: u8 = 0x7f;

const OP_LEFT: u8 = 0x80;

const OP_RIGHT: u8 = 0x81;

const OP_SIZE: u8 = 0x82;

const OP_INVERT: u8 = 0x83;

const OP_AND: u8 = 0x84;

const OP_OR: u8 = 0x85;

const OP_XOR: u8 = 0x86;

const OP_EQUAL: u8 = 0x87;

const OP_EQUALVERIFY: u8 = 0x88;

const OP_1ADD: u8 = 0x8b;

const OP_1SUB: u8 = 0x8c;

const OP_2MUL: u8 = 0x8d;

const OP_2DIV: u8 = 0x8e;

const OP_NEGATE: u8 = 0x8f;

const OP_ABS: u8 = 0x90;

const OP_NOT: u8 = 0x91;

const OP_0NOTEQUAL: u8 = 0x92;

const OP_ADD: u8 = 0x93;

const OP_SUB: u8 = 0x94;

const OP_MUL: u8 = 0x95;

const OP_DIV: u8 = 0x96;

const OP_MOD: u8 = 0x97;

const OP_LSHIFT: u8 = 0x98;

const OP_RSHIFT: u8 = 0x99;

const OP_BOOLAND: u8 = 0x9a;

const OP_BOOLOR: u8 = 0x9b;

const OP_NUMEQUAL: u8 = 0x9c;

const OP_NUMEQUALVERIFY: u8 = 0x9d;

const OP_NUMNOTEQUAL: u8 = 0x9e;

const OP_LESSTHAN: u8 = 0x9f;

const OP_GREATERTHAN: u8 = 0xa0;

const OP_LESSTHANOREQUAL: u8 = 0xa1;

const OP_GREATERTHANOREQUAL: u8 = 0xa2;

const OP_MIN: u8 = 0xa3;

const OP_MAX: u8 = 0xa4;

const OP_WITHIN: u8 = 0xa5;

const OP_RIPEMD160: u8 = 0xa6;

const OP_SHA1: u8 = 0xa7;

const OP_SHA256: u8 = 0xa8;

const OP_HASH160: u8 = 0xa9;

const OP_HASH256: u8 = 0xaa;

const OP_CODESEPARATOR: u8 = 0xab;

pub(crate) const OP_CHECKSIG: u8 = 0xac;

pub(crate) const OP_CHECKSIGVERIFY: u8 = 0xad;

pub(crate) const OP_CHECKMULTISIG: u8 = 0xae;

pub(crate) const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;

const OP_NOP1: u8 = 0xb0;

const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;

const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;

const OP_NOP4: u8 = 0xb3;

const OP_NOP5: u8 = 0xb4;

const OP_NOP6: u8 = 0xb5;

const OP_NOP7: u8 = 0xb6;

const OP_NOP8: u8 = 0xb7;

const OP_NOP9: u8 = 0xb8;

const OP_NOP10: u8 = 0xb9;

const _: () = assert!(OP_1 == OP_1_OFFSET + 1);
const _: () = assert!(OP_16 == OP_1_OFFSET + 16);
const _: () = assert!(OP_1NEGATE + 1 == OP_1_OFFSET);
const _: () = assert!(P2SH_HASH_SIZE < OP_PUSHDATA1);

mod bounded_script {
    #[derive(Clone, Copy, Debug)]
    pub(super) struct BoundedScript<'a>(&'a [u8]);

    impl<'a> BoundedScript<'a> {
        pub(super) fn new(bytes: &'a [u8]) -> Result<BoundedScript<'a>, super::ScriptError> {
            if bytes.len() > super::SCRIPT_SIZE_MAX {
                return Err(super::ScriptError::ScriptSize);
            }
            Ok(BoundedScript(bytes))
        }

        pub(super) fn from_spendable(
            script: &'a crate::transaction::SpendableScript,
        ) -> BoundedScript<'a> {
            let bytes = script.as_slice();
            assert!(bytes.len() <= super::SCRIPT_SIZE_MAX);
            BoundedScript(bytes)
        }

        pub(super) fn from_element(element: &'a super::element::Element) -> BoundedScript<'a> {
            const { assert!(super::ELEMENT_SIZE_MAX <= super::SCRIPT_SIZE_MAX) };
            BoundedScript(element.as_slice())
        }

        pub(super) fn as_slice(self) -> &'a [u8] {
            assert!(self.0.len() <= super::SCRIPT_SIZE_MAX);
            self.0
        }
    }
}

fn p2sh_hash(script: bounded_script::BoundedScript<'_>) -> Option<[u8; P2SH_HASH_SIZE as usize]> {
    let bytes: &[u8; P2SH_SCRIPT_SIZE] = script.as_slice().try_into().ok()?;
    match bytes {
        [OP_HASH160, P2SH_HASH_SIZE, hash @ .., OP_EQUAL] => Some(*hash),
        _ => None,
    }
}

pub(crate) fn is_p2sh(script: &crate::transaction::SpendableScript) -> bool {
    p2sh_hash(bounded_script::BoundedScript::from_spendable(script)).is_some()
}

#[cfg(test)]
pub(crate) fn p2sh_script(hash: [u8; P2SH_HASH_SIZE as usize]) -> Vec<u8> {
    let mut script = Vec::with_capacity(P2SH_SCRIPT_SIZE);
    script.push(OP_HASH160);
    script.push(P2SH_HASH_SIZE);
    script.extend_from_slice(&hash);
    script.push(OP_EQUAL);
    assert_eq!(
        p2sh_hash(
            bounded_script::BoundedScript::new(&script)
                .expect("P2SH script fits in SCRIPT_SIZE_MAX")
        ),
        Some(hash)
    );
    script
}

pub(crate) fn next_op<'a>(script: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let length_before = script.len();
    let (&opcode, rest) = script.split_first()?;
    let (data, rest) = match opcode {
        0..OP_PUSHDATA1 => rest.split_at_checked(usize::from(opcode))?,
        OP_PUSHDATA1 => {
            let (&size, rest) = rest.split_first()?;
            rest.split_at_checked(usize::from(size))?
        }
        OP_PUSHDATA2 => {
            let (bytes, rest) = rest.split_first_chunk::<2>()?;
            let size = usize::from(u16::from_le_bytes(*bytes));
            rest.split_at_checked(size)?
        }
        OP_PUSHDATA4 => {
            let (bytes, rest) = rest.split_first_chunk::<4>()?;
            let size = usize::try_from(u32::from_le_bytes(*bytes)).expect("u32 fits in usize");
            rest.split_at_checked(size)?
        }
        _ => (&[][..], rest),
    };
    assert!(rest.len() < length_before);
    assert!(data.len() < length_before);
    *script = rest;
    Some((opcode, data))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScriptFlags {
    pub(crate) p2sh: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScriptError {
    ScriptSize,
    PushSize,
    OpCount,
    StackSize,
    BadOpcode,
    DisabledOpcode,
    UnbalancedConditional,
    InvalidStackOperation,
    InvalidAltstackOperation,
    ScriptNum,
    Verify,
    EqualVerify,
    NumEqualVerify,
    OpReturn,
    EvalFalse,
    SigPushOnly,
    NeedsTransaction,
}

mod element {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct Element(Vec<u8>);

    impl Element {
        pub(super) fn new(bytes: &[u8]) -> Result<Element, super::ScriptError> {
            if bytes.len() > super::ELEMENT_SIZE_MAX {
                return Err(super::ScriptError::PushSize);
            }
            Ok(Element(bytes.to_vec()))
        }

        pub(super) fn from_array<const N: usize>(bytes: [u8; N]) -> Element {
            const { assert!(N <= super::ELEMENT_SIZE_MAX) };
            Element(bytes.to_vec())
        }

        pub(super) fn from_num(value: i64) -> Element {
            assert!(value.abs() <= super::SCRIPT_NUM_RESULT_MAX);
            let bytes = value.unsigned_abs().to_le_bytes();
            let length = bytes
                .iter()
                .rposition(|&byte| byte != 0)
                .map_or(0, |last| last + 1);
            let mut element = bytes[..length].to_vec();
            match element.last_mut() {
                None => {}
                Some(last) if *last & 0x80 == 0 => {
                    if value.is_negative() {
                        *last |= 0x80;
                    }
                }
                Some(_) => element.push(if value.is_negative() { 0x80 } else { 0x00 }),
            }
            assert!(element.len() <= super::SCRIPT_NUM_SIZE_MAX + 1);
            Element(element)
        }

        pub(super) fn as_slice(&self) -> &[u8] {
            assert!(self.0.len() <= super::ELEMENT_SIZE_MAX);
            &self.0
        }
    }
}

#[derive(Default)]
struct Conditions {
    true_count: usize,
    rest_count: usize,
}

impl Conditions {
    fn all_true(&self) -> bool {
        self.rest_count == 0
    }

    fn is_empty(&self) -> bool {
        self.true_count == 0 && self.rest_count == 0
    }

    fn push(&mut self, value: bool) {
        assert!(self.true_count + self.rest_count < OPS_COUNT_MAX);
        if self.rest_count == 0 && value {
            self.true_count += 1;
        } else {
            self.rest_count += 1;
        }
    }

    fn toggle_top(&mut self) -> Result<(), ScriptError> {
        match self.rest_count {
            0 => {
                self.true_count = self
                    .true_count
                    .checked_sub(1)
                    .ok_or(ScriptError::UnbalancedConditional)?;
                self.rest_count = 1;
            }
            1 => {
                self.true_count += 1;
                self.rest_count = 0;
            }
            _ => {}
        }
        Ok(())
    }

    fn pop(&mut self) -> Result<(), ScriptError> {
        match self.rest_count.checked_sub(1) {
            Some(rest_count) => self.rest_count = rest_count,
            None => {
                self.true_count = self
                    .true_count
                    .checked_sub(1)
                    .ok_or(ScriptError::UnbalancedConditional)?;
            }
        }
        Ok(())
    }
}

fn cast_to_bool(element: &[u8]) -> bool {
    match element.split_last() {
        None => false,
        Some((&last, rest)) => rest.iter().any(|&byte| byte != 0) || (last != 0 && last != 0x80),
    }
}

fn script_num(element: &[u8]) -> Result<i64, ScriptError> {
    if element.len() > SCRIPT_NUM_SIZE_MAX {
        return Err(ScriptError::ScriptNum);
    }
    let Some(&last) = element.last() else {
        return Ok(0);
    };
    let mut bytes = [0; 8];
    bytes[..element.len()].copy_from_slice(element);
    bytes[element.len() - 1] &= 0x7f;
    let magnitude = i64::from_le_bytes(bytes);
    assert!(magnitude >= 0);
    assert!(magnitude <= SCRIPT_NUM_OPERAND_MAX);
    Ok(if last & 0x80 == 0 {
        magnitude
    } else {
        -magnitude
    })
}

fn count_element(count: usize) -> element::Element {
    assert!(count <= STACK_COUNT_MAX);
    element::Element::from_num(i64::from(u16::try_from(count).unwrap_or(u16::MAX)))
}

fn pop_element(stack: &mut Vec<element::Element>) -> Result<element::Element, ScriptError> {
    stack.pop().ok_or(ScriptError::InvalidStackOperation)
}

fn index_from_top(stack: &[element::Element], count: usize) -> Result<usize, ScriptError> {
    stack
        .len()
        .checked_sub(count)
        .ok_or(ScriptError::InvalidStackOperation)
}

fn operands(stack: &mut Vec<element::Element>) -> Result<(i64, i64), ScriptError> {
    let second = pop_element(stack)?;
    let first = pop_element(stack)?;
    Ok((
        script_num(first.as_slice())?,
        script_num(second.as_slice())?,
    ))
}

fn unary(
    stack: &mut Vec<element::Element>,
    operation: impl FnOnce(i64) -> i64,
) -> Result<(), ScriptError> {
    let operand = script_num(pop_element(stack)?.as_slice())?;
    stack.push(element::Element::from_num(operation(operand)));
    Ok(())
}

fn binary(
    stack: &mut Vec<element::Element>,
    operation: impl FnOnce(i64, i64) -> i64,
) -> Result<(), ScriptError> {
    let (first, second) = operands(stack)?;
    stack.push(element::Element::from_num(operation(first, second)));
    Ok(())
}

fn hash<const N: usize>(
    stack: &mut Vec<element::Element>,
    digest: impl FnOnce(&[u8]) -> [u8; N],
) -> Result<(), ScriptError> {
    let element = pop_element(stack)?;
    stack.push(element::Element::from_array(digest(element.as_slice())));
    Ok(())
}

fn is_disabled(opcode: u8) -> bool {
    matches!(
        opcode,
        OP_CAT
            | OP_SUBSTR
            | OP_LEFT
            | OP_RIGHT
            | OP_INVERT
            | OP_AND
            | OP_OR
            | OP_XOR
            | OP_2MUL
            | OP_2DIV
            | OP_MUL
            | OP_DIV
            | OP_MOD
            | OP_LSHIFT
            | OP_RSHIFT
    )
}

fn stack_operation(
    opcode: u8,
    stack: &mut Vec<element::Element>,
    altstack: &mut Vec<element::Element>,
) -> Result<(), ScriptError> {
    match opcode {
        OP_TOALTSTACK => altstack.push(pop_element(stack)?),
        OP_FROMALTSTACK => stack.push(
            altstack
                .pop()
                .ok_or(ScriptError::InvalidAltstackOperation)?,
        ),
        OP_2DROP => {
            let start = index_from_top(stack, 2)?;
            stack.truncate(start);
        }
        OP_2DUP => stack.extend_from_within(index_from_top(stack, 2)?..),
        OP_3DUP => stack.extend_from_within(index_from_top(stack, 3)?..),
        OP_2OVER => {
            let start = index_from_top(stack, 4)?;
            stack.extend_from_within(start..start + 2);
        }
        OP_2ROT => {
            let start = index_from_top(stack, 6)?;
            stack[start..].rotate_left(2);
        }
        OP_2SWAP => {
            let start = index_from_top(stack, 4)?;
            stack[start..].rotate_left(2);
        }
        OP_IFDUP => {
            let top = index_from_top(stack, 1)?;
            if cast_to_bool(stack[top].as_slice()) {
                stack.extend_from_within(top..);
            }
        }
        OP_DEPTH => stack.push(count_element(stack.len())),
        OP_DROP => {
            pop_element(stack)?;
        }
        OP_DUP => stack.extend_from_within(index_from_top(stack, 1)?..),
        OP_NIP => {
            stack.remove(index_from_top(stack, 2)?);
        }
        OP_OVER => {
            let start = index_from_top(stack, 2)?;
            stack.extend_from_within(start..start + 1);
        }
        OP_PICK | OP_ROLL => {
            index_from_top(stack, 2)?;
            let offset = usize::try_from(script_num(pop_element(stack)?.as_slice())?)
                .map_err(|_| ScriptError::InvalidStackOperation)?;
            let index = index_from_top(stack, offset + 1)?;
            if opcode == OP_ROLL {
                stack[index..].rotate_left(1);
            } else {
                stack.extend_from_within(index..index + 1);
            }
        }
        OP_ROT => {
            let start = index_from_top(stack, 3)?;
            stack[start..].rotate_left(1);
        }
        OP_SWAP => {
            let start = index_from_top(stack, 2)?;
            stack.swap(start, start + 1);
        }
        OP_TUCK => {
            let start = index_from_top(stack, 2)?;
            let top = stack[start + 1].clone();
            stack.insert(start, top);
        }
        OP_SIZE => {
            let top = index_from_top(stack, 1)?;
            stack.push(count_element(stack[top].as_slice().len()));
        }
        _ => return Err(ScriptError::BadOpcode),
    }
    Ok(())
}

fn operation(
    opcode: u8,
    stack: &mut Vec<element::Element>,
    altstack: &mut Vec<element::Element>,
) -> Result<(), ScriptError> {
    match opcode {
        OP_1NEGATE | OP_1..=OP_16 => {
            stack.push(element::Element::from_num(
                i64::from(opcode) - i64::from(OP_1_OFFSET),
            ));
            Ok(())
        }
        OP_NOP | OP_NOP1 | OP_NOP4 | OP_NOP5 | OP_NOP6 | OP_NOP7 | OP_NOP8 | OP_NOP9 | OP_NOP10
        | OP_CODESEPARATOR => Ok(()),
        OP_VERIFY => {
            if cast_to_bool(pop_element(stack)?.as_slice()) {
                Ok(())
            } else {
                Err(ScriptError::Verify)
            }
        }
        OP_RETURN => Err(ScriptError::OpReturn),
        OP_EQUAL | OP_EQUALVERIFY => {
            let second = pop_element(stack)?;
            let first = pop_element(stack)?;
            if opcode == OP_EQUAL {
                stack.push(element::Element::from_num(i64::from(first == second)));
                Ok(())
            } else if first == second {
                Ok(())
            } else {
                Err(ScriptError::EqualVerify)
            }
        }
        OP_1ADD => unary(stack, |operand| operand + 1),
        OP_1SUB => unary(stack, |operand| operand - 1),
        OP_NEGATE => unary(stack, |operand| -operand),
        OP_ABS => unary(stack, i64::abs),
        OP_NOT => unary(stack, |operand| i64::from(operand == 0)),
        OP_0NOTEQUAL => unary(stack, |operand| i64::from(operand != 0)),
        OP_ADD => binary(stack, |first, second| first + second),
        OP_SUB => binary(stack, |first, second| first - second),
        OP_BOOLAND => binary(stack, |first, second| i64::from(first != 0 && second != 0)),
        OP_BOOLOR => binary(stack, |first, second| i64::from(first != 0 || second != 0)),
        OP_NUMEQUAL => binary(stack, |first, second| i64::from(first == second)),
        OP_NUMEQUALVERIFY => {
            let (first, second) = operands(stack)?;
            if first == second {
                Ok(())
            } else {
                Err(ScriptError::NumEqualVerify)
            }
        }
        OP_NUMNOTEQUAL => binary(stack, |first, second| i64::from(first != second)),
        OP_LESSTHAN => binary(stack, |first, second| i64::from(first < second)),
        OP_GREATERTHAN => binary(stack, |first, second| i64::from(first > second)),
        OP_LESSTHANOREQUAL => binary(stack, |first, second| i64::from(first <= second)),
        OP_GREATERTHANOREQUAL => binary(stack, |first, second| i64::from(first >= second)),
        OP_MIN => binary(stack, i64::min),
        OP_MAX => binary(stack, i64::max),
        OP_WITHIN => {
            let max = pop_element(stack)?;
            let (value, min) = operands(stack)?;
            let max = script_num(max.as_slice())?;
            stack.push(element::Element::from_num(i64::from(
                min <= value && value < max,
            )));
            Ok(())
        }
        OP_RIPEMD160 => hash(stack, |bytes| {
            bitcoin_hashes::ripemd160::Hash::hash(bytes).to_byte_array()
        }),
        OP_SHA1 => hash(stack, |bytes| {
            bitcoin_hashes::sha1::Hash::hash(bytes).to_byte_array()
        }),
        OP_SHA256 => hash(stack, |bytes| {
            bitcoin_hashes::sha256::Hash::hash(bytes).to_byte_array()
        }),
        OP_HASH160 => hash(stack, |bytes| {
            bitcoin_hashes::hash160::Hash::hash(bytes).to_byte_array()
        }),
        OP_HASH256 => hash(stack, |bytes| {
            bitcoin_hashes::sha256d::Hash::hash(bytes).to_byte_array()
        }),
        OP_CHECKSIG
        | OP_CHECKSIGVERIFY
        | OP_CHECKMULTISIG
        | OP_CHECKMULTISIGVERIFY
        | OP_CHECKLOCKTIMEVERIFY
        | OP_CHECKSEQUENCEVERIFY => Err(ScriptError::NeedsTransaction),
        _ => stack_operation(opcode, stack, altstack),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScriptOps {
    PushOnly,
    HasNonPush,
}

fn eval_script(
    stack: &mut Vec<element::Element>,
    script: bounded_script::BoundedScript<'_>,
) -> Result<ScriptOps, ScriptError> {
    assert!(stack.len() <= STACK_COUNT_MAX);
    let mut script = script.as_slice();
    let mut conditions = Conditions::default();
    let mut altstack: Vec<element::Element> = Vec::new();
    let mut ops_count: usize = 0;
    while !script.is_empty() {
        let executing = conditions.all_true();
        let (opcode, data) = next_op(&mut script).ok_or(ScriptError::BadOpcode)?;
        if opcode > OP_16 {
            ops_count += 1;
            if ops_count > OPS_COUNT_MAX {
                return Err(ScriptError::OpCount);
            }
        }
        if is_disabled(opcode) {
            return Err(ScriptError::DisabledOpcode);
        }
        match opcode {
            OP_0..=OP_PUSHDATA4 => {
                let element = element::Element::new(data)?;
                if executing {
                    stack.push(element);
                }
            }
            OP_IF | OP_NOTIF => {
                let value = if executing {
                    cast_to_bool(pop_element(stack)?.as_slice()) == (opcode == OP_IF)
                } else {
                    false
                };
                conditions.push(value);
            }
            OP_VERIF | OP_VERNOTIF => return Err(ScriptError::BadOpcode),
            OP_ELSE => conditions.toggle_top()?,
            OP_ENDIF => conditions.pop()?,
            _ => {
                if executing {
                    operation(opcode, stack, &mut altstack)?;
                }
            }
        }
        assert!(stack.len() + altstack.len() <= STACK_COUNT_MAX + STACK_GROWTH_MAX);
        if stack.len() + altstack.len() > STACK_COUNT_MAX {
            return Err(ScriptError::StackSize);
        }
        assert!(ops_count <= OPS_COUNT_MAX);
    }
    if !conditions.is_empty() {
        return Err(ScriptError::UnbalancedConditional);
    }
    if ops_count == 0 {
        Ok(ScriptOps::PushOnly)
    } else {
        Ok(ScriptOps::HasNonPush)
    }
}

fn pop_true(stack: &mut Vec<element::Element>) -> Result<(), ScriptError> {
    assert!(stack.len() <= STACK_COUNT_MAX);
    match stack.pop() {
        Some(top) if cast_to_bool(top.as_slice()) => Ok(()),
        Some(_) | None => Err(ScriptError::EvalFalse),
    }
}

fn verify_after_sig(
    stack: &mut Vec<element::Element>,
    sig_ops: ScriptOps,
    script_pubkey: bounded_script::BoundedScript<'_>,
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    assert!(stack.len() <= STACK_COUNT_MAX);
    let Some(expected_hash) = flags.p2sh.then(|| p2sh_hash(script_pubkey)).flatten() else {
        eval_script(stack, script_pubkey)?;
        return pop_true(stack);
    };
    if stack.len() == STACK_COUNT_MAX {
        return Err(ScriptError::StackSize);
    }
    let redeem_script = pop_element(stack)?;
    let actual_hash = bitcoin_hashes::hash160::Hash::hash(redeem_script.as_slice()).to_byte_array();
    if actual_hash != expected_hash {
        return Err(ScriptError::EvalFalse);
    }
    match sig_ops {
        ScriptOps::PushOnly => {}
        ScriptOps::HasNonPush => return Err(ScriptError::SigPushOnly),
    }
    eval_script(
        stack,
        bounded_script::BoundedScript::from_element(&redeem_script),
    )?;
    pop_true(stack)
}

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) fn verify_script(
    script_sig: &[u8],
    script_pubkey: &crate::transaction::SpendableScript,
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    let mut stack: Vec<element::Element> = Vec::new();
    let sig_ops = eval_script(&mut stack, bounded_script::BoundedScript::new(script_sig)?)?;
    verify_after_sig(
        &mut stack,
        sig_ops,
        bounded_script::BoundedScript::from_spendable(script_pubkey),
        flags,
    )
}

#[cfg(test)]
fn verify_bytes(
    script_sig: &[u8],
    script_pubkey: &[u8],
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    let mut stack: Vec<element::Element> = Vec::new();
    let sig_ops = eval_script(&mut stack, bounded_script::BoundedScript::new(script_sig)?)?;
    verify_after_sig(
        &mut stack,
        sig_ops,
        bounded_script::BoundedScript::new(script_pubkey)?,
        flags,
    )
}

#[cfg(test)]
mod tests {
    const P2SH_ON: super::ScriptFlags = super::ScriptFlags { p2sh: true };
    const P2SH_OFF: super::ScriptFlags = super::ScriptFlags { p2sh: false };

    fn verify(
        script_sig: &str,
        script_pubkey: &str,
        flags: super::ScriptFlags,
    ) -> Result<(), super::ScriptError> {
        super::verify_bytes(
            &crate::fixtures::hex(script_sig),
            &crate::fixtures::hex(script_pubkey),
            flags,
        )
    }

    fn p2sh_pubkey(redeem_script: &[u8]) -> crate::transaction::SpendableScript {
        let hash = bitcoin_hashes::hash160::Hash::hash(redeem_script).to_byte_array();
        crate::transaction::SpendableScript::new(super::p2sh_script(hash)).unwrap()
    }

    fn push_bytes(bytes: &[u8]) -> Vec<u8> {
        assert!(bytes.len() < usize::from(super::OP_PUSHDATA1));
        let mut script = vec![u8::try_from(bytes.len()).unwrap()];
        script.extend_from_slice(bytes);
        script
    }

    fn script_of_size(size: usize) -> Vec<u8> {
        let element_size = u16::try_from(super::ELEMENT_SIZE_MAX).unwrap();
        let push_and_drop_size = 1 + size_of::<u16>() + super::ELEMENT_SIZE_MAX + 1;
        let mut script = Vec::new();
        while script.len() + push_and_drop_size < size {
            script.push(super::OP_PUSHDATA2);
            script.extend_from_slice(&element_size.to_le_bytes());
            script.extend_from_slice(&[0xaa; super::ELEMENT_SIZE_MAX]);
            script.push(super::OP_DROP);
        }
        script.resize(size - 1, super::OP_NOP);
        script.push(super::OP_1);
        script
    }

    #[test]
    fn script_of_10000_bytes_passes_and_one_more_byte_is_script_size() {
        let largest = script_of_size(super::SCRIPT_SIZE_MAX);
        let too_large = script_of_size(super::SCRIPT_SIZE_MAX + 1);
        assert_eq!(largest.len(), 10_000);
        assert_eq!(super::verify_bytes(&largest, &largest, P2SH_ON), Ok(()));
        assert_eq!(
            super::verify_bytes(&too_large, &largest, P2SH_ON),
            Err(super::ScriptError::ScriptSize)
        );
        assert_eq!(
            super::verify_bytes(&largest, &too_large, P2SH_ON),
            Err(super::ScriptError::ScriptSize)
        );
    }

    #[test]
    fn op_16_does_not_count_toward_the_limit_of_201_opcodes() {
        let mut script = vec![super::OP_NOP; super::OPS_COUNT_MAX];
        script.push(super::OP_16);
        assert_eq!(super::verify_bytes(&[], &script, P2SH_ON), Ok(()));
        script.insert(0, super::OP_NOP);
        assert_eq!(
            super::verify_bytes(&[], &script, P2SH_ON),
            Err(super::ScriptError::OpCount)
        );
    }

    #[test]
    fn opcode_that_reads_the_transaction_fails_only_when_it_runs() {
        for opcode in [
            super::OP_CHECKSIG,
            super::OP_CHECKSIGVERIFY,
            super::OP_CHECKMULTISIG,
            super::OP_CHECKMULTISIGVERIFY,
            super::OP_CHECKLOCKTIMEVERIFY,
            super::OP_CHECKSEQUENCEVERIFY,
        ] {
            assert_eq!(
                super::verify_bytes(&[super::OP_1], &[opcode], P2SH_ON),
                Err(super::ScriptError::NeedsTransaction)
            );
            let skipped = [
                super::OP_0,
                super::OP_IF,
                opcode,
                super::OP_ENDIF,
                super::OP_1,
            ];
            assert_eq!(super::verify_bytes(&[], &skipped, P2SH_ON), Ok(()));
        }
    }

    #[test]
    fn verify_script_runs_the_script_sig_and_then_the_script_of_the_spent_output() {
        let script_pubkey =
            crate::transaction::SpendableScript::new(vec![super::OP_VERIFY, super::OP_1]).unwrap();
        assert_eq!(
            super::verify_script(&[super::OP_1], &script_pubkey, P2SH_ON),
            Ok(())
        );
        assert_eq!(
            super::verify_script(&[super::OP_0], &script_pubkey, P2SH_ON),
            Err(super::ScriptError::Verify)
        );
    }

    #[test]
    fn p2sh_runs_the_redeem_script_when_enabled_and_skips_it_when_disabled() {
        let op_return = [super::OP_RETURN];
        let op_return_sig = push_bytes(&op_return);
        let op_return_pubkey = p2sh_pubkey(&op_return);
        assert_eq!(
            super::verify_script(&op_return_sig, &op_return_pubkey, P2SH_ON),
            Err(super::ScriptError::OpReturn)
        );
        assert_eq!(
            super::verify_script(&op_return_sig, &op_return_pubkey, P2SH_OFF),
            Ok(())
        );

        let false_redeem = [super::OP_0];
        let false_sig = push_bytes(&false_redeem);
        let false_pubkey = p2sh_pubkey(&false_redeem);
        assert_eq!(
            super::verify_script(&false_sig, &false_pubkey, P2SH_ON),
            Err(super::ScriptError::EvalFalse)
        );
        assert_eq!(
            super::verify_script(&false_sig, &false_pubkey, P2SH_OFF),
            Ok(())
        );

        let checksig_redeem = [super::OP_CHECKSIG];
        let mut checksig_sig = vec![super::OP_1];
        checksig_sig.extend_from_slice(&push_bytes(&checksig_redeem));
        let checksig_pubkey = p2sh_pubkey(&checksig_redeem);
        assert_eq!(
            super::verify_script(&checksig_sig, &checksig_pubkey, P2SH_ON),
            Err(super::ScriptError::NeedsTransaction)
        );
        assert_eq!(
            super::verify_script(&checksig_sig, &checksig_pubkey, P2SH_OFF),
            Ok(())
        );
    }

    #[test]
    fn p2sh_edge_cases_match_core_evaluation_order_and_limits() {
        let true_redeem = [super::OP_1];
        let true_pubkey = p2sh_pubkey(&true_redeem);

        let mut op_16_sig = vec![super::OP_16];
        op_16_sig.extend_from_slice(&push_bytes(&true_redeem));
        assert_eq!(
            super::verify_script(&op_16_sig, &true_pubkey, P2SH_ON),
            Ok(())
        );

        assert_eq!(
            super::verify_script(&[], &true_pubkey, P2SH_ON),
            Err(super::ScriptError::InvalidStackOperation)
        );

        let mut wrong_hash_non_push = vec![super::OP_NOP];
        wrong_hash_non_push.extend_from_slice(&push_bytes(&[super::OP_0]));
        assert_eq!(
            super::verify_script(&wrong_hash_non_push, &true_pubkey, P2SH_ON),
            Err(super::ScriptError::EvalFalse)
        );

        let small_int_pubkey = p2sh_pubkey(&[0x01]);
        assert_eq!(
            super::verify_script(&[super::OP_1], &small_int_pubkey, P2SH_ON),
            Err(super::ScriptError::BadOpcode)
        );
        assert_eq!(
            super::verify_script(&[super::OP_1], &small_int_pubkey, P2SH_OFF),
            Ok(())
        );

        let mut stack_999 = vec![super::OP_0; super::STACK_COUNT_MAX - 2];
        stack_999.extend_from_slice(&push_bytes(&true_redeem));
        assert_eq!(
            super::verify_script(&stack_999, &true_pubkey, P2SH_ON),
            Ok(())
        );

        let mut stack_1000 = vec![super::OP_0; super::STACK_COUNT_MAX - 1];
        stack_1000.extend_from_slice(&push_bytes(&true_redeem));
        assert_eq!(
            super::verify_script(&stack_1000, &true_pubkey, P2SH_ON),
            Err(super::ScriptError::StackSize)
        );
    }

    #[test]
    fn core_scripts_that_pass_pass() {
        for (script_sig, script_pubkey) in crate::fixtures::script::VALID {
            assert_eq!(
                verify(script_sig, script_pubkey, P2SH_ON),
                Ok(()),
                "{script_sig} {script_pubkey}"
            );
            assert_eq!(
                verify(script_sig, script_pubkey, P2SH_OFF),
                Ok(()),
                "{script_sig} {script_pubkey}"
            );
        }
        for (script_sig, script_pubkey) in crate::fixtures::script::VALID_WITHOUT_P2SH {
            assert_eq!(
                verify(script_sig, script_pubkey, P2SH_OFF),
                Ok(()),
                "{script_sig} {script_pubkey}"
            );
        }
    }

    #[test]
    fn core_scripts_that_fail_fail_with_the_error_of_core() {
        for (error, scripts) in crate::fixtures::script::INVALID {
            for (script_sig, script_pubkey) in scripts {
                assert_eq!(
                    verify(script_sig, script_pubkey, P2SH_ON),
                    Err(error),
                    "{script_sig} {script_pubkey}"
                );
            }
        }
    }
}

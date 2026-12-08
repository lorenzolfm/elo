use crate::serialize::Encode;

pub(crate) const SCRIPT_SIZE_MAX: usize = 10_000;

const ELEMENT_SIZE_MAX: usize = 520;

const OPS_COUNT_MAX: usize = 201;

const STACK_COUNT_MAX: usize = 1000;

const STACK_GROWTH_MAX: usize = 3;

const SCRIPT_NUM_SIZE_MAX: usize = 4;

const LOCK_TIME_NUM_SIZE_MAX: usize = 5;

pub(crate) const MULTISIG_PUBKEYS_COUNT_MAX: usize = 20;

const SIGNATURE_DER_SIZE_MIN: usize = 8;

const SIGNATURE_DER_SIZE_MAX: usize = 72;

const DER_SEQUENCE: u8 = 0x30;

const DER_INTEGER: u8 = 0x02;

const SIGHASH_NONE: u32 = 2;

const SIGHASH_SINGLE: u32 = 3;

const SIGHASH_ANYONECANPAY: u32 = 0x80;

const ECDSA_SIGHASH_OUTPUTS_BITS: u32 = 0x1f;

const SCRIPT_NUM_OPERAND_MAX: i64 = (1 << (8 * SCRIPT_NUM_SIZE_MAX - 1)) - 1;

const SCRIPT_NUM_RESULT_MAX: i64 = 2 * SCRIPT_NUM_OPERAND_MAX;

const P2SH_SCRIPT_SIZE: usize = 23;

const P2SH_HASH_SIZE: u8 = 20;

const WITNESS_V0_KEYHASH_SIZE: usize = 20;

const WITNESS_V0_SCRIPTHASH_SIZE: usize = 32;

const WITNESS_PROGRAM_SIZE_MIN: usize = 2;

const WITNESS_PROGRAM_SIZE_MAX: usize = 40;

const WITNESS_V0_KEYHASH_PUSH: u8 = 20;

const P2WPKH_SCRIPT_CODE_SIZE: usize = 25;

const WITNESS_V0_SIGHASH_PREIMAGE_SIZE_FIXED: usize = 156;

const _: () = assert!(SCRIPT_NUM_OPERAND_MAX == 2_147_483_647);
const _: () = assert!(SCRIPT_NUM_RESULT_MAX < 1 << (8 * SCRIPT_NUM_SIZE_MAX));
const _: () = assert!(ELEMENT_SIZE_MAX <= SCRIPT_SIZE_MAX);
const _: () = assert!(SCRIPT_NUM_SIZE_MAX < ELEMENT_SIZE_MAX);
const _: () = assert!(ELEMENT_SIZE_MAX <= STACK_COUNT_MAX);
const _: () = assert!(STACK_COUNT_MAX as i64 <= SCRIPT_NUM_RESULT_MAX);
const _: () = assert!(crate::transaction::BLOCK_WEIGHT_MAX as i64 <= SCRIPT_NUM_RESULT_MAX);
const _: () = assert!(P2SH_SCRIPT_SIZE == 1 + 1 + P2SH_HASH_SIZE as usize + 1);
const _: () = assert!(P2SH_SCRIPT_SIZE <= SCRIPT_SIZE_MAX);
const _: () = assert!(LOCK_TIME_NUM_SIZE_MAX == SCRIPT_NUM_SIZE_MAX + 1);
const _: () = assert!(LOCK_TIME_NUM_SIZE_MAX < size_of::<i64>());
const _: () = assert!(MULTISIG_PUBKEYS_COUNT_MAX < OPS_COUNT_MAX);
const _: () = assert!(SIGNATURE_DER_SIZE_MAX < ELEMENT_SIZE_MAX);
const _: () = assert!(SIGHASH_ANYONECANPAY & ECDSA_SIGHASH_OUTPUTS_BITS == 0);
const _: () = assert!(WITNESS_PROGRAM_SIZE_MIN <= WITNESS_V0_KEYHASH_SIZE);
const _: () = assert!(WITNESS_V0_KEYHASH_PUSH as usize == WITNESS_V0_KEYHASH_SIZE);
const _: () = assert!(WITNESS_V0_KEYHASH_SIZE < WITNESS_V0_SCRIPTHASH_SIZE);
const _: () = assert!(WITNESS_V0_SCRIPTHASH_SIZE <= WITNESS_PROGRAM_SIZE_MAX);
const _: () = assert!(WITNESS_PROGRAM_SIZE_MAX < OP_PUSHDATA1 as usize);
const _: () = assert!(P2WPKH_SCRIPT_CODE_SIZE == 1 + 1 + 1 + WITNESS_V0_KEYHASH_SIZE + 1 + 1);
const _: () =
    assert!(WITNESS_V0_SIGHASH_PREIMAGE_SIZE_FIXED == 4 + 32 + 32 + 36 + 8 + 4 + 32 + 4 + 4);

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

    #[derive(Clone, Debug)]
    pub(super) struct OwnedBoundedScript(Vec<u8>);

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

        pub(super) fn from_array<const N: usize>(bytes: &'a [u8; N]) -> BoundedScript<'a> {
            const { assert!(N <= super::SCRIPT_SIZE_MAX) };
            BoundedScript(bytes)
        }

        pub(super) fn from_element(element: &'a super::element::Element) -> BoundedScript<'a> {
            const { assert!(super::ELEMENT_SIZE_MAX <= super::SCRIPT_SIZE_MAX) };
            BoundedScript(element.as_slice())
        }

        pub(super) fn is_empty(self) -> bool {
            self.0.is_empty()
        }

        pub(super) fn next_op(&mut self) -> Option<(u8, &'a [u8])> {
            let mut slice = self.0;
            let op = super::next_op(&mut slice)?;
            assert!(slice.len() < self.0.len());
            self.0 = slice;
            Some(op)
        }

        pub(super) fn as_slice(self) -> &'a [u8] {
            assert!(self.0.len() <= super::SCRIPT_SIZE_MAX);
            self.0
        }
    }

    impl OwnedBoundedScript {
        pub(super) fn new(bytes: Vec<u8>) -> OwnedBoundedScript {
            assert!(bytes.len() <= super::SCRIPT_SIZE_MAX);
            OwnedBoundedScript(bytes)
        }

        pub(super) fn from_bounded(script: BoundedScript<'_>) -> OwnedBoundedScript {
            OwnedBoundedScript::new(script.as_slice().to_vec())
        }

        pub(super) fn as_bounded(&self) -> BoundedScript<'_> {
            assert!(self.0.len() <= super::SCRIPT_SIZE_MAX);
            BoundedScript(&self.0)
        }

        #[cfg(test)]
        pub(super) fn as_slice(&self) -> &[u8] {
            assert!(self.0.len() <= super::SCRIPT_SIZE_MAX);
            &self.0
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WitnessProgram {
    KeyHash([u8; WITNESS_V0_KEYHASH_SIZE]),
    ScriptHash([u8; WITNESS_V0_SCRIPTHASH_SIZE]),
    WrongLength,
    Upgradable,
}

pub(crate) fn witness_program(script: &[u8]) -> Option<WitnessProgram> {
    let [version, size, ref program @ ..] = *script else {
        return None;
    };
    if usize::from(size) != program.len() {
        return None;
    }
    if program.len() < WITNESS_PROGRAM_SIZE_MIN {
        return None;
    }
    if program.len() > WITNESS_PROGRAM_SIZE_MAX {
        return None;
    }
    assert_eq!(script.len(), 2 + program.len());
    assert!(script.len() <= 2 + WITNESS_PROGRAM_SIZE_MAX);
    match version {
        OP_0 => Some(
            if let Ok(hash) = <[u8; WITNESS_V0_KEYHASH_SIZE]>::try_from(program) {
                WitnessProgram::KeyHash(hash)
            } else if let Ok(hash) = <[u8; WITNESS_V0_SCRIPTHASH_SIZE]>::try_from(program) {
                WitnessProgram::ScriptHash(hash)
            } else {
                WitnessProgram::WrongLength
            },
        ),
        OP_1..=OP_16 => Some(WitnessProgram::Upgradable),
        _ => None,
    }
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
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) enum Redeem {
    Bare,
    P2sh,
    P2shAndWitness,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EvalFlags {
    pub(crate) dersig: bool,
    pub(crate) nulldummy: bool,
    pub(crate) checklocktimeverify: bool,
    pub(crate) checksequenceverify: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScriptFlags {
    pub(crate) redeem: Redeem,
    pub(crate) eval: EvalFlags,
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
    SigDer,
    SigNullDummy,
    PubkeyCount,
    SigCount,
    CheckSigVerify,
    CheckMultiSigVerify,
    NegativeLockTime,
    UnsatisfiedLockTime,
    CleanStack,
    WitnessProgramWrongLength,
    WitnessProgramWitnessEmpty,
    WitnessProgramMismatch,
    WitnessMalleated,
    WitnessMalleatedP2sh,
    WitnessUnexpected,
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
    let value = script_num_of_size(element, SCRIPT_NUM_SIZE_MAX)?;
    assert!(value.abs() <= SCRIPT_NUM_OPERAND_MAX);
    Ok(value)
}

fn lock_time_operand(element: &[u8]) -> Result<u64, ScriptError> {
    let value = script_num_of_size(element, LOCK_TIME_NUM_SIZE_MAX)?;
    u64::try_from(value).map_err(|_| ScriptError::NegativeLockTime)
}

fn script_num_of_size(element: &[u8], size_max: usize) -> Result<i64, ScriptError> {
    assert!(size_max <= LOCK_TIME_NUM_SIZE_MAX);
    if element.len() > size_max {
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
    assert!(magnitude < 1 << (8 * size_max - 1));
    Ok(if last & 0x80 == 0 {
        magnitude
    } else {
        -magnitude
    })
}

fn count_element(count: usize) -> element::Element {
    assert!(count <= crate::transaction::BLOCK_WEIGHT_MAX);
    element::Element::from_num(i64::try_from(count).unwrap_or(i64::MAX))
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
        OP_NOP | OP_NOP1 | OP_NOP4 | OP_NOP5 | OP_NOP6 | OP_NOP7 | OP_NOP8 | OP_NOP9 | OP_NOP10 => {
            Ok(())
        }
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
        _ => stack_operation(opcode, stack, altstack),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SigVersion {
    Base,
    WitnessV0,
}

#[derive(Clone, Copy, Debug)]
struct Checker<'a> {
    spending: crate::transaction::SpendingInput<'a>,
    flags: EvalFlags,
    sig_version: SigVersion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignedOutputs {
    All,
    None,
    Single,
}

const SIGHASH_SINGLE_WITHOUT_OUTPUT: [u8; 32] = {
    let mut hash = [0; 32];
    hash[0] = 1;
    hash
};

fn malformed_op_size(script: &[u8]) -> usize {
    assert!(!script.is_empty());
    match *script {
        [OP_PUSHDATA1, _, ..] => 2,
        [OP_PUSHDATA2, _, _, ..] => 3,
        [OP_PUSHDATA4, _, _, _, _, ..] => 5,
        _ => 1,
    }
}

fn write_script_code(out: &mut Vec<u8>, script_code: bounded_script::BoundedScript<'_>) {
    let script_code = script_code.as_slice();
    let mut kept = Vec::with_capacity(script_code.len());
    let mut separators: usize = 0;
    let mut rest = script_code;
    while !rest.is_empty() {
        let before = rest;
        match next_op(&mut rest) {
            Some((OP_CODESEPARATOR, _)) => separators += 1,
            Some(_) => kept.extend_from_slice(&before[..before.len() - rest.len()]),
            None => {
                kept.extend_from_slice(&before[..malformed_op_size(before)]);
                break;
            }
        }
        assert!(rest.len() < before.len());
    }
    assert!(kept.len() + separators <= script_code.len());
    crate::serialize::write_compact_size(out, script_code.len() - separators);
    out.extend_from_slice(&kept);
}

fn signed_outputs(hash_type: u32) -> SignedOutputs {
    match hash_type & ECDSA_SIGHASH_OUTPUTS_BITS {
        SIGHASH_NONE => SignedOutputs::None,
        SIGHASH_SINGLE => SignedOutputs::Single,
        _ => SignedOutputs::All,
    }
}

fn hash_of_each<'a, T: Encode + 'a>(items: impl Iterator<Item = &'a T>) -> [u8; 32] {
    let mut bytes = Vec::new();
    for item in items {
        item.encode(&mut bytes);
    }
    bitcoin_hashes::sha256d::Hash::hash(&bytes).to_byte_array()
}

fn witness_v0_signature_hash(
    spending: crate::transaction::SpendingInput<'_>,
    script_code: bounded_script::BoundedScript<'_>,
    hash_type: u32,
) -> [u8; 32] {
    let script_code = script_code.as_slice();
    let transaction = spending.transaction();
    let index = spending.index();
    let input = spending.input();
    let anyone_can_pay = hash_type & SIGHASH_ANYONECANPAY != 0;
    let signed_outputs = signed_outputs(hash_type);
    let hash_prevouts = if anyone_can_pay {
        [0; 32]
    } else {
        let prevouts: Vec<crate::transaction::NonNullOutPoint> = transaction
            .inputs()
            .map(crate::transaction::RegularTxIn::previous_output)
            .collect();
        hash_of_each(prevouts.iter())
    };
    let hash_sequence = match (anyone_can_pay, signed_outputs) {
        (false, SignedOutputs::All) => {
            let sequences: Vec<u32> = transaction
                .inputs()
                .map(crate::transaction::RegularTxIn::sequence)
                .collect();
            hash_of_each(sequences.iter())
        }
        (true, _) | (false, SignedOutputs::None | SignedOutputs::Single) => [0; 32],
    };
    let hash_outputs = match signed_outputs {
        SignedOutputs::All => hash_of_each(transaction.outputs().iter()),
        SignedOutputs::Single => transaction
            .outputs()
            .iter()
            .nth(index)
            .map_or([0; 32], |output| hash_of_each(std::iter::once(output))),
        SignedOutputs::None => [0; 32],
    };
    let size = WITNESS_V0_SIGHASH_PREIMAGE_SIZE_FIXED
        + crate::serialize::compact_size_length(script_code.len())
        + script_code.len();
    let mut bytes = Vec::with_capacity(size);
    transaction.version().encode(&mut bytes);
    bytes.extend_from_slice(&hash_prevouts);
    bytes.extend_from_slice(&hash_sequence);
    input.previous_output().encode(&mut bytes);
    crate::serialize::write_string(&mut bytes, script_code);
    spending.spent_output().value().encode(&mut bytes);
    input.sequence().encode(&mut bytes);
    bytes.extend_from_slice(&hash_outputs);
    transaction.lock_time().to_u32().encode(&mut bytes);
    hash_type.encode(&mut bytes);
    assert_eq!(bytes.len(), size);
    bitcoin_hashes::sha256d::Hash::hash(&bytes).to_byte_array()
}

fn legacy_signature_hash(
    spending: crate::transaction::SpendingInput<'_>,
    script_code: bounded_script::BoundedScript<'_>,
    hash_type: u32,
) -> [u8; 32] {
    let transaction = spending.transaction();
    let index = spending.index();
    let inputs_count_all = transaction.inputs_count().get();
    let outputs_count_all = transaction.outputs().len().get();
    let signed_outputs = signed_outputs(hash_type);
    let outputs_count = match signed_outputs {
        SignedOutputs::All => outputs_count_all,
        SignedOutputs::None => 0,
        SignedOutputs::Single if index < outputs_count_all => index + 1,
        SignedOutputs::Single => return SIGHASH_SINGLE_WITHOUT_OUTPUT,
    };
    let anyone_can_pay = hash_type & SIGHASH_ANYONECANPAY != 0;
    let (inputs_first, inputs_count) = if anyone_can_pay {
        (index, 1)
    } else {
        (0, inputs_count_all)
    };
    assert!(inputs_first + inputs_count <= inputs_count_all);
    assert!(outputs_count <= outputs_count_all);
    let mut bytes = Vec::new();
    transaction.version().encode(&mut bytes);
    crate::serialize::write_compact_size(&mut bytes, inputs_count);
    let mut inputs_written: usize = 0;
    for (position, input) in transaction
        .inputs()
        .enumerate()
        .skip(inputs_first)
        .take(inputs_count)
    {
        if anyone_can_pay {
            assert_eq!(position, index);
        }
        inputs_written += 1;
        input.previous_output().encode(&mut bytes);
        if position == index {
            write_script_code(&mut bytes, script_code);
            input.sequence().encode(&mut bytes);
        } else {
            crate::serialize::write_compact_size(&mut bytes, 0);
            let sequence = match signed_outputs {
                SignedOutputs::All => input.sequence(),
                SignedOutputs::None | SignedOutputs::Single => 0,
            };
            sequence.encode(&mut bytes);
        }
    }
    assert_eq!(inputs_written, inputs_count);
    crate::serialize::write_compact_size(&mut bytes, outputs_count);
    let mut outputs_written: usize = 0;
    for (position, output) in transaction.outputs().iter().take(outputs_count).enumerate() {
        outputs_written += 1;
        if signed_outputs == SignedOutputs::Single && position != index {
            (-1_i64).encode(&mut bytes);
            crate::serialize::write_compact_size(&mut bytes, 0);
        } else {
            output.encode(&mut bytes);
        }
    }
    assert_eq!(outputs_written, outputs_count);
    transaction.lock_time().to_u32().encode(&mut bytes);
    hash_type.encode(&mut bytes);
    bitcoin_hashes::sha256d::Hash::hash(&bytes).to_byte_array()
}

fn push_encoding(data: &element::Element) -> Vec<u8> {
    const { assert!(ELEMENT_SIZE_MAX <= u16::MAX as usize) };
    let data = data.as_slice();
    let mut script = Vec::with_capacity(1 + size_of::<u16>() + data.len());
    match u8::try_from(data.len()) {
        Ok(size) if size < OP_PUSHDATA1 => script.push(size),
        Ok(size) => script.extend_from_slice(&[OP_PUSHDATA1, size]),
        Err(_) => {
            let size = u16::try_from(data.len()).unwrap_or(u16::MAX);
            script.push(OP_PUSHDATA2);
            script.extend_from_slice(&size.to_le_bytes());
        }
    }
    script.extend_from_slice(data);
    script
}

fn find_and_delete(
    script: bounded_script::BoundedScript<'_>,
    data: &element::Element,
) -> bounded_script::OwnedBoundedScript {
    let script = script.as_slice();
    let pattern = push_encoding(data);
    assert!(!pattern.is_empty());
    let mut result = Vec::with_capacity(script.len());
    let mut rest = script;
    loop {
        while let Some(after) = rest.strip_prefix(pattern.as_slice()) {
            rest = after;
        }
        let before = rest;
        if next_op(&mut rest).is_none() {
            result.extend_from_slice(before);
            break;
        }
        assert!(rest.len() < before.len());
        result.extend_from_slice(&before[..before.len() - rest.len()]);
    }
    assert!(result.len() <= script.len());
    bounded_script::OwnedBoundedScript::new(result)
}

#[derive(Clone, Copy, Debug)]
enum Signature<'a> {
    Empty,
    Encoded { der: &'a [u8], hash_type: u8 },
}

impl<'a> Signature<'a> {
    fn new(element: &'a element::Element) -> Signature<'a> {
        match element.as_slice().split_last() {
            None => Signature::Empty,
            Some((&hash_type, der)) => Signature::Encoded { der, hash_type },
        }
    }
}

fn is_der_integer(bytes: &[u8]) -> bool {
    match *bytes {
        [] => false,
        [first, ..] if first & 0x80 != 0 => false,
        [0x00, second, ..] => second & 0x80 != 0,
        _ => true,
    }
}

fn is_valid_der(der: &[u8]) -> bool {
    if der.len() < SIGNATURE_DER_SIZE_MIN {
        return false;
    }
    if der.len() > SIGNATURE_DER_SIZE_MAX {
        return false;
    }
    let [DER_SEQUENCE, length, DER_INTEGER, r_length, ref rest @ ..] = *der else {
        return false;
    };
    if usize::from(length) != der.len() - 2 {
        return false;
    }
    let Some((r, rest)) = rest.split_at_checked(usize::from(r_length)) else {
        return false;
    };
    let [DER_INTEGER, s_length, ref s @ ..] = *rest else {
        return false;
    };
    if usize::from(s_length) != s.len() {
        return false;
    }
    assert_eq!(r.len() + s.len() + 6, der.len());
    is_der_integer(r) && is_der_integer(s)
}

fn check_signature_encoding(signature: Signature<'_>, flags: EvalFlags) -> Result<(), ScriptError> {
    if !flags.dersig {
        return Ok(());
    }
    match signature {
        Signature::Empty => Ok(()),
        Signature::Encoded { der, .. } if is_valid_der(der) => Ok(()),
        Signature::Encoded { .. } => Err(ScriptError::SigDer),
    }
}

fn check_ecdsa_signature(
    signature: Signature<'_>,
    public_key: &[u8],
    script_code: bounded_script::BoundedScript<'_>,
    checker: Checker<'_>,
) -> bool {
    let Ok(public_key) = secp256k1::PublicKey::from_slice(public_key) else {
        return false;
    };
    let Signature::Encoded { der, hash_type } = signature else {
        return false;
    };
    let Ok(mut signature) = secp256k1::ecdsa::Signature::from_der_lax(der) else {
        return false;
    };
    signature.normalize_s();
    let hash_type = u32::from(hash_type);
    let hash = match checker.sig_version {
        SigVersion::Base => legacy_signature_hash(checker.spending, script_code, hash_type),
        SigVersion::WitnessV0 => {
            witness_v0_signature_hash(checker.spending, script_code, hash_type)
        }
    };
    secp256k1::ecdsa::verify(
        &signature,
        secp256k1::Message::from_digest(hash),
        &public_key,
    )
    .is_ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckResult {
    Push,
    Verify(ScriptError),
}

fn give_result(
    stack: &mut Vec<element::Element>,
    success: bool,
    result: CheckResult,
) -> Result<(), ScriptError> {
    match result {
        CheckResult::Push => {
            stack.push(element::Element::from_num(i64::from(success)));
            Ok(())
        }
        CheckResult::Verify(_) if success => Ok(()),
        CheckResult::Verify(error) => Err(error),
    }
}

fn check_sig(
    result: CheckResult,
    stack: &mut Vec<element::Element>,
    script_code: bounded_script::BoundedScript<'_>,
    checker: Checker<'_>,
) -> Result<(), ScriptError> {
    let start = index_from_top(stack, 2)?;
    let signature = &stack[start];
    let public_key = stack[start + 1].as_slice();
    let deleted;
    let script_code = match checker.sig_version {
        SigVersion::Base => {
            deleted = find_and_delete(script_code, signature);
            deleted.as_bounded()
        }
        SigVersion::WitnessV0 => script_code,
    };
    let signature = Signature::new(signature);
    check_signature_encoding(signature, checker.flags)?;
    let success = check_ecdsa_signature(signature, public_key, script_code, checker);
    stack.truncate(start);
    give_result(stack, success, result)
}

fn multisig_count(
    element: &element::Element,
    max: usize,
    error: ScriptError,
) -> Result<usize, ScriptError> {
    usize::try_from(script_num(element.as_slice())?)
        .ok()
        .filter(|&count| count <= max)
        .ok_or(error)
}

fn check_multisig(
    result: CheckResult,
    stack: &mut Vec<element::Element>,
    script_code: bounded_script::BoundedScript<'_>,
    checker: Checker<'_>,
    ops_count: &mut usize,
) -> Result<(), ScriptError> {
    let keys_count_index = index_from_top(stack, 1)?;
    let keys_count = multisig_count(
        &stack[keys_count_index],
        MULTISIG_PUBKEYS_COUNT_MAX,
        ScriptError::PubkeyCount,
    )?;
    *ops_count += keys_count;
    if *ops_count > OPS_COUNT_MAX {
        return Err(ScriptError::OpCount);
    }
    let signatures_count_index = index_from_top(stack, keys_count + 2)?;
    let signatures_count = multisig_count(
        &stack[signatures_count_index],
        keys_count,
        ScriptError::SigCount,
    )?;
    let dummy_index = index_from_top(stack, keys_count + signatures_count + 3)?;
    let keys = &stack[signatures_count_index + 1..keys_count_index];
    let signatures = &stack[dummy_index + 1..signatures_count_index];
    assert_eq!(keys.len(), keys_count);
    assert_eq!(signatures.len(), signatures_count);
    let deleted;
    let script_code = match checker.sig_version {
        SigVersion::Base => {
            deleted = signatures.iter().rev().fold(
                bounded_script::OwnedBoundedScript::from_bounded(script_code),
                |script_code, signature| find_and_delete(script_code.as_bounded(), signature),
            );
            deleted.as_bounded()
        }
        SigVersion::WitnessV0 => script_code,
    };
    let mut signatures_left = signatures_count;
    let mut keys_left = keys_count;
    let mut success = true;
    while success && signatures_left > 0 {
        assert!(signatures_left <= keys_left);
        let signature = Signature::new(&signatures[signatures_left - 1]);
        let public_key = keys[keys_left - 1].as_slice();
        check_signature_encoding(signature, checker.flags)?;
        if check_ecdsa_signature(signature, public_key, script_code, checker) {
            signatures_left -= 1;
        }
        keys_left -= 1;
        success = signatures_left <= keys_left;
    }
    if checker.flags.nulldummy && !stack[dummy_index].as_slice().is_empty() {
        return Err(ScriptError::SigNullDummy);
    }
    stack.truncate(dummy_index);
    give_result(stack, success, result)
}

fn check_lock_time_verify(
    stack: &[element::Element],
    checker: Checker<'_>,
) -> Result<(), ScriptError> {
    if !checker.flags.checklocktimeverify {
        return Ok(());
    }
    let top = stack.last().ok_or(ScriptError::InvalidStackOperation)?;
    let operand = lock_time_operand(top.as_slice())?;
    let required = u32::try_from(operand).map_err(|_| ScriptError::UnsatisfiedLockTime)?;
    if checker
        .spending
        .check_lock_time(crate::transaction::LockTime::from_u32(required))
    {
        Ok(())
    } else {
        Err(ScriptError::UnsatisfiedLockTime)
    }
}

fn check_sequence_verify(
    stack: &[element::Element],
    checker: Checker<'_>,
) -> Result<(), ScriptError> {
    if !checker.flags.checksequenceverify {
        return Ok(());
    }
    let top = stack.last().ok_or(ScriptError::InvalidStackOperation)?;
    let [b0, b1, b2, b3, ..] = lock_time_operand(top.as_slice())?.to_le_bytes();
    let required =
        crate::transaction::sequence_relative_lock_time(u32::from_le_bytes([b0, b1, b2, b3]));
    if checker.spending.check_sequence(required) {
        Ok(())
    } else {
        Err(ScriptError::UnsatisfiedLockTime)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScriptOps {
    PushOnly,
    HasNonPush,
}

fn eval_script(
    stack: &mut Vec<element::Element>,
    mut script: bounded_script::BoundedScript<'_>,
    checker: Checker<'_>,
) -> Result<ScriptOps, ScriptError> {
    assert!(stack.len() <= crate::transaction::BLOCK_WEIGHT_MAX);
    let stack_count_unchecked_max = stack.len().max(STACK_COUNT_MAX);
    let mut script_code = script;
    let mut conditions = Conditions::default();
    let mut altstack: Vec<element::Element> = Vec::new();
    let mut ops_count: usize = 0;
    while !script.is_empty() {
        let executing = conditions.all_true();
        let (opcode, data) = script.next_op().ok_or(ScriptError::BadOpcode)?;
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
            _ if !executing => {}
            OP_CODESEPARATOR => script_code = script,
            OP_CHECKSIG => check_sig(CheckResult::Push, stack, script_code, checker)?,
            OP_CHECKSIGVERIFY => check_sig(
                CheckResult::Verify(ScriptError::CheckSigVerify),
                stack,
                script_code,
                checker,
            )?,
            OP_CHECKMULTISIG => check_multisig(
                CheckResult::Push,
                stack,
                script_code,
                checker,
                &mut ops_count,
            )?,
            OP_CHECKMULTISIGVERIFY => check_multisig(
                CheckResult::Verify(ScriptError::CheckMultiSigVerify),
                stack,
                script_code,
                checker,
                &mut ops_count,
            )?,
            OP_CHECKLOCKTIMEVERIFY => check_lock_time_verify(stack, checker)?,
            OP_CHECKSEQUENCEVERIFY => check_sequence_verify(stack, checker)?,
            _ => operation(opcode, stack, &mut altstack)?,
        }
        assert!(stack.len() + altstack.len() <= stack_count_unchecked_max + STACK_GROWTH_MAX);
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

fn witness_stack(items: &[&[u8]]) -> Result<Vec<element::Element>, ScriptError> {
    let stack: Vec<element::Element> = items
        .iter()
        .map(|item| element::Element::new(item))
        .collect::<Result<_, _>>()?;
    assert_eq!(stack.len(), items.len());
    Ok(stack)
}

fn execute_witness_script(
    mut stack: Vec<element::Element>,
    script: bounded_script::BoundedScript<'_>,
    spending: crate::transaction::SpendingInput<'_>,
    flags: EvalFlags,
) -> Result<(), ScriptError> {
    let checker = Checker {
        spending,
        flags,
        sig_version: SigVersion::WitnessV0,
    };
    eval_script(&mut stack, script, checker)?;
    if stack.len() != 1 {
        return Err(ScriptError::CleanStack);
    }
    pop_true(&mut stack)
}

fn p2wpkh_script_code(hash: [u8; WITNESS_V0_KEYHASH_SIZE]) -> [u8; P2WPKH_SCRIPT_CODE_SIZE] {
    let mut script = [0; P2WPKH_SCRIPT_CODE_SIZE];
    let [dup, hash160, size, middle @ .., equal_verify, checksig] = &mut script;
    *dup = OP_DUP;
    *hash160 = OP_HASH160;
    *size = WITNESS_V0_KEYHASH_PUSH;
    middle.copy_from_slice(&hash);
    *equal_verify = OP_EQUALVERIFY;
    *checksig = OP_CHECKSIG;
    script
}

fn verify_witness_program(
    program: WitnessProgram,
    spending: crate::transaction::SpendingInput<'_>,
    flags: EvalFlags,
) -> Result<(), ScriptError> {
    let witness = spending.input().witness();
    match program {
        WitnessProgram::ScriptHash(expected_hash) => {
            let mut items = witness.items();
            let script = items.pop().ok_or(ScriptError::WitnessProgramWitnessEmpty)?;
            if bitcoin_hashes::sha256::Hash::hash(script).to_byte_array() != expected_hash {
                return Err(ScriptError::WitnessProgramMismatch);
            }
            let stack = witness_stack(&items)?;
            execute_witness_script(
                stack,
                bounded_script::BoundedScript::new(script)?,
                spending,
                flags,
            )
        }
        WitnessProgram::KeyHash(hash) => {
            let items = witness.items();
            if items.len() != 2 {
                return Err(ScriptError::WitnessProgramMismatch);
            }
            let stack = witness_stack(&items)?;
            let script_code = p2wpkh_script_code(hash);
            execute_witness_script(
                stack,
                bounded_script::BoundedScript::from_array(&script_code),
                spending,
                flags,
            )
        }
        WitnessProgram::WrongLength => Err(ScriptError::WitnessProgramWrongLength),
        WitnessProgram::Upgradable => Ok(()),
    }
}

enum WitnessProgramSource {
    ScriptPubKey,
    RedeemScript(element::Element),
}

enum ScriptToVerify<'a> {
    SpentOutput(crate::transaction::SpendingInput<'a>),
    #[cfg(test)]
    Unspendable {
        spending: crate::transaction::SpendingInput<'a>,
        script_pubkey: bounded_script::BoundedScript<'a>,
    },
}

fn verify_bounded(target: ScriptToVerify<'_>, flags: ScriptFlags) -> Result<(), ScriptError> {
    let (spending, script_pubkey) = match target {
        ScriptToVerify::SpentOutput(spending) => (
            spending,
            bounded_script::BoundedScript::from_spendable(spending.spent_output().script_pubkey()),
        ),
        #[cfg(test)]
        ScriptToVerify::Unspendable {
            spending,
            script_pubkey,
        } => (spending, script_pubkey),
    };
    let checker = Checker {
        spending,
        flags: flags.eval,
        sig_version: SigVersion::Base,
    };
    let script_sig_bytes = spending.input().script_sig();
    let script_sig = bounded_script::BoundedScript::new(script_sig_bytes)?;
    let mut stack: Vec<element::Element> = Vec::new();
    let sig_ops = eval_script(&mut stack, script_sig, checker)?;
    assert!(stack.len() <= STACK_COUNT_MAX);
    let p2sh = match flags.redeem {
        Redeem::Bare => false,
        Redeem::P2sh | Redeem::P2shAndWitness => true,
    };
    let source = match p2sh.then(|| p2sh_hash(script_pubkey)).flatten() {
        None => {
            eval_script(&mut stack, script_pubkey, checker)?;
            pop_true(&mut stack)?;
            WitnessProgramSource::ScriptPubKey
        }
        Some(expected_hash) => {
            if stack.len() == STACK_COUNT_MAX {
                return Err(ScriptError::StackSize);
            }
            let redeem_script = pop_element(&mut stack)?;
            let actual_hash =
                bitcoin_hashes::hash160::Hash::hash(redeem_script.as_slice()).to_byte_array();
            if actual_hash != expected_hash {
                return Err(ScriptError::EvalFalse);
            }
            match sig_ops {
                ScriptOps::PushOnly => {}
                ScriptOps::HasNonPush => return Err(ScriptError::SigPushOnly),
            }
            eval_script(
                &mut stack,
                bounded_script::BoundedScript::from_element(&redeem_script),
                checker,
            )?;
            pop_true(&mut stack)?;
            WitnessProgramSource::RedeemScript(redeem_script)
        }
    };
    match flags.redeem {
        Redeem::Bare | Redeem::P2sh => return Ok(()),
        Redeem::P2shAndWitness => {}
    }
    let program_script = match &source {
        WitnessProgramSource::ScriptPubKey => script_pubkey.as_slice(),
        WitnessProgramSource::RedeemScript(redeem_script) => redeem_script.as_slice(),
    };
    let Some(program) = witness_program(program_script) else {
        return if spending.input().witness().is_empty() {
            Ok(())
        } else {
            Err(ScriptError::WitnessUnexpected)
        };
    };
    match source {
        WitnessProgramSource::ScriptPubKey => {
            if !script_sig_bytes.is_empty() {
                return Err(ScriptError::WitnessMalleated);
            }
        }
        WitnessProgramSource::RedeemScript(redeem_script) => {
            if script_sig_bytes != push_encoding(&redeem_script) {
                return Err(ScriptError::WitnessMalleatedP2sh);
            }
        }
    }
    verify_witness_program(program, spending, flags.eval)
}

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) fn verify_script(
    spending: crate::transaction::SpendingInput<'_>,
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    verify_bounded(ScriptToVerify::SpentOutput(spending), flags)
}

#[cfg(test)]
fn verify_unspendable(
    spending: crate::transaction::SpendingInput<'_>,
    script_pubkey: &crate::transaction::UnspendableScript,
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    let script_pubkey = bounded_script::BoundedScript::new(script_pubkey.as_slice())?;
    assert_eq!(script_pubkey.as_slice().first(), Some(&OP_RETURN));
    verify_bounded(
        ScriptToVerify::Unspendable {
            spending,
            script_pubkey,
        },
        flags,
    )
}

#[cfg(test)]
mod tests {
    use crate::serialize::Decode;

    const NONE: super::ScriptFlags = super::ScriptFlags {
        redeem: super::Redeem::Bare,
        eval: super::EvalFlags {
            dersig: false,
            nulldummy: false,
            checklocktimeverify: false,
            checksequenceverify: false,
        },
    };
    const P2SH: super::ScriptFlags = super::ScriptFlags {
        redeem: super::Redeem::P2sh,
        ..NONE
    };

    const ALL: super::ScriptFlags = super::ScriptFlags {
        redeem: super::Redeem::P2shAndWitness,
        eval: super::EvalFlags {
            dersig: true,
            nulldummy: true,
            checklocktimeverify: true,
            checksequenceverify: true,
        },
    };

    fn set_core_flags(
        mut flags: super::ScriptFlags,
        names: &str,
        value: bool,
    ) -> super::ScriptFlags {
        let (mut p2sh, mut witness) = match flags.redeem {
            super::Redeem::Bare => (false, false),
            super::Redeem::P2sh => (true, false),
            super::Redeem::P2shAndWitness => (true, true),
        };
        for name in names.split(',').filter(|name| !name.is_empty()) {
            let flag = match name {
                "P2SH" => &mut p2sh,
                "DERSIG" => &mut flags.eval.dersig,
                "NULLDUMMY" => &mut flags.eval.nulldummy,
                "CHECKLOCKTIMEVERIFY" => &mut flags.eval.checklocktimeverify,
                "CHECKSEQUENCEVERIFY" => &mut flags.eval.checksequenceverify,
                "WITNESS" => &mut witness,
                _ => panic!("unknown flag {name}"),
            };
            *flag = value;
        }
        flags.redeem = match (p2sh, witness) {
            (false, false) => super::Redeem::Bare,
            (true, false) => super::Redeem::P2sh,
            (true, true) => super::Redeem::P2shAndWitness,
            (false, true) => panic!("WITNESS without P2SH in {names}"),
        };
        flags
    }

    fn core_flags(names: &str) -> super::ScriptFlags {
        set_core_flags(NONE, names, true)
    }

    fn checked(
        transaction: crate::transaction::Transaction,
    ) -> crate::transaction::CheckedRegularTransaction {
        crate::transaction::HashedTransaction::new(transaction)
            .into_checked_regular(&mut std::collections::HashSet::new())
            .unwrap()
    }

    fn spent_output(amount: i64, script_pubkey: &[u8]) -> crate::transaction::SpendableOutput {
        crate::transaction::SpendableOutput::new(
            crate::transaction::Amount::from_satoshis(amount).unwrap(),
            crate::transaction::SpendableScript::new(script_pubkey.to_vec()).unwrap(),
        )
    }

    fn witness(items: &[Vec<u8>]) -> crate::transaction::Witness {
        let mut bytes = Vec::new();
        crate::serialize::write_compact_size(&mut bytes, items.len());
        for item in items {
            crate::serialize::write_string(&mut bytes, item);
        }
        let mut input = bytes.as_slice();
        let witness = crate::transaction::Witness::decode(&mut input).unwrap();
        assert!(input.is_empty());
        witness
    }

    fn decode_transaction(raw: &str) -> crate::transaction::Transaction {
        let bytes = crate::fixtures::hex(raw);
        let mut input = bytes.as_slice();
        let transaction = crate::transaction::Transaction::decode(&mut input).unwrap();
        assert!(input.is_empty());
        transaction
    }

    fn tx_in(
        previous_output: crate::transaction::OutPoint,
        script_sig: &[u8],
    ) -> crate::transaction::TxIn {
        crate::transaction::TxIn {
            previous_output,
            script_sig: script_sig.to_vec(),
            sequence: u32::MAX,
            witness: crate::transaction::Witness::default(),
        }
    }

    fn core_spend(
        witness: crate::transaction::Witness,
        amount: i64,
        script_sig: &[u8],
        script_pubkey: &[u8],
    ) -> crate::transaction::Transaction {
        let null = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
            vout: u32::MAX,
        };
        let credit = crate::transaction::Transaction::new(
            1,
            vec![tx_in(null, &[super::OP_0, super::OP_0])],
            vec![crate::transaction::TxOut {
                value: amount,
                script_pubkey: script_pubkey.to_vec(),
            }],
            0,
        )
        .unwrap();
        let previous_output = crate::transaction::OutPoint {
            txid: credit.txid(),
            vout: 0,
        };
        let mut input = tx_in(previous_output, script_sig);
        input.witness = witness;
        crate::transaction::Transaction::new(
            1,
            vec![input],
            vec![crate::transaction::TxOut {
                value: amount,
                script_pubkey: Vec::new(),
            }],
            0,
        )
        .unwrap()
    }

    fn verify_with_witness(
        witness_items: &[Vec<u8>],
        amount: i64,
        script_sig: &[u8],
        script_pubkey: &[u8],
        flags: super::ScriptFlags,
    ) -> Result<(), super::ScriptError> {
        let spend = core_spend(witness(witness_items), amount, script_sig, script_pubkey);
        let transaction = checked(spend);
        let outpoint = transaction.inputs().next().unwrap().previous_output();
        match crate::transaction::SpendableScript::new(script_pubkey.to_vec()) {
            Ok(spendable) => {
                let spent = crate::transaction::SpendableOutput::new(
                    crate::transaction::Amount::from_satoshis(amount).unwrap(),
                    spendable,
                );
                let spending = transaction
                    .spending_input(0, crate::transaction::SpentOutput::new(outpoint, &spent))
                    .unwrap();
                super::verify_script(spending, flags)
            }
            Err(unspendable) => {
                let spent = spent_output(amount, &[]);
                let spending = transaction
                    .spending_input(0, crate::transaction::SpentOutput::new(outpoint, &spent))
                    .unwrap();
                super::verify_unspendable(spending, &unspendable, flags)
            }
        }
    }

    fn verify(
        script_sig: &[u8],
        script_pubkey: &[u8],
        flags: super::ScriptFlags,
    ) -> Result<(), super::ScriptError> {
        verify_with_witness(&[], 0, script_sig, script_pubkey, flags)
    }

    fn verify_witness_hex(
        witness_items: &[&str],
        amount: i64,
        script_sig: &str,
        script_pubkey: &str,
        flags: super::ScriptFlags,
    ) -> Result<(), super::ScriptError> {
        let witness_items: Vec<Vec<u8>> = witness_items
            .iter()
            .map(|item| crate::fixtures::hex(item))
            .collect();
        verify_with_witness(
            &witness_items,
            amount,
            &crate::fixtures::hex(script_sig),
            &crate::fixtures::hex(script_pubkey),
            flags,
        )
    }

    fn verify_hex(
        script_sig: &str,
        script_pubkey: &str,
        flags: super::ScriptFlags,
    ) -> Result<(), super::ScriptError> {
        verify(
            &crate::fixtures::hex(script_sig),
            &crate::fixtures::hex(script_pubkey),
            flags,
        )
    }

    fn verify_spendable(
        script_sig: &[u8],
        script_pubkey: &crate::transaction::SpendableScript,
        flags: super::ScriptFlags,
    ) -> Result<(), super::ScriptError> {
        let transaction = checked(core_spend(
            crate::transaction::Witness::default(),
            0,
            script_sig,
            script_pubkey.as_slice(),
        ));
        let outpoint = transaction.inputs().next().unwrap().previous_output();
        let spent = spent_output(0, script_pubkey.as_slice());
        let spending = transaction
            .spending_input(0, crate::transaction::SpentOutput::new(outpoint, &spent))
            .unwrap();
        super::verify_script(spending, flags)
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
        assert_eq!(verify(&largest, &largest, P2SH), Ok(()));
        assert_eq!(
            verify(&too_large, &largest, P2SH),
            Err(super::ScriptError::ScriptSize)
        );
        assert_eq!(
            verify(&largest, &too_large, P2SH),
            Err(super::ScriptError::ScriptSize)
        );
    }

    #[test]
    fn op_16_does_not_count_toward_the_limit_of_201_opcodes() {
        let mut script = vec![super::OP_NOP; super::OPS_COUNT_MAX];
        script.push(super::OP_16);
        assert_eq!(verify(&[], &script, P2SH), Ok(()));
        script.insert(0, super::OP_NOP);
        assert_eq!(verify(&[], &script, P2SH), Err(super::ScriptError::OpCount));
    }

    #[test]
    fn verify_script_runs_the_script_sig_and_then_the_script_of_the_spent_output() {
        let script_pubkey =
            crate::transaction::SpendableScript::new(vec![super::OP_VERIFY, super::OP_1]).unwrap();
        assert_eq!(
            verify_spendable(&[super::OP_1], &script_pubkey, P2SH),
            Ok(())
        );
        assert_eq!(
            verify_spendable(&[super::OP_0], &script_pubkey, P2SH),
            Err(super::ScriptError::Verify)
        );
    }

    #[test]
    fn p2sh_runs_the_redeem_script_when_enabled_and_skips_it_when_disabled() {
        let op_return = [super::OP_RETURN];
        let op_return_sig = push_bytes(&op_return);
        let op_return_pubkey = p2sh_pubkey(&op_return);
        assert_eq!(
            verify_spendable(&op_return_sig, &op_return_pubkey, P2SH),
            Err(super::ScriptError::OpReturn)
        );
        assert_eq!(
            verify_spendable(&op_return_sig, &op_return_pubkey, NONE),
            Ok(())
        );

        let false_redeem = [super::OP_0];
        let false_sig = push_bytes(&false_redeem);
        let false_pubkey = p2sh_pubkey(&false_redeem);
        assert_eq!(
            verify_spendable(&false_sig, &false_pubkey, P2SH),
            Err(super::ScriptError::EvalFalse)
        );
        assert_eq!(verify_spendable(&false_sig, &false_pubkey, NONE), Ok(()));
    }

    #[test]
    fn p2sh_edge_cases_match_core_evaluation_order_and_limits() {
        let true_redeem = [super::OP_1];
        let true_pubkey = p2sh_pubkey(&true_redeem);

        let mut op_16_sig = vec![super::OP_16];
        op_16_sig.extend_from_slice(&push_bytes(&true_redeem));
        assert_eq!(verify_spendable(&op_16_sig, &true_pubkey, P2SH), Ok(()));

        assert_eq!(
            verify_spendable(&[], &true_pubkey, P2SH),
            Err(super::ScriptError::InvalidStackOperation)
        );

        let mut wrong_hash_non_push = vec![super::OP_NOP];
        wrong_hash_non_push.extend_from_slice(&push_bytes(&[super::OP_0]));
        assert_eq!(
            verify_spendable(&wrong_hash_non_push, &true_pubkey, P2SH),
            Err(super::ScriptError::EvalFalse)
        );

        let small_int_pubkey = p2sh_pubkey(&[0x01]);
        assert_eq!(
            verify_spendable(&[super::OP_1], &small_int_pubkey, P2SH),
            Err(super::ScriptError::BadOpcode)
        );
        assert_eq!(
            verify_spendable(&[super::OP_1], &small_int_pubkey, NONE),
            Ok(())
        );

        let mut stack_999 = vec![super::OP_0; super::STACK_COUNT_MAX - 2];
        stack_999.extend_from_slice(&push_bytes(&true_redeem));
        assert_eq!(verify_spendable(&stack_999, &true_pubkey, P2SH), Ok(()));

        let mut stack_1000 = vec![super::OP_0; super::STACK_COUNT_MAX - 1];
        stack_1000.extend_from_slice(&push_bytes(&true_redeem));
        assert_eq!(
            verify_spendable(&stack_1000, &true_pubkey, P2SH),
            Err(super::ScriptError::StackSize)
        );
    }

    #[test]
    fn script_code_drops_each_separator_and_ends_where_the_read_of_a_bad_op_ends() {
        let written = |script_code: &[u8]| {
            let mut out = Vec::new();
            super::write_script_code(
                &mut out,
                super::bounded_script::BoundedScript::new(script_code).unwrap(),
            );
            out
        };
        let separator = super::OP_CODESEPARATOR;
        assert_eq!(
            written(&[super::OP_1, separator, super::OP_16, separator]),
            [2, super::OP_1, super::OP_16]
        );
        assert_eq!(written(&[separator, 2, 0xaa]), [2, 2]);
        assert_eq!(
            written(&[separator, super::OP_PUSHDATA1]),
            [1, super::OP_PUSHDATA1]
        );
        assert_eq!(
            written(&[super::OP_PUSHDATA1, 2, 0xaa]),
            [3, super::OP_PUSHDATA1, 2]
        );
        assert_eq!(written(&[super::OP_PUSHDATA2, 1]), [2, super::OP_PUSHDATA2]);
        assert_eq!(
            written(&[super::OP_PUSHDATA2, 1, 0]),
            [3, super::OP_PUSHDATA2, 1, 0]
        );
        assert_eq!(
            written(&[super::OP_PUSHDATA4, 1, 0, 0]),
            [4, super::OP_PUSHDATA4]
        );
        assert_eq!(
            written(&[super::OP_PUSHDATA4, 1, 0, 0, 0]),
            [5, super::OP_PUSHDATA4, 1, 0, 0, 0]
        );
    }

    #[test]
    fn find_and_delete_removes_each_push_of_the_data_in_the_shortest_push_at_an_op_start() {
        let cases: [(usize, &[u8]); 5] = [
            (0, &[super::OP_0]),
            (75, &[75]),
            (76, &[super::OP_PUSHDATA1, 76]),
            (255, &[super::OP_PUSHDATA1, 255]),
            (256, &[super::OP_PUSHDATA2, 0, 1]),
        ];
        for (size, prefix) in cases {
            let data = vec![0xab; size];
            let element = super::element::Element::new(&data).unwrap();
            let mut push = prefix.to_vec();
            push.extend_from_slice(&data);
            let mut script = vec![super::OP_1];
            script.extend_from_slice(&push);
            script.extend_from_slice(&push);
            script.push(super::OP_16);
            script.extend_from_slice(&push);
            assert_eq!(
                super::find_and_delete(
                    super::bounded_script::BoundedScript::new(&script).unwrap(),
                    &element
                )
                .as_slice(),
                [super::OP_1, super::OP_16],
                "{size}"
            );
            let mut longer = vec![super::OP_PUSHDATA4];
            longer.extend_from_slice(&u32::try_from(size).unwrap().to_le_bytes());
            longer.extend_from_slice(&data);
            assert_eq!(
                super::find_and_delete(
                    super::bounded_script::BoundedScript::new(&longer).unwrap(),
                    &element
                )
                .as_slice(),
                longer.as_slice(),
                "{size}"
            );
        }
        let byte = super::element::Element::from_array([0xab]);
        let inside = [super::OP_PUSHDATA1, 2, 1, 0xab];
        assert_eq!(
            super::find_and_delete(
                super::bounded_script::BoundedScript::new(&inside).unwrap(),
                &byte
            )
            .as_slice(),
            inside
        );
        let unparsed = [super::OP_1, 1, 0xab, super::OP_PUSHDATA1];
        assert_eq!(
            super::find_and_delete(
                super::bounded_script::BoundedScript::new(&unparsed).unwrap(),
                &byte
            )
            .as_slice(),
            [super::OP_1, super::OP_PUSHDATA1]
        );
    }

    #[test]
    fn lock_time_operand_above_32_bits_fails_cltv_and_csv_reads_its_low_32_bits() {
        let run = |version: u32, lock_time: u32, sequence: u32, operand: [u8; 5], opcode: u8| {
            let previous_output = crate::transaction::OutPoint {
                txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
                vout: 0,
            };
            let mut input = tx_in(previous_output, &[]);
            input.sequence = sequence;
            let transaction = checked(
                crate::transaction::Transaction::new(
                    version,
                    vec![input],
                    vec![crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: Vec::new(),
                    }],
                    lock_time,
                )
                .unwrap(),
            );
            let mut script_pubkey = push_bytes(&operand);
            script_pubkey.extend_from_slice(&[opcode, super::OP_DROP, super::OP_1]);
            let outpoint = transaction.inputs().next().unwrap().previous_output();
            let spent = spent_output(0, &script_pubkey);
            let spending = transaction
                .spending_input(0, crate::transaction::SpentOutput::new(outpoint, &spent))
                .unwrap();
            super::verify_script(spending, ALL)
        };
        let cltv = super::OP_CHECKLOCKTIMEVERIFY;
        let csv = super::OP_CHECKSEQUENCEVERIFY;
        assert_eq!(
            run(1, u32::MAX, 0, [0xff, 0xff, 0xff, 0xff, 0], cltv),
            Ok(())
        );
        assert_eq!(
            run(1, u32::MAX, 0, [0, 0, 0, 0, 1], cltv),
            Err(super::ScriptError::UnsatisfiedLockTime)
        );
        assert_eq!(run(2, 0, 10, [10, 0, 0, 0, 1], csv), Ok(()));
        assert_eq!(
            run(2, 0, 10, [11, 0, 0, 0, 1], csv),
            Err(super::ScriptError::UnsatisfiedLockTime)
        );
        assert_eq!(run(1, 0, 10, [11, 0, 0, 0x80, 0], csv), Ok(()));
    }

    #[test]
    fn verify_opcodes_of_a_failed_signature_check_fail_with_their_own_error() {
        let secret = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&secret).serialize();
        let mut checksig = push_bytes(&public_key);
        checksig.extend_from_slice(&[super::OP_CHECKSIGVERIFY, super::OP_1]);
        assert_eq!(
            verify(&[super::OP_0], &checksig, ALL),
            Err(super::ScriptError::CheckSigVerify)
        );
        checksig.pop();
        checksig[public_key.len() + 1] = super::OP_CHECKSIG;
        assert_eq!(
            verify(&[super::OP_0], &checksig, ALL),
            Err(super::ScriptError::EvalFalse)
        );
        let mut multisig = vec![super::OP_1];
        multisig.extend_from_slice(&push_bytes(&public_key));
        multisig.extend_from_slice(&[super::OP_1, super::OP_CHECKMULTISIGVERIFY, super::OP_1]);
        assert_eq!(
            verify(&[super::OP_0, super::OP_0], &multisig, ALL),
            Err(super::ScriptError::CheckMultiSigVerify)
        );
    }

    #[test]
    fn signature_hashes_of_core_match() {
        for (raw, script, index, hash_type, expected) in crate::fixtures::sighash::SIGHASH {
            let transaction = checked(decode_transaction(raw));
            let outpoint = transaction.inputs().nth(index).unwrap().previous_output();
            let unused = spent_output(0, &[]);
            let spending = transaction
                .spending_input(
                    index,
                    crate::transaction::SpentOutput::new(outpoint, &unused),
                )
                .unwrap();
            let script_bytes = crate::fixtures::hex(script);
            let mut hash = super::legacy_signature_hash(
                spending,
                super::bounded_script::BoundedScript::new(&script_bytes).unwrap(),
                hash_type,
            );
            hash.reverse();
            assert_eq!(
                crate::fixtures::hex(expected),
                hash,
                "{raw} {script} {index} {hash_type}"
            );
        }
    }

    #[test]
    fn witness_v0_signature_hashes_of_bip143_match() {
        for (raw, index, script_code, amount, hash_type, expected) in
            crate::fixtures::sighash::WITNESS_V0_SIGHASH
        {
            let transaction = checked(decode_transaction(raw));
            let outpoint = transaction.inputs().nth(index).unwrap().previous_output();
            let spent = spent_output(amount, &[]);
            let spending = transaction
                .spending_input(
                    index,
                    crate::transaction::SpentOutput::new(outpoint, &spent),
                )
                .unwrap();
            let script_bytes = crate::fixtures::hex(script_code);
            let hash = super::witness_v0_signature_hash(
                spending,
                super::bounded_script::BoundedScript::new(&script_bytes).unwrap(),
                hash_type,
            );
            assert_eq!(
                crate::fixtures::hex(expected),
                hash,
                "{raw} {index} {hash_type}"
            );
        }
    }

    fn verify_inputs(
        prevouts: &[crate::fixtures::Prevout],
        raw: &str,
        flags: super::ScriptFlags,
    ) -> Vec<Result<(), super::ScriptError>> {
        let transaction = checked(decode_transaction(raw));
        assert_eq!(transaction.inputs_count().get(), prevouts.len());
        transaction
            .inputs()
            .enumerate()
            .map(|(index, input)| {
                let (outpoint, script_pubkey, amount) = prevouts
                    .iter()
                    .find_map(|(txid, vout, script_pubkey, amount)| {
                        let mut txid = crate::fixtures::hex(txid);
                        txid.reverse();
                        let previous_output = crate::transaction::OutPoint {
                            txid: bitcoin_hashes::sha256d::Hash::from_byte_array(
                                txid.try_into().unwrap(),
                            ),
                            vout: *vout,
                        };
                        let outpoint = crate::transaction::NonNullOutPoint::new(previous_output)?;
                        (outpoint == input.previous_output()).then_some((
                            outpoint,
                            *script_pubkey,
                            *amount,
                        ))
                    })
                    .unwrap();
                let spent = spent_output(amount, &crate::fixtures::hex(script_pubkey));
                let spending = transaction
                    .spending_input(
                        index,
                        crate::transaction::SpentOutput::new(outpoint, &spent),
                    )
                    .unwrap();
                super::verify_script(spending, flags)
            })
            .collect()
    }

    #[test]
    fn each_input_of_core_valid_transactions_passes() {
        for (prevouts, raw, excluded) in crate::fixtures::tx_valid::TX_VALID {
            let results = verify_inputs(prevouts, raw, set_core_flags(ALL, excluded, false));
            assert!(results.iter().all(Result::is_ok), "{raw} {results:?}");
        }
    }

    #[test]
    fn an_input_of_each_core_invalid_transaction_fails() {
        for (prevouts, raw, flags) in crate::fixtures::tx_invalid::TX_INVALID {
            let results = verify_inputs(prevouts, raw, core_flags(flags));
            assert!(results.iter().any(Result::is_err), "{raw} {flags}");
        }
    }

    #[test]
    fn core_scripts_that_pass_pass() {
        for (flags, script_sig, script_pubkey) in crate::fixtures::script::VALID {
            assert_eq!(
                verify_hex(script_sig, script_pubkey, core_flags(flags)),
                Ok(()),
                "{flags} {script_sig} {script_pubkey}"
            );
            assert_eq!(
                verify_hex(script_sig, script_pubkey, NONE),
                Ok(()),
                "{script_sig} {script_pubkey}"
            );
        }
    }

    #[test]
    fn core_scripts_that_fail_fail_with_the_error_of_core() {
        for (error, scripts) in crate::fixtures::script::INVALID {
            for (flags, script_sig, script_pubkey) in scripts {
                assert_eq!(
                    verify_hex(script_sig, script_pubkey, core_flags(flags)),
                    Err(error),
                    "{flags} {script_sig} {script_pubkey}"
                );
            }
        }
    }

    #[test]
    fn core_witness_scripts_that_pass_pass() {
        for (flags, witness, amount, script_sig, script_pubkey) in
            crate::fixtures::script::WITNESS_VALID
        {
            assert_eq!(
                verify_witness_hex(
                    witness,
                    amount,
                    script_sig,
                    script_pubkey,
                    core_flags(flags)
                ),
                Ok(()),
                "{flags} {witness:?} {script_sig} {script_pubkey}"
            );
            assert_eq!(
                verify_witness_hex(witness, amount, script_sig, script_pubkey, NONE),
                Ok(()),
                "{witness:?} {script_sig} {script_pubkey}"
            );
        }
    }

    #[test]
    fn core_witness_scripts_that_fail_fail_with_the_error_of_core() {
        for (error, vectors) in crate::fixtures::script::WITNESS_INVALID {
            for (flags, witness, amount, script_sig, script_pubkey) in vectors {
                assert_eq!(
                    verify_witness_hex(
                        witness,
                        *amount,
                        script_sig,
                        script_pubkey,
                        core_flags(flags)
                    ),
                    Err(error),
                    "{flags} {witness:?} {script_sig} {script_pubkey}"
                );
            }
        }
    }

    fn p2wsh(witness_script: &[u8]) -> Vec<u8> {
        let mut script_pubkey = vec![super::OP_0, 32];
        script_pubkey
            .extend_from_slice(&bitcoin_hashes::sha256::Hash::hash(witness_script).to_byte_array());
        script_pubkey
    }

    #[test]
    fn a_witness_program_has_a_version_op_and_one_push_of_2_to_40_bytes() {
        let program = |version: u8, size: usize| {
            let mut script = vec![version, u8::try_from(size).unwrap()];
            script.resize(2 + size, 0xaa);
            script
        };
        let witness = [vec![super::OP_1]];
        let run = |script_pubkey: &[u8]| verify_with_witness(&witness, 0, &[], script_pubkey, ALL);
        for (version, size) in [(super::OP_1, 2), (super::OP_1, 40), (super::OP_16, 2)] {
            assert_eq!(run(&program(version, size)), Ok(()), "{version} {size}");
        }
        let unexpected = Err(super::ScriptError::WitnessUnexpected);
        for (version, size) in [
            (super::OP_1, 1),
            (super::OP_1, 41),
            (super::OP_1NEGATE, 2),
            (super::OP_NOP, 2),
        ] {
            assert_eq!(run(&program(version, size)), unexpected, "{version} {size}");
        }
        let mut long_push = program(super::OP_1, 20);
        long_push[1] = 21;
        long_push.push(0xaa);
        long_push.push(0xaa);
        assert_eq!(run(&long_push), unexpected);
        assert_eq!(
            run(&program(super::OP_0, 21)),
            Err(super::ScriptError::WitnessProgramWrongLength)
        );
    }

    #[test]
    fn a_witness_stack_above_1000_items_is_stack_size_only_when_the_first_op_leaves_it_above() {
        let items = |count: usize| vec![Vec::new(); count];
        let run = |stack: &[Vec<u8>], witness_script: Vec<u8>| {
            let mut witness = stack.to_vec();
            let script_pubkey = p2wsh(&witness_script);
            witness.push(witness_script);
            verify_with_witness(&witness, 0, &[], &script_pubkey, ALL)
        };
        assert_eq!(
            run(&items(1002), vec![super::OP_2DROP]),
            Err(super::ScriptError::CleanStack)
        );
        assert_eq!(
            run(&items(1003), vec![super::OP_2DROP]),
            Err(super::ScriptError::StackSize)
        );
        assert_eq!(
            run(&items(1002), vec![super::OP_DEPTH]),
            Err(super::ScriptError::StackSize)
        );
        assert_eq!(
            run(&items(1001), Vec::new()),
            Err(super::ScriptError::CleanStack)
        );
    }
}

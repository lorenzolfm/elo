use crate::serialize::Encode;
use bitcoin_hashes::HashEngine;

pub(crate) const SCRIPT_SIZE_MAX: usize = 10_000;

pub(crate) const ELEMENT_SIZE_MAX: usize = 520;

const OPS_COUNT_MAX: usize = 201;

pub(crate) const STACK_COUNT_MAX: usize = 1000;

const STACK_GROWTH_MAX: usize = 3;

const SCRIPT_NUM_SIZE_MAX: usize = 4;

const LOCK_TIME_NUM_SIZE_MAX: usize = 5;

pub(crate) const MULTISIG_PUBKEYS_COUNT_MAX: usize = 20;

const SIGNATURE_DER_SIZE_MIN: usize = 8;

const SIGNATURE_DER_SIZE_MAX: usize = 72;

const DER_SEQUENCE: u8 = 0x30;

const DER_INTEGER: u8 = 0x02;

const SIGHASH_DEFAULT: u8 = 0;

const SIGHASH_ALL: u8 = 1;

const SIGHASH_NONE: u8 = 2;

const SIGHASH_SINGLE: u8 = 3;

const SIGHASH_ANYONECANPAY: u8 = 0x80;

const SIGHASH_ALL_ANYONECANPAY: u8 = SIGHASH_ALL | SIGHASH_ANYONECANPAY;

const SIGHASH_NONE_ANYONECANPAY: u8 = SIGHASH_NONE | SIGHASH_ANYONECANPAY;

const SIGHASH_SINGLE_ANYONECANPAY: u8 = SIGHASH_SINGLE | SIGHASH_ANYONECANPAY;

const SIGHASH_OUTPUT_MASK: u8 = 3;

const SCHNORR_SIGHASH_BITS: u8 = 0x83;

const ECDSA_SIGHASH_OUTPUTS_BITS: u32 = 0x1f;

const SCRIPT_NUM_OPERAND_MAX: i64 = (1 << (8 * SCRIPT_NUM_SIZE_MAX - 1)) - 1;

const SCRIPT_NUM_RESULT_MAX: i64 = 2 * SCRIPT_NUM_OPERAND_MAX;

const P2SH_SCRIPT_SIZE: usize = 23;

const P2SH_HASH_SIZE: u8 = 20;

const WITNESS_V0_KEYHASH_SIZE: usize = 20;

const WITNESS_V0_SCRIPTHASH_SIZE: usize = 32;

const WITNESS_V1_TAPROOT_SIZE: usize = 32;

const WITNESS_PROGRAM_SIZE_MIN: usize = 2;

const WITNESS_PROGRAM_SIZE_MAX: usize = 40;

const WITNESS_V0_KEYHASH_PUSH: u8 = 20;

const PAY_TO_ANCHOR_SCRIPT: [u8; 4] = [OP_1, 0x02, 0x4e, 0x73];

const P2WPKH_SCRIPT_CODE_SIZE: usize = 25;

const WITNESS_V0_SIGHASH_PREIMAGE_SIZE_FIXED: usize = 156;

pub(crate) const ANNEX_TAG: u8 = 0x50;

pub(crate) const TAPROOT_LEAF_MASK: u8 = 0xfe;

pub(crate) const TAPROOT_LEAF_TAPSCRIPT: u8 = 0xc0;

const TAPROOT_CONTROL_BASE_SIZE: usize = 33;

const TAPROOT_CONTROL_NODE_SIZE: usize = 32;

const TAPROOT_CONTROL_NODE_COUNT_MAX: usize = 128;

const TAPROOT_CONTROL_SIZE_MAX: usize =
    TAPROOT_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * TAPROOT_CONTROL_NODE_COUNT_MAX;

const VALIDATION_WEIGHT_PER_SIGOP_PASSED: usize = 50;

const VALIDATION_WEIGHT_OFFSET: usize = 50;

const SCHNORR_SIGNATURE_SIZE: usize = 64;

const SCHNORR_PUBLIC_KEY_SIZE: usize = 32;

const PUBLIC_KEY_COMPRESSED_SIZE: usize = 33;

const PUBLIC_KEY_UNCOMPRESSED_SIZE: usize = 65;

const TAPSCRIPT_KEY_VERSION: u8 = 0;

const TAPROOT_SIGHASH_EPOCH: u8 = 0;

const CODESEPARATOR_POSITION_NONE: u32 = u32::MAX;

const TAP_SIGHASH_MIDSTATE: bitcoin_hashes::sha256::Midstate =
    bitcoin_hashes::sha256::Midstate::hash_tag(b"TapSighash");

const TAP_LEAF_MIDSTATE: bitcoin_hashes::sha256::Midstate =
    bitcoin_hashes::sha256::Midstate::hash_tag(b"TapLeaf");

const TAP_BRANCH_MIDSTATE: bitcoin_hashes::sha256::Midstate =
    bitcoin_hashes::sha256::Midstate::hash_tag(b"TapBranch");

const TAP_TWEAK_MIDSTATE: bitcoin_hashes::sha256::Midstate =
    bitcoin_hashes::sha256::Midstate::hash_tag(b"TapTweak");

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
const _: () = assert!((SIGHASH_ANYONECANPAY as u32) & ECDSA_SIGHASH_OUTPUTS_BITS == 0);
const _: () = assert!(SIGHASH_DEFAULT == 0);
const _: () = assert!(SIGHASH_ALL & SIGHASH_OUTPUT_MASK == SIGHASH_ALL);
const _: () = assert!(SIGHASH_NONE & SIGHASH_OUTPUT_MASK == SIGHASH_NONE);
const _: () = assert!(SIGHASH_SINGLE & SIGHASH_OUTPUT_MASK == SIGHASH_SINGLE);
const _: () = assert!(SIGHASH_ANYONECANPAY & SIGHASH_OUTPUT_MASK == 0);
const _: () = assert!(SCHNORR_SIGHASH_BITS == SIGHASH_ANYONECANPAY | SIGHASH_OUTPUT_MASK);
const _: () = assert!(WITNESS_PROGRAM_SIZE_MIN <= WITNESS_V0_KEYHASH_SIZE);
const _: () = assert!(WITNESS_V0_KEYHASH_PUSH as usize == WITNESS_V0_KEYHASH_SIZE);
const _: () = assert!(WITNESS_V0_KEYHASH_SIZE < WITNESS_V0_SCRIPTHASH_SIZE);
const _: () = assert!(WITNESS_V0_SCRIPTHASH_SIZE <= WITNESS_PROGRAM_SIZE_MAX);
const _: () = assert!(WITNESS_PROGRAM_SIZE_MAX < OP_PUSHDATA1 as usize);
const _: () = assert!(P2WPKH_SCRIPT_CODE_SIZE == 1 + 1 + 1 + WITNESS_V0_KEYHASH_SIZE + 1 + 1);
const _: () =
    assert!(WITNESS_V0_SIGHASH_PREIMAGE_SIZE_FIXED == 4 + 32 + 32 + 36 + 8 + 4 + 32 + 4 + 4);
const _: () = assert!(WITNESS_V1_TAPROOT_SIZE == SCHNORR_PUBLIC_KEY_SIZE);
const _: () = assert!(PUBLIC_KEY_COMPRESSED_SIZE == secp256k1::constants::PUBLIC_KEY_SIZE);
const _: () =
    assert!(PUBLIC_KEY_UNCOMPRESSED_SIZE == secp256k1::constants::UNCOMPRESSED_PUBLIC_KEY_SIZE);
const _: () = assert!(WITNESS_PROGRAM_SIZE_MIN <= WITNESS_V1_TAPROOT_SIZE);
const _: () = assert!(WITNESS_V1_TAPROOT_SIZE <= WITNESS_PROGRAM_SIZE_MAX);
const _: () = assert!(TAPROOT_CONTROL_BASE_SIZE == 1 + SCHNORR_PUBLIC_KEY_SIZE);
const _: () = assert!(TAPROOT_CONTROL_SIZE_MAX == 4129);
const _: () = assert!(TAPROOT_LEAF_TAPSCRIPT & TAPROOT_LEAF_MASK == TAPROOT_LEAF_TAPSCRIPT);
const _: () = assert!(crate::transaction::BLOCK_WEIGHT_MAX < u32::MAX as usize);

pub(crate) const OP_0: u8 = 0x00;

pub(crate) const OP_PUSHDATA1: u8 = 0x4c;

pub(crate) const OP_PUSHDATA2: u8 = 0x4d;

pub(crate) const OP_PUSHDATA4: u8 = 0x4e;

pub(crate) const OP_1NEGATE: u8 = 0x4f;

pub(crate) const OP_1_OFFSET: u8 = 0x50;

pub(crate) const OP_1: u8 = 0x51;

const OP_2: u8 = 0x52;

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

pub(crate) const OP_DUP: u8 = 0x76;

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

pub(crate) const OP_EQUAL: u8 = 0x87;

pub(crate) const OP_EQUALVERIFY: u8 = 0x88;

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

pub(crate) const OP_NUMEQUAL: u8 = 0x9c;

const OP_NUMEQUALVERIFY: u8 = 0x9d;

const OP_NUMNOTEQUAL: u8 = 0x9e;

const OP_LESSTHAN: u8 = 0x9f;

const OP_GREATERTHAN: u8 = 0xa0;

const OP_LESSTHANOREQUAL: u8 = 0xa1;

pub(crate) const OP_GREATERTHANOREQUAL: u8 = 0xa2;

const OP_MIN: u8 = 0xa3;

const OP_MAX: u8 = 0xa4;

const OP_WITHIN: u8 = 0xa5;

const OP_RIPEMD160: u8 = 0xa6;

const OP_SHA1: u8 = 0xa7;

const OP_SHA256: u8 = 0xa8;

pub(crate) const OP_HASH160: u8 = 0xa9;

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

pub(crate) const OP_CHECKSIGADD: u8 = 0xba;

const _: () = assert!(OP_1 == OP_1_OFFSET + 1);
const _: () = assert!(OP_2 == OP_1 + 1);
const _: () = assert!(OP_16 == OP_1_OFFSET + 16);
const _: () = assert!(OP_1NEGATE + 1 == OP_1_OFFSET);
const _: () = assert!(P2SH_HASH_SIZE < OP_PUSHDATA1);

pub(crate) mod bounded_script {
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct BoundedScript<'a>(&'a [u8]);

    impl<'a> BoundedScript<'a> {
        pub(crate) fn new(bytes: &'a [u8]) -> Result<BoundedScript<'a>, super::ScriptError> {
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

        pub(super) fn suffix(self, tail: &'a [u8]) -> BoundedScript<'a> {
            assert!(tail.len() <= self.0.len());
            assert!(tail.len() <= super::SCRIPT_SIZE_MAX);
            BoundedScript(tail)
        }

        pub(super) fn as_slice(self) -> &'a [u8] {
            assert!(self.0.len() <= super::SCRIPT_SIZE_MAX);
            self.0
        }
    }

    pub(super) struct OwnedBoundedScript(Vec<u8>);

    impl OwnedBoundedScript {
        pub(super) fn from_bounded_vec(bytes: Vec<u8>) -> OwnedBoundedScript {
            assert!(bytes.len() <= super::SCRIPT_SIZE_MAX);
            OwnedBoundedScript(bytes)
        }

        pub(super) fn as_bounded(&self) -> BoundedScript<'_> {
            assert!(self.0.len() <= super::SCRIPT_SIZE_MAX);
            BoundedScript(&self.0)
        }
    }
}

mod tapscript {
    #[derive(Clone, Copy, Debug)]
    pub(super) struct ScannedTapscript<'a>(&'a [u8]);

    pub(super) enum TapscriptScan<'a> {
        OpSuccess,
        Executable(ScannedTapscript<'a>),
    }

    impl<'a> ScannedTapscript<'a> {
        pub(super) fn scan(script: &'a [u8]) -> Result<TapscriptScan<'a>, super::ScriptError> {
            assert!(script.len() <= crate::transaction::BLOCK_WEIGHT_MAX);
            let mut rest = script;
            while !rest.is_empty() {
                let length_before = rest.len();
                let (opcode, _) = super::next_op(&mut rest).ok_or(super::ScriptError::BadOpcode)?;
                assert!(rest.len() < length_before);
                if super::is_op_success(opcode) {
                    return Ok(TapscriptScan::OpSuccess);
                }
            }
            Ok(TapscriptScan::Executable(ScannedTapscript(script)))
        }

        pub(super) fn as_slice(self) -> &'a [u8] {
            assert!(self.0.len() <= crate::transaction::BLOCK_WEIGHT_MAX);
            self.0
        }
    }
}

pub(crate) use control_block::ControlBlock;

mod control_block {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct TapLeafVersion(u8);

    impl TapLeafVersion {
        fn from_control_byte(byte: u8) -> (TapLeafVersion, secp256k1::Parity) {
            let version = byte & super::TAPROOT_LEAF_MASK;
            let parity = if byte & 1 == 0 {
                secp256k1::Parity::Even
            } else {
                secp256k1::Parity::Odd
            };
            assert_eq!(version & 1, 0);
            (TapLeafVersion(version), parity)
        }

        #[cfg(test)]
        pub(super) fn from_even(byte: u8) -> TapLeafVersion {
            assert_eq!(byte & super::TAPROOT_LEAF_MASK, byte);
            TapLeafVersion(byte)
        }

        pub(crate) fn raw(self) -> u8 {
            assert_eq!(self.0 & super::TAPROOT_LEAF_MASK, self.0);
            self.0
        }

        pub(crate) fn is_tapscript(self) -> bool {
            self.0 == super::TAPROOT_LEAF_TAPSCRIPT
        }
    }

    pub(crate) struct ControlBlock<'a> {
        leaf_version: TapLeafVersion,
        parity: secp256k1::Parity,
        internal_key: [u8; super::SCHNORR_PUBLIC_KEY_SIZE],
        path: &'a [[u8; super::TAPROOT_CONTROL_NODE_SIZE]],
    }

    impl<'a> ControlBlock<'a> {
        pub(crate) fn parse(bytes: &'a [u8]) -> Result<ControlBlock<'a>, super::ScriptError> {
            let Some((header, rest)) =
                bytes.split_first_chunk::<{ super::TAPROOT_CONTROL_BASE_SIZE }>()
            else {
                return Err(super::ScriptError::TaprootWrongControlSize);
            };
            let (path, remainder) = rest.as_chunks::<{ super::TAPROOT_CONTROL_NODE_SIZE }>();
            if !remainder.is_empty() {
                return Err(super::ScriptError::TaprootWrongControlSize);
            }
            if path.len() > super::TAPROOT_CONTROL_NODE_COUNT_MAX {
                return Err(super::ScriptError::TaprootWrongControlSize);
            }
            let &[control_byte, ref internal_key @ ..] = header;
            let (leaf_version, parity) = TapLeafVersion::from_control_byte(control_byte);
            assert!(bytes.len() <= super::TAPROOT_CONTROL_SIZE_MAX);
            assert_eq!(
                bytes.len(),
                super::TAPROOT_CONTROL_BASE_SIZE + path.len() * super::TAPROOT_CONTROL_NODE_SIZE
            );
            Ok(ControlBlock {
                leaf_version,
                parity,
                internal_key: *internal_key,
                path,
            })
        }

        pub(crate) fn leaf_version(&self) -> TapLeafVersion {
            self.leaf_version
        }

        pub(super) fn parity(&self) -> secp256k1::Parity {
            self.parity
        }

        pub(super) fn internal_key(&self) -> [u8; super::SCHNORR_PUBLIC_KEY_SIZE] {
            self.internal_key
        }

        pub(super) fn path(&self) -> &'a [[u8; super::TAPROOT_CONTROL_NODE_SIZE]] {
            assert!(self.path.len() <= super::TAPROOT_CONTROL_NODE_COUNT_MAX);
            self.path
        }
    }
}

pub(crate) fn p2sh_hash(script: &[u8]) -> Option<[u8; P2SH_HASH_SIZE as usize]> {
    let bytes: &[u8; P2SH_SCRIPT_SIZE] = script.try_into().ok()?;
    match bytes {
        [OP_HASH160, P2SH_HASH_SIZE, hash @ .., OP_EQUAL] => Some(*hash),
        _ => None,
    }
}

pub(crate) fn is_p2sh(script: &crate::transaction::SpendableScript) -> bool {
    p2sh_hash(script.as_slice()).is_some()
}

pub(crate) fn p2sh_script(hash: [u8; P2SH_HASH_SIZE as usize]) -> Vec<u8> {
    let mut script = Vec::with_capacity(P2SH_SCRIPT_SIZE);
    script.push(OP_HASH160);
    script.push(P2SH_HASH_SIZE);
    script.extend_from_slice(&hash);
    script.push(OP_EQUAL);
    assert_eq!(p2sh_hash(&script), Some(hash));
    script
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WitnessProgram {
    KeyHash([u8; WITNESS_V0_KEYHASH_SIZE]),
    ScriptHash([u8; WITNESS_V0_SCRIPTHASH_SIZE]),
    WrongLength,
    Taproot([u8; WITNESS_V1_TAPROOT_SIZE]),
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
        OP_1 => Some(
            if let Ok(output_key) = <[u8; WITNESS_V1_TAPROOT_SIZE]>::try_from(program) {
                WitnessProgram::Taproot(output_key)
            } else {
                WitnessProgram::Upgradable
            },
        ),
        OP_2..=OP_16 => Some(WitnessProgram::Upgradable),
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
pub(crate) enum Redeem {
    Bare,
    #[cfg(test)]
    P2sh,
    P2shAndWitness,
    P2shWitnessAndTaproot,
}

impl Redeem {
    const fn rank(self) -> u8 {
        match self {
            Redeem::Bare => 0,
            #[cfg(test)]
            Redeem::P2sh => 1,
            Redeem::P2shAndWitness => 2,
            Redeem::P2shWitnessAndTaproot => 3,
        }
    }

    const fn contains(self, other: Redeem) -> bool {
        self.rank() >= other.rank()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EvalFlags {
    pub(crate) dersig: bool,
    pub(crate) nulldummy: bool,
    pub(crate) checklocktimeverify: bool,
    pub(crate) checksequenceverify: bool,
}

impl EvalFlags {
    const fn contains(self, other: EvalFlags) -> bool {
        let EvalFlags {
            dersig,
            nulldummy,
            checklocktimeverify,
            checksequenceverify,
        } = other;
        (self.dersig || !dersig)
            && (self.nulldummy || !nulldummy)
            && (self.checklocktimeverify || !checklocktimeverify)
            && (self.checksequenceverify || !checksequenceverify)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PolicyFlags {
    strictenc: bool,
    low_s: bool,
    #[cfg(test)]
    sigpushonly: bool,
    minimaldata: bool,
    discourage_upgradable_nops: bool,
    cleanstack: bool,
    minimalif: bool,
    nullfail: bool,
    witness_pubkeytype: bool,
    const_scriptcode: bool,
    discourage_upgradable_witness_program: bool,
    discourage_upgradable_taproot_version: bool,
    discourage_op_success: bool,
    discourage_upgradable_pubkeytype: bool,
}

impl PolicyFlags {
    const NONE: PolicyFlags = PolicyFlags {
        strictenc: false,
        low_s: false,
        #[cfg(test)]
        sigpushonly: false,
        minimaldata: false,
        discourage_upgradable_nops: false,
        cleanstack: false,
        minimalif: false,
        nullfail: false,
        witness_pubkeytype: false,
        const_scriptcode: false,
        discourage_upgradable_witness_program: false,
        discourage_upgradable_taproot_version: false,
        discourage_op_success: false,
        discourage_upgradable_pubkeytype: false,
    };

    const STANDARD: PolicyFlags = PolicyFlags {
        strictenc: true,
        low_s: true,
        #[cfg(test)]
        sigpushonly: false,
        minimaldata: true,
        discourage_upgradable_nops: true,
        cleanstack: true,
        minimalif: true,
        nullfail: true,
        witness_pubkeytype: true,
        const_scriptcode: true,
        discourage_upgradable_witness_program: true,
        discourage_upgradable_taproot_version: true,
        discourage_op_success: true,
        discourage_upgradable_pubkeytype: true,
    };

    fn num_encoding(self) -> NumEncoding {
        if self.minimaldata {
            NumEncoding::Minimal
        } else {
            NumEncoding::Any
        }
    }

    const fn contains(self, other: PolicyFlags) -> bool {
        let PolicyFlags {
            strictenc,
            low_s,
            #[cfg(test)]
            sigpushonly,
            minimaldata,
            discourage_upgradable_nops,
            cleanstack,
            minimalif,
            nullfail,
            witness_pubkeytype,
            const_scriptcode,
            discourage_upgradable_witness_program,
            discourage_upgradable_taproot_version,
            discourage_op_success,
            discourage_upgradable_pubkeytype,
        } = other;
        #[cfg(test)]
        if sigpushonly && !self.sigpushonly {
            return false;
        }
        (self.strictenc || !strictenc)
            && (self.low_s || !low_s)
            && (self.minimaldata || !minimaldata)
            && (self.discourage_upgradable_nops || !discourage_upgradable_nops)
            && (self.cleanstack || !cleanstack)
            && (self.minimalif || !minimalif)
            && (self.nullfail || !nullfail)
            && (self.witness_pubkeytype || !witness_pubkeytype)
            && (self.const_scriptcode || !const_scriptcode)
            && (self.discourage_upgradable_witness_program
                || !discourage_upgradable_witness_program)
            && (self.discourage_upgradable_taproot_version
                || !discourage_upgradable_taproot_version)
            && (self.discourage_op_success || !discourage_op_success)
            && (self.discourage_upgradable_pubkeytype || !discourage_upgradable_pubkeytype)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScriptFlags {
    redeem: Redeem,
    eval: EvalFlags,
    policy: PolicyFlags,
}

impl ScriptFlags {
    pub(crate) const fn consensus(redeem: Redeem, eval: EvalFlags) -> ScriptFlags {
        ScriptFlags {
            redeem,
            eval,
            policy: PolicyFlags::NONE,
        }
    }

    pub(crate) const STANDARD: ScriptFlags = ScriptFlags {
        redeem: Redeem::P2shWitnessAndTaproot,
        eval: EvalFlags {
            dersig: true,
            nulldummy: true,
            checklocktimeverify: true,
            checksequenceverify: true,
        },
        policy: PolicyFlags::STANDARD,
    };

    pub(crate) const fn contains(self, other: ScriptFlags) -> bool {
        let ScriptFlags {
            redeem,
            eval,
            policy,
        } = other;
        self.redeem.contains(redeem) && self.eval.contains(eval) && self.policy.contains(policy)
    }
}

const _: () = assert!(ScriptFlags::STANDARD.contains(ScriptFlags::STANDARD));
const _: () = assert!(ScriptFlags::STANDARD.contains(ScriptFlags::consensus(
    Redeem::P2shWitnessAndTaproot,
    EvalFlags {
        dersig: true,
        nulldummy: true,
        checklocktimeverify: true,
        checksequenceverify: true,
    },
)));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumEncoding {
    Any,
    Minimal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WitnessRules {
    WitnessV0Only,
    WitnessV0AndTaproot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptError {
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
    SchnorrSigSize,
    SchnorrSigHashType,
    SchnorrSig,
    TaprootWrongControlSize,
    TapscriptEmptyPubkey,
    TapscriptCheckMultiSig,
    TapscriptMinimalIf,
    TapscriptValidationWeight,
    SigHashType,
    SigHighS,
    PubkeyType,
    WitnessPubkeyType,
    MinimalData,
    MinimalIf,
    SigNullFail,
    OpCodeSeparator,
    SigFindAndDelete,
    DiscourageUpgradableNops,
    DiscourageUpgradableWitnessProgram,
    DiscourageUpgradableTaprootVersion,
    DiscourageOpSuccess,
    DiscourageUpgradablePubkeyType,
}

impl std::fmt::Display for ScriptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ScriptError::ScriptSize => "Script is too big",
            ScriptError::PushSize => "Push value size limit exceeded",
            ScriptError::OpCount => "Operation limit exceeded",
            ScriptError::StackSize => "Stack size limit exceeded",
            ScriptError::BadOpcode => "Opcode missing or not understood",
            ScriptError::DisabledOpcode => "Attempted to use a disabled opcode",
            ScriptError::UnbalancedConditional => "Invalid OP_IF construction",
            ScriptError::InvalidStackOperation => "Operation not valid with the current stack size",
            ScriptError::InvalidAltstackOperation => {
                "Operation not valid with the current altstack size"
            }
            ScriptError::ScriptNum => "Script number overflowed or is non-minimally encoded",
            ScriptError::Verify => "Script failed an OP_VERIFY operation",
            ScriptError::EqualVerify => "Script failed an OP_EQUALVERIFY operation",
            ScriptError::NumEqualVerify => "Script failed an OP_NUMEQUALVERIFY operation",
            ScriptError::OpReturn => "OP_RETURN was encountered",
            ScriptError::EvalFalse => {
                "Script evaluated without error but finished with a false/empty top stack element"
            }
            ScriptError::SigPushOnly => "Only push operators allowed in signatures",
            ScriptError::SigDer => "Non-canonical DER signature",
            ScriptError::SigNullDummy => "Dummy CHECKMULTISIG argument must be zero",
            ScriptError::PubkeyCount => "Pubkey count negative or limit exceeded",
            ScriptError::SigCount => "Signature count negative or greater than pubkey count",
            ScriptError::CheckSigVerify => "Script failed an OP_CHECKSIGVERIFY operation",
            ScriptError::CheckMultiSigVerify => "Script failed an OP_CHECKMULTISIGVERIFY operation",
            ScriptError::NegativeLockTime => "Negative locktime",
            ScriptError::UnsatisfiedLockTime => "Locktime requirement not satisfied",
            ScriptError::CleanStack => "Stack size must be exactly one after execution",
            ScriptError::WitnessProgramWrongLength => "Witness program has incorrect length",
            ScriptError::WitnessProgramWitnessEmpty => {
                "Witness program was passed an empty witness"
            }
            ScriptError::WitnessProgramMismatch => "Witness program hash mismatch",
            ScriptError::WitnessMalleated => "Witness requires empty scriptSig",
            ScriptError::WitnessMalleatedP2sh => "Witness requires only-redeemscript scriptSig",
            ScriptError::WitnessUnexpected => "Witness provided for non-witness script",
            ScriptError::SchnorrSigSize => "Invalid Schnorr signature size",
            ScriptError::SchnorrSigHashType => "Invalid Schnorr signature hash type",
            ScriptError::SchnorrSig => "Invalid Schnorr signature",
            ScriptError::TaprootWrongControlSize => "Invalid Taproot control block size",
            ScriptError::TapscriptEmptyPubkey => "Empty public key in tapscript",
            ScriptError::TapscriptCheckMultiSig => {
                "OP_CHECKMULTISIG(VERIFY) is not available in tapscript"
            }
            ScriptError::TapscriptMinimalIf => "OP_IF/NOTIF argument must be minimal in tapscript",
            ScriptError::TapscriptValidationWeight => {
                "Too much signature validation relative to witness weight"
            }
            ScriptError::SigHashType => "Signature hash type missing or not understood",
            ScriptError::SigHighS => "Non-canonical signature: S value is unnecessarily high",
            ScriptError::PubkeyType => "Public key is neither compressed or uncompressed",
            ScriptError::WitnessPubkeyType => "Using non-compressed keys in segwit",
            ScriptError::MinimalData => "Data push larger than necessary",
            ScriptError::MinimalIf => "OP_IF/NOTIF argument must be minimal",
            ScriptError::SigNullFail => {
                "Signature must be zero for failed CHECK(MULTI)SIG operation"
            }
            ScriptError::OpCodeSeparator => "Using OP_CODESEPARATOR in non-witness script",
            ScriptError::SigFindAndDelete => "Signature is found in scriptCode",
            ScriptError::DiscourageUpgradableNops => "NOPx reserved for soft-fork upgrades",
            ScriptError::DiscourageUpgradableWitnessProgram => {
                "Witness version reserved for soft-fork upgrades"
            }
            ScriptError::DiscourageUpgradableTaprootVersion => {
                "Taproot version reserved for soft-fork upgrades"
            }
            ScriptError::DiscourageOpSuccess => "OP_SUCCESSx reserved for soft-fork upgrades",
            ScriptError::DiscourageUpgradablePubkeyType => {
                "Public key version reserved for soft-fork upgrades"
            }
        })
    }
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
        assert!(self.true_count + self.rest_count < crate::transaction::BLOCK_WEIGHT_MAX);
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
    element.split_last().is_some_and(|(&last, rest)| {
        rest.iter().any(|&byte| byte != 0) || (last != 0 && last != 0x80)
    })
}

fn script_num(element: &[u8], encoding: NumEncoding) -> Result<i64, ScriptError> {
    let value = script_num_of_size(element, SCRIPT_NUM_SIZE_MAX, encoding)?;
    assert!(value.abs() <= SCRIPT_NUM_OPERAND_MAX);
    Ok(value)
}

fn lock_time_operand(element: &[u8], encoding: NumEncoding) -> Result<u64, ScriptError> {
    let value = script_num_of_size(element, LOCK_TIME_NUM_SIZE_MAX, encoding)?;
    u64::try_from(value).map_err(|_| ScriptError::NegativeLockTime)
}

fn is_minimal_num(element: &[u8]) -> bool {
    match *element {
        [] => true,
        [.., last] if last & 0x7f != 0 => true,
        [.., before_last, _] => before_last & 0x80 != 0,
        [_] => false,
    }
}

fn script_num_of_size(
    element: &[u8],
    size_max: usize,
    encoding: NumEncoding,
) -> Result<i64, ScriptError> {
    assert!(size_max <= LOCK_TIME_NUM_SIZE_MAX);
    if element.len() > size_max {
        return Err(ScriptError::ScriptNum);
    }
    if encoding == NumEncoding::Minimal && !is_minimal_num(element) {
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
    element::Element::from_num(i64::try_from(count).expect("count fits in i64"))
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

fn operands(
    stack: &mut Vec<element::Element>,
    encoding: NumEncoding,
) -> Result<(i64, i64), ScriptError> {
    let second = pop_element(stack)?;
    let first = pop_element(stack)?;
    Ok((
        script_num(first.as_slice(), encoding)?,
        script_num(second.as_slice(), encoding)?,
    ))
}

fn unary(
    stack: &mut Vec<element::Element>,
    encoding: NumEncoding,
    operation: impl FnOnce(i64) -> i64,
) -> Result<(), ScriptError> {
    let operand = script_num(pop_element(stack)?.as_slice(), encoding)?;
    stack.push(element::Element::from_num(operation(operand)));
    Ok(())
}

fn binary(
    stack: &mut Vec<element::Element>,
    encoding: NumEncoding,
    operation: impl FnOnce(i64, i64) -> i64,
) -> Result<(), ScriptError> {
    let (first, second) = operands(stack, encoding)?;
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

const fn is_disabled(opcode: u8) -> bool {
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

const fn is_op_success(opcode: u8) -> bool {
    matches!(
        opcode,
        0x50 | 0x62
            | 0x7e..=0x81
            | 0x83..=0x86
            | 0x89..=0x8a
            | 0x8d..=0x8e
            | 0x95..=0x99
            | 0xbb..=0xfe
    )
}

const _: () = assert!({
    let mut opcode: usize = 0;
    while opcode <= u8::MAX as usize {
        let byte = opcode as u8;
        if is_disabled(byte) {
            assert!(is_op_success(byte));
        }
        opcode += 1;
    }
    opcode == u8::MAX as usize + 1
});

fn stack_operation(
    opcode: u8,
    stack: &mut Vec<element::Element>,
    altstack: &mut Vec<element::Element>,
    encoding: NumEncoding,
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
            let offset = usize::try_from(script_num(pop_element(stack)?.as_slice(), encoding)?)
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
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    let encoding = flags.policy.num_encoding();
    match opcode {
        OP_1NEGATE | OP_1..=OP_16 => {
            stack.push(element::Element::from_num(
                i64::from(opcode) - i64::from(OP_1_OFFSET),
            ));
            Ok(())
        }
        OP_NOP => Ok(()),
        OP_NOP1 | OP_NOP4 | OP_NOP5 | OP_NOP6 | OP_NOP7 | OP_NOP8 | OP_NOP9 | OP_NOP10 => {
            if flags.policy.discourage_upgradable_nops {
                Err(ScriptError::DiscourageUpgradableNops)
            } else {
                Ok(())
            }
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
        OP_1ADD => unary(stack, encoding, |operand| operand + 1),
        OP_1SUB => unary(stack, encoding, |operand| operand - 1),
        OP_NEGATE => unary(stack, encoding, |operand| -operand),
        OP_ABS => unary(stack, encoding, i64::abs),
        OP_NOT => unary(stack, encoding, |operand| i64::from(operand == 0)),
        OP_0NOTEQUAL => unary(stack, encoding, |operand| i64::from(operand != 0)),
        OP_ADD => binary(stack, encoding, |first, second| first + second),
        OP_SUB => binary(stack, encoding, |first, second| first - second),
        OP_BOOLAND => binary(stack, encoding, |first, second| {
            i64::from(first != 0 && second != 0)
        }),
        OP_BOOLOR => binary(stack, encoding, |first, second| {
            i64::from(first != 0 || second != 0)
        }),
        OP_NUMEQUAL => binary(stack, encoding, |first, second| i64::from(first == second)),
        OP_NUMEQUALVERIFY => {
            let (first, second) = operands(stack, encoding)?;
            if first == second {
                Ok(())
            } else {
                Err(ScriptError::NumEqualVerify)
            }
        }
        OP_NUMNOTEQUAL => binary(stack, encoding, |first, second| i64::from(first != second)),
        OP_LESSTHAN => binary(stack, encoding, |first, second| i64::from(first < second)),
        OP_GREATERTHAN => binary(stack, encoding, |first, second| i64::from(first > second)),
        OP_LESSTHANOREQUAL => binary(stack, encoding, |first, second| i64::from(first <= second)),
        OP_GREATERTHANOREQUAL => {
            binary(stack, encoding, |first, second| i64::from(first >= second))
        }
        OP_MIN => binary(stack, encoding, i64::min),
        OP_MAX => binary(stack, encoding, i64::max),
        OP_WITHIN => {
            let max = pop_element(stack)?;
            let (value, min) = operands(stack, encoding)?;
            let max = script_num(max.as_slice(), encoding)?;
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
        _ => stack_operation(opcode, stack, altstack, encoding),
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
    flags: ScriptFlags,
    sig_version: SigVersion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignedOutputs {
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

fn write_script_code(script_code: bounded_script::BoundedScript<'_>, mut emit: impl FnMut(&[u8])) {
    let script_code = script_code.as_slice();
    let mut separators: usize = 0;
    let mut kept_end = script_code.len();
    let mut rest = script_code;
    while !rest.is_empty() {
        let before = rest;
        match next_op(&mut rest) {
            Some((OP_CODESEPARATOR, _)) => separators += 1,
            Some(_) => {}
            None => {
                kept_end = script_code.len() - before.len() + malformed_op_size(before);
                break;
            }
        }
        assert!(rest.len() < before.len());
    }
    assert!(kept_end <= script_code.len());
    assert!(separators <= kept_end);
    emit(crate::serialize::encode_compact_size(script_code.len() - separators).as_slice());
    let kept = &script_code[..kept_end];
    let mut span_start: usize = 0;
    let mut rest = kept;
    while separators > 0 {
        let op_start = kept.len() - rest.len();
        let (opcode, _) = next_op(&mut rest).expect("the first pass parsed each separator");
        if opcode == OP_CODESEPARATOR {
            emit(&kept[span_start..op_start]);
            span_start = kept.len() - rest.len();
            separators -= 1;
        }
    }
    emit(&kept[span_start..]);
}

fn signed_outputs(hash_type: u32) -> SignedOutputs {
    let outputs_bits = hash_type & ECDSA_SIGHASH_OUTPUTS_BITS;
    if outputs_bits == u32::from(SIGHASH_NONE) {
        SignedOutputs::None
    } else if outputs_bits == u32::from(SIGHASH_SINGLE) {
        SignedOutputs::Single
    } else {
        SignedOutputs::All
    }
}

pub(crate) fn witness_v0_signature_hash(
    spending: crate::transaction::SpendingInput<'_>,
    script_code: bounded_script::BoundedScript<'_>,
    hash_type: u32,
) -> [u8; 32] {
    let script_code = script_code.as_slice();
    let precomputed = spending.precomputed();
    let transaction = spending.transaction();
    let index = spending.index();
    let input = spending.input();
    let anyone_can_pay = hash_type & u32::from(SIGHASH_ANYONECANPAY) != 0;
    let signed_outputs = signed_outputs(hash_type);
    let hash_prevouts = if anyone_can_pay {
        [0; 32]
    } else {
        precomputed.prevouts_sha256d()
    };
    let hash_sequence = match (anyone_can_pay, signed_outputs) {
        (false, SignedOutputs::All) => precomputed.sequences_sha256d(),
        (true, _) | (false, SignedOutputs::None | SignedOutputs::Single) => [0; 32],
    };
    let hash_outputs = match signed_outputs {
        SignedOutputs::All => precomputed.outputs_sha256d(),
        SignedOutputs::Single => {
            transaction
                .outputs()
                .iter()
                .nth(index)
                .map_or([0; 32], |output| {
                    let mut engine = bitcoin_hashes::sha256d::Hash::engine();
                    output.hash_into(&mut engine);
                    bitcoin_hashes::sha256d::Hash::from_engine(engine).to_byte_array()
                })
        }
        SignedOutputs::None => [0; 32],
    };
    let size = WITNESS_V0_SIGHASH_PREIMAGE_SIZE_FIXED
        + crate::serialize::compact_size_length(script_code.len())
        + script_code.len();
    let mut engine = bitcoin_hashes::sha256d::Hash::engine();
    engine.input(&transaction.version().to_le_bytes());
    engine.input(&hash_prevouts);
    engine.input(&hash_sequence);
    input.previous_output().hash_into(&mut engine);
    engine.input(crate::serialize::encode_compact_size(script_code.len()).as_slice());
    engine.input(script_code);
    engine.input(&spending.spent_output().value().satoshis().to_le_bytes());
    engine.input(&input.sequence().to_le_bytes());
    engine.input(&hash_outputs);
    engine.input(&transaction.lock_time().to_u32().to_le_bytes());
    engine.input(&hash_type.to_le_bytes());
    assert_eq!(
        engine.n_bytes_hashed(),
        u64::try_from(size).expect("witness v0 sighash preimage size fits in u64")
    );
    bitcoin_hashes::sha256d::Hash::from_engine(engine).to_byte_array()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SchnorrHashType {
    Default,
    Explicit {
        outputs: SignedOutputs,
        anyone_can_pay: bool,
    },
}

impl SchnorrHashType {
    fn from_explicit_byte(byte: u8) -> Option<SchnorrHashType> {
        if byte & !SCHNORR_SIGHASH_BITS != 0 {
            return None;
        }
        let outputs = match byte & SIGHASH_OUTPUT_MASK {
            SIGHASH_ALL => SignedOutputs::All,
            SIGHASH_NONE => SignedOutputs::None,
            SIGHASH_SINGLE => SignedOutputs::Single,
            _ => return None,
        };
        let anyone_can_pay = byte & SIGHASH_ANYONECANPAY != 0;
        Some(SchnorrHashType::Explicit {
            outputs,
            anyone_can_pay,
        })
    }

    pub(crate) fn from_byte(byte: u8) -> Option<SchnorrHashType> {
        if byte == SIGHASH_DEFAULT {
            Some(SchnorrHashType::Default)
        } else {
            SchnorrHashType::from_explicit_byte(byte)
        }
    }

    fn from_suffix(suffix: &[u8]) -> Result<SchnorrHashType, ScriptError> {
        match *suffix {
            [] => Ok(SchnorrHashType::Default),
            [byte] => {
                SchnorrHashType::from_explicit_byte(byte).ok_or(ScriptError::SchnorrSigHashType)
            }
            _ => Err(ScriptError::SchnorrSigSize),
        }
    }

    fn raw(self) -> u8 {
        match self {
            SchnorrHashType::Default => SIGHASH_DEFAULT,
            SchnorrHashType::Explicit {
                outputs: SignedOutputs::All,
                anyone_can_pay: false,
            } => SIGHASH_ALL,
            SchnorrHashType::Explicit {
                outputs: SignedOutputs::None,
                anyone_can_pay: false,
            } => SIGHASH_NONE,
            SchnorrHashType::Explicit {
                outputs: SignedOutputs::Single,
                anyone_can_pay: false,
            } => SIGHASH_SINGLE,
            SchnorrHashType::Explicit {
                outputs: SignedOutputs::All,
                anyone_can_pay: true,
            } => SIGHASH_ALL_ANYONECANPAY,
            SchnorrHashType::Explicit {
                outputs: SignedOutputs::None,
                anyone_can_pay: true,
            } => SIGHASH_NONE_ANYONECANPAY,
            SchnorrHashType::Explicit {
                outputs: SignedOutputs::Single,
                anyone_can_pay: true,
            } => SIGHASH_SINGLE_ANYONECANPAY,
        }
    }

    fn signed_outputs(self) -> SignedOutputs {
        match self {
            SchnorrHashType::Default => SignedOutputs::All,
            SchnorrHashType::Explicit { outputs, .. } => outputs,
        }
    }

    fn anyone_can_pay(self) -> bool {
        matches!(
            self,
            SchnorrHashType::Explicit {
                anyone_can_pay: true,
                ..
            }
        )
    }
}

#[derive(Clone, Copy, Debug)]
struct SchnorrSignature {
    signature: secp256k1::schnorr::Signature,
    hash_type: SchnorrHashType,
}

impl SchnorrSignature {
    fn parse(bytes: &[u8]) -> Result<SchnorrSignature, ScriptError> {
        let Some((&signature_bytes, suffix)) = bytes.split_first_chunk::<SCHNORR_SIGNATURE_SIZE>()
        else {
            return Err(ScriptError::SchnorrSigSize);
        };
        let hash_type = SchnorrHashType::from_suffix(suffix)?;
        Ok(SchnorrSignature {
            signature: secp256k1::schnorr::Signature::from_byte_array(signature_bytes),
            hash_type,
        })
    }
}

pub(crate) enum SchnorrSpend<'a> {
    KeyPath,
    Tapscript {
        tapleaf_hash: [u8; 32],
        codeseparator_position: u32,
        output_hash: &'a mut Option<[u8; 32]>,
    },
}

pub(crate) fn schnorr_signature_hash(
    spending: crate::transaction::SpendingInput<'_>,
    hash_type: SchnorrHashType,
    mut spend: SchnorrSpend<'_>,
    annex_hash: Option<[u8; 32]>,
) -> Option<[u8; 32]> {
    let raw_hash_type = hash_type.raw();
    let signed_outputs = hash_type.signed_outputs();
    let sign_all_inputs = !hash_type.anyone_can_pay();
    let precomputed = spending.precomputed();
    let transaction = spending.transaction();
    let index = spending.index();
    let input = spending.input();

    let mut engine = TAP_SIGHASH_MIDSTATE.to_engine();
    engine.input(&[TAPROOT_SIGHASH_EPOCH, raw_hash_type]);
    engine.input(&transaction.version().to_le_bytes());
    engine.input(&transaction.lock_time().to_u32().to_le_bytes());
    if sign_all_inputs {
        engine.input(&precomputed.prevouts_sha256());
        engine.input(&precomputed.spent_amounts_sha256());
        engine.input(&precomputed.spent_scripts_sha256());
        engine.input(&precomputed.sequences_sha256());
    }
    match signed_outputs {
        SignedOutputs::All => engine.input(&precomputed.outputs_sha256()),
        SignedOutputs::None | SignedOutputs::Single => {}
    }
    let spend_type: u8 = match (&spend, annex_hash.is_some()) {
        (SchnorrSpend::KeyPath, false) => 0,
        (SchnorrSpend::KeyPath, true) => 1,
        (SchnorrSpend::Tapscript { .. }, false) => 2,
        (SchnorrSpend::Tapscript { .. }, true) => 3,
    };
    assert!(spend_type <= 3);
    engine.input(&[spend_type]);
    if sign_all_inputs {
        let input_index = u32::try_from(index).expect("input index fits in u32");
        engine.input(&input_index.to_le_bytes());
    } else {
        let mut encoded = Vec::new();
        input.previous_output().encode(&mut encoded);
        spending.spent_output().encode(&mut encoded);
        input.sequence().encode(&mut encoded);
        engine.input(&encoded);
    }
    if let Some(hash) = annex_hash {
        engine.input(&hash);
    }
    match signed_outputs {
        SignedOutputs::Single => {
            let output = transaction.outputs().iter().nth(index)?;
            let hash_output = || {
                let mut encoded = Vec::new();
                output.encode(&mut encoded);
                bitcoin_hashes::sha256::Hash::hash(&encoded).to_byte_array()
            };
            let hash = match &mut spend {
                SchnorrSpend::KeyPath => hash_output(),
                SchnorrSpend::Tapscript { output_hash, .. } => {
                    *output_hash.get_or_insert_with(hash_output)
                }
            };
            engine.input(&hash);
        }
        SignedOutputs::All | SignedOutputs::None => {}
    }
    if let SchnorrSpend::Tapscript {
        tapleaf_hash,
        codeseparator_position,
        ..
    } = spend
    {
        engine.input(&tapleaf_hash);
        engine.input(&[TAPSCRIPT_KEY_VERSION]);
        engine.input(&codeseparator_position.to_le_bytes());
    }
    Some(bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array())
}

fn check_schnorr_signature(
    signature: SchnorrSignature,
    public_key: [u8; SCHNORR_PUBLIC_KEY_SIZE],
    spending: crate::transaction::SpendingInput<'_>,
    spend: SchnorrSpend<'_>,
    annex_hash: Option<[u8; 32]>,
) -> Result<(), ScriptError> {
    let sighash = schnorr_signature_hash(spending, signature.hash_type, spend, annex_hash)
        .ok_or(ScriptError::SchnorrSigHashType)?;
    let public_key = secp256k1::XOnlyPublicKey::from_byte_array(public_key)
        .map_err(|_| ScriptError::SchnorrSig)?;
    secp256k1::schnorr::verify(&signature.signature, &sighash, &public_key)
        .map_err(|_| ScriptError::SchnorrSig)
}

#[cfg(test)]
pub(crate) fn tapscript_sighash(
    spending: crate::transaction::SpendingInput<'_>,
    hash_type: u8,
    tapleaf_hash: [u8; 32],
) -> Option<[u8; 32]> {
    let parsed_hash_type = SchnorrHashType::from_byte(hash_type)?;
    let mut output_hash = None;
    schnorr_signature_hash(
        spending,
        parsed_hash_type,
        SchnorrSpend::Tapscript {
            tapleaf_hash,
            codeseparator_position: CODESEPARATOR_POSITION_NONE,
            output_hash: &mut output_hash,
        },
        None,
    )
}

pub(crate) fn compute_tapleaf_hash(
    leaf_version: control_block::TapLeafVersion,
    script: &[u8],
) -> [u8; 32] {
    assert!(script.len() <= crate::transaction::BLOCK_WEIGHT_MAX);
    let mut engine = TAP_LEAF_MIDSTATE.to_engine();
    engine.input(&[leaf_version.raw()]);
    let encoded_size = crate::serialize::encode_compact_size(script.len());
    engine.input(encoded_size.as_slice());
    engine.input(script);
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

fn compute_tapbranch_hash(first: [u8; 32], second: [u8; 32]) -> [u8; 32] {
    let mut pair = [first, second];
    pair.sort();
    assert!(pair[0] <= pair[1]);
    let mut engine = TAP_BRANCH_MIDSTATE.to_engine();
    engine.input(&pair[0]);
    engine.input(&pair[1]);
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

fn compute_taproot_merkle_root(
    path: &[[u8; TAPROOT_CONTROL_NODE_SIZE]],
    tapleaf_hash: [u8; 32],
) -> [u8; 32] {
    assert!(path.len() <= TAPROOT_CONTROL_NODE_COUNT_MAX);
    path.iter().fold(tapleaf_hash, |current, &node| {
        compute_tapbranch_hash(current, node)
    })
}

pub(crate) fn taproot_key_path_tweak(internal_key: [u8; SCHNORR_PUBLIC_KEY_SIZE]) -> [u8; 32] {
    let mut engine = TAP_TWEAK_MIDSTATE.to_engine();
    engine.input(&internal_key);
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

fn compute_taptweak_hash(
    internal_key: [u8; SCHNORR_PUBLIC_KEY_SIZE],
    merkle_root: [u8; 32],
) -> [u8; 32] {
    let mut engine = TAP_TWEAK_MIDSTATE.to_engine();
    engine.input(&internal_key);
    engine.input(&merkle_root);
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

pub(crate) fn verify_taproot_commitment(
    control: &control_block::ControlBlock<'_>,
    output_key: [u8; WITNESS_V1_TAPROOT_SIZE],
    tapleaf_hash: [u8; 32],
) -> bool {
    let internal_key_bytes = control.internal_key();
    let Ok(internal_key) = secp256k1::XOnlyPublicKey::from_byte_array(internal_key_bytes) else {
        return false;
    };
    let Ok(output_key) = secp256k1::XOnlyPublicKey::from_byte_array(output_key) else {
        return false;
    };
    let merkle_root = compute_taproot_merkle_root(control.path(), tapleaf_hash);
    let tweak_bytes = compute_taptweak_hash(internal_key_bytes, merkle_root);
    let Ok(tweak) = secp256k1::Scalar::from_be_bytes(tweak_bytes) else {
        return false;
    };
    internal_key.tweak_add_check(&output_key, control.parity(), tweak)
}

pub(crate) fn legacy_signature_hash(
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
    let anyone_can_pay = hash_type & u32::from(SIGHASH_ANYONECANPAY) != 0;
    let (inputs_first, inputs_count) = if anyone_can_pay {
        (index, 1)
    } else {
        (0, inputs_count_all)
    };
    assert!(inputs_first + inputs_count <= inputs_count_all);
    assert!(outputs_count <= outputs_count_all);
    let mut engine = bitcoin_hashes::sha256d::Hash::engine();
    engine.input(&transaction.version().to_le_bytes());
    engine.input(crate::serialize::encode_compact_size(inputs_count).as_slice());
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
        input.previous_output().hash_into(&mut engine);
        if position == index {
            write_script_code(script_code, |chunk| engine.input(chunk));
            engine.input(&input.sequence().to_le_bytes());
        } else {
            engine.input(crate::serialize::encode_compact_size(0).as_slice());
            let sequence = match signed_outputs {
                SignedOutputs::All => input.sequence(),
                SignedOutputs::None | SignedOutputs::Single => 0,
            };
            engine.input(&sequence.to_le_bytes());
        }
    }
    assert_eq!(inputs_written, inputs_count);
    engine.input(crate::serialize::encode_compact_size(outputs_count).as_slice());
    let mut outputs_written: usize = 0;
    for (position, output) in transaction.outputs().iter().take(outputs_count).enumerate() {
        outputs_written += 1;
        if signed_outputs == SignedOutputs::Single && position != index {
            engine.input(&(-1_i64).to_le_bytes());
            engine.input(crate::serialize::encode_compact_size(0).as_slice());
        } else {
            output.hash_into(&mut engine);
        }
    }
    assert_eq!(outputs_written, outputs_count);
    engine.input(&transaction.lock_time().to_u32().to_le_bytes());
    engine.input(&hash_type.to_le_bytes());
    bitcoin_hashes::sha256d::Hash::from_engine(engine).to_byte_array()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PushPrefix {
    One([u8; 1]),
    Two([u8; 2]),
    Three([u8; 3]),
}

impl PushPrefix {
    fn for_len(len: usize) -> PushPrefix {
        const { assert!(ELEMENT_SIZE_MAX <= u16::MAX as usize) };
        assert!(len <= ELEMENT_SIZE_MAX);
        match u8::try_from(len) {
            Ok(size) if size < OP_PUSHDATA1 => PushPrefix::One([size]),
            Ok(size) => PushPrefix::Two([OP_PUSHDATA1, size]),
            Err(_) => {
                let [b0, b1] = u16::try_from(len)
                    .expect("ELEMENT_SIZE_MAX fits in u16")
                    .to_le_bytes();
                PushPrefix::Three([OP_PUSHDATA2, b0, b1])
            }
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            PushPrefix::One(bytes) => bytes,
            PushPrefix::Two(bytes) => bytes,
            PushPrefix::Three(bytes) => bytes,
        }
    }
}

struct PushEncoding<'a> {
    prefix: PushPrefix,
    data: &'a [u8],
}

impl<'a> PushEncoding<'a> {
    fn new(element: &'a element::Element) -> PushEncoding<'a> {
        let data = element.as_slice();
        PushEncoding {
            prefix: PushPrefix::for_len(data.len()),
            data,
        }
    }

    fn len(&self) -> usize {
        self.prefix.as_slice().len() + self.data.len()
    }

    fn strip_from<'b>(&self, bytes: &'b [u8]) -> Option<&'b [u8]> {
        bytes
            .strip_prefix(self.prefix.as_slice())?
            .strip_prefix(self.data)
    }
}

fn is_push_encoding(bytes: &[u8], data: &element::Element) -> bool {
    PushEncoding::new(data).strip_from(bytes) == Some(&[])
}

fn find_and_delete<'a>(
    script: bounded_script::BoundedScript<'a>,
    data: &element::Element,
) -> ScriptCode<'a> {
    let script_bytes = script.as_slice();
    let pattern = PushEncoding::new(data);
    assert!(pattern.len() > 0);
    let mut kept = Vec::new();
    let mut span_start: usize = 0;
    let mut rest = script_bytes;
    while rest.len() >= pattern.len() {
        let op_start = script_bytes.len() - rest.len();
        while let Some(after) = pattern.strip_from(rest) {
            rest = after;
        }
        let matches_end = script_bytes.len() - rest.len();
        if matches_end > op_start {
            kept.extend_from_slice(&script_bytes[span_start..op_start]);
            span_start = matches_end;
        }
        let length_before = rest.len();
        if next_op(&mut rest).is_none() {
            break;
        }
        assert!(rest.len() < length_before);
    }
    if span_start == 0 {
        assert!(kept.is_empty());
        return ScriptCode::Borrowed(script);
    }
    kept.extend_from_slice(&script_bytes[span_start..]);
    assert!(kept.len() + pattern.len() <= script_bytes.len());
    ScriptCode::Owned(bounded_script::OwnedBoundedScript::from_bounded_vec(kept))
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

fn parse_low_s(der: &[u8]) -> Option<secp256k1::ecdsa::Signature> {
    let signature = secp256k1::ecdsa::Signature::from_der_lax(der).ok()?;
    let mut normalized = signature;
    normalized.normalize_s();
    (normalized == signature).then_some(normalized)
}

fn is_defined_hash_type(hash_type: u8) -> bool {
    matches!(
        hash_type & !SIGHASH_ANYONECANPAY,
        SIGHASH_ALL | SIGHASH_NONE | SIGHASH_SINGLE
    )
}

pub(crate) fn split_sighash_name(signature: &[u8]) -> Option<(&[u8], &'static str)> {
    let (&hash_type, der) = signature.split_last()?;
    if !is_valid_der(der) {
        return None;
    }
    let name = match hash_type {
        SIGHASH_ALL => "ALL",
        SIGHASH_ALL_ANYONECANPAY => "ALL|ANYONECANPAY",
        SIGHASH_NONE => "NONE",
        SIGHASH_NONE_ANYONECANPAY => "NONE|ANYONECANPAY",
        SIGHASH_SINGLE => "SINGLE",
        SIGHASH_SINGLE_ANYONECANPAY => "SINGLE|ANYONECANPAY",
        _ => return None,
    };
    Some((der, name))
}

fn is_compressed_public_key(public_key: &[u8]) -> bool {
    match public_key {
        [0x02 | 0x03, ..] => public_key.len() == PUBLIC_KEY_COMPRESSED_SIZE,
        _ => false,
    }
}

fn is_compressed_or_uncompressed_public_key(public_key: &[u8]) -> bool {
    match public_key {
        [0x04, ..] => public_key.len() == PUBLIC_KEY_UNCOMPRESSED_SIZE,
        _ => is_compressed_public_key(public_key),
    }
}

fn check_public_key_encoding(
    public_key: &element::Element,
    flags: ScriptFlags,
    sig_version: SigVersion,
) -> Result<(), ScriptError> {
    let public_key = public_key.as_slice();
    if flags.policy.strictenc && !is_compressed_or_uncompressed_public_key(public_key) {
        return Err(ScriptError::PubkeyType);
    }
    if flags.policy.witness_pubkeytype
        && sig_version == SigVersion::WitnessV0
        && !is_compressed_public_key(public_key)
    {
        return Err(ScriptError::WitnessPubkeyType);
    }
    Ok(())
}

fn check_null_fail(
    success: bool,
    signature: &element::Element,
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    if !success && flags.policy.nullfail && !signature.as_slice().is_empty() {
        return Err(ScriptError::SigNullFail);
    }
    Ok(())
}

fn find_and_delete_signature<'a>(
    script_code: bounded_script::BoundedScript<'a>,
    signature: &element::Element,
    flags: ScriptFlags,
) -> Result<ScriptCode<'a>, ScriptError> {
    let deleted = find_and_delete(script_code, signature);
    let found = matches!(deleted, ScriptCode::Owned(_));
    assert_eq!(
        found,
        deleted.as_bounded().as_slice().len() < script_code.as_slice().len()
    );
    if found && flags.policy.const_scriptcode {
        return Err(ScriptError::SigFindAndDelete);
    }
    Ok(deleted)
}

fn parse_ecdsa_signature(der: &[u8]) -> Option<secp256k1::ecdsa::Signature> {
    let mut signature = secp256k1::ecdsa::Signature::from_der_lax(der).ok()?;
    signature.normalize_s();
    Some(signature)
}

fn ecdsa_signature_hash(
    checker: Checker<'_>,
    script_code: bounded_script::BoundedScript<'_>,
    hash_type: u8,
) -> [u8; 32] {
    let hash_type = u32::from(hash_type);
    match checker.sig_version {
        SigVersion::Base => legacy_signature_hash(checker.spending, script_code, hash_type),
        SigVersion::WitnessV0 => {
            witness_v0_signature_hash(checker.spending, script_code, hash_type)
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PreparedSignature<'a> {
    Invalid,
    Unparsed {
        der: &'a [u8],
        hash_type: u8,
    },
    Parsed {
        signature: secp256k1::ecdsa::Signature,
        hash_type: u8,
    },
}

impl<'a> PreparedSignature<'a> {
    fn new(element: &'a element::Element, flags: ScriptFlags) -> Result<Self, ScriptError> {
        Self::from_slice(element.as_slice(), flags)
    }

    fn from_slice(bytes: &'a [u8], flags: ScriptFlags) -> Result<Self, ScriptError> {
        let Some((&hash_type, der)) = bytes.split_last() else {
            return Ok(Self::Invalid);
        };
        let strict_der = flags.eval.dersig || flags.policy.low_s || flags.policy.strictenc;
        if strict_der && !is_valid_der(der) {
            return Err(ScriptError::SigDer);
        }
        let prepared = if flags.policy.low_s {
            Self::Parsed {
                signature: parse_low_s(der).ok_or(ScriptError::SigHighS)?,
                hash_type,
            }
        } else {
            Self::Unparsed { der, hash_type }
        };
        if flags.policy.strictenc && !is_defined_hash_type(hash_type) {
            return Err(ScriptError::SigHashType);
        }
        Ok(prepared)
    }

    fn resolve(&mut self) -> Option<(secp256k1::ecdsa::Signature, u8)> {
        match *self {
            PreparedSignature::Invalid => None,
            PreparedSignature::Parsed {
                signature,
                hash_type,
            } => Some((signature, hash_type)),
            PreparedSignature::Unparsed { der, hash_type } => {
                if let Some(signature) = parse_ecdsa_signature(der) {
                    *self = PreparedSignature::Parsed {
                        signature,
                        hash_type,
                    };
                    Some((signature, hash_type))
                } else {
                    *self = PreparedSignature::Invalid;
                    None
                }
            }
        }
    }
}

struct SighashCache {
    entries: [(u8, [u8; 32]); MULTISIG_PUBKEYS_COUNT_MAX],
    len: usize,
}

impl SighashCache {
    fn new() -> SighashCache {
        SighashCache {
            entries: [(0, [0; 32]); MULTISIG_PUBKEYS_COUNT_MAX],
            len: 0,
        }
    }

    fn get_or_compute(&mut self, hash_type: u8, compute: impl FnOnce() -> [u8; 32]) -> [u8; 32] {
        for &(cached_type, digest) in &self.entries[..self.len] {
            if cached_type == hash_type {
                return digest;
            }
        }
        assert!(self.len < self.entries.len());
        let digest = compute();
        self.entries[self.len] = (hash_type, digest);
        self.len += 1;
        digest
    }
}

pub(crate) fn standard_ecdsa_signature(bytes: &[u8]) -> Option<(secp256k1::ecdsa::Signature, u8)> {
    PreparedSignature::from_slice(bytes, ScriptFlags::STANDARD)
        .ok()?
        .resolve()
}

pub(crate) fn is_ecdsa_signature_of(
    signature: &[u8],
    public_key: &[u8],
    sighash: impl FnOnce(u8) -> [u8; 32],
) -> bool {
    let Some((&hash_type, der)) = signature.split_last() else {
        return false;
    };
    let Some(signature) = parse_ecdsa_signature(der) else {
        return false;
    };
    let Ok(public_key) = secp256k1::PublicKey::from_slice(public_key) else {
        return false;
    };
    let message = secp256k1::Message::from_digest(sighash(hash_type));
    secp256k1::ecdsa::verify(&signature, message, &public_key).is_ok()
}

fn check_ecdsa_signature(
    signature: &mut PreparedSignature<'_>,
    public_key: &element::Element,
    sighash: impl FnOnce(u8) -> [u8; 32],
) -> bool {
    let Ok(public_key) = secp256k1::PublicKey::from_slice(public_key.as_slice()) else {
        return false;
    };
    let Some((signature, hash_type)) = signature.resolve() else {
        return false;
    };
    let hash = sighash(hash_type);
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

#[derive(Clone, Copy, Debug)]
struct TapscriptState {
    annex_hash: Option<[u8; 32]>,
    tapleaf_hash: [u8; 32],
    codeseparator_position: u32,
    validation_weight_left: usize,
    output_hash: Option<[u8; 32]>,
}

enum EvalTarget<'a> {
    Base(bounded_script::BoundedScript<'a>),
    WitnessV0(bounded_script::BoundedScript<'a>),
    Tapscript {
        script: tapscript::ScannedTapscript<'a>,
        state: &'a mut TapscriptState,
    },
}

enum EvalVersion<'a> {
    Base {
        script_code: bounded_script::BoundedScript<'a>,
    },
    WitnessV0 {
        script_code: bounded_script::BoundedScript<'a>,
    },
    Tapscript(&'a mut TapscriptState),
}

enum ScriptCode<'a> {
    Borrowed(bounded_script::BoundedScript<'a>),
    Owned(bounded_script::OwnedBoundedScript),
}

impl<'a> ScriptCode<'a> {
    fn as_bounded(&self) -> bounded_script::BoundedScript<'_> {
        match self {
            ScriptCode::Borrowed(script) => *script,
            ScriptCode::Owned(script) => script.as_bounded(),
        }
    }
}

fn eval_checksig_tapscript(
    signature: &element::Element,
    public_key: &element::Element,
    spending: crate::transaction::SpendingInput<'_>,
    flags: ScriptFlags,
    state: &mut TapscriptState,
) -> Result<bool, ScriptError> {
    let signature_bytes = signature.as_slice();
    let public_key_bytes = public_key.as_slice();
    let success = !signature_bytes.is_empty();
    if success {
        let weight_before = state.validation_weight_left;
        state.validation_weight_left = weight_before
            .checked_sub(VALIDATION_WEIGHT_PER_SIGOP_PASSED)
            .ok_or(ScriptError::TapscriptValidationWeight)?;
        assert_eq!(
            state.validation_weight_left + VALIDATION_WEIGHT_PER_SIGOP_PASSED,
            weight_before
        );
    }
    if public_key_bytes.is_empty() {
        return Err(ScriptError::TapscriptEmptyPubkey);
    }
    let Ok(public_key) = <[u8; SCHNORR_PUBLIC_KEY_SIZE]>::try_from(public_key_bytes) else {
        if flags.policy.discourage_upgradable_pubkeytype {
            return Err(ScriptError::DiscourageUpgradablePubkeyType);
        }
        return Ok(success);
    };
    if success {
        let parsed_signature = SchnorrSignature::parse(signature_bytes)?;
        let spend = SchnorrSpend::Tapscript {
            tapleaf_hash: state.tapleaf_hash,
            codeseparator_position: state.codeseparator_position,
            output_hash: &mut state.output_hash,
        };
        check_schnorr_signature(
            parsed_signature,
            public_key,
            spending,
            spend,
            state.annex_hash,
        )?;
    } else {
        assert!(signature_bytes.is_empty());
    }
    Ok(success)
}

fn check_sig_op(
    result: CheckResult,
    stack: &mut Vec<element::Element>,
    spending: crate::transaction::SpendingInput<'_>,
    flags: ScriptFlags,
    version: &mut EvalVersion<'_>,
) -> Result<(), ScriptError> {
    let start = index_from_top(stack, 2)?;
    assert_eq!(stack.len(), start + 2);
    let success = match version {
        EvalVersion::Base { script_code } => {
            let checker = Checker {
                spending,
                flags,
                sig_version: SigVersion::Base,
            };
            let signature_element = &stack[start];
            let public_key = &stack[start + 1];
            let script_code = find_and_delete_signature(*script_code, signature_element, flags)?;
            let mut prepared = PreparedSignature::new(signature_element, flags)?;
            check_public_key_encoding(public_key, flags, SigVersion::Base)?;
            let success = check_ecdsa_signature(&mut prepared, public_key, |hash_type| {
                ecdsa_signature_hash(checker, script_code.as_bounded(), hash_type)
            });
            check_null_fail(success, signature_element, flags)?;
            success
        }
        EvalVersion::WitnessV0 { script_code } => {
            let checker = Checker {
                spending,
                flags,
                sig_version: SigVersion::WitnessV0,
            };
            let signature_element = &stack[start];
            let public_key = &stack[start + 1];
            let mut prepared = PreparedSignature::new(signature_element, flags)?;
            check_public_key_encoding(public_key, flags, SigVersion::WitnessV0)?;
            let success = check_ecdsa_signature(&mut prepared, public_key, |hash_type| {
                ecdsa_signature_hash(checker, *script_code, hash_type)
            });
            check_null_fail(success, signature_element, flags)?;
            success
        }
        EvalVersion::Tapscript(state) => {
            eval_checksig_tapscript(&stack[start], &stack[start + 1], spending, flags, state)?
        }
    };
    stack.truncate(start);
    give_result(stack, success, result)?;
    assert_eq!(
        stack.len(),
        start + usize::from(result == CheckResult::Push)
    );
    Ok(())
}

fn check_sig_add(
    stack: &mut Vec<element::Element>,
    spending: crate::transaction::SpendingInput<'_>,
    flags: ScriptFlags,
    state: &mut TapscriptState,
) -> Result<(), ScriptError> {
    let start = index_from_top(stack, 3)?;
    assert_eq!(stack.len(), start + 3);
    let count = script_num(stack[start + 1].as_slice(), flags.policy.num_encoding())?;
    let success =
        eval_checksig_tapscript(&stack[start], &stack[start + 2], spending, flags, state)?;
    stack.truncate(start);
    stack.push(element::Element::from_num(count + i64::from(success)));
    assert_eq!(stack.len(), start + 1);
    Ok(())
}

fn multisig_count(
    element: &element::Element,
    max: usize,
    encoding: NumEncoding,
    error: ScriptError,
) -> Result<usize, ScriptError> {
    usize::try_from(script_num(element.as_slice(), encoding)?)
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
    let encoding = checker.flags.policy.num_encoding();
    let keys_count = multisig_count(
        &stack[keys_count_index],
        MULTISIG_PUBKEYS_COUNT_MAX,
        encoding,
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
        encoding,
        ScriptError::SigCount,
    )?;
    let signatures_start = index_from_top(stack, keys_count + signatures_count + 2)?;
    let keys = &stack[signatures_count_index + 1..keys_count_index];
    let signatures = &stack[signatures_start..signatures_count_index];
    assert_eq!(keys.len(), keys_count);
    assert_eq!(signatures.len(), signatures_count);
    let script_code = match checker.sig_version {
        SigVersion::Base => {
            let mut filtered = ScriptCode::Borrowed(script_code);
            for signature in signatures.iter().rev() {
                if let ScriptCode::Owned(updated) =
                    find_and_delete_signature(filtered.as_bounded(), signature, checker.flags)?
                {
                    filtered = ScriptCode::Owned(updated);
                }
            }
            filtered
        }
        SigVersion::WitnessV0 => ScriptCode::Borrowed(script_code),
    };
    let mut sighashes = SighashCache::new();
    let mut active_signature: Option<PreparedSignature<'_>> = None;
    let mut signatures_left = signatures_count;
    let mut keys_left = keys_count;
    let mut success = true;
    while success && signatures_left > 0 {
        assert!(signatures_left <= keys_left);
        let prepared = match active_signature.as_mut() {
            Some(prepared) => prepared,
            None => active_signature.insert(PreparedSignature::new(
                &signatures[signatures_left - 1],
                checker.flags,
            )?),
        };
        let public_key = &keys[keys_left - 1];
        check_public_key_encoding(public_key, checker.flags, checker.sig_version)?;
        if check_ecdsa_signature(prepared, public_key, |hash_type| {
            sighashes.get_or_compute(hash_type, || {
                ecdsa_signature_hash(checker, script_code.as_bounded(), hash_type)
            })
        }) {
            signatures_left -= 1;
            active_signature = None;
        }
        keys_left -= 1;
        success = signatures_left <= keys_left;
    }
    for signature in signatures {
        check_null_fail(success, signature, checker.flags)?;
    }
    let dummy_index = signatures_start
        .checked_sub(1)
        .ok_or(ScriptError::InvalidStackOperation)?;
    if checker.flags.eval.nulldummy && !stack[dummy_index].as_slice().is_empty() {
        return Err(ScriptError::SigNullDummy);
    }
    stack.truncate(dummy_index);
    give_result(stack, success, result)
}

fn check_lock_time_verify(
    stack: &[element::Element],
    spending: crate::transaction::SpendingInput<'_>,
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    if !flags.eval.checklocktimeverify {
        return Ok(());
    }
    let top = stack.last().ok_or(ScriptError::InvalidStackOperation)?;
    let operand = lock_time_operand(top.as_slice(), flags.policy.num_encoding())?;
    let required = u32::try_from(operand).map_err(|_| ScriptError::UnsatisfiedLockTime)?;
    if spending.check_lock_time(crate::transaction::LockTime::from_u32(required)) {
        Ok(())
    } else {
        Err(ScriptError::UnsatisfiedLockTime)
    }
}

fn check_sequence_verify(
    stack: &[element::Element],
    spending: crate::transaction::SpendingInput<'_>,
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    if !flags.eval.checksequenceverify {
        return Ok(());
    }
    let top = stack.last().ok_or(ScriptError::InvalidStackOperation)?;
    let [b0, b1, b2, b3, ..] =
        lock_time_operand(top.as_slice(), flags.policy.num_encoding())?.to_le_bytes();
    let required =
        crate::transaction::sequence_relative_lock_time(u32::from_le_bytes([b0, b1, b2, b3]));
    if spending.check_sequence(required) {
        Ok(())
    } else {
        Err(ScriptError::UnsatisfiedLockTime)
    }
}

fn is_minimal_push(opcode: u8, data: &[u8]) -> bool {
    const { assert!(ELEMENT_SIZE_MAX <= u16::MAX as usize) };
    assert!(opcode <= OP_PUSHDATA4);
    assert!(data.len() <= ELEMENT_SIZE_MAX);
    match (opcode, data) {
        (_, [1..=16 | 0x81]) => false,
        (OP_PUSHDATA1, _) => data.len() >= usize::from(OP_PUSHDATA1),
        (OP_PUSHDATA2, _) => data.len() > usize::from(u8::MAX),
        (OP_PUSHDATA4, _) => false,
        _ => true,
    }
}

fn check_if_operand(
    element: &element::Element,
    version: &EvalVersion<'_>,
    flags: ScriptFlags,
) -> Result<bool, ScriptError> {
    match version {
        EvalVersion::Base { .. } => Ok(cast_to_bool(element.as_slice())),
        EvalVersion::WitnessV0 { .. } if flags.policy.minimalif => match element.as_slice() {
            [] => Ok(false),
            [1] => Ok(true),
            _ => Err(ScriptError::MinimalIf),
        },
        EvalVersion::WitnessV0 { .. } => Ok(cast_to_bool(element.as_slice())),
        EvalVersion::Tapscript(_) => match element.as_slice() {
            [] => Ok(false),
            [1] => Ok(true),
            _ => Err(ScriptError::TapscriptMinimalIf),
        },
    }
}

fn eval_script(
    stack: &mut Vec<element::Element>,
    target: EvalTarget<'_>,
    spending: crate::transaction::SpendingInput<'_>,
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    let (mut script, mut version) = match target {
        EvalTarget::Base(bounded) => {
            assert!(stack.len() <= crate::transaction::BLOCK_WEIGHT_MAX);
            (
                bounded.as_slice(),
                EvalVersion::Base {
                    script_code: bounded,
                },
            )
        }
        EvalTarget::WitnessV0(bounded) => {
            assert!(stack.len() <= crate::transaction::BLOCK_WEIGHT_MAX);
            (
                bounded.as_slice(),
                EvalVersion::WitnessV0 {
                    script_code: bounded,
                },
            )
        }
        EvalTarget::Tapscript { script, state } => {
            assert!(stack.len() <= STACK_COUNT_MAX);
            (script.as_slice(), EvalVersion::Tapscript(state))
        }
    };
    let stack_count_unchecked_max = stack.len().max(STACK_COUNT_MAX);
    let mut conditions = Conditions::default();
    let mut altstack: Vec<element::Element> = Vec::new();
    let mut ops_count: usize = 0;
    let mut opcode_position: u32 = 0;
    while !script.is_empty() {
        let executing = conditions.all_true();
        let (opcode, data) = next_op(&mut script).ok_or(ScriptError::BadOpcode)?;
        match &version {
            EvalVersion::Base { .. } | EvalVersion::WitnessV0 { .. } => {
                if opcode > OP_16 {
                    ops_count += 1;
                    if ops_count > OPS_COUNT_MAX {
                        return Err(ScriptError::OpCount);
                    }
                }
                if is_disabled(opcode) {
                    return Err(ScriptError::DisabledOpcode);
                }
                if opcode == OP_CODESEPARATOR
                    && flags.policy.const_scriptcode
                    && matches!(version, EvalVersion::Base { .. })
                {
                    return Err(ScriptError::OpCodeSeparator);
                }
            }
            EvalVersion::Tapscript(_) => {
                assert!(!is_op_success(opcode));
            }
        }
        match opcode {
            OP_0..=OP_PUSHDATA4 => {
                if data.len() > ELEMENT_SIZE_MAX {
                    return Err(ScriptError::PushSize);
                }
                if executing {
                    if flags.policy.minimaldata && !is_minimal_push(opcode, data) {
                        return Err(ScriptError::MinimalData);
                    }
                    stack.push(element::Element::new(data)?);
                }
            }
            OP_IF | OP_NOTIF => {
                let value = if executing {
                    let element = pop_element(stack)?;
                    let flag = check_if_operand(&element, &version, flags)?;
                    flag == (opcode == OP_IF)
                } else {
                    false
                };
                conditions.push(value);
            }
            OP_VERIF | OP_VERNOTIF => return Err(ScriptError::BadOpcode),
            OP_ELSE => conditions.toggle_top()?,
            OP_ENDIF => conditions.pop()?,
            _ if !executing => {}
            OP_CODESEPARATOR => match &mut version {
                EvalVersion::Base { script_code } | EvalVersion::WitnessV0 { script_code } => {
                    *script_code = script_code.suffix(script);
                }
                EvalVersion::Tapscript(state) => state.codeseparator_position = opcode_position,
            },
            OP_CHECKSIG => {
                check_sig_op(CheckResult::Push, stack, spending, flags, &mut version)?;
            }
            OP_CHECKSIGVERIFY => check_sig_op(
                CheckResult::Verify(ScriptError::CheckSigVerify),
                stack,
                spending,
                flags,
                &mut version,
            )?,
            OP_CHECKSIGADD => match &mut version {
                EvalVersion::Base { .. } | EvalVersion::WitnessV0 { .. } => {
                    return Err(ScriptError::BadOpcode);
                }
                EvalVersion::Tapscript(state) => check_sig_add(stack, spending, flags, state)?,
            },
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                let result = if opcode == OP_CHECKMULTISIG {
                    CheckResult::Push
                } else {
                    CheckResult::Verify(ScriptError::CheckMultiSigVerify)
                };
                let (sig_version, script_code) = match &version {
                    EvalVersion::Base { script_code } => (SigVersion::Base, *script_code),
                    EvalVersion::WitnessV0 { script_code } => (SigVersion::WitnessV0, *script_code),
                    EvalVersion::Tapscript(_) => return Err(ScriptError::TapscriptCheckMultiSig),
                };
                check_multisig(
                    result,
                    stack,
                    script_code,
                    Checker {
                        spending,
                        flags,
                        sig_version,
                    },
                    &mut ops_count,
                )?;
            }
            OP_CHECKLOCKTIMEVERIFY => check_lock_time_verify(stack, spending, flags)?,
            OP_CHECKSEQUENCEVERIFY => check_sequence_verify(stack, spending, flags)?,
            _ => operation(opcode, stack, &mut altstack, flags)?,
        }
        assert!(opcode_position < u32::MAX);
        opcode_position += 1;
        assert!(stack.len() + altstack.len() <= stack_count_unchecked_max + STACK_GROWTH_MAX);
        if stack.len() + altstack.len() > STACK_COUNT_MAX {
            return Err(ScriptError::StackSize);
        }
        assert!(ops_count <= OPS_COUNT_MAX);
    }
    if !conditions.is_empty() {
        return Err(ScriptError::UnbalancedConditional);
    }
    Ok(())
}

fn is_push_only(script: bounded_script::BoundedScript<'_>) -> bool {
    let mut script = script.as_slice();
    while !script.is_empty() {
        let length_before = script.len();
        let Some((opcode, _)) = next_op(&mut script) else {
            return false;
        };
        assert!(script.len() < length_before);
        if opcode > OP_16 {
            return false;
        }
    }
    true
}

fn pop_true(stack: &mut Vec<element::Element>) -> Result<(), ScriptError> {
    assert!(stack.len() <= STACK_COUNT_MAX);
    match stack.pop() {
        Some(top) if cast_to_bool(top.as_slice()) => Ok(()),
        Some(_) | None => Err(ScriptError::EvalFalse),
    }
}

fn witness_stack(items: &[&[u8]]) -> Result<Vec<element::Element>, ScriptError> {
    assert!(items.len() <= crate::transaction::BLOCK_WEIGHT_MAX);
    let stack: Vec<element::Element> = items
        .iter()
        .map(|item| element::Element::new(item))
        .collect::<Result<_, _>>()?;
    assert_eq!(stack.len(), items.len());
    Ok(stack)
}

fn execute_witness_v0_script(
    mut stack: Vec<element::Element>,
    script: bounded_script::BoundedScript<'_>,
    spending: crate::transaction::SpendingInput<'_>,
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    assert!(stack.len() <= crate::transaction::BLOCK_WEIGHT_MAX);
    eval_script(&mut stack, EvalTarget::WitnessV0(script), spending, flags)?;
    if stack.len() != 1 {
        return Err(ScriptError::CleanStack);
    }
    pop_true(&mut stack)
}

fn execute_tapscript(
    items: &[&[u8]],
    script: &[u8],
    spending: crate::transaction::SpendingInput<'_>,
    flags: ScriptFlags,
    state: &mut TapscriptState,
) -> Result<(), ScriptError> {
    let scanned = match tapscript::ScannedTapscript::scan(script)? {
        tapscript::TapscriptScan::OpSuccess if flags.policy.discourage_op_success => {
            return Err(ScriptError::DiscourageOpSuccess);
        }
        tapscript::TapscriptScan::OpSuccess => return Ok(()),
        tapscript::TapscriptScan::Executable(scanned) => scanned,
    };
    if items.len() > STACK_COUNT_MAX {
        return Err(ScriptError::StackSize);
    }
    let mut stack = witness_stack(items)?;
    eval_script(
        &mut stack,
        EvalTarget::Tapscript {
            script: scanned,
            state,
        },
        spending,
        flags,
    )?;
    if stack.len() != 1 {
        return Err(ScriptError::CleanStack);
    }
    pop_true(&mut stack)
}

fn verify_taproot(
    output_key: [u8; WITNESS_V1_TAPROOT_SIZE],
    spending: crate::transaction::SpendingInput<'_>,
    flags: ScriptFlags,
) -> Result<(), ScriptError> {
    let witness = spending.input().witness();
    let items = witness.items();
    let Some((&last, rest)) = items.split_last() else {
        return Err(ScriptError::WitnessProgramWitnessEmpty);
    };
    let has_annex = if rest.is_empty() {
        false
    } else {
        last.first() == Some(&ANNEX_TAG)
    };
    let (annex_hash, stack_items) = if has_annex {
        let mut engine = bitcoin_hashes::sha256::HashEngine::new();
        let encoded_size = crate::serialize::encode_compact_size(last.len());
        engine.input(encoded_size.as_slice());
        engine.input(last);
        (
            Some(bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()),
            rest,
        )
    } else {
        (None, items.as_slice())
    };
    let [stack_items @ .., script, control] = stack_items else {
        assert_eq!(stack_items.len(), 1);
        let signature = SchnorrSignature::parse(stack_items[0])?;
        return check_schnorr_signature(
            signature,
            output_key,
            spending,
            SchnorrSpend::KeyPath,
            annex_hash,
        );
    };
    let control = control_block::ControlBlock::parse(control)?;
    let tapleaf_hash = compute_tapleaf_hash(control.leaf_version(), script);
    if !verify_taproot_commitment(&control, output_key, tapleaf_hash) {
        return Err(ScriptError::WitnessProgramMismatch);
    }
    if !control.leaf_version().is_tapscript() {
        if flags.policy.discourage_upgradable_taproot_version {
            return Err(ScriptError::DiscourageUpgradableTaprootVersion);
        }
        return Ok(());
    }
    let mut state = TapscriptState {
        annex_hash,
        tapleaf_hash,
        codeseparator_position: CODESEPARATOR_POSITION_NONE,
        validation_weight_left: witness.encoded_size() + VALIDATION_WEIGHT_OFFSET,
        output_hash: None,
    };
    execute_tapscript(stack_items, script, spending, flags, &mut state)
}

pub(crate) fn p2wpkh_script_code(
    hash: [u8; WITNESS_V0_KEYHASH_SIZE],
) -> [u8; P2WPKH_SCRIPT_CODE_SIZE] {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WitnessProgramPlacement {
    Bare,
    P2sh,
}

fn verify_witness_program(
    program_script: &[u8],
    program: WitnessProgram,
    placement: WitnessProgramPlacement,
    witness_rules: WitnessRules,
    spending: crate::transaction::SpendingInput<'_>,
    flags: ScriptFlags,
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
            execute_witness_v0_script(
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
            execute_witness_v0_script(
                stack,
                bounded_script::BoundedScript::from_array(&script_code),
                spending,
                flags,
            )
        }
        WitnessProgram::Taproot(output_key) => match (placement, witness_rules) {
            (WitnessProgramPlacement::Bare, WitnessRules::WitnessV0AndTaproot) => {
                verify_taproot(output_key, spending, flags)
            }
            (WitnessProgramPlacement::Bare, WitnessRules::WitnessV0Only) => Ok(()),
            (WitnessProgramPlacement::P2sh, _) => check_upgradable_witness_program(flags),
        },
        WitnessProgram::WrongLength => Err(ScriptError::WitnessProgramWrongLength),
        WitnessProgram::Upgradable => match placement {
            WitnessProgramPlacement::Bare if is_pay_to_anchor(program_script) => Ok(()),
            WitnessProgramPlacement::Bare | WitnessProgramPlacement::P2sh => {
                check_upgradable_witness_program(flags)
            }
        },
    }
}

fn is_pay_to_anchor(script: &[u8]) -> bool {
    script == PAY_TO_ANCHOR_SCRIPT
}

fn check_upgradable_witness_program(flags: ScriptFlags) -> Result<(), ScriptError> {
    if flags.policy.discourage_upgradable_witness_program {
        Err(ScriptError::DiscourageUpgradableWitnessProgram)
    } else {
        Ok(())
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
        script_pubkey: &'a crate::transaction::UnspendableScript,
    },
}

fn verify_bounded(target: ScriptToVerify<'_>, flags: ScriptFlags) -> Result<(), ScriptError> {
    assert!(
        !flags.policy.cleanstack
            || matches!(
                flags.redeem,
                Redeem::P2shAndWitness | Redeem::P2shWitnessAndTaproot
            )
    );
    let (spending, script_pubkey) = match target {
        ScriptToVerify::SpentOutput(spending) => (
            spending,
            bounded_script::BoundedScript::from_spendable(spending.spent_output().script_pubkey()),
        ),
        #[cfg(test)]
        ScriptToVerify::Unspendable {
            spending,
            script_pubkey,
        } => (
            spending,
            bounded_script::BoundedScript::new(script_pubkey.as_slice())?,
        ),
    };
    let script_sig_bytes = spending.input().script_sig();
    let script_sig = bounded_script::BoundedScript::new(script_sig_bytes)?;
    #[cfg(test)]
    if flags.policy.sigpushonly && !is_push_only(script_sig) {
        return Err(ScriptError::SigPushOnly);
    }
    let mut stack: Vec<element::Element> = Vec::new();
    eval_script(&mut stack, EvalTarget::Base(script_sig), spending, flags)?;
    assert!(stack.len() <= STACK_COUNT_MAX);
    let p2sh = !matches!(flags.redeem, Redeem::Bare);
    let source = match p2sh.then(|| p2sh_hash(script_pubkey.as_slice())).flatten() {
        None => {
            eval_script(&mut stack, EvalTarget::Base(script_pubkey), spending, flags)?;
            pop_true(&mut stack)?;
            WitnessProgramSource::ScriptPubKey
        }
        Some(expected_hash) => {
            if stack.len() == STACK_COUNT_MAX {
                return Err(ScriptError::StackSize);
            }
            let redeem_script = pop_element(&mut stack)?;
            assert!(stack.len() < STACK_COUNT_MAX);
            let actual_hash =
                bitcoin_hashes::hash160::Hash::hash(redeem_script.as_slice()).to_byte_array();
            if actual_hash != expected_hash {
                return Err(ScriptError::EvalFalse);
            }
            if !is_push_only(script_sig) {
                return Err(ScriptError::SigPushOnly);
            }
            eval_script(
                &mut stack,
                EvalTarget::Base(bounded_script::BoundedScript::from_element(&redeem_script)),
                spending,
                flags,
            )?;
            pop_true(&mut stack)?;
            WitnessProgramSource::RedeemScript(redeem_script)
        }
    };
    let witness_rules = match flags.redeem {
        Redeem::Bare => return Ok(()),
        #[cfg(test)]
        Redeem::P2sh => return Ok(()),
        Redeem::P2shAndWitness => WitnessRules::WitnessV0Only,
        Redeem::P2shWitnessAndTaproot => WitnessRules::WitnessV0AndTaproot,
    };
    let program_script = match &source {
        WitnessProgramSource::ScriptPubKey => script_pubkey.as_slice(),
        WitnessProgramSource::RedeemScript(redeem_script) => redeem_script.as_slice(),
    };
    let Some(program) = witness_program(program_script) else {
        if flags.policy.cleanstack && !stack.is_empty() {
            return Err(ScriptError::CleanStack);
        }
        return if spending.input().witness().is_empty() {
            Ok(())
        } else {
            Err(ScriptError::WitnessUnexpected)
        };
    };
    let placement = match &source {
        WitnessProgramSource::ScriptPubKey => {
            if !script_sig_bytes.is_empty() {
                return Err(ScriptError::WitnessMalleated);
            }
            WitnessProgramPlacement::Bare
        }
        WitnessProgramSource::RedeemScript(redeem_script) => {
            if !is_push_encoding(script_sig_bytes, redeem_script) {
                return Err(ScriptError::WitnessMalleatedP2sh);
            }
            WitnessProgramPlacement::P2sh
        }
    };
    verify_witness_program(
        program_script,
        program,
        placement,
        witness_rules,
        spending,
        flags,
    )
}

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
    use bitcoin_hashes::HashEngine;

    const NONE: super::ScriptFlags = super::ScriptFlags {
        redeem: super::Redeem::Bare,
        eval: super::EvalFlags {
            dersig: false,
            nulldummy: false,
            checklocktimeverify: false,
            checksequenceverify: false,
        },
        policy: super::PolicyFlags::NONE,
    };
    const P2SH: super::ScriptFlags = super::ScriptFlags {
        redeem: super::Redeem::P2sh,
        ..NONE
    };

    const ALL: super::ScriptFlags = super::ScriptFlags {
        redeem: super::Redeem::P2shWitnessAndTaproot,
        eval: super::EvalFlags {
            dersig: true,
            nulldummy: true,
            checklocktimeverify: true,
            checksequenceverify: true,
        },
        policy: super::PolicyFlags::NONE,
    };

    const EVERY: super::ScriptFlags = super::ScriptFlags {
        policy: super::PolicyFlags {
            sigpushonly: true,
            ..super::PolicyFlags::STANDARD
        },
        ..ALL
    };

    fn set_core_flags(
        mut flags: super::ScriptFlags,
        names: &str,
        value: bool,
    ) -> super::ScriptFlags {
        let (mut p2sh, mut witness, mut taproot) = match flags.redeem {
            super::Redeem::Bare => (false, false, false),
            super::Redeem::P2sh => (true, false, false),
            super::Redeem::P2shAndWitness => (true, true, false),
            super::Redeem::P2shWitnessAndTaproot => (true, true, true),
        };
        for name in names.split(',').filter(|name| !name.is_empty()) {
            let flag = match name {
                "P2SH" => &mut p2sh,
                "DERSIG" => &mut flags.eval.dersig,
                "NULLDUMMY" => &mut flags.eval.nulldummy,
                "CHECKLOCKTIMEVERIFY" => &mut flags.eval.checklocktimeverify,
                "CHECKSEQUENCEVERIFY" => &mut flags.eval.checksequenceverify,
                "WITNESS" => &mut witness,
                "TAPROOT" => &mut taproot,
                "STRICTENC" => &mut flags.policy.strictenc,
                "LOW_S" => &mut flags.policy.low_s,
                "SIGPUSHONLY" => &mut flags.policy.sigpushonly,
                "MINIMALDATA" => &mut flags.policy.minimaldata,
                "DISCOURAGE_UPGRADABLE_NOPS" => &mut flags.policy.discourage_upgradable_nops,
                "CLEANSTACK" => &mut flags.policy.cleanstack,
                "MINIMALIF" => &mut flags.policy.minimalif,
                "NULLFAIL" => &mut flags.policy.nullfail,
                "WITNESS_PUBKEYTYPE" => &mut flags.policy.witness_pubkeytype,
                "CONST_SCRIPTCODE" => &mut flags.policy.const_scriptcode,
                "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM" => {
                    &mut flags.policy.discourage_upgradable_witness_program
                }
                "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION" => {
                    &mut flags.policy.discourage_upgradable_taproot_version
                }
                "DISCOURAGE_OP_SUCCESS" => &mut flags.policy.discourage_op_success,
                "DISCOURAGE_UPGRADABLE_PUBKEYTYPE" => {
                    &mut flags.policy.discourage_upgradable_pubkeytype
                }
                _ => panic!("unknown flag {name}"),
            };
            *flag = value;
        }
        if value && flags.policy.cleanstack {
            p2sh = true;
            witness = true;
        }
        assert!(!flags.policy.cleanstack || witness, "{names}");
        flags.redeem = match (p2sh, witness, taproot) {
            (false, false, false) => super::Redeem::Bare,
            (true, false, false) => super::Redeem::P2sh,
            (true, true, false) => super::Redeem::P2shAndWitness,
            (true, true, true) => super::Redeem::P2shWitnessAndTaproot,
            _ => panic!("invalid redeem flags in {names}"),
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

    fn precompute<'a>(
        transaction: &'a crate::transaction::CheckedRegularTransaction,
        outputs: &'a [crate::transaction::SpendableOutput],
    ) -> crate::transaction::PrecomputedTransactionData<'a> {
        let mut outputs = outputs.iter();
        transaction
            .resolve_inputs(|_| outputs.next())
            .unwrap()
            .precompute(|output| output)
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
        match crate::transaction::SpendableScript::new(script_pubkey.to_vec()) {
            Ok(spendable) => {
                let outputs = [crate::transaction::SpendableOutput::new(
                    crate::transaction::Amount::from_satoshis(amount).unwrap(),
                    spendable,
                )];
                let precomputed = precompute(&transaction, &outputs);
                let spending = precomputed.spending_input(0).unwrap();
                super::verify_script(spending, flags)
            }
            Err(unspendable) => {
                let outputs = [spent_output(amount, &[])];
                let precomputed = precompute(&transaction, &outputs);
                let spending = precomputed.spending_input(0).unwrap();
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
        let outputs = [spent_output(0, script_pubkey.as_slice())];
        let precomputed = precompute(&transaction, &outputs);
        let spending = precomputed.spending_input(0).unwrap();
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
            let bounded = super::bounded_script::BoundedScript::new(script_code).unwrap();
            super::write_script_code(bounded, |chunk| out.extend_from_slice(chunk));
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
            assert_eq!(super::PushEncoding::new(&element).len(), push.len());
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
                .as_bounded()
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
                .as_bounded()
                .as_slice(),
                longer,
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
            .as_bounded()
            .as_slice(),
            inside
        );
        let unparsed = [super::OP_1, 1, 0xab, super::OP_PUSHDATA1];
        assert_eq!(
            super::find_and_delete(
                super::bounded_script::BoundedScript::new(&unparsed).unwrap(),
                &byte
            )
            .as_bounded()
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
            let outputs = [spent_output(0, &script_pubkey)];
            let precomputed = precompute(&transaction, &outputs);
            let spending = precomputed.spending_input(0).unwrap();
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
    fn multisig_checks_signatures_before_requiring_the_dummy() {
        let script = [
            super::OP_1,
            super::OP_0,
            super::OP_1,
            super::OP_CHECKMULTISIG,
        ];
        let signature = [super::OP_1];
        assert_eq!(
            verify(&signature, &script, core_flags("DERSIG")),
            Err(super::ScriptError::SigDer)
        );
        assert_eq!(
            verify(&signature, &script, core_flags("NULLFAIL")),
            Err(super::ScriptError::SigNullFail)
        );
        assert_eq!(
            verify(&signature, &script, NONE),
            Err(super::ScriptError::InvalidStackOperation)
        );
        assert_eq!(
            verify(&[], &script, core_flags("DERSIG")),
            Err(super::ScriptError::InvalidStackOperation)
        );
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
            let outputs = vec![spent_output(0, &[]); transaction.inputs_count().get()];
            let precomputed = precompute(&transaction, &outputs);
            let spending = precomputed.spending_input(index).unwrap();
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
            let mut outputs = vec![spent_output(0, &[]); transaction.inputs_count().get()];
            outputs[index] = spent_output(amount, &[]);
            let precomputed = precompute(&transaction, &outputs);
            let spending = precomputed.spending_input(index).unwrap();
            let script_code_bytes = crate::fixtures::hex(script_code);
            let hash = super::witness_v0_signature_hash(
                spending,
                super::bounded_script::BoundedScript::new(&script_code_bytes).unwrap(),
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
        let outputs: Vec<crate::transaction::SpendableOutput> = transaction
            .inputs()
            .map(|input| {
                let (_, _, script_pubkey, amount) = prevouts
                    .iter()
                    .find(|(txid, vout, _, _)| {
                        let mut txid = crate::fixtures::hex(txid);
                        txid.reverse();
                        let previous_output = crate::transaction::OutPoint {
                            txid: bitcoin_hashes::sha256d::Hash::from_byte_array(
                                txid.try_into().unwrap(),
                            ),
                            vout: *vout,
                        };
                        crate::transaction::NonNullOutPoint::new(previous_output)
                            == Some(input.previous_output())
                    })
                    .unwrap();
                spent_output(*amount, &crate::fixtures::hex(script_pubkey))
            })
            .collect();
        let precomputed = precompute(&transaction, &outputs);
        precomputed
            .spending_inputs()
            .map(|spending| super::verify_script(spending, flags))
            .collect()
    }

    fn without_each_flag(names: &str) -> Vec<String> {
        let names: Vec<&str> = names.split(',').filter(|name| !name.is_empty()).collect();
        names
            .iter()
            .map(|removed| {
                let mut kept: Vec<&str> = names
                    .iter()
                    .copied()
                    .filter(|name| name != removed)
                    .collect();
                if !kept.contains(&"P2SH") {
                    kept.retain(|&name| name != "WITNESS");
                }
                if !kept.contains(&"WITNESS") {
                    kept.retain(|&name| name != "CLEANSTACK");
                }
                kept.join(",")
            })
            .collect()
    }

    #[test]
    fn each_input_of_core_valid_transactions_passes() {
        for (prevouts, raw, excluded) in crate::fixtures::tx_valid::TX_VALID {
            let results = verify_inputs(prevouts, raw, set_core_flags(EVERY, excluded, false));
            assert!(results.iter().all(Result::is_ok), "{raw} {results:?}");
            let results = verify_inputs(prevouts, raw, NONE);
            assert!(results.iter().all(Result::is_ok), "{raw} {results:?}");
        }
    }

    #[test]
    fn a_core_valid_transaction_fails_when_it_excludes_one_flag_less() {
        let mut checked_count = 0;
        for (prevouts, raw, excluded) in crate::fixtures::tx_valid::TX_VALID {
            for fewer_excluded in without_each_flag(excluded) {
                let flags = set_core_flags(EVERY, &fewer_excluded, false);
                let results = verify_inputs(prevouts, raw, flags);
                assert!(
                    results.iter().any(Result::is_err),
                    "{raw} {excluded} {fewer_excluded}"
                );
                checked_count += 1;
            }
        }
        assert_eq!(checked_count, 100);
    }

    #[test]
    fn an_input_of_each_core_invalid_transaction_fails() {
        for (prevouts, raw, flags) in crate::fixtures::tx_invalid::TX_INVALID {
            let results = verify_inputs(prevouts, raw, core_flags(flags));
            assert!(results.iter().any(Result::is_err), "{raw} {flags}");
            let results = verify_inputs(prevouts, raw, set_core_flags(EVERY, flags, true));
            assert!(results.iter().any(Result::is_err), "{raw} {flags}");
        }
    }

    #[test]
    fn a_core_invalid_transaction_passes_without_any_one_of_its_flags() {
        let mut checked_count = 0;
        for (prevouts, raw, flags) in crate::fixtures::tx_invalid::TX_INVALID {
            for fewer in without_each_flag(flags) {
                let results = verify_inputs(prevouts, raw, core_flags(&fewer));
                assert!(
                    results.iter().all(Result::is_ok),
                    "{raw} {flags} {fewer} {results:?}"
                );
                checked_count += 1;
            }
        }
        assert_eq!(checked_count, 89);
    }

    #[test]
    fn script_pool_matches_single_thread_on_core_tx_valid_and_tx_invalid() {
        let mut pool_1 =
            crate::script_pool::ScriptPool::new(crate::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap();
        let mut pool_4 =
            crate::script_pool::ScriptPool::new(crate::script_pool::ScriptThreads::new(4).unwrap())
                .unwrap();

        let run = |pool: &mut crate::script_pool::ScriptPool,
                   prevouts: &[crate::fixtures::Prevout],
                   raw: &str,
                   flags: super::ScriptFlags|
         -> Result<(), super::ScriptError> {
            let transaction = checked(decode_transaction(raw));
            let outputs: Vec<crate::transaction::SpendableOutput> = transaction
                .inputs()
                .map(|input| {
                    let (_, _, script_pubkey, amount) = prevouts
                        .iter()
                        .find(|(txid, vout, _, _)| {
                            let mut txid = crate::fixtures::hex(txid);
                            txid.reverse();
                            let previous_output = crate::transaction::OutPoint {
                                txid: bitcoin_hashes::sha256d::Hash::from_byte_array(
                                    txid.try_into().unwrap(),
                                ),
                                vout: *vout,
                            };
                            crate::transaction::NonNullOutPoint::new(previous_output)
                                == Some(input.previous_output())
                        })
                        .unwrap();
                    spent_output(*amount, &crate::fixtures::hex(script_pubkey))
                })
                .collect();
            let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
                std::sync::Arc::from(vec![transaction]);
            let mut session = pool.begin_session();
            let mut batch = session.begin_block(std::sync::Arc::clone(&transactions), flags);
            let mut iter = outputs.iter();
            let resolved = transactions[0].resolve_inputs(|_| iter.next()).unwrap();
            batch.enqueue(0, resolved, |output| output);
            batch.submit();
            session.finish().map_err(|failure| failure.error)
        };

        for (prevouts, raw, excluded) in crate::fixtures::tx_valid::TX_VALID {
            let flags = set_core_flags(EVERY, excluded, false);
            assert_eq!(run(&mut pool_1, prevouts, raw, flags), Ok(()), "{raw}");
            assert_eq!(run(&mut pool_4, prevouts, raw, flags), Ok(()), "{raw}");
        }
        for (prevouts, raw, flags_str) in crate::fixtures::tx_invalid::TX_INVALID {
            let flags = core_flags(flags_str);
            let single = run(&mut pool_1, prevouts, raw, flags);
            let parallel = run(&mut pool_4, prevouts, raw, flags);
            assert!(single.is_err(), "{raw} {flags_str}");
            assert_eq!(parallel, single, "{raw} {flags_str}");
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
                assert!(
                    verify_hex(script_sig, script_pubkey, EVERY).is_err(),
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
                assert!(
                    verify_witness_hex(witness, *amount, script_sig, script_pubkey, EVERY).is_err(),
                    "{flags} {witness:?} {script_sig} {script_pubkey}"
                );
            }
        }
    }

    #[test]
    fn core_spends_that_pass_the_standard_flags_pass_all_flags_that_they_contain() {
        let all = all_consensus_flags();
        let passes_standard = |verify: &dyn Fn(super::ScriptFlags) -> bool, label: &str| {
            if !verify(super::ScriptFlags::STANDARD) {
                return false;
            }
            for flags in all {
                assert!(super::ScriptFlags::STANDARD.contains(flags));
                assert!(verify(flags), "{flags:?} {label}");
            }
            true
        };

        let invalid = crate::fixtures::script::INVALID
            .iter()
            .flat_map(|(_, scripts)| scripts.iter());
        let scripts_count = crate::fixtures::script::VALID
            .iter()
            .chain(invalid)
            .filter(|(_, script_sig, script_pubkey)| {
                passes_standard(
                    &|flags| verify_hex(script_sig, script_pubkey, flags).is_ok(),
                    script_pubkey,
                )
            })
            .count();

        let invalid = crate::fixtures::script::WITNESS_INVALID
            .iter()
            .flat_map(|(_, vectors)| vectors.iter());
        let witness_scripts_count = crate::fixtures::script::WITNESS_VALID
            .iter()
            .chain(invalid)
            .filter(|(_, witness, amount, script_sig, script_pubkey)| {
                passes_standard(
                    &|flags| {
                        verify_witness_hex(witness, *amount, script_sig, script_pubkey, flags)
                            .is_ok()
                    },
                    script_pubkey,
                )
            })
            .count();

        let transactions_count = crate::fixtures::tx_valid::TX_VALID
            .iter()
            .chain(crate::fixtures::tx_invalid::TX_INVALID.iter())
            .filter(|(prevouts, raw, _)| {
                passes_standard(
                    &|flags| {
                        verify_inputs(prevouts, raw, flags)
                            .iter()
                            .all(Result::is_ok)
                    },
                    raw,
                )
            })
            .count();

        assert_eq!(
            (scripts_count, witness_scripts_count, transactions_count),
            (391, 23, 66)
        );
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

    fn taproot_script_pubkey(output_key: [u8; 32]) -> Vec<u8> {
        let mut script = vec![super::OP_1, 32];
        script.extend_from_slice(&output_key);
        script
    }

    fn taproot_keypair(seed: u8) -> (secp256k1::Keypair, [u8; 32]) {
        let keypair = secp256k1::Keypair::from_secret_bytes([seed; 32]).unwrap();
        let (xonly, _) = keypair.x_only_public_key();
        (keypair, xonly.to_byte_array())
    }

    fn taptweak_hash(internal_key: [u8; 32], merkle_root: Option<[u8; 32]>) -> [u8; 32] {
        match merkle_root {
            Some(root) => super::compute_taptweak_hash(internal_key, root),
            None => {
                let mut engine = super::TAP_TWEAK_MIDSTATE.to_engine();
                engine.input(&internal_key);
                bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
            }
        }
    }

    fn taproot_leaf_output(
        internal_key: [u8; 32],
        leaf_version: u8,
        script: &[u8],
        path: &[[u8; 32]],
    ) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
        let leaf_hash = super::compute_tapleaf_hash(
            super::control_block::TapLeafVersion::from_even(leaf_version),
            script,
        );
        let merkle_root = super::compute_taproot_merkle_root(path, leaf_hash);
        let tweak_bytes = super::compute_taptweak_hash(internal_key, merkle_root);
        let tweak = secp256k1::Scalar::from_be_bytes(tweak_bytes).unwrap();
        let internal = secp256k1::XOnlyPublicKey::from_byte_array(internal_key).unwrap();
        let (output_key, parity) = internal.add_tweak(&tweak).unwrap();
        let mut control = vec![leaf_version | parity.to_u8()];
        control.extend_from_slice(&internal_key);
        for node in path {
            control.extend_from_slice(node);
        }
        (
            taproot_script_pubkey(output_key.to_byte_array()),
            control,
            leaf_hash,
        )
    }

    fn annex_hash(annex: &[u8]) -> [u8; 32] {
        let mut encoded = Vec::new();
        crate::serialize::write_string(&mut encoded, annex);
        bitcoin_hashes::sha256::Hash::hash(&encoded).to_byte_array()
    }

    fn sign_schnorr(keypair: &secp256k1::Keypair, sighash: [u8; 32], hash_type: u8) -> Vec<u8> {
        let mut signature = secp256k1::schnorr::sign_no_aux_rand(&sighash, keypair)
            .to_byte_array()
            .to_vec();
        if hash_type != super::SIGHASH_DEFAULT {
            signature.push(hash_type);
        }
        signature
    }

    #[test]
    fn bip341_script_pubkey_and_control_block_vectors_match() {
        for &(internal_hex, merkle_root_hex, tweak_hex, tweaked_hex, leaves) in
            &crate::fixtures::taproot::SCRIPT_PUBKEY
        {
            let internal_bytes: [u8; 32] = crate::fixtures::hex(internal_hex).try_into().unwrap();
            let merkle_root: Option<[u8; 32]> =
                merkle_root_hex.map(|hex| crate::fixtures::hex(hex).try_into().unwrap());
            let expected_tweak: [u8; 32] = crate::fixtures::hex(tweak_hex).try_into().unwrap();
            let expected_tweaked: [u8; 32] = crate::fixtures::hex(tweaked_hex).try_into().unwrap();

            let tweak_bytes = taptweak_hash(internal_bytes, merkle_root);
            assert_eq!(tweak_bytes, expected_tweak, "{internal_hex}");

            let internal = secp256k1::XOnlyPublicKey::from_byte_array(internal_bytes).unwrap();
            let tweak = secp256k1::Scalar::from_be_bytes(tweak_bytes).unwrap();
            let (output_key, _) = internal.add_tweak(&tweak).unwrap();
            assert_eq!(
                output_key.to_byte_array(),
                expected_tweaked,
                "{internal_hex}"
            );

            for &(leaf_version, script_hex, leaf_hash_hex, control_hex) in leaves {
                let script = crate::fixtures::hex(script_hex);
                let expected_leaf: [u8; 32] =
                    crate::fixtures::hex(leaf_hash_hex).try_into().unwrap();
                let leaf_hash = super::compute_tapleaf_hash(
                    super::control_block::TapLeafVersion::from_even(leaf_version),
                    &script,
                );
                assert_eq!(leaf_hash, expected_leaf, "{leaf_hash_hex}");

                let control_bytes = crate::fixtures::hex(control_hex);
                let control = super::control_block::ControlBlock::parse(&control_bytes).unwrap();
                assert_eq!(control.leaf_version().raw(), leaf_version);
                assert_eq!(
                    super::compute_taproot_merkle_root(control.path(), leaf_hash),
                    merkle_root.unwrap()
                );
                assert!(super::verify_taproot_commitment(
                    &control,
                    expected_tweaked,
                    leaf_hash
                ));
                let mut flipped = control_bytes.clone();
                flipped[0] ^= 1;
                let wrong_parity = super::control_block::ControlBlock::parse(&flipped).unwrap();
                assert!(!super::verify_taproot_commitment(
                    &wrong_parity,
                    expected_tweaked,
                    leaf_hash
                ));
            }
        }
    }

    #[test]
    fn bip341_key_path_sighash_and_signed_transaction_vectors_match() {
        let outputs: Vec<crate::transaction::SpendableOutput> =
            crate::fixtures::taproot::UTXOS_SPENT
                .iter()
                .map(|&(script_hex, amount)| {
                    spent_output(amount, &crate::fixtures::hex(script_hex))
                })
                .collect();
        let unsigned = checked(decode_transaction(
            crate::fixtures::taproot::RAW_UNSIGNED_TX,
        ));
        let precomputed = precompute(&unsigned, &outputs);
        assert_eq!(
            precomputed.prevouts_sha256(),
            crate::fixtures::hex(crate::fixtures::taproot::HASH_PREVOUTS).as_slice()
        );
        assert_eq!(
            precomputed.spent_amounts_sha256(),
            crate::fixtures::hex(crate::fixtures::taproot::HASH_AMOUNTS).as_slice()
        );
        assert_eq!(
            precomputed.spent_scripts_sha256(),
            crate::fixtures::hex(crate::fixtures::taproot::HASH_SCRIPT_PUBKEYS).as_slice()
        );
        assert_eq!(
            precomputed.sequences_sha256(),
            crate::fixtures::hex(crate::fixtures::taproot::HASH_SEQUENCES).as_slice()
        );
        assert_eq!(
            precomputed.outputs_sha256(),
            crate::fixtures::hex(crate::fixtures::taproot::HASH_OUTPUTS).as_slice()
        );
        for &(index, hash_type, internal_hex, merkle_root_hex, tweak_hex, sighash_hex, sig_hex) in
            &crate::fixtures::taproot::KEY_PATH_INPUTS
        {
            let internal: [u8; 32] = crate::fixtures::hex(internal_hex).try_into().unwrap();
            let merkle_root: Option<[u8; 32]> =
                merkle_root_hex.map(|hex| crate::fixtures::hex(hex).try_into().unwrap());
            assert_eq!(
                taptweak_hash(internal, merkle_root),
                crate::fixtures::hex(tweak_hex).as_slice()
            );
            let spending = precomputed.spending_input(index).unwrap();
            let sighash = super::schnorr_signature_hash(
                spending,
                super::SchnorrHashType::from_byte(hash_type).unwrap(),
                super::SchnorrSpend::KeyPath,
                None,
            )
            .unwrap();
            assert_eq!(
                sighash,
                crate::fixtures::hex(sighash_hex).as_slice(),
                "{index} {hash_type}"
            );
            let output_key: [u8; 32] = outputs[index].script_pubkey().as_slice()[2..]
                .try_into()
                .unwrap();
            let parsed_sig =
                super::SchnorrSignature::parse(&crate::fixtures::hex(sig_hex)).unwrap();
            assert_eq!(
                super::check_schnorr_signature(
                    parsed_sig,
                    output_key,
                    spending,
                    super::SchnorrSpend::KeyPath,
                    None,
                ),
                Ok(()),
                "{index} {hash_type}"
            );
        }

        let signed = checked(decode_transaction(
            crate::fixtures::taproot::FULLY_SIGNED_TX,
        ));
        let signed_precomputed = precompute(&signed, &outputs);
        for index in 0..outputs.len() {
            let spending = signed_precomputed.spending_input(index).unwrap();
            assert_eq!(super::verify_script(spending, ALL), Ok(()), "{index}");
        }
    }

    #[test]
    fn taproot_flag_and_p2sh_wrapping_gate_witness_v1_32_byte_programs() {
        let (_, output_key) = taproot_keypair(1);
        let script_pubkey = taproot_script_pubkey(output_key);
        let no_taproot = super::ScriptFlags {
            redeem: super::Redeem::P2shAndWitness,
            ..ALL
        };
        assert_eq!(
            verify_with_witness(&[], 0, &[], &script_pubkey, ALL),
            Err(super::ScriptError::WitnessProgramWitnessEmpty)
        );
        assert_eq!(
            verify_with_witness(&[], 0, &[], &script_pubkey, no_taproot),
            Ok(())
        );
        assert_eq!(
            verify_with_witness(&[vec![0xaa]], 0, &[], &script_pubkey, no_taproot),
            Ok(())
        );
        let p2sh_pubkey = p2sh_pubkey(&script_pubkey);
        let p2sh_sig = push_bytes(&script_pubkey);
        assert_eq!(
            verify_with_witness(&[], 0, &p2sh_sig, p2sh_pubkey.as_slice(), ALL),
            Ok(())
        );
        assert_eq!(
            verify_with_witness(&[vec![0xaa]], 0, &p2sh_sig, p2sh_pubkey.as_slice(), ALL),
            Ok(())
        );
        let mut witness_v2 = vec![super::OP_2, 32];
        witness_v2.extend_from_slice(&output_key);
        assert_eq!(verify_with_witness(&[], 0, &[], &witness_v2, ALL), Ok(()));
    }

    #[test]
    fn key_path_checks_signature_size_hash_type_annex_and_schnorr_signature() {
        let (keypair, output_key) = taproot_keypair(2);
        let script_pubkey = taproot_script_pubkey(output_key);
        let sign_key_path = |hash_type: u8, annex: Option<&[u8]>, extra_inputs: usize| {
            let mut inputs = vec![tx_in(
                crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
                    vout: 0,
                },
                &[],
            )];
            for extra in 0..extra_inputs {
                inputs.push(tx_in(
                    crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([2; 32]),
                        vout: u32::try_from(extra).unwrap(),
                    },
                    &[],
                ));
            }
            let tx = checked(
                crate::transaction::Transaction::new(
                    2,
                    inputs,
                    vec![crate::transaction::TxOut {
                        value: 100,
                        script_pubkey: Vec::new(),
                    }],
                    0,
                )
                .unwrap(),
            );
            let outputs = vec![spent_output(200, &script_pubkey); tx.inputs_count().get()];
            let precomputed = precompute(&tx, &outputs);
            let spending = precomputed.spending_input(extra_inputs).unwrap();
            let sighash = super::schnorr_signature_hash(
                spending,
                super::SchnorrHashType::from_byte(hash_type).unwrap(),
                super::SchnorrSpend::KeyPath,
                annex.map(annex_hash),
            );
            (tx, outputs, sighash)
        };

        let (_, _, sighash) = sign_key_path(super::SIGHASH_DEFAULT, None, 0);
        let sig_default = sign_schnorr(&keypair, sighash.unwrap(), super::SIGHASH_DEFAULT);
        assert_eq!(sig_default.len(), 64);

        let verify_sig = |items: &[Vec<u8>]| {
            let tx = checked(
                crate::transaction::Transaction::new(
                    2,
                    vec![crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
                            vout: 0,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: witness(items),
                    }],
                    vec![crate::transaction::TxOut {
                        value: 100,
                        script_pubkey: Vec::new(),
                    }],
                    0,
                )
                .unwrap(),
            );
            let outputs = [spent_output(200, &script_pubkey)];
            let precomputed = precompute(&tx, &outputs);
            super::verify_script(precomputed.spending_input(0).unwrap(), ALL)
        };

        assert_eq!(verify_sig(std::slice::from_ref(&sig_default)), Ok(()));

        for bad_len in [0, 63, 66, super::ELEMENT_SIZE_MAX + 1] {
            assert_eq!(
                verify_sig(&[vec![0x50; bad_len]]),
                Err(super::ScriptError::SchnorrSigSize),
                "{bad_len}"
            );
        }

        for bad_type in [0x00, 0x04, 0x80, 0x84, 0xff] {
            let mut bad_sig = sig_default.clone();
            bad_sig.push(bad_type);
            assert_eq!(
                verify_sig(&[bad_sig]),
                Err(super::ScriptError::SchnorrSigHashType),
                "{bad_type:#04x}"
            );
        }

        let mut flipped = sig_default.clone();
        flipped[0] ^= 1;
        assert_eq!(verify_sig(&[flipped]), Err(super::ScriptError::SchnorrSig));

        let invalid_pubkey_script = taproot_script_pubkey([0xff; 32]);
        assert_eq!(
            verify_with_witness(
                std::slice::from_ref(&sig_default),
                0,
                &[],
                &invalid_pubkey_script,
                ALL
            ),
            Err(super::ScriptError::SchnorrSig)
        );
        let mut sig_bad_type = sig_default.clone();
        sig_bad_type.push(0x80);
        assert_eq!(
            verify_with_witness(&[sig_bad_type], 0, &[], &invalid_pubkey_script, ALL),
            Err(super::ScriptError::SchnorrSigHashType)
        );

        let annex = vec![super::ANNEX_TAG, 0x01, 0x02];
        let (_, _, annex_sighash) = sign_key_path(super::SIGHASH_DEFAULT, Some(&annex), 0);
        let sig_with_annex = sign_schnorr(&keypair, annex_sighash.unwrap(), super::SIGHASH_DEFAULT);
        assert_eq!(verify_sig(&[sig_with_annex.clone(), annex.clone()]), Ok(()));
        assert_eq!(
            verify_sig(&[sig_default.clone(), annex]),
            Err(super::ScriptError::SchnorrSig)
        );
        assert_eq!(
            verify_sig(&[sig_with_annex, vec![super::ANNEX_TAG, 0x01, 0x03]]),
            Err(super::ScriptError::SchnorrSig)
        );

        let (_, _, out_of_bounds_single) = sign_key_path(super::SIGHASH_SINGLE, None, 1);
        assert_eq!(out_of_bounds_single, None);
        let (_, _, out_of_bounds_single_acp) =
            sign_key_path(super::SIGHASH_SINGLE | super::SIGHASH_ANYONECANPAY, None, 1);
        assert_eq!(out_of_bounds_single_acp, None);
    }

    #[test]
    fn script_path_checks_control_block_size_commitment_and_leaf_version() {
        let (_, internal_pubkey) = taproot_keypair(3);
        let script = [super::OP_1];
        let (script_pubkey, control, _) =
            taproot_leaf_output(internal_pubkey, super::TAPROOT_LEAF_TAPSCRIPT, &script, &[]);
        assert_eq!(
            verify_with_witness(
                &[script.to_vec(), control.clone()],
                0,
                &[],
                &script_pubkey,
                ALL
            ),
            Ok(())
        );
        for bad_size in [0, 32, 34, 64, super::TAPROOT_CONTROL_SIZE_MAX + 32] {
            assert_eq!(
                verify_with_witness(
                    &[script.to_vec(), vec![0xc0; bad_size]],
                    0,
                    &[],
                    &script_pubkey,
                    ALL
                ),
                Err(super::ScriptError::TaprootWrongControlSize),
                "{bad_size}"
            );
        }
        let max_path = [[0x42; 32]; super::TAPROOT_CONTROL_NODE_COUNT_MAX];
        let (max_spk, max_control, _) = taproot_leaf_output(
            internal_pubkey,
            super::TAPROOT_LEAF_TAPSCRIPT,
            &script,
            &max_path,
        );
        assert_eq!(max_control.len(), super::TAPROOT_CONTROL_SIZE_MAX);
        assert_eq!(
            verify_with_witness(&[script.to_vec(), max_control], 0, &[], &max_spk, ALL),
            Ok(())
        );

        let mut wrong_parity = control.clone();
        wrong_parity[0] ^= 1;
        assert_eq!(
            verify_with_witness(
                &[script.to_vec(), wrong_parity],
                0,
                &[],
                &script_pubkey,
                ALL
            ),
            Err(super::ScriptError::WitnessProgramMismatch)
        );
        let mut invalid_internal = control.clone();
        invalid_internal[1..33].fill(0xff);
        assert_eq!(
            verify_with_witness(
                &[script.to_vec(), invalid_internal],
                0,
                &[],
                &script_pubkey,
                ALL
            ),
            Err(super::ScriptError::WitnessProgramMismatch)
        );
        let invalid_output = taproot_script_pubkey([0xff; 32]);
        assert_eq!(
            verify_with_witness(&[script.to_vec(), control], 0, &[], &invalid_output, ALL),
            Err(super::ScriptError::WitnessProgramMismatch)
        );

        let unknown_version = 0xc2;
        let bad_script = [super::OP_RETURN];
        let (unknown_spk, unknown_control, _) =
            taproot_leaf_output(internal_pubkey, unknown_version, &bad_script, &[]);
        assert_eq!(
            verify_with_witness(
                &[bad_script.to_vec(), unknown_control],
                0,
                &[],
                &unknown_spk,
                ALL
            ),
            Ok(())
        );
    }

    #[test]
    fn a_minimal_push_uses_the_shortest_opcode_for_its_size() {
        let cases: [(u8, &[u8], bool); 15] = [
            (super::OP_0, &[], true),
            (super::OP_PUSHDATA1, &[], false),
            (1, &[0x00], true),
            (1, &[0x05], false),
            (1, &[0x10], false),
            (1, &[0x11], true),
            (1, &[0x81], false),
            (1, &[0x80], true),
            (75, &[0x01; 75], true),
            (super::OP_PUSHDATA1, &[0x01; 75], false),
            (super::OP_PUSHDATA1, &[0x01; 76], true),
            (super::OP_PUSHDATA2, &[0x01; 255], false),
            (super::OP_PUSHDATA2, &[0x01; 256], true),
            (super::OP_PUSHDATA4, &[0x01; 256], false),
            (super::OP_PUSHDATA4, &[0x01; super::ELEMENT_SIZE_MAX], false),
        ];
        for (opcode, data, minimal) in cases {
            assert_eq!(
                super::is_minimal_push(opcode, data),
                minimal,
                "{opcode} {}",
                data.len()
            );
        }
    }

    #[test]
    fn standard_flags_reject_taproot_upgrades_that_consensus_accepts() {
        let (_, internal_pubkey) = taproot_keypair(9);
        let mut public_key_33 = vec![33];
        public_key_33.extend_from_slice(&[0x02; 33]);
        let mut unknown_key_script = public_key_33.clone();
        unknown_key_script.push(super::OP_CHECKSIG);
        let mut unknown_key_add_script = vec![super::OP_0];
        unknown_key_add_script.extend_from_slice(&public_key_33);
        unknown_key_add_script.push(super::OP_CHECKSIGADD);
        let cases = [
            (
                0xc2,
                vec![super::OP_RETURN],
                Vec::new(),
                super::ScriptError::DiscourageUpgradableTaprootVersion,
            ),
            (
                super::TAPROOT_LEAF_TAPSCRIPT,
                vec![super::OP_RETURN, 0x50],
                Vec::new(),
                super::ScriptError::DiscourageOpSuccess,
            ),
            (
                super::TAPROOT_LEAF_TAPSCRIPT,
                unknown_key_script.clone(),
                vec![vec![0x01]],
                super::ScriptError::DiscourageUpgradablePubkeyType,
            ),
            (
                super::TAPROOT_LEAF_TAPSCRIPT,
                [unknown_key_script, vec![super::OP_NOT]].concat(),
                vec![Vec::new()],
                super::ScriptError::DiscourageUpgradablePubkeyType,
            ),
            (
                super::TAPROOT_LEAF_TAPSCRIPT,
                unknown_key_add_script,
                vec![vec![0x01]],
                super::ScriptError::DiscourageUpgradablePubkeyType,
            ),
        ];
        for (leaf_version, script, stack, error) in cases {
            let (script_pubkey, control, _) =
                taproot_leaf_output(internal_pubkey, leaf_version, &script, &[]);
            let mut witness = stack;
            witness.push(script.clone());
            witness.push(control);
            let verify = |flags| verify_with_witness(&witness, 0, &[], &script_pubkey, flags);
            assert_eq!(verify(ALL), Ok(()), "{script:02x?}");
            assert_eq!(
                verify(super::ScriptFlags::STANDARD),
                Err(error),
                "{script:02x?}"
            );
        }
    }

    #[test]
    fn standard_flags_reject_upgradable_witness_programs_but_pay_to_anchor() {
        let anchor = super::PAY_TO_ANCHOR_SCRIPT;
        assert_eq!(verify(&[], &anchor, super::ScriptFlags::STANDARD), Ok(()));
        let (_, output_key) = taproot_keypair(10);
        let wrapped_taproot = taproot_script_pubkey(output_key);
        let cases = [
            (Vec::new(), vec![super::OP_1, 0x02, 0x4e, 0x74]),
            (Vec::new(), vec![super::OP_1, 0x03, 0x4e, 0x73, 0x00]),
            (Vec::new(), vec![super::OP_2, 0x02, 0x4e, 0x73]),
            (
                Vec::new(),
                [vec![super::OP_16, 40], vec![0x01; 40]].concat(),
            ),
            (
                push_bytes(&anchor),
                p2sh_pubkey(&anchor).as_slice().to_vec(),
            ),
            (
                push_bytes(&wrapped_taproot),
                p2sh_pubkey(&wrapped_taproot).as_slice().to_vec(),
            ),
        ];
        for (script_sig, script_pubkey) in cases {
            assert_eq!(verify(&script_sig, &script_pubkey, ALL), Ok(()));
            assert_eq!(
                verify(&script_sig, &script_pubkey, super::ScriptFlags::STANDARD),
                Err(super::ScriptError::DiscourageUpgradableWitnessProgram),
                "{script_sig:02x?} {script_pubkey:02x?}"
            );
        }
    }

    #[test]
    fn tapscript_op_success_overrides_stack_push_and_trailing_malformed_ops() {
        let (_, internal_pubkey) = taproot_keypair(4);
        let run_tapscript = |stack: &[Vec<u8>], script: &[u8]| {
            let (script_pubkey, control, _) =
                taproot_leaf_output(internal_pubkey, super::TAPROOT_LEAF_TAPSCRIPT, script, &[]);
            let mut witness = stack.to_vec();
            witness.push(script.to_vec());
            witness.push(control);
            verify_with_witness(&witness, 0, &[], &script_pubkey, ALL)
        };

        for opcode in 0..=u8::MAX {
            let expected_success = matches!(
                opcode,
                0x50 | 0x62
                    | 0x7e..=0x81
                    | 0x83..=0x86
                    | 0x89..=0x8a
                    | 0x8d..=0x8e
                    | 0x95..=0x99
                    | 0xbb..=0xfe
            );
            assert_eq!(
                super::is_op_success(opcode),
                expected_success,
                "{opcode:#04x}"
            );
        }

        let op_success_with_overlimits = [super::OP_0, super::OP_IF, 0x50, super::OP_PUSHDATA1];
        let mut oversized_stack = vec![Vec::new(); super::STACK_COUNT_MAX + 1];
        oversized_stack[0] = vec![0xaa; super::ELEMENT_SIZE_MAX + 1];
        assert_eq!(
            run_tapscript(&oversized_stack, &op_success_with_overlimits),
            Ok(())
        );

        let malformed_before_success = [super::OP_PUSHDATA1, 5, 0x50];
        assert_eq!(
            run_tapscript(&[], &malformed_before_success),
            Err(super::ScriptError::BadOpcode)
        );
        assert_eq!(
            run_tapscript(&[], &[super::OP_VERIF]),
            Err(super::ScriptError::BadOpcode)
        );
        assert_eq!(
            run_tapscript(&[], &[0xff]),
            Err(super::ScriptError::BadOpcode)
        );
        assert_eq!(
            run_tapscript(
                &[],
                &[
                    super::OP_0,
                    super::OP_IF,
                    0xff,
                    super::OP_ENDIF,
                    super::OP_1
                ]
            ),
            Ok(())
        );
    }

    #[test]
    fn tapscript_removes_script_size_and_op_count_limits_and_enforces_initial_stack_minimalif_and_no_multisig()
     {
        let (_, internal_pubkey) = taproot_keypair(5);
        let run_tapscript = |stack: &[Vec<u8>], script: &[u8]| {
            let (script_pubkey, control, _) =
                taproot_leaf_output(internal_pubkey, super::TAPROOT_LEAF_TAPSCRIPT, script, &[]);
            let mut witness = stack.to_vec();
            witness.push(script.to_vec());
            witness.push(control);
            verify_with_witness(&witness, 0, &[], &script_pubkey, ALL)
        };

        let mut large_script = vec![super::OP_NOP; super::SCRIPT_SIZE_MAX + 10];
        for _ in 0..205 {
            large_script.push(super::OP_1);
            large_script.push(super::OP_IF);
        }
        large_script.extend(std::iter::repeat_n(super::OP_ENDIF, 205));
        large_script.push(super::OP_1);
        assert_eq!(run_tapscript(&[], &large_script), Ok(()));

        let mut stack_1000 = vec![Vec::new(); super::STACK_COUNT_MAX];
        stack_1000[0] = vec![1];
        let drop_999 = vec![super::OP_DROP; super::STACK_COUNT_MAX - 1];
        assert_eq!(run_tapscript(&stack_1000, &drop_999), Ok(()));

        let mut stack_1001_with_big_item = vec![Vec::new(); super::STACK_COUNT_MAX + 1];
        stack_1001_with_big_item[0] = vec![0xaa; super::ELEMENT_SIZE_MAX + 1];
        assert_eq!(
            run_tapscript(&stack_1001_with_big_item, &[super::OP_2DROP]),
            Err(super::ScriptError::StackSize)
        );
        assert_eq!(
            run_tapscript(&[vec![0xaa; super::ELEMENT_SIZE_MAX + 1]], &[super::OP_1]),
            Err(super::ScriptError::PushSize)
        );
        assert_eq!(
            run_tapscript(&[vec![1], vec![1]], &[]),
            Err(super::ScriptError::CleanStack)
        );

        let if_script = [
            super::OP_IF,
            super::OP_1,
            super::OP_ELSE,
            super::OP_1,
            super::OP_ENDIF,
        ];
        assert_eq!(run_tapscript(&[vec![]], &if_script), Ok(()));
        assert_eq!(run_tapscript(&[vec![1]], &if_script), Ok(()));
        for non_minimal in [vec![0], vec![2], vec![0x80], vec![1, 0]] {
            assert_eq!(
                run_tapscript(std::slice::from_ref(&non_minimal), &if_script),
                Err(super::ScriptError::TapscriptMinimalIf),
                "{non_minimal:?}"
            );
        }
        let notif_script = [
            super::OP_NOTIF,
            super::OP_1,
            super::OP_ELSE,
            super::OP_0,
            super::OP_ENDIF,
        ];
        assert_eq!(run_tapscript(&[vec![]], &notif_script), Ok(()));
        assert_eq!(
            run_tapscript(&[vec![1]], &notif_script),
            Err(super::ScriptError::EvalFalse)
        );
        assert_eq!(
            run_tapscript(&[vec![2]], &notif_script),
            Err(super::ScriptError::TapscriptMinimalIf)
        );

        assert_eq!(
            run_tapscript(&[], &[super::OP_CHECKMULTISIG]),
            Err(super::ScriptError::TapscriptCheckMultiSig)
        );
        assert_eq!(
            run_tapscript(&[], &[super::OP_CHECKMULTISIGVERIFY]),
            Err(super::ScriptError::TapscriptCheckMultiSig)
        );
        assert_eq!(
            run_tapscript(
                &[],
                &[
                    super::OP_0,
                    super::OP_IF,
                    super::OP_CHECKMULTISIG,
                    super::OP_CHECKMULTISIGVERIFY,
                    super::OP_ENDIF,
                    super::OP_1,
                ]
            ),
            Ok(())
        );
        assert_eq!(
            verify(&[], &[super::OP_CHECKSIGADD], ALL),
            Err(super::ScriptError::BadOpcode)
        );
        let p2wsh_csa = p2wsh(&[super::OP_CHECKSIGADD]);
        assert_eq!(
            verify_with_witness(&[vec![super::OP_CHECKSIGADD]], 0, &[], &p2wsh_csa, ALL),
            Err(super::ScriptError::BadOpcode)
        );
    }

    #[test]
    fn tapscript_checksig_checksigadd_codeseparator_annex_and_validation_weight_match_bip342() {
        let (_, internal_pubkey) = taproot_keypair(6);
        let (signer_kp, signer_pubkey) = taproot_keypair(7);

        let mut script = vec![
            super::OP_0,
            super::OP_IF,
            super::OP_CODESEPARATOR,
            super::OP_ENDIF,
        ];
        script.extend_from_slice(&push_bytes(&signer_pubkey));
        script.push(super::OP_CHECKSIGVERIFY);
        script.push(super::OP_CODESEPARATOR);
        script.push(super::OP_0);
        script.extend_from_slice(&push_bytes(&signer_pubkey));
        script.push(super::OP_CHECKSIGADD);
        script.extend_from_slice(&push_bytes(&signer_pubkey));
        script.push(super::OP_CHECKSIGADD);
        script.push(super::OP_1);
        script.push(super::OP_EQUAL);

        let (script_pubkey, control, tapleaf_hash) =
            taproot_leaf_output(internal_pubkey, super::TAPROOT_LEAF_TAPSCRIPT, &script, &[]);
        let mut annex = vec![super::ANNEX_TAG];
        annex.resize(super::ELEMENT_SIZE_MAX + 1, 0xaa);

        let run = |sig1: Vec<u8>, sig2: Vec<u8>, sig3: Vec<u8>, with_annex: bool| {
            let mut witness_items = vec![sig3, sig2, sig1, script.clone(), control.clone()];
            if with_annex {
                witness_items.push(annex.clone());
            }
            verify_with_witness(&witness_items, 1000, &[], &script_pubkey, ALL)
        };

        let make_sighash = |hash_type: u8, codeseparator_position: u32, annex: Option<&[u8]>| {
            let spend = core_spend(
                crate::transaction::Witness::default(),
                1000,
                &[],
                &script_pubkey,
            );
            let tx = checked(spend);
            let outputs = [spent_output(1000, &script_pubkey)];
            let precomputed = precompute(&tx, &outputs);
            let spending = precomputed.spending_input(0).unwrap();
            let mut output_hash = None;
            super::schnorr_signature_hash(
                spending,
                super::SchnorrHashType::from_byte(hash_type).unwrap(),
                super::SchnorrSpend::Tapscript {
                    tapleaf_hash,
                    codeseparator_position,
                    output_hash: &mut output_hash,
                },
                annex.map(annex_hash),
            )
            .unwrap()
        };

        let sig_before_sep = sign_schnorr(
            &signer_kp,
            make_sighash(
                super::SIGHASH_DEFAULT,
                super::CODESEPARATOR_POSITION_NONE,
                Some(&annex),
            ),
            super::SIGHASH_DEFAULT,
        );
        let sig_after_sep = sign_schnorr(
            &signer_kp,
            make_sighash(super::SIGHASH_SINGLE, 6, Some(&annex)),
            super::SIGHASH_SINGLE,
        );
        assert_eq!(
            run(
                sig_before_sep.clone(),
                sig_after_sep.clone(),
                Vec::new(),
                true
            ),
            Ok(())
        );
        assert_eq!(
            run(
                sig_before_sep.clone(),
                sig_after_sep.clone(),
                Vec::new(),
                false
            ),
            Err(super::ScriptError::SchnorrSig)
        );

        let wrong_sep_sig = sign_schnorr(
            &signer_kp,
            make_sighash(super::SIGHASH_SINGLE, 5, Some(&annex)),
            super::SIGHASH_SINGLE,
        );
        assert_eq!(
            run(sig_before_sep.clone(), wrong_sep_sig, Vec::new(), true),
            Err(super::ScriptError::SchnorrSig)
        );
        assert_eq!(
            run(Vec::new(), sig_after_sep.clone(), Vec::new(), true),
            Err(super::ScriptError::CheckSigVerify)
        );
        assert_eq!(
            run(sig_before_sep, sig_after_sep, vec![0xaa], true),
            Err(super::ScriptError::SchnorrSigSize)
        );

        let bad_num_script = [super::OP_CHECKSIGADD];
        let (bad_num_spk, bad_num_control, _) = taproot_leaf_output(
            internal_pubkey,
            super::TAPROOT_LEAF_TAPSCRIPT,
            &bad_num_script,
            &[],
        );
        assert_eq!(
            verify_with_witness(
                &[
                    Vec::new(),
                    vec![1; 5],
                    signer_pubkey.to_vec(),
                    bad_num_script.to_vec(),
                    bad_num_control,
                ],
                0,
                &[],
                &bad_num_spk,
                ALL
            ),
            Err(super::ScriptError::ScriptNum)
        );

        let two_sig_script = vec![
            super::OP_1,
            super::OP_CHECKSIGVERIFY,
            super::OP_1,
            super::OP_CHECKSIGVERIFY,
            super::OP_1,
        ];
        let (budget_spk, budget_control, _) = taproot_leaf_output(
            internal_pubkey,
            super::TAPROOT_LEAF_TAPSCRIPT,
            &two_sig_script,
            &[],
        );
        let witness_with_pad = |sig_len: usize, extra_annex: Option<&[u8]>| {
            let mut items = vec![
                vec![1; sig_len],
                vec![1],
                two_sig_script.clone(),
                budget_control.clone(),
            ];
            if let Some(annex_bytes) = extra_annex {
                items.push(annex_bytes.to_vec());
            }
            items
        };
        let witness_49 = witness_with_pad(5, None);
        assert_eq!(witness(&witness_49).encoded_size(), 49);
        assert_eq!(
            verify_with_witness(&witness_49, 0, &[], &budget_spk, ALL),
            Err(super::ScriptError::TapscriptValidationWeight)
        );
        let witness_50 = witness_with_pad(6, None);
        assert_eq!(witness(&witness_50).encoded_size(), 50);
        assert_eq!(
            verify_with_witness(&witness_50, 0, &[], &budget_spk, ALL),
            Ok(())
        );
        let witness_annex_49 = witness_with_pad(1, Some(&[super::ANNEX_TAG, 0, 0]));
        assert_eq!(witness(&witness_annex_49).encoded_size(), 49);
        assert_eq!(
            verify_with_witness(&witness_annex_49, 0, &[], &budget_spk, ALL),
            Err(super::ScriptError::TapscriptValidationWeight)
        );
        let witness_annex_50 = witness_with_pad(1, Some(&[super::ANNEX_TAG, 0, 0, 0]));
        assert_eq!(witness(&witness_annex_50).encoded_size(), 50);
        assert_eq!(
            verify_with_witness(&witness_annex_50, 0, &[], &budget_spk, ALL),
            Ok(())
        );

        let weight_before_empty_pubkey = vec![
            super::OP_1,
            super::OP_CHECKSIGVERIFY,
            super::OP_0,
            super::OP_CHECKSIG,
        ];
        let (empty_pk_spk, empty_pk_control, _) = taproot_leaf_output(
            internal_pubkey,
            super::TAPROOT_LEAF_TAPSCRIPT,
            &weight_before_empty_pubkey,
            &[],
        );
        let exhausted_empty_pk = vec![
            vec![1],
            vec![1],
            weight_before_empty_pubkey,
            empty_pk_control,
        ];
        assert_eq!(
            verify_with_witness(&exhausted_empty_pk, 0, &[], &empty_pk_spk, ALL),
            Err(super::ScriptError::TapscriptValidationWeight)
        );

        let empty_sig_script = vec![
            super::OP_0,
            super::OP_1,
            super::OP_CHECKSIG,
            super::OP_DROP,
            super::OP_0,
            super::OP_1,
            super::OP_CHECKSIG,
            super::OP_DROP,
            super::OP_0,
            super::OP_1,
            super::OP_CHECKSIG,
            super::OP_DROP,
            super::OP_1,
        ];
        let (empty_spk, empty_control, _) = taproot_leaf_output(
            internal_pubkey,
            super::TAPROOT_LEAF_TAPSCRIPT,
            &empty_sig_script,
            &[],
        );
        assert_eq!(
            verify_with_witness(&[empty_sig_script, empty_control], 0, &[], &empty_spk, ALL),
            Ok(())
        );

        let spend = core_spend(
            crate::transaction::Witness::default(),
            1000,
            &[],
            &script_pubkey,
        );
        let tx = checked(spend);
        let outputs = [spent_output(1000, &script_pubkey)];
        let precomputed = precompute(&tx, &outputs);
        let spending = precomputed.spending_input(0).unwrap();
        let expected_tap_sighash =
            |spend_type: u8, annex_bytes: Option<&[u8]>, tapscript_ext: Option<([u8; 32], u32)>| {
                let tag_hash = bitcoin_hashes::sha256::Hash::hash(b"TapSighash").to_byte_array();
                let mut preimage = Vec::new();
                preimage.extend_from_slice(&tag_hash);
                preimage.extend_from_slice(&tag_hash);
                preimage.push(0);
                preimage.push(0);
                preimage.extend_from_slice(&tx.version().to_le_bytes());
                preimage.extend_from_slice(&tx.lock_time().to_u32().to_le_bytes());
                preimage.extend_from_slice(&precomputed.prevouts_sha256());
                preimage.extend_from_slice(&precomputed.spent_amounts_sha256());
                preimage.extend_from_slice(&precomputed.spent_scripts_sha256());
                preimage.extend_from_slice(&precomputed.sequences_sha256());
                preimage.extend_from_slice(&precomputed.outputs_sha256());
                preimage.push(spend_type);
                preimage.extend_from_slice(&0_u32.to_le_bytes());
                if let Some(annex_bytes) = annex_bytes {
                    preimage.extend_from_slice(&annex_hash(annex_bytes));
                }
                if let Some((leaf, codesep)) = tapscript_ext {
                    preimage.extend_from_slice(&leaf);
                    preimage.push(0);
                    preimage.extend_from_slice(&codesep.to_le_bytes());
                }
                bitcoin_hashes::sha256::Hash::hash(&preimage).to_byte_array()
            };
        let default_hash_type = super::SchnorrHashType::from_byte(super::SIGHASH_DEFAULT).unwrap();
        let mut cached_output_hash = None;
        assert_eq!(
            super::schnorr_signature_hash(
                spending,
                default_hash_type,
                super::SchnorrSpend::KeyPath,
                Some(annex_hash(&annex)),
            ),
            Some(expected_tap_sighash(1, Some(&annex), None))
        );
        assert_eq!(
            super::schnorr_signature_hash(
                spending,
                default_hash_type,
                super::SchnorrSpend::Tapscript {
                    tapleaf_hash,
                    codeseparator_position: 6,
                    output_hash: &mut cached_output_hash,
                },
                None,
            ),
            Some(expected_tap_sighash(2, None, Some((tapleaf_hash, 6))))
        );
        assert_eq!(
            super::schnorr_signature_hash(
                spending,
                default_hash_type,
                super::SchnorrSpend::Tapscript {
                    tapleaf_hash,
                    codeseparator_position: 6,
                    output_hash: &mut cached_output_hash,
                },
                Some(annex_hash(&annex)),
            ),
            Some(expected_tap_sighash(
                3,
                Some(&annex),
                Some((tapleaf_hash, 6))
            ))
        );
    }

    const CONSENSUS_FLAGS_COUNT: usize = 64;
    const _: () = assert!(CONSENSUS_FLAGS_COUNT == 4 * 16);

    fn all_consensus_flags() -> [super::ScriptFlags; CONSENSUS_FLAGS_COUNT] {
        let redeems = [
            super::Redeem::Bare,
            super::Redeem::P2sh,
            super::Redeem::P2shAndWitness,
            super::Redeem::P2shWitnessAndTaproot,
        ];
        let mut all = [NONE; CONSENSUS_FLAGS_COUNT];
        let mut count = 0;
        for redeem in redeems {
            for eval_bits in 0_u8..16 {
                all[count] = super::ScriptFlags {
                    redeem,
                    eval: super::EvalFlags {
                        dersig: eval_bits & 1 != 0,
                        nulldummy: eval_bits & 2 != 0,
                        checklocktimeverify: eval_bits & 4 != 0,
                        checksequenceverify: eval_bits & 8 != 0,
                    },
                    policy: super::PolicyFlags::NONE,
                };
                count += 1;
            }
        }
        assert_eq!(count, CONSENSUS_FLAGS_COUNT);
        assert_eq!(all[0], NONE);
        assert_eq!(all[CONSENSUS_FLAGS_COUNT - 1], ALL);
        all
    }

    fn decode_prevout(raw: &str) -> crate::transaction::SpendableOutput {
        let bytes = crate::fixtures::hex(raw);
        let mut input = bytes.as_slice();
        let output = crate::transaction::TxOut::decode(&mut input).unwrap();
        assert!(input.is_empty());
        spent_output(output.value, &output.script_pubkey)
    }

    fn decode_witness(raw: &str) -> crate::transaction::Witness {
        let bytes = crate::fixtures::hex(raw);
        let mut input = bytes.as_slice();
        let decoded = crate::transaction::Witness::decode(&mut input).unwrap();
        assert!(input.is_empty());
        decoded
    }

    fn tx_with_input_spend(
        base: &crate::transaction::Transaction,
        input_index: usize,
        script_sig: &[u8],
        input_witness: crate::transaction::Witness,
    ) -> crate::transaction::CheckedRegularTransaction {
        let mut inputs = base.inputs().to_vec();
        assert!(input_index < inputs.len());
        inputs[input_index].script_sig = script_sig.to_vec();
        inputs[input_index].witness = input_witness;
        let transaction = crate::transaction::Transaction::new(
            base.version,
            inputs,
            base.outputs().to_vec(),
            base.lock_time().to_u32(),
        )
        .unwrap();
        let checked_transaction = checked(transaction);
        assert_eq!(
            checked_transaction.inputs_count().get(),
            base.inputs().len()
        );
        checked_transaction
    }

    fn asset_flags(names: &str) -> super::ScriptFlags {
        if names == "NONE" {
            NONE
        } else {
            core_flags(names)
        }
    }

    struct ScriptAssetSpend {
        script_sig: Vec<u8>,
        witness: crate::transaction::Witness,
    }

    struct ScriptAssetHeader {
        transaction: crate::transaction::Transaction,
        prevouts: Vec<crate::transaction::SpendableOutput>,
        input_index: usize,
        flags: super::ScriptFlags,
        is_final: bool,
        label: String,
    }

    struct ScriptAssetCase {
        header: ScriptAssetHeader,
        spends: crate::fixtures::script_assets::Spends<ScriptAssetSpend>,
    }

    impl ScriptAssetCase {
        fn decode(
            raw_transaction: &str,
            raw_prevouts: &[impl AsRef<str>],
            input_index: usize,
            flags: super::ScriptFlags,
            is_final: bool,
            spends: crate::fixtures::script_assets::Spends<ScriptAssetSpend>,
            label: String,
        ) -> Self {
            let transaction = decode_transaction(raw_transaction);
            let prevouts: Vec<crate::transaction::SpendableOutput> = raw_prevouts
                .iter()
                .map(|raw| decode_prevout(raw.as_ref()))
                .collect();
            assert_eq!(prevouts.len(), transaction.inputs().len(), "{label}");
            assert!(input_index < prevouts.len(), "{label}");
            Self {
                header: ScriptAssetHeader {
                    transaction,
                    prevouts,
                    input_index,
                    flags,
                    is_final,
                    label,
                },
                spends,
            }
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct JsonSpend {
        script_sig: String,
        witness: Vec<String>,
    }

    struct ParsedAssetCase {
        transaction: String,
        prevouts: Vec<String>,
        input_index: usize,
        flags: super::ScriptFlags,
        is_final: bool,
        spends: crate::fixtures::script_assets::Spends<JsonSpend>,
        label: String,
    }

    fn verify_asset_success(
        header: &ScriptAssetHeader,
        spend: ScriptAssetSpend,
        all_flags: &[super::ScriptFlags; CONSENSUS_FLAGS_COUNT],
    ) {
        assert_eq!(
            header.prevouts.len(),
            header.transaction.inputs().len(),
            "{}",
            header.label
        );
        assert!(
            header.input_index < header.prevouts.len(),
            "{}",
            header.label
        );
        let spent_tx = tx_with_input_spend(
            &header.transaction,
            header.input_index,
            &spend.script_sig,
            spend.witness,
        );
        let precomputed = precompute(&spent_tx, &header.prevouts);
        let spending = precomputed.spending_input(header.input_index).unwrap();
        let mut checked_count = 0;
        for &flags in all_flags {
            if header.is_final || header.flags.contains(flags) {
                let result = super::verify_script(spending, flags);
                assert_eq!(
                    result,
                    Ok(()),
                    "expected success for {} under {flags:?} (test_flags={:?}, final={})",
                    header.label,
                    header.flags,
                    header.is_final
                );
                checked_count += 1;
            }
        }
        assert!(checked_count > 0, "{}", header.label);
        if header.is_final {
            assert_eq!(checked_count, CONSENSUS_FLAGS_COUNT, "{}", header.label);
            assert_eq!(
                super::verify_script(spending, super::ScriptFlags::STANDARD),
                Ok(()),
                "expected a final spend to pass the standard flags: {}",
                header.label
            );
        }
    }

    fn verify_asset_failure(
        header: &ScriptAssetHeader,
        spend: ScriptAssetSpend,
        all_flags: &[super::ScriptFlags; CONSENSUS_FLAGS_COUNT],
    ) {
        assert_eq!(
            header.prevouts.len(),
            header.transaction.inputs().len(),
            "{}",
            header.label
        );
        assert!(
            header.input_index < header.prevouts.len(),
            "{}",
            header.label
        );
        let spent_tx = tx_with_input_spend(
            &header.transaction,
            header.input_index,
            &spend.script_sig,
            spend.witness,
        );
        let precomputed = precompute(&spent_tx, &header.prevouts);
        let spending = precomputed.spending_input(header.input_index).unwrap();
        let mut checked_count = 0;
        for &flags in all_flags {
            if flags.contains(header.flags) {
                let result = super::verify_script(spending, flags);
                assert!(
                    result.is_err(),
                    "expected failure for {} under {flags:?} (test_flags={:?})",
                    header.label,
                    header.flags
                );
                checked_count += 1;
            }
        }
        assert!(checked_count > 0, "{}", header.label);
        assert!(
            super::verify_script(spending, EVERY).is_err(),
            "expected failure for {} under every flag",
            header.label
        );
    }

    fn run_script_asset_case(
        case: ScriptAssetCase,
        all_flags: &[super::ScriptFlags; CONSENSUS_FLAGS_COUNT],
    ) {
        let header = &case.header;
        assert_eq!(header.prevouts.len(), header.transaction.inputs().len());
        assert!(header.input_index < header.prevouts.len());
        match case.spends {
            crate::fixtures::script_assets::Spends::Success(success) => {
                verify_asset_success(header, success, all_flags);
            }
            crate::fixtures::script_assets::Spends::Failure(failure) => {
                verify_asset_failure(header, failure, all_flags);
            }
            crate::fixtures::script_assets::Spends::Both { success, failure } => {
                verify_asset_success(header, success, all_flags);
                verify_asset_failure(header, failure, all_flags);
            }
        }
    }

    struct JsonReader<'a> {
        bytes: &'a [u8],
        position: usize,
    }

    impl<'a> JsonReader<'a> {
        fn parse_cases(bytes: &'a [u8]) -> Vec<ParsedAssetCase> {
            let mut reader = Self { bytes, position: 0 };
            let cases = reader.read_cases();
            assert_eq!(
                reader.peek(),
                None,
                "unexpected trailing byte at {}",
                reader.position
            );
            assert_eq!(reader.position, reader.bytes.len());
            cases
        }

        fn skip_whitespace(&mut self) {
            while let Some(&byte) = self.bytes.get(self.position) {
                if matches!(byte, b' ' | b'\n' | b'\r' | b'\t') {
                    self.position += 1;
                } else {
                    break;
                }
            }
            assert!(self.position <= self.bytes.len());
        }

        fn peek(&mut self) -> Option<u8> {
            self.skip_whitespace();
            self.bytes.get(self.position).copied()
        }

        fn expect(&mut self, expected: u8) {
            self.skip_whitespace();
            assert_eq!(
                self.bytes.get(self.position).copied(),
                Some(expected),
                "expected {:?} at byte {}",
                char::from(expected),
                self.position
            );
            self.position += 1;
            assert!(self.position <= self.bytes.len());
        }

        fn read_hex_u16(&mut self) -> u16 {
            assert!(self.position <= self.bytes.len());
            let Some((hex_bytes, _)) = self.bytes[self.position..].split_first_chunk::<4>() else {
                panic!("truncated unicode escape at byte {}", self.position);
            };
            assert!(
                hex_bytes.iter().all(u8::is_ascii_hexdigit),
                "invalid unicode escape at byte {}",
                self.position
            );
            let hex_str = std::str::from_utf8(hex_bytes).unwrap();
            self.position += 4;
            u16::from_str_radix(hex_str, 16).unwrap()
        }

        fn read_unicode_escape(&mut self) -> char {
            let code_unit = self.read_hex_u16();
            match code_unit {
                0xD800..=0xDBFF => {
                    assert!(
                        self.bytes[self.position..].starts_with(b"\\u"),
                        "expected low surrogate escape at byte {}",
                        self.position
                    );
                    self.position += 2;
                    let low = self.read_hex_u16();
                    assert!(
                        (0xDC00..=0xDFFF).contains(&low),
                        "invalid low surrogate {low:#06x} at byte {}",
                        self.position
                    );
                    let scalar =
                        0x10000 + ((u32::from(code_unit - 0xD800) << 10) | u32::from(low - 0xDC00));
                    char::from_u32(scalar).unwrap()
                }
                0xDC00..=0xDFFF => {
                    panic!(
                        "unexpected lone low surrogate {code_unit:#06x} at byte {}",
                        self.position
                    );
                }
                _ => char::from_u32(u32::from(code_unit)).unwrap(),
            }
        }

        fn read_string(&mut self) -> String {
            self.expect(b'"');
            let mut out = Vec::new();
            while let Some(&byte) = self.bytes.get(self.position) {
                self.position += 1;
                match byte {
                    b'"' => return String::from_utf8(out).expect("JSON string is valid UTF-8"),
                    b'\\' => {
                        let Some(&escape) = self.bytes.get(self.position) else {
                            panic!("truncated escape at byte {}", self.position);
                        };
                        self.position += 1;
                        match escape {
                            b'"' => out.push(b'"'),
                            b'\\' => out.push(b'\\'),
                            b'/' => out.push(b'/'),
                            b'b' => out.push(0x08),
                            b'f' => out.push(0x0c),
                            b'n' => out.push(b'\n'),
                            b'r' => out.push(b'\r'),
                            b't' => out.push(b'\t'),
                            b'u' => {
                                let decoded = self.read_unicode_escape();
                                let mut utf8 = [0_u8; 4];
                                out.extend_from_slice(decoded.encode_utf8(&mut utf8).as_bytes());
                            }
                            other => panic!("unexpected escape {other}"),
                        }
                    }
                    0x00..=0x1f => {
                        panic!(
                            "unescaped control byte {byte:#04x} at byte {}",
                            self.position - 1
                        );
                    }
                    other => out.push(other),
                }
            }
            panic!("unterminated JSON string at byte {}", self.position);
        }

        fn read_usize(&mut self) -> usize {
            self.skip_whitespace();
            let start = self.position;
            while let Some(&byte) = self.bytes.get(self.position) {
                if byte.is_ascii_digit() {
                    self.position += 1;
                } else {
                    break;
                }
            }
            assert!(self.position > start, "expected integer at byte {start}");
            if self.position - start > 1 {
                assert_ne!(
                    self.bytes[start], b'0',
                    "leading zero in integer at byte {start}"
                );
            }
            std::str::from_utf8(&self.bytes[start..self.position])
                .unwrap()
                .parse()
                .unwrap()
        }

        fn read_bool(&mut self) -> bool {
            self.skip_whitespace();
            if self.bytes[self.position..].starts_with(b"true") {
                self.position += 4;
                assert!(self.position <= self.bytes.len());
                true
            } else if self.bytes[self.position..].starts_with(b"false") {
                self.position += 5;
                assert!(self.position <= self.bytes.len());
                false
            } else {
                panic!("expected bool at byte {}", self.position);
            }
        }

        fn read_string_array(&mut self) -> Vec<String> {
            self.expect(b'[');
            let mut items = Vec::new();
            if self.peek() == Some(b']') {
                self.position += 1;
                return items;
            }
            loop {
                let position_before = self.position;
                items.push(self.read_string());
                assert!(self.position > position_before);
                match self.peek() {
                    Some(b',') => self.position += 1,
                    Some(b']') => {
                        self.position += 1;
                        return items;
                    }
                    other => panic!("unexpected byte {other:?} in array at {}", self.position),
                }
            }
        }

        fn read_spend(&mut self) -> JsonSpend {
            self.expect(b'{');
            let mut script_sig = None;
            let mut witness_items = None;
            if self.peek() != Some(b'}') {
                loop {
                    let position_before = self.position;
                    let key = self.read_string();
                    self.expect(b':');
                    match key.as_str() {
                        "scriptSig" => {
                            assert!(script_sig.is_none(), "duplicate spend field {key}");
                            script_sig = Some(self.read_string());
                        }
                        "witness" => {
                            assert!(witness_items.is_none(), "duplicate spend field {key}");
                            witness_items = Some(self.read_string_array());
                        }
                        other => panic!("unexpected spend field {other}"),
                    }
                    assert!(self.position > position_before);
                    match self.peek() {
                        Some(b',') => self.position += 1,
                        Some(b'}') => break,
                        other => panic!("unexpected byte {other:?} in spend at {}", self.position),
                    }
                }
            }
            self.expect(b'}');
            JsonSpend {
                script_sig: script_sig.expect("missing scriptSig"),
                witness: witness_items.expect("missing witness"),
            }
        }

        fn read_case(&mut self) -> ParsedAssetCase {
            self.expect(b'{');
            let mut transaction = None;
            let mut prevouts = None;
            let mut input_index = None;
            let mut flags = None;
            let mut is_final = None;
            let mut success = None;
            let mut failure = None;
            let mut label = None;
            if self.peek() != Some(b'}') {
                loop {
                    let position_before = self.position;
                    let key = self.read_string();
                    self.expect(b':');
                    match key.as_str() {
                        "tx" => {
                            assert!(transaction.is_none(), "duplicate case field {key}");
                            transaction = Some(self.read_string());
                        }
                        "prevouts" => {
                            assert!(prevouts.is_none(), "duplicate case field {key}");
                            prevouts = Some(self.read_string_array());
                        }
                        "index" => {
                            assert!(input_index.is_none(), "duplicate case field {key}");
                            input_index = Some(self.read_usize());
                        }
                        "flags" => {
                            assert!(flags.is_none(), "duplicate case field {key}");
                            let raw_flags = self.read_string();
                            flags = Some(asset_flags(&raw_flags));
                        }
                        "final" => {
                            assert!(is_final.is_none(), "duplicate case field {key}");
                            is_final = Some(self.read_bool());
                        }
                        "success" => {
                            assert!(success.is_none(), "duplicate case field {key}");
                            success = Some(self.read_spend());
                        }
                        "failure" => {
                            assert!(failure.is_none(), "duplicate case field {key}");
                            failure = Some(self.read_spend());
                        }
                        "comment" => {
                            assert!(label.is_none(), "duplicate case field {key}");
                            label = Some(self.read_string());
                        }
                        other => panic!("unexpected case field {other}"),
                    }
                    assert!(self.position > position_before);
                    match self.peek() {
                        Some(b',') => self.position += 1,
                        Some(b'}') => break,
                        other => panic!("unexpected byte {other:?} in case at {}", self.position),
                    }
                }
            }
            self.expect(b'}');
            let prevouts = prevouts.expect("missing prevouts");
            let input_index = input_index.expect("missing index");
            assert!(
                input_index < prevouts.len(),
                "index {input_index} out of bounds for {} prevouts",
                prevouts.len()
            );
            let spends = crate::fixtures::script_assets::Spends::from_options(success, failure)
                .expect("case must have success or failure spend");
            ParsedAssetCase {
                transaction: transaction.expect("missing tx"),
                prevouts,
                input_index,
                flags: flags.expect("missing flags"),
                is_final: is_final.unwrap_or(false),
                spends,
                label: label.unwrap_or_default(),
            }
        }

        fn read_cases(&mut self) -> Vec<ParsedAssetCase> {
            self.expect(b'[');
            let mut cases = Vec::new();
            if self.peek() == Some(b']') {
                self.position += 1;
                return cases;
            }
            loop {
                let position_before = self.position;
                cases.push(self.read_case());
                assert!(self.position > position_before);
                match self.peek() {
                    Some(b',') => self.position += 1,
                    Some(b']') => {
                        self.position += 1;
                        return cases;
                    }
                    other => {
                        panic!(
                            "unexpected byte {other:?} in root array at {}",
                            self.position
                        )
                    }
                }
            }
        }
    }

    #[test]
    fn script_assets_flag_matrix_and_json_reader() {
        let all = all_consensus_flags();
        assert_eq!(all.len(), CONSENSUS_FLAGS_COUNT);
        for (index, &a) in all.iter().enumerate() {
            assert!(a.contains(a));
            for &b in &all[index + 1..] {
                assert_ne!(a, b);
                assert!(!(b.contains(a) && a.contains(b)));
            }
            for &b in &all {
                if b.contains(a) {
                    for &c in &all {
                        if c.contains(b) {
                            assert!(c.contains(a));
                        }
                    }
                }
            }
        }
        assert_eq!(all.iter().filter(|&&f| ALL.contains(f)).count(), 64);
        assert_eq!(all.iter().filter(|&&f| f.contains(ALL)).count(), 1);
        let pre_taproot =
            asset_flags("P2SH,DERSIG,CHECKLOCKTIMEVERIFY,CHECKSEQUENCEVERIFY,WITNESS,NULLDUMMY");
        assert_eq!(all.iter().filter(|&&f| pre_taproot.contains(f)).count(), 48);
        assert_eq!(all.iter().filter(|&&f| f.contains(pre_taproot)).count(), 2);
        assert_eq!(asset_flags("NONE"), NONE);
        assert_eq!(all.iter().filter(|&&f| NONE.contains(f)).count(), 1);
        assert_eq!(all.iter().filter(|&&f| f.contains(NONE)).count(), 64);

        let sample = [
            &br#"[
            {
                "tx": "0100",
                "prevouts": ["aa", "bb"],
                "index": 1,
                "success": {"scriptSig": "51", "witness": ["01", ""]},
                "failure": {"scriptSig": "", "witness": []},
                "flags": "P2SH,WITNESS,TAPROOT",
                "final": true,
                "comment": "a\"b\\c\/d\b\f\n\r\t\u0041caf"#[..],
            &[0xc3, 0xa9],
            &br#"\uD83D\uDE00"
            },
            {
                "tx": "0200",
                "prevouts": ["cc"],
                "index": 0,
                "success": {"scriptSig": "", "witness": []},
                "flags": "NONE",
                "final": false
            },
            {
                "tx": "0300",
                "prevouts": ["dd"],
                "index": 0,
                "failure": {"scriptSig": "00", "witness": []},
                "flags": "P2SH"
            }
        ]"#[..],
        ]
        .concat();
        let cases = JsonReader::parse_cases(&sample);
        assert_eq!(cases.len(), 3);
        assert_eq!(cases[0].transaction, "0100");
        assert_eq!(cases[0].prevouts, vec!["aa", "bb"]);
        assert_eq!(cases[0].input_index, 1);
        assert_eq!(
            cases[0].flags,
            super::ScriptFlags {
                redeem: super::Redeem::P2shWitnessAndTaproot,
                ..NONE
            }
        );
        assert!(cases[0].is_final);
        assert_eq!(
            cases[0].spends,
            crate::fixtures::script_assets::Spends::Both {
                success: JsonSpend {
                    script_sig: "51".to_string(),
                    witness: vec!["01".to_string(), String::new()],
                },
                failure: JsonSpend {
                    script_sig: String::new(),
                    witness: Vec::new(),
                },
            }
        );
        assert_eq!(
            cases[0].label,
            "a\"b\\c/d\u{0008}\u{000c}\n\r\tAcaf\u{00e9}\u{1f600}"
        );
        assert!(!cases[1].is_final);
        assert_eq!(cases[1].flags, NONE);
        assert_eq!(
            cases[1].spends,
            crate::fixtures::script_assets::Spends::Success(JsonSpend {
                script_sig: String::new(),
                witness: Vec::new(),
            })
        );
        assert_eq!(cases[1].label, "");
        assert!(!cases[2].is_final);
        assert_eq!(cases[2].flags, P2SH);
        assert_eq!(
            cases[2].spends,
            crate::fixtures::script_assets::Spends::Failure(JsonSpend {
                script_sig: "00".to_string(),
                witness: Vec::new(),
            })
        );
        assert!(JsonReader::parse_cases(b"[]").is_empty());

        let invalid_inputs: [&[u8]; 13] = [
            br#"[{"tx":"0100","prevouts":["aa"],"index":0,"flags":"NONE"}]"#,
            br#"[{"tx":"0100","tx":"0200","prevouts":["aa"],"index":0,"flags":"NONE","success":{"scriptSig":"","witness":[]}}]"#,
            br#"[{"tx":"0100","prevouts":["aa"],"index":0,"flags":"NONE","final":true,"final":false,"success":{"scriptSig":"","witness":[]}}]"#,
            br#"[{"tx":"0100","prevouts":["aa"],"index":0,"flags":"NONE","success":{"scriptSig":"","scriptSig":"51","witness":[]}}]"#,
            br#"[] trailing"#,
            br#"[{"tx":"0100","prevouts":["aa"],"index":01,"flags":"NONE","success":{"scriptSig":"","witness":[]}}]"#,
            br#"[{"tx":"0100","prevouts":["aa"],"index":1,"flags":"NONE","success":{"scriptSig":"","witness":[]}}]"#,
            b"[{\"tx\":\"0100\",\"prevouts\":[\"aa\"],\"index\":0,\"flags\":\"NONE\",\"comment\":\"\x01\",\"success\":{\"scriptSig\":\"\",\"witness\":[]}}]",
            br#"[{"tx":"0100","prevouts":["aa"],"index":0,"flags":"NONE","comment":"\uD83D","success":{"scriptSig":"","witness":[]}}]"#,
            br#"[{"tx":"0100","prevouts":["aa"],"index":0,"flags":"NONE","comment":"\uDC00","success":{"scriptSig":"","witness":[]}}]"#,
            br#"[{"tx":"0100","prevouts":["aa"],"index":0,"flags":"NONE","comment":"\u+041","success":{"scriptSig":"","witness":[]}}]"#,
            br#"[{"tx":"0100","prevouts":["aa"],"index":0,"flags":"BOGUS","success":{"scriptSig":"","witness":[]}}]"#,
            br#"[{"tx":"0100"#,
        ];
        for invalid in invalid_inputs {
            assert!(
                std::panic::catch_unwind(|| JsonReader::parse_cases(invalid)).is_err(),
                "{}",
                String::from_utf8_lossy(invalid)
            );
        }
    }

    #[test]
    fn script_assets_bounded_corpus() {
        let all_flags = all_consensus_flags();
        assert!(!crate::fixtures::script_assets::CASES.is_empty());
        for (case_index, case) in crate::fixtures::script_assets::CASES.iter().enumerate() {
            let spends = case.spends.map(|spend| ScriptAssetSpend {
                script_sig: crate::fixtures::hex(spend.script_sig),
                witness: decode_witness(spend.witness),
            });
            let label = format!("#{case_index} {}", case.label);
            let parsed_case = ScriptAssetCase::decode(
                case.tx,
                case.prevouts,
                case.index,
                case.flags,
                case.is_final,
                spends,
                label,
            );
            run_script_asset_case(parsed_case, &all_flags);
        }
    }

    #[test]
    fn script_assets_json_corpus() {
        let Some(path) = std::env::var_os("SCRIPT_ASSETS_JSON") else {
            return;
        };
        let raw = std::fs::read(&path).unwrap();
        let cases = JsonReader::parse_cases(&raw);
        assert!(!cases.is_empty());
        let all_flags = all_consensus_flags();
        for (case_index, case) in cases.into_iter().enumerate() {
            let spends = case.spends.map(|spend| {
                let items: Vec<Vec<u8>> = spend
                    .witness
                    .iter()
                    .map(|item| crate::fixtures::hex(item))
                    .collect();
                ScriptAssetSpend {
                    script_sig: crate::fixtures::hex(&spend.script_sig),
                    witness: witness(&items),
                }
            });
            let label = format!("#{case_index} {}", case.label);
            let parsed_case = ScriptAssetCase::decode(
                &case.transaction,
                &case.prevouts,
                case.input_index,
                case.flags,
                case.is_final,
                spends,
                label,
            );
            run_script_asset_case(parsed_case, &all_flags);
        }
    }

    #[test]
    fn write_script_code_preserves_codeseparator_inside_push_data_and_truncates_malformed_tail() {
        let written = |script_code: &[u8]| {
            let mut out = Vec::new();
            let bounded = super::bounded_script::BoundedScript::new(script_code).unwrap();
            super::write_script_code(bounded, |chunk| out.extend_from_slice(chunk));
            out
        };
        let separator = super::OP_CODESEPARATOR;
        assert_eq!(written(&[]), [0]);
        assert_eq!(
            written(&[super::OP_1, 1, separator, super::OP_16]),
            [4, super::OP_1, 1, separator, super::OP_16]
        );
        assert_eq!(
            written(&[
                super::OP_1,
                separator,
                super::OP_PUSHDATA1,
                2,
                separator,
                0xaa,
                separator,
                super::OP_16,
            ]),
            [
                6,
                super::OP_1,
                super::OP_PUSHDATA1,
                2,
                separator,
                0xaa,
                super::OP_16,
            ]
        );
        assert_eq!(written(&[super::OP_1, 2, 0xaa]), [3, super::OP_1, 2]);
        assert_eq!(
            written(&[1, separator, super::OP_PUSHDATA1, 2, 0xbb]),
            [5, 1, separator, super::OP_PUSHDATA1, 2]
        );
    }

    #[test]
    fn find_and_delete_borrows_on_no_match_and_enforces_const_scriptcode() {
        let short_script = [super::OP_1, super::OP_16];
        let long_data = super::element::Element::new(&[0xaa; 32]).unwrap();
        let borrowed_short = super::find_and_delete(
            super::bounded_script::BoundedScript::new(&short_script).unwrap(),
            &long_data,
        );
        assert!(matches!(borrowed_short, super::ScriptCode::Borrowed(_)));
        assert_eq!(borrowed_short.as_bounded().as_slice(), short_script);

        let byte = super::element::Element::from_array([0xab]);
        let no_match_script = [super::OP_1, 1, 0xcd, super::OP_PUSHDATA1];
        let borrowed_no_match = super::find_and_delete(
            super::bounded_script::BoundedScript::new(&no_match_script).unwrap(),
            &byte,
        );
        assert!(matches!(borrowed_no_match, super::ScriptCode::Borrowed(_)));
        assert_eq!(borrowed_no_match.as_bounded().as_slice(), no_match_script);

        let match_script = [super::OP_1, 1, 0xab, super::OP_16];
        let owned_match = super::find_and_delete(
            super::bounded_script::BoundedScript::new(&match_script).unwrap(),
            &byte,
        );
        assert!(matches!(owned_match, super::ScriptCode::Owned(_)));
        assert_eq!(
            owned_match.as_bounded().as_slice(),
            [super::OP_1, super::OP_16]
        );

        let mut const_flags = ALL;
        const_flags.policy.const_scriptcode = true;
        let ok = super::find_and_delete_signature(
            super::bounded_script::BoundedScript::new(&no_match_script).unwrap(),
            &byte,
            const_flags,
        );
        assert!(matches!(ok, Ok(super::ScriptCode::Borrowed(_))));
        let err = super::find_and_delete_signature(
            super::bounded_script::BoundedScript::new(&match_script).unwrap(),
            &byte,
            const_flags,
        );
        assert!(matches!(err, Err(super::ScriptError::SigFindAndDelete)));
    }

    #[test]
    fn legacy_multisig_verifies_without_match_and_respects_const_scriptcode_on_match() {
        let secrets: Vec<_> = (1u8..=3)
            .map(|k| secp256k1::SecretKey::from_secret_bytes([k; 32]).unwrap())
            .collect();
        let mut script_pubkey = vec![super::OP_1 + 1];
        for secret in &secrets {
            let pk = secp256k1::PublicKey::from_secret_key(secret).serialize();
            script_pubkey.extend_from_slice(&push_bytes(&pk));
        }
        script_pubkey.push(super::OP_1 + 2);
        script_pubkey.push(super::OP_CHECKMULTISIG);
        let dummy_tx = checked(core_spend(
            crate::transaction::Witness::default(),
            0,
            &[],
            &script_pubkey,
        ));
        let spent = [spent_output(0, &script_pubkey)];
        let precomputed = precompute(&dummy_tx, &spent);
        let spending = precomputed.spending_input(0).unwrap();
        let script_code = super::bounded_script::BoundedScript::new(&script_pubkey).unwrap();
        let digest =
            super::legacy_signature_hash(spending, script_code, u32::from(super::SIGHASH_ALL));
        let mut sigs = Vec::new();
        let mut script_sig = vec![super::OP_0];
        for secret in &secrets[0..2] {
            let sig = secp256k1::ecdsa::sign(secp256k1::Message::from_digest(digest), secret);
            let mut der = sig.serialize_der().to_vec();
            der.push(super::SIGHASH_ALL);
            script_sig.extend_from_slice(&push_bytes(&der));
            sigs.push(der);
        }
        let mut const_flags = ALL;
        const_flags.policy.const_scriptcode = true;
        assert_eq!(verify(&script_sig, &script_pubkey, const_flags), Ok(()));

        let mut script_with_embedded_sig = push_bytes(&sigs[0]);
        script_with_embedded_sig.push(super::OP_DROP);
        script_with_embedded_sig.extend_from_slice(&script_pubkey);
        assert_eq!(
            verify(&script_sig, &script_with_embedded_sig, const_flags),
            Err(super::ScriptError::SigFindAndDelete)
        );
    }

    #[test]
    fn standard_flags_contain_next_script_flags_across_networks_and_heights() {
        let networks = [
            crate::chainparams::Network::Mainnet,
            crate::chainparams::Network::Testnet4,
            crate::chainparams::Network::Signet,
            crate::chainparams::Network::Regtest,
        ];
        for network in networks {
            let mut heights = vec![1];
            for activation in [
                network.bip66_height().get(),
                network.segwit_height(),
                network.bip65_height().get(),
                network.csv_height().get(),
            ] {
                if activation > 1 {
                    heights.push(activation - 1);
                }
                if activation > 0 {
                    heights.push(activation);
                }
                heights.push(activation.saturating_add(1));
            }
            for height in heights {
                let height = std::num::NonZeroUsize::new(height).unwrap();
                let consensus = crate::chainparams::next_script_flags(network, height);
                assert!(super::ScriptFlags::STANDARD.contains(consensus));
                assert!(consensus.contains(consensus));
            }
        }
    }

    #[test]
    fn flags_without_one_policy_flag_do_not_contain_it() {
        assert!(EVERY.contains(EVERY));
        assert!(EVERY.contains(super::ScriptFlags::STANDARD));
        assert!(!super::ScriptFlags::STANDARD.contains(EVERY));
        assert!(EVERY.contains(ALL));
        assert!(!ALL.contains(EVERY));

        let policy_clears: [fn(&mut super::PolicyFlags); 14] = [
            |flags| flags.strictenc = false,
            |flags| flags.low_s = false,
            |flags| flags.sigpushonly = false,
            |flags| flags.minimaldata = false,
            |flags| flags.discourage_upgradable_nops = false,
            |flags| flags.cleanstack = false,
            |flags| flags.minimalif = false,
            |flags| flags.nullfail = false,
            |flags| flags.witness_pubkeytype = false,
            |flags| flags.const_scriptcode = false,
            |flags| flags.discourage_upgradable_witness_program = false,
            |flags| flags.discourage_upgradable_taproot_version = false,
            |flags| flags.discourage_op_success = false,
            |flags| flags.discourage_upgradable_pubkeytype = false,
        ];
        for clear in policy_clears {
            let mut reduced = EVERY;
            clear(&mut reduced.policy);
            assert!(!reduced.contains(EVERY));
            assert!(EVERY.contains(reduced));
            assert!(reduced.contains(reduced));
        }
    }

    fn legacy_15_of_20_multisig_fixture(
        extra_inputs: usize,
        extra_outputs: usize,
    ) -> (
        crate::transaction::CheckedRegularTransaction,
        Vec<crate::transaction::SpendableOutput>,
    ) {
        let secrets: Vec<_> = (1u8..=20)
            .map(|k| secp256k1::SecretKey::from_secret_bytes([k; 32]).unwrap())
            .collect();
        let mut script_pubkey = vec![super::OP_1 + 14];
        for secret in &secrets {
            let pk = secp256k1::PublicKey::from_secret_key(secret).serialize();
            script_pubkey.extend_from_slice(&push_bytes(&pk));
        }
        script_pubkey.extend_from_slice(&[1, 20, super::OP_CHECKMULTISIG]);
        let mut inputs = Vec::with_capacity(1 + extra_inputs);
        let mut spent_outputs = Vec::with_capacity(1 + extra_inputs);
        for i in 0..=extra_inputs {
            let mut txid = [0u8; 32];
            txid[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            inputs.push(tx_in(
                crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array(txid),
                    vout: 0,
                },
                &[],
            ));
            spent_outputs.push(spent_output(
                1000,
                if i == 0 {
                    &script_pubkey
                } else {
                    &[super::OP_1]
                },
            ));
        }
        let mut outputs = Vec::with_capacity(1 + extra_outputs);
        for _ in 0..=extra_outputs {
            outputs.push(crate::transaction::TxOut {
                value: 1000,
                script_pubkey: vec![super::OP_1],
            });
        }
        let unsigned = checked(
            crate::transaction::Transaction::new(1, inputs.clone(), outputs.clone(), 0).unwrap(),
        );
        let precomputed = precompute(&unsigned, &spent_outputs);
        let spending = precomputed.spending_input(0).unwrap();
        let script_code = super::bounded_script::BoundedScript::new(&script_pubkey).unwrap();
        let digest =
            super::legacy_signature_hash(spending, script_code, u32::from(super::SIGHASH_ALL));
        let mut script_sig = vec![super::OP_0];
        for secret in &secrets[0..15] {
            let sig = secp256k1::ecdsa::sign(secp256k1::Message::from_digest(digest), secret);
            let mut der = sig.serialize_der().to_vec();
            der.push(super::SIGHASH_ALL);
            script_sig.extend_from_slice(&push_bytes(&der));
        }
        inputs[0].script_sig = script_sig;
        let signed = checked(crate::transaction::Transaction::new(1, inputs, outputs, 0).unwrap());
        (signed, spent_outputs)
    }

    #[test]
    fn legacy_15_of_20_multisig_verifies_under_standard_and_legacy_flags() {
        let (tx, spent_outputs) = legacy_15_of_20_multisig_fixture(16, 16);
        let precomputed = precompute(&tx, &spent_outputs);
        let spending = precomputed.spending_input(0).unwrap();
        assert_eq!(
            super::verify_script(spending, super::ScriptFlags::STANDARD),
            Ok(())
        );
        assert_eq!(super::verify_script(spending, ALL), Ok(()));
    }

    #[test]
    #[ignore]
    fn benchmark_legacy_15_of_20_multisig() {
        let (tx, spent_outputs) = legacy_15_of_20_multisig_fixture(100, 100);
        let precomputed = precompute(&tx, &spent_outputs);
        let spending = precomputed.spending_input(0).unwrap();
        let iterations: u32 = 200;
        for _ in 0..10 {
            assert_eq!(
                super::verify_script(spending, super::ScriptFlags::STANDARD),
                Ok(())
            );
        }
        let start = std::time::Instant::now();
        for _ in 0..iterations {
            assert_eq!(
                super::verify_script(spending, super::ScriptFlags::STANDARD),
                Ok(())
            );
        }
        let elapsed = start.elapsed();
        eprintln!(
            "15-of-20 legacy multisig (101 inputs, 101 outputs): {iterations} iterations in {:?} ({:?}/iter)",
            elapsed,
            elapsed / iterations
        );
    }

    fn high_s_der(sig: secp256k1::ecdsa::Signature) -> Vec<u8> {
        const ORDER: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        let mut compact = sig.serialize_compact();
        let mut borrow: u16 = 0;
        for i in (0..32).rev() {
            let sub = u16::from(compact[32 + i]) + borrow;
            let ord = u16::from(ORDER[i]);
            if ord >= sub {
                compact[32 + i] = (ord - sub) as u8;
                borrow = 0;
            } else {
                compact[32 + i] = (ord + 256 - sub) as u8;
                borrow = 1;
            }
        }
        assert_eq!(borrow, 0);
        secp256k1::ecdsa::Signature::from_compact(&compact)
            .unwrap()
            .serialize_der()
            .to_vec()
    }

    #[test]
    fn prepared_signature_checks_encoding_and_reuses_low_s_signature() {
        let secret = secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap();
        let sig = secp256k1::ecdsa::sign(secp256k1::Message::from_digest([9; 32]), &secret);
        let mut low_s_bytes = sig.serialize_der().to_vec();
        low_s_bytes.push(super::SIGHASH_ALL);
        let low_s_elem = super::element::Element::new(&low_s_bytes).unwrap();
        let mut prepared =
            super::PreparedSignature::new(&low_s_elem, super::ScriptFlags::STANDARD).unwrap();
        assert_eq!(
            prepared,
            super::PreparedSignature::Parsed {
                signature: sig,
                hash_type: super::SIGHASH_ALL
            }
        );
        assert_eq!(prepared.resolve(), Some((sig, super::SIGHASH_ALL)));
        assert!(matches!(
            super::PreparedSignature::new(&low_s_elem, ALL),
            Ok(super::PreparedSignature::Unparsed { .. })
        ));

        let mut high_s_bytes = high_s_der(sig);
        high_s_bytes.push(super::SIGHASH_ALL);
        let high_s_elem = super::element::Element::new(&high_s_bytes).unwrap();
        assert_eq!(
            super::PreparedSignature::new(&high_s_elem, super::ScriptFlags::STANDARD),
            Err(super::ScriptError::SigHighS)
        );

        let bad_der_elem = super::element::Element::new(&[0x30, 0x01, super::SIGHASH_ALL]).unwrap();
        assert_eq!(
            super::PreparedSignature::new(&bad_der_elem, super::ScriptFlags::STANDARD),
            Err(super::ScriptError::SigDer)
        );

        let mut bad_hashtype_bytes = sig.serialize_der().to_vec();
        bad_hashtype_bytes.push(0x00);
        let bad_hashtype_elem = super::element::Element::new(&bad_hashtype_bytes).unwrap();
        assert_eq!(
            super::PreparedSignature::new(&bad_hashtype_elem, super::ScriptFlags::STANDARD),
            Err(super::ScriptError::SigHashType)
        );
    }

    #[test]
    fn prepared_signature_parses_lazily_and_caches_result() {
        let secret = secp256k1::SecretKey::from_secret_bytes([8; 32]).unwrap();
        let sig = secp256k1::ecdsa::sign(secp256k1::Message::from_digest([5; 32]), &secret);
        let empty_element = super::element::Element::new(&[]).unwrap();
        let mut empty =
            super::PreparedSignature::new(&empty_element, super::ScriptFlags::STANDARD).unwrap();
        assert!(matches!(empty, super::PreparedSignature::Invalid));
        assert_eq!(empty.resolve(), None);

        let mut high_bytes = high_s_der(sig);
        high_bytes.push(super::SIGHASH_NONE);
        let high_elem = super::element::Element::new(&high_bytes).unwrap();
        let mut lazy = super::PreparedSignature::new(&high_elem, ALL).unwrap();
        assert!(matches!(lazy, super::PreparedSignature::Unparsed { .. }));
        assert_eq!(lazy.resolve(), Some((sig, super::SIGHASH_NONE)));
        assert!(matches!(lazy, super::PreparedSignature::Parsed { .. }));
        assert_eq!(lazy.resolve(), Some((sig, super::SIGHASH_NONE)));

        let invalid_elem = super::element::Element::new(&[0x00, super::SIGHASH_ALL]).unwrap();
        let mut invalid = super::PreparedSignature::new(&invalid_elem, NONE).unwrap();
        assert!(matches!(invalid, super::PreparedSignature::Unparsed { .. }));
        assert_eq!(invalid.resolve(), None);
        assert!(matches!(invalid, super::PreparedSignature::Invalid));
        assert_eq!(invalid.resolve(), None);
    }

    #[test]
    fn sighash_cache_deduplicates_by_hash_type_up_to_multisig_limit() {
        let mut cache = super::SighashCache::new();
        let mut calls: usize = 0;
        for hash_type in 0..super::MULTISIG_PUBKEYS_COUNT_MAX as u8 {
            let expected = [hash_type.wrapping_add(1); 32];
            let first = cache.get_or_compute(hash_type, || {
                calls += 1;
                expected
            });
            assert_eq!(first, expected);
            assert_eq!(calls, usize::from(hash_type) + 1);
            let second = cache.get_or_compute(hash_type, || {
                calls += 1;
                [0xff; 32]
            });
            assert_eq!(second, expected);
            assert_eq!(calls, usize::from(hash_type) + 1);
        }
        for hash_type in (0..super::MULTISIG_PUBKEYS_COUNT_MAX as u8).rev() {
            let expected = [hash_type.wrapping_add(1); 32];
            let cached = cache.get_or_compute(hash_type, || {
                calls += 1;
                [0xff; 32]
            });
            assert_eq!(cached, expected);
        }
        assert_eq!(calls, super::MULTISIG_PUBKEYS_COUNT_MAX);
    }

    #[test]
    fn legacy_multisig_mixed_hash_types_invalid_pubkeys_and_unused_trailing_signature() {
        let secrets: Vec<_> = (11u8..=13)
            .map(|k| secp256k1::SecretKey::from_secret_bytes([k; 32]).unwrap())
            .collect();
        let pks: Vec<[u8; 33]> = secrets
            .iter()
            .map(|s| secp256k1::PublicKey::from_secret_key(s).serialize())
            .collect();
        let mut script_pubkey = vec![super::OP_1 + 2];
        script_pubkey.extend_from_slice(&push_bytes(&pks[0]));
        script_pubkey.extend_from_slice(&push_bytes(&[0x00, 0x01]));
        script_pubkey.extend_from_slice(&push_bytes(&pks[1]));
        script_pubkey.extend_from_slice(&push_bytes(&[0x02; 33]));
        script_pubkey.extend_from_slice(&push_bytes(&pks[2]));
        script_pubkey.extend_from_slice(&[super::OP_1 + 4, super::OP_CHECKMULTISIG]);

        let unsigned = checked(core_spend(
            crate::transaction::Witness::default(),
            0,
            &[],
            &script_pubkey,
        ));
        let spent = [spent_output(0, &script_pubkey)];
        let precomputed = precompute(&unsigned, &spent);
        let spending = precomputed.spending_input(0).unwrap();
        let script_code = super::bounded_script::BoundedScript::new(&script_pubkey).unwrap();

        let hash_types = [
            super::SIGHASH_ALL,
            super::SIGHASH_NONE,
            super::SIGHASH_SINGLE | super::SIGHASH_ANYONECANPAY,
        ];
        let mut script_sig = vec![super::OP_0];
        for (secret, &hash_type) in secrets.iter().zip(hash_types.iter()) {
            let digest = super::legacy_signature_hash(spending, script_code, u32::from(hash_type));
            let sig = secp256k1::ecdsa::sign(secp256k1::Message::from_digest(digest), secret);
            let mut der = sig.serialize_der().to_vec();
            der.push(hash_type);
            script_sig.extend_from_slice(&push_bytes(&der));
        }
        assert_eq!(verify(&script_sig, &script_pubkey, ALL), Ok(()));

        let mut two_of_three = vec![super::OP_1 + 1];
        for pk in &pks {
            two_of_three.extend_from_slice(&push_bytes(pk));
        }
        two_of_three.extend_from_slice(&[super::OP_1 + 2, super::OP_CHECKMULTISIG]);
        let wrong_secret = secp256k1::SecretKey::from_secret_bytes([99; 32]).unwrap();
        let wrong_sig =
            secp256k1::ecdsa::sign(secp256k1::Message::from_digest([1; 32]), &wrong_secret);
        let mut wrong_der = wrong_sig.serialize_der().to_vec();
        wrong_der.push(super::SIGHASH_ALL);
        let mut trailing_bad_script_sig = vec![super::OP_0];
        trailing_bad_script_sig.extend_from_slice(&push_bytes(&[0x30, 0x01]));
        trailing_bad_script_sig.extend_from_slice(&push_bytes(&wrong_der));
        assert_eq!(
            verify(
                &trailing_bad_script_sig,
                &two_of_three,
                core_flags("DERSIG")
            ),
            Err(super::ScriptError::EvalFalse)
        );
        assert_eq!(
            verify(
                &trailing_bad_script_sig,
                &two_of_three,
                super::ScriptFlags::STANDARD
            ),
            Err(super::ScriptError::SigNullFail)
        );
    }

    #[test]
    fn witness_v0_multisig_mixed_hash_types_and_standard_error_ordering() {
        let secrets: Vec<_> = (21u8..=24)
            .map(|k| secp256k1::SecretKey::from_secret_bytes([k; 32]).unwrap())
            .collect();
        let pks: Vec<[u8; 33]> = secrets
            .iter()
            .map(|s| secp256k1::PublicKey::from_secret_key(s).serialize())
            .collect();
        let mut witness_script = vec![super::OP_1 + 1];
        for pk in &pks {
            witness_script.extend_from_slice(&push_bytes(pk));
        }
        witness_script.extend_from_slice(&[super::OP_1 + 3, super::OP_CHECKMULTISIG]);
        let script_pubkey = p2wsh(&witness_script);

        let unsigned = checked(core_spend(
            crate::transaction::Witness::default(),
            1000,
            &[],
            &script_pubkey,
        ));
        let spent = [spent_output(1000, &script_pubkey)];
        let precomputed = precompute(&unsigned, &spent);
        let spending = precomputed.spending_input(0).unwrap();
        let script_code = super::bounded_script::BoundedScript::new(&witness_script).unwrap();

        let sign_v0 = |secret: &secp256k1::SecretKey, hash_type: u8| -> Vec<u8> {
            let digest =
                super::witness_v0_signature_hash(spending, script_code, u32::from(hash_type));
            let sig = secp256k1::ecdsa::sign(secp256k1::Message::from_digest(digest), secret);
            let mut der = sig.serialize_der().to_vec();
            der.push(hash_type);
            der
        };
        let sig0 = sign_v0(&secrets[0], super::SIGHASH_ALL);
        let sig1 = sign_v0(
            &secrets[1],
            super::SIGHASH_NONE | super::SIGHASH_ANYONECANPAY,
        );
        let valid_witness = vec![
            Vec::new(),
            sig0.clone(),
            sig1.clone(),
            witness_script.clone(),
        ];
        assert_eq!(
            verify_with_witness(
                &valid_witness,
                1000,
                &[],
                &script_pubkey,
                super::ScriptFlags::STANDARD
            ),
            Ok(())
        );
        assert_eq!(
            verify_with_witness(&valid_witness, 1000, &[], &script_pubkey, ALL),
            Ok(())
        );

        let uncompressed_pk =
            secp256k1::PublicKey::from_secret_key(&secrets[0]).serialize_uncompressed();
        let mut uncompressed_script = vec![super::OP_1];
        uncompressed_script.extend_from_slice(&push_bytes(&uncompressed_pk));
        uncompressed_script.extend_from_slice(&push_bytes(&pks[1]));
        uncompressed_script.extend_from_slice(&[super::OP_1 + 1, super::OP_CHECKMULTISIG]);
        let unc_spk = p2wsh(&uncompressed_script);

        let mut invalid_key_first = vec![super::OP_1];
        invalid_key_first.extend_from_slice(&push_bytes(&uncompressed_pk));
        invalid_key_first.extend_from_slice(&[super::OP_1, super::OP_CHECKMULTISIG]);
        let invalid_key_program = p2wsh(&invalid_key_first);

        let bad_der = vec![0x30, 0x01, super::SIGHASH_ALL];
        assert_eq!(
            verify_with_witness(
                &[Vec::new(), bad_der, invalid_key_first.clone()],
                1000,
                &[],
                &invalid_key_program,
                super::ScriptFlags::STANDARD
            ),
            Err(super::ScriptError::SigDer)
        );

        let sample_sig =
            secp256k1::ecdsa::sign(secp256k1::Message::from_digest([3; 32]), &secrets[0]);
        let mut high_s = high_s_der(sample_sig);
        high_s.push(0x00);
        assert_eq!(
            verify_with_witness(
                &[Vec::new(), high_s, invalid_key_first.clone()],
                1000,
                &[],
                &invalid_key_program,
                super::ScriptFlags::STANDARD
            ),
            Err(super::ScriptError::SigHighS)
        );

        let mut bad_ht = sample_sig.serialize_der().to_vec();
        bad_ht.push(0x00);
        assert_eq!(
            verify_with_witness(
                &[Vec::new(), bad_ht, invalid_key_first],
                1000,
                &[],
                &invalid_key_program,
                super::ScriptFlags::STANDARD
            ),
            Err(super::ScriptError::SigHashType)
        );

        let mut valid_nonmatching = sample_sig.serialize_der().to_vec();
        valid_nonmatching.push(super::SIGHASH_ALL);
        assert_eq!(
            verify_with_witness(
                &[Vec::new(), valid_nonmatching.clone(), uncompressed_script],
                1000,
                &[],
                &unc_spk,
                super::ScriptFlags::STANDARD
            ),
            Err(super::ScriptError::WitnessPubkeyType)
        );

        let fail_witness = vec![
            Vec::new(),
            valid_nonmatching.clone(),
            valid_nonmatching,
            witness_script,
        ];
        assert_eq!(
            verify_with_witness(
                &fail_witness,
                1000,
                &[],
                &script_pubkey,
                super::ScriptFlags::STANDARD
            ),
            Err(super::ScriptError::SigNullFail)
        );
    }
}

use std::num::NonZeroUsize;

use bitcoin_hashes::{Hash, HashEngine};

pub(crate) const DESCRIPTOR_LENGTH_MAX: usize = 16_384;

pub(crate) const DESCRIPTOR_DEPTH_MAX: usize = 32;

pub(crate) const DESCRIPTOR_RANGE_MAX: u32 = 100_000;

pub(crate) const DESCRIPTOR_DEFAULT_RANGE_END: u32 = 1_000;

pub(crate) const DESCRIPTOR_SCRIPTS_TOTAL_MAX: usize = 250_000;

pub(crate) const DESCRIPTOR_KEYS_TOTAL_MAX: usize = 250_000;

pub(crate) const DERIVATION_PATH_DEPTH_MAX: usize = 128;

pub(crate) const MULTISIG_KEYS_MAX: usize = 20;

pub(crate) const MULTISIG_BARE_KEYS_MAX: usize = 3;

pub(crate) const MULTISIG_P2SH_REDEEM_BYTES_MAX: usize = 520;

pub(crate) const BIP32_HARDENED_BIT: u32 = 0x8000_0000;

const DESCRIPTOR_CHARSET: &[u8; 95] =
    b"0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";

const DESCRIPTOR_CHECKSUM_LENGTH: usize = 8;

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const BASE58_CHECKSUM_LEN: usize = 4;

const XKEY_SERIALIZED_LEN: usize = 78;

const XPUB_MAINNET_VERSION: [u8; 4] = [0x04, 0x88, 0xB2, 0x1E];
const XPRV_MAINNET_VERSION: [u8; 4] = [0x04, 0x88, 0xAD, 0xE4];
const TPUB_TESTNET_VERSION: [u8; 4] = [0x04, 0x35, 0x87, 0xCF];
const TPRV_TESTNET_VERSION: [u8; 4] = [0x04, 0x35, 0x83, 0x94];

const WIF_MAINNET_PREFIX: u8 = 0x80;
const WIF_TESTNET_PREFIX: u8 = 0xEF;

const TAPROOT_LEAF_VERSION: u8 = crate::script::TAPROOT_LEAF_TAPSCRIPT;

const TAP_LEAF_TAG: bitcoin_hashes::sha256::Midstate =
    bitcoin_hashes::sha256::Midstate::hash_tag(b"TapLeaf");

const TAP_BRANCH_TAG: bitcoin_hashes::sha256::Midstate =
    bitcoin_hashes::sha256::Midstate::hash_tag(b"TapBranch");

const TAP_TWEAK_TAG: bitcoin_hashes::sha256::Midstate =
    bitcoin_hashes::sha256::Midstate::hash_tag(b"TapTweak");

const _: () = assert!(DESCRIPTOR_LENGTH_MAX == 16_384);
const _: () = assert!(DESCRIPTOR_DEPTH_MAX == 32);
const _: () = assert!(DESCRIPTOR_DEPTH_MAX <= 128);
const _: () = assert!(DESCRIPTOR_RANGE_MAX <= 1_000_000);
const _: () = assert!(DESCRIPTOR_DEFAULT_RANGE_END <= DESCRIPTOR_RANGE_MAX);
const _: () = assert!(DESCRIPTOR_SCRIPTS_TOTAL_MAX >= DESCRIPTOR_RANGE_MAX as usize);
const _: () = assert!(DERIVATION_PATH_DEPTH_MAX == 128);
const _: () = assert!(MULTISIG_BARE_KEYS_MAX < MULTISIG_KEYS_MAX);
const _: () = assert!(MULTISIG_KEYS_MAX == 20);
const _: () = assert!(XKEY_SERIALIZED_LEN == 78);
const _: () = assert!(TAPROOT_LEAF_VERSION & 1 == 0);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DescriptorError {
    TooLong { len: usize, max: usize },
    Empty,
    InvalidCharacter { byte: u8, offset: usize },
    MissingChecksum,
    InvalidChecksumLength,
    InvalidChecksum { provided: String, expected: String },
    InvalidSyntax(String),
    NestingTooDeep { max: usize },
    InvalidKey(String),
    InvalidAddress(String),
    InvalidScript(String),
    InvalidRange(String),
    RangeTooLarge { span: u64, max: u32 },
    ScriptBudgetExceeded { requested: usize, max: usize },
    TooManyScanObjects { count: usize, max: usize },
    HardenedDerivationWithPubkey,
    DerivationFailed,
    NoAddress,
}

impl std::fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong { len, max } => {
                write!(f, "Descriptor length {len} exceeds maximum of {max} bytes")
            }
            Self::Empty => write!(f, "Descriptor is empty"),
            Self::InvalidCharacter { byte, offset } => {
                write!(
                    f,
                    "Invalid character byte 0x{byte:02x} in descriptor at byte offset {offset}"
                )
            }
            Self::MissingChecksum => write!(f, "Missing checksum"),
            Self::InvalidChecksumLength => {
                write!(f, "Expected 8 character checksum")
            }
            Self::InvalidChecksum { provided, expected } => {
                write!(
                    f,
                    "Provided checksum '{provided}' does not match computed checksum '{expected}'"
                )
            }
            Self::InvalidSyntax(message) => write!(f, "{message}"),
            Self::NestingTooDeep { max } => {
                write!(f, "Descriptor nesting depth exceeds maximum of {max}")
            }
            Self::InvalidKey(message) => write!(f, "{message}"),
            Self::InvalidAddress(message) => write!(f, "{message}"),
            Self::InvalidScript(message) => write!(f, "{message}"),
            Self::InvalidRange(message) => write!(f, "{message}"),
            Self::RangeTooLarge { span, max } => {
                write!(f, "Range span {span} exceeds maximum of {max}")
            }
            Self::ScriptBudgetExceeded { requested, max } => {
                write!(
                    f,
                    "Descriptor expansion requires {requested} scripts, exceeding limit of {max}"
                )
            }
            Self::TooManyScanObjects { count, max } => {
                write!(f, "Scan object count {count} exceeds maximum of {max}")
            }
            Self::HardenedDerivationWithPubkey => {
                write!(f, "Cannot derive hardened child from extended public key")
            }
            Self::DerivationFailed => write!(f, "Key derivation failed"),
            Self::NoAddress => write!(f, "Descriptor does not have a corresponding address"),
        }
    }
}

impl std::error::Error for DescriptorError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SingleScriptError {
    Ranged,
    Descriptor(DescriptorError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DerivationRange {
    start: u32,
    end: u32,
}

impl DerivationRange {
    pub(crate) fn new(start: u32, end: u32) -> Result<Self, DescriptorError> {
        if start >= BIP32_HARDENED_BIT || end >= BIP32_HARDENED_BIT {
            return Err(DescriptorError::InvalidRange(String::from(
                "Range endpoints must be less than 2^31",
            )));
        }
        if start > end {
            return Err(DescriptorError::InvalidRange(String::from(
                "Range specified as [begin,end] must not have begin after end",
            )));
        }
        let span = u64::from(end) - u64::from(start) + 1;
        if span > u64::from(DESCRIPTOR_RANGE_MAX) {
            return Err(DescriptorError::RangeTooLarge {
                span,
                max: DESCRIPTOR_RANGE_MAX,
            });
        }
        let range = Self { start, end };
        assert!(range.count() >= 1);
        assert!(range.count() <= usize::try_from(DESCRIPTOR_RANGE_MAX).expect("fits in usize"));
        Ok(range)
    }

    pub(crate) fn default_scan() -> Self {
        Self::new(0, DESCRIPTOR_DEFAULT_RANGE_END).expect("default scan range is valid")
    }

    pub(crate) fn start(self) -> u32 {
        self.start
    }

    pub(crate) fn end(self) -> u32 {
        self.end
    }

    pub(crate) fn count(self) -> usize {
        assert!(self.start <= self.end);
        let span = u64::from(self.end) - u64::from(self.start) + 1;
        usize::try_from(span).expect("validated range count fits in usize")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DescriptorInfo {
    pub(crate) descriptor: String,
    pub(crate) checksum: String,
    pub(crate) isrange: bool,
    pub(crate) issolvable: bool,
    pub(crate) hasprivatekeys: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyOriginInfo {
    pub(crate) fingerprint: [u8; 4],
    pub(crate) path: Vec<u32>,
}

type TapBip32Derivation = ([u8; 32], Vec<[u8; 32]>, KeyOriginInfo);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExpandedScript {
    pub(crate) script_pubkey: Vec<u8>,
    pub(crate) descriptor: String,
    pub(crate) redeem_script: Option<Vec<u8>>,
    pub(crate) witness_script: Option<Vec<u8>>,
    pub(crate) bip32_derivations: Vec<(Vec<u8>, KeyOriginInfo)>,
    pub(crate) tap_internal_key: Option<[u8; 32]>,
    pub(crate) tap_merkle_root: Option<[u8; 32]>,
    pub(crate) tap_tree: Option<Vec<(u8, u8, Vec<u8>)>>,
    pub(crate) tap_leaf_scripts: Vec<(Vec<u8>, Vec<u8>, u8)>,
    pub(crate) tap_bip32_derivations: Vec<TapBip32Derivation>,
}

impl ExpandedScript {
    pub(crate) fn merge_solving_data(&mut self, other: Self) {
        assert_eq!(self.script_pubkey, other.script_pubkey);
        if self.tap_internal_key.is_none() && other.tap_internal_key.is_some() {
            *self = other;
            return;
        }
        if self.redeem_script.is_none() {
            self.redeem_script = other.redeem_script;
        }
        if self.witness_script.is_none() {
            self.witness_script = other.witness_script;
        }
        for (key, origin) in other.bip32_derivations {
            if !self
                .bip32_derivations
                .iter()
                .any(|(known, _)| *known == key)
            {
                self.bip32_derivations.push((key, origin));
            }
        }
        merge_tap_bip32_derivations(&mut self.tap_bip32_derivations, other.tap_bip32_derivations);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyContext {
    Legacy,
    Segwit,
    Taproot,
}

impl KeyContext {
    fn allows_uncompressed(self) -> bool {
        matches!(self, Self::Legacy)
    }

    fn allows_xonly(self) -> bool {
        matches!(self, Self::Taproot)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PubWildcard {
    None,
    Unhardened,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrivWildcard {
    None,
    Unhardened,
    Hardened,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExtendedKeyNetwork {
    Mainnet,
    Testnet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExtendedPubKey {
    network: ExtendedKeyNetwork,
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
    chain_code: [u8; 32],
    public_key: secp256k1::PublicKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExtendedPrivKey {
    network: ExtendedKeyNetwork,
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
    chain_code: [u8; 32],
    secret_key: secp256k1::SecretKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SingleKey {
    Public(secp256k1::PublicKey),
    Private(secp256k1::SecretKey),
}

impl SingleKey {
    fn public_key(&self) -> secp256k1::PublicKey {
        match self {
            Self::Public(key) => *key,
            Self::Private(secret) => secp256k1::PublicKey::from_secret_key(secret),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum KeyMaterial {
    Single {
        key: SingleKey,
        compressed: bool,
    },
    XOnlyPubKey {
        key: secp256k1::XOnlyPublicKey,
    },
    ExtendedPub {
        key: ExtendedPubKey,
        path: Vec<u32>,
        wildcard: PubWildcard,
    },
    ExtendedPriv {
        key: ExtendedPrivKey,
        path: Vec<u32>,
        wildcard: PrivWildcard,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyExpression {
    origin: Option<KeyOriginInfo>,
    material: KeyMaterial,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MultiSpec {
    threshold: NonZeroUsize,
    keys: Vec<KeyExpression>,
    sorted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum WshInner {
    Pk(KeyExpression),
    Pkh(KeyExpression),
    Multi(MultiSpec),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ShInner {
    Pk(KeyExpression),
    Pkh(KeyExpression),
    Wpkh(KeyExpression),
    Wsh(WshInner),
    Multi(MultiSpec),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TapTreeNode {
    Leaf(KeyExpression),
    Branch { left: usize, right: usize },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TapTree {
    nodes: Vec<TapTreeNode>,
    root: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TopDescriptor {
    Pk(KeyExpression),
    Pkh(KeyExpression),
    Wpkh(KeyExpression),
    Sh(ShInner),
    Wsh(WshInner),
    Multi(MultiSpec),
    Tr {
        internal_key: KeyExpression,
        tree: Option<TapTree>,
    },
    Addr {
        address: String,
        script_pubkey: Vec<u8>,
    },
    Raw(Vec<u8>),
    Combo(KeyExpression),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Descriptor {
    expr: TopDescriptor,
    input_checksum: String,
    has_checksum: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DerivedKey {
    Compressed([u8; 33], [u8; 32]),
    Uncompressed([u8; 65], [u8; 32]),
    XOnly([u8; 32]),
}

impl DerivedKey {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Compressed(bytes, _) => bytes.as_slice(),
            Self::Uncompressed(bytes, _) => bytes.as_slice(),
            Self::XOnly(bytes) => bytes.as_slice(),
        }
    }

    fn xonly(&self) -> [u8; 32] {
        match self {
            Self::Compressed(_, xonly) | Self::Uncompressed(_, xonly) | Self::XOnly(xonly) => {
                *xonly
            }
        }
    }

    fn is_compressed(&self) -> bool {
        matches!(self, Self::Compressed(_, _))
    }
}

pub(crate) fn descriptor_checksum(descriptor: &str) -> Result<String, DescriptorError> {
    let mut checksum = 1u64;
    for (chunk_index, chunk) in descriptor.as_bytes().chunks(3).enumerate() {
        let mut group = 0u64;
        for (symbol_index, symbol) in chunk.iter().enumerate() {
            let Some(position) = DESCRIPTOR_CHARSET.iter().position(|byte| byte == symbol) else {
                return Err(DescriptorError::InvalidCharacter {
                    byte: *symbol,
                    offset: chunk_index * 3 + symbol_index,
                });
            };
            let pos = u64::try_from(position).expect("descriptor charset length fits in u64");
            checksum = checksum_step(checksum, pos % 32);
            group = group * 3 + pos / 32;
        }
        assert!(group < 32);
        checksum = checksum_step(checksum, group);
    }
    for _ in 0..DESCRIPTOR_CHECKSUM_LENGTH {
        checksum = checksum_step(checksum, 0);
    }
    checksum ^= 1;
    let mut out = String::with_capacity(DESCRIPTOR_CHECKSUM_LENGTH);
    for index in (0..DESCRIPTOR_CHECKSUM_LENGTH).rev() {
        let [value, ..] = ((checksum >> (5 * index)) & 0x1f).to_le_bytes();
        out.push(char::from(
            crate::address::BECH32_CHARSET[usize::from(value)],
        ));
    }
    assert_eq!(out.len(), DESCRIPTOR_CHECKSUM_LENGTH);
    Ok(out)
}

pub(crate) fn with_checksum(mut descriptor: String) -> String {
    let checksum =
        descriptor_checksum(&descriptor).expect("canonical descriptor uses valid charset");
    assert_eq!(checksum.len(), DESCRIPTOR_CHECKSUM_LENGTH);
    descriptor.push('#');
    descriptor.push_str(&checksum);
    descriptor
}

fn checksum_step(checksum: u64, value: u64) -> u64 {
    assert!(value < 32);
    let top = checksum >> 35;
    let shifted = ((checksum & 0x07_ffff_ffff) << 5) + value;
    [
        0xf5_dee5_1989,
        0xa9_fdca_3312,
        0x1b_ab10_e32d,
        0x37_06b1_677a,
        0x64_4d62_6ffd,
    ]
    .into_iter()
    .enumerate()
    .filter(|(bit, _)| (top >> bit) & 1 == 1)
    .fold(shifted, |next, (_, generator)| next ^ generator)
}

fn split_and_verify_checksum(
    input: &str,
    require_checksum: bool,
) -> Result<(&str, String, bool), DescriptorError> {
    if input.is_empty() {
        return Err(DescriptorError::Empty);
    }
    if input.len() > DESCRIPTOR_LENGTH_MAX {
        return Err(DescriptorError::TooLong {
            len: input.len(),
            max: DESCRIPTOR_LENGTH_MAX,
        });
    }
    match input.split_once('#') {
        None => {
            if require_checksum {
                return Err(DescriptorError::MissingChecksum);
            }
            let checksum = descriptor_checksum(input)?;
            assert_eq!(checksum.len(), DESCRIPTOR_CHECKSUM_LENGTH);
            Ok((input, checksum, false))
        }
        Some((body, provided)) => {
            if body.is_empty() {
                return Err(DescriptorError::Empty);
            }
            if provided.contains('#') {
                return Err(DescriptorError::InvalidSyntax(String::from(
                    "Multiple '#' symbols in descriptor",
                )));
            }
            if provided.len() != DESCRIPTOR_CHECKSUM_LENGTH {
                return Err(DescriptorError::InvalidChecksumLength);
            }
            let expected = descriptor_checksum(body)?;
            if provided != expected {
                for (index, byte) in provided.bytes().enumerate() {
                    if !crate::address::BECH32_CHARSET.contains(&byte) {
                        return Err(DescriptorError::InvalidCharacter {
                            byte,
                            offset: body.len() + 1 + index,
                        });
                    }
                }
                return Err(DescriptorError::InvalidChecksum {
                    provided: provided.to_owned(),
                    expected,
                });
            }
            assert_eq!(expected.len(), DESCRIPTOR_CHECKSUM_LENGTH);
            Ok((body, expected, true))
        }
    }
}

fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = bitcoin_hashes::sha256::Hash::hash(data);
    bitcoin_hashes::ripemd160::Hash::hash(sha.as_byte_array()).to_byte_array()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    bitcoin_hashes::sha256::Hash::hash(data).to_byte_array()
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut engine =
        bitcoin_hashes::hmac::HmacEngine::<bitcoin_hashes::sha512::HashEngine>::new(key);
    engine.input(data);
    engine.finalize().to_byte_array()
}

fn base58check_decode(input: &str, max_payload_len: usize) -> Option<Vec<u8>> {
    assert!(max_payload_len > 0);
    if input.is_empty() || input.len() > (max_payload_len + BASE58_CHECKSUM_LEN) * 2 {
        return None;
    }
    let bytes = input.as_bytes();
    let max_bytes = max_payload_len + BASE58_CHECKSUM_LEN;
    let mut decoded = vec![0u8; max_bytes];
    for symbol in bytes {
        let digit = BASE58_ALPHABET.iter().position(|byte| byte == symbol)?;
        let mut carry = u32::try_from(digit).expect("base58 digit fits in u32");
        for slot in decoded.iter_mut().rev() {
            carry += u32::from(*slot) * 58;
            *slot = carry.to_le_bytes()[0];
            carry >>= 8;
        }
        if carry != 0 {
            return None;
        }
    }
    let leading_ones = bytes.iter().take_while(|&&b| b == b'1').count();
    let first_non_zero = decoded
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(decoded.len());
    let mut full = Vec::with_capacity(leading_ones + (decoded.len() - first_non_zero));
    full.resize(leading_ones, 0u8);
    full.extend_from_slice(&decoded[first_non_zero..]);
    if full.len() < BASE58_CHECKSUM_LEN {
        return None;
    }
    let split = full.len() - BASE58_CHECKSUM_LEN;
    let (payload, checksum) = full.split_at(split);
    if payload.len() > max_payload_len {
        return None;
    }
    let hash = bitcoin_hashes::sha256d::Hash::hash(payload).to_byte_array();
    if hash[..BASE58_CHECKSUM_LEN] != *checksum {
        return None;
    }
    assert!(payload.len() <= max_payload_len);
    Some(payload.to_vec())
}

fn base58check_encode(payload: &[u8]) -> String {
    assert!(!payload.is_empty());
    let hash = bitcoin_hashes::sha256d::Hash::hash(payload).to_byte_array();
    let mut data = Vec::with_capacity(payload.len() + BASE58_CHECKSUM_LEN);
    data.extend_from_slice(payload);
    data.extend_from_slice(&hash[..BASE58_CHECKSUM_LEN]);
    let leading_zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits = vec![0u8; data.len() * 138 / 100 + 2];
    for &byte in &data {
        let mut carry = u32::from(byte);
        for slot in digits.iter_mut().rev() {
            carry += u32::from(*slot) * 256;
            *slot = (carry % 58).to_le_bytes()[0];
            carry /= 58;
        }
        assert_eq!(carry, 0);
    }
    let first_non_zero = digits.iter().position(|&d| d != 0).unwrap_or(digits.len());
    let mut out = String::with_capacity(leading_zeros + (digits.len() - first_non_zero));
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &digit in &digits[first_non_zero..] {
        out.push(char::from(BASE58_ALPHABET[usize::from(digit)]));
    }
    assert!(!out.is_empty());
    out
}

impl ExtendedPubKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, DescriptorError> {
        if bytes.len() != XKEY_SERIALIZED_LEN {
            return Err(DescriptorError::InvalidKey(String::from(
                "Invalid extended public key length",
            )));
        }
        let version: [u8; 4] = bytes[0..4].try_into().expect("4 bytes");
        let network = match version {
            XPUB_MAINNET_VERSION => ExtendedKeyNetwork::Mainnet,
            TPUB_TESTNET_VERSION => ExtendedKeyNetwork::Testnet,
            _ => {
                return Err(DescriptorError::InvalidKey(String::from(
                    "Invalid extended public key version",
                )));
            }
        };
        let depth = bytes[4];
        let parent_fingerprint: [u8; 4] = bytes[5..9].try_into().expect("4 bytes");
        let child_number = u32::from_be_bytes(bytes[9..13].try_into().expect("4 bytes"));
        if depth == 0 && (parent_fingerprint != [0; 4] || child_number != 0) {
            return Err(DescriptorError::InvalidKey(String::from(
                "Zero depth extended key with non-zero parent fingerprint or child number",
            )));
        }
        let chain_code: [u8; 32] = bytes[13..45].try_into().expect("32 bytes");
        let key_bytes = &bytes[45..78];
        if !matches!(key_bytes[0], 0x02 | 0x03) {
            return Err(DescriptorError::InvalidKey(String::from(
                "Invalid compressed public key in extended key",
            )));
        }
        let public_key = secp256k1::PublicKey::from_slice(key_bytes)
            .map_err(|_| DescriptorError::InvalidKey(String::from("Invalid public key")))?;
        assert_eq!(public_key.serialize(), key_bytes);
        Ok(Self {
            network,
            depth,
            parent_fingerprint,
            child_number,
            chain_code,
            public_key,
        })
    }

    fn encode(&self) -> String {
        let mut raw = [0u8; XKEY_SERIALIZED_LEN];
        let version = match self.network {
            ExtendedKeyNetwork::Mainnet => XPUB_MAINNET_VERSION,
            ExtendedKeyNetwork::Testnet => TPUB_TESTNET_VERSION,
        };
        raw[0..4].copy_from_slice(&version);
        raw[4] = self.depth;
        raw[5..9].copy_from_slice(&self.parent_fingerprint);
        raw[9..13].copy_from_slice(&self.child_number.to_be_bytes());
        raw[13..45].copy_from_slice(&self.chain_code);
        raw[45..78].copy_from_slice(&self.public_key.serialize());
        base58check_encode(&raw)
    }

    fn fingerprint(&self) -> [u8; 4] {
        let digest = hash160(&self.public_key.serialize());
        digest[0..4].try_into().expect("4 bytes")
    }

    fn derive_child(&self, child: u32) -> Result<Self, DescriptorError> {
        if child & BIP32_HARDENED_BIT != 0 {
            return Err(DescriptorError::HardenedDerivationWithPubkey);
        }
        let next_depth = self
            .depth
            .checked_add(1)
            .ok_or(DescriptorError::DerivationFailed)?;
        let serialized = self.public_key.serialize();
        let mut data = [0u8; 37];
        data[0..33].copy_from_slice(&serialized);
        data[33..37].copy_from_slice(&child.to_be_bytes());
        let hmac = hmac_sha512(&self.chain_code, &data);
        let il: [u8; 32] = hmac[0..32].try_into().expect("32 bytes");
        let ir: [u8; 32] = hmac[32..64].try_into().expect("32 bytes");
        let tweak =
            secp256k1::Scalar::from_be_bytes(il).map_err(|_| DescriptorError::DerivationFailed)?;
        let derived = self
            .public_key
            .add_exp_tweak(&tweak)
            .map_err(|_| DescriptorError::DerivationFailed)?;
        assert_eq!(next_depth, self.depth + 1);
        Ok(Self {
            network: self.network,
            depth: next_depth,
            parent_fingerprint: self.fingerprint(),
            child_number: child,
            chain_code: ir,
            public_key: derived,
        })
    }

    fn derive_path(&self, path: &[u32]) -> Result<Self, DescriptorError> {
        assert!(path.len() <= DERIVATION_PATH_DEPTH_MAX);
        let mut current = self.clone();
        for &step in path {
            current = current.derive_child(step)?;
        }
        Ok(current)
    }
}

impl ExtendedPrivKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, DescriptorError> {
        if bytes.len() != XKEY_SERIALIZED_LEN {
            return Err(DescriptorError::InvalidKey(String::from(
                "Invalid extended private key length",
            )));
        }
        let version: [u8; 4] = bytes[0..4].try_into().expect("4 bytes");
        let network = match version {
            XPRV_MAINNET_VERSION => ExtendedKeyNetwork::Mainnet,
            TPRV_TESTNET_VERSION => ExtendedKeyNetwork::Testnet,
            _ => {
                return Err(DescriptorError::InvalidKey(String::from(
                    "Invalid extended private key version",
                )));
            }
        };
        let depth = bytes[4];
        let parent_fingerprint: [u8; 4] = bytes[5..9].try_into().expect("4 bytes");
        let child_number = u32::from_be_bytes(bytes[9..13].try_into().expect("4 bytes"));
        if depth == 0 && (parent_fingerprint != [0; 4] || child_number != 0) {
            return Err(DescriptorError::InvalidKey(String::from(
                "Zero depth extended key with non-zero parent fingerprint or child number",
            )));
        }
        let chain_code: [u8; 32] = bytes[13..45].try_into().expect("32 bytes");
        if bytes[45] != 0 {
            return Err(DescriptorError::InvalidKey(String::from(
                "Invalid private key padding in extended key",
            )));
        }
        let key_bytes: [u8; 32] = bytes[46..78].try_into().expect("32 bytes");
        let secret_key = secp256k1::SecretKey::from_secret_bytes(key_bytes)
            .map_err(|_| DescriptorError::InvalidKey(String::from("Invalid private key")))?;
        assert_eq!(secret_key.to_secret_bytes(), key_bytes);
        Ok(Self {
            network,
            depth,
            parent_fingerprint,
            child_number,
            chain_code,
            secret_key,
        })
    }

    fn to_xpub(&self) -> ExtendedPubKey {
        let xpub = ExtendedPubKey {
            network: self.network,
            depth: self.depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: self.child_number,
            chain_code: self.chain_code,
            public_key: secp256k1::PublicKey::from_secret_key(&self.secret_key),
        };
        assert_eq!(xpub.depth, self.depth);
        assert_eq!(xpub.child_number, self.child_number);
        xpub
    }

    fn fingerprint(&self) -> [u8; 4] {
        self.to_xpub().fingerprint()
    }

    fn derive_child(&self, child: u32) -> Result<Self, DescriptorError> {
        let next_depth = self
            .depth
            .checked_add(1)
            .ok_or(DescriptorError::DerivationFailed)?;
        let mut data = [0u8; 37];
        if child & BIP32_HARDENED_BIT != 0 {
            data[0] = 0;
            data[1..33].copy_from_slice(&self.secret_key.to_secret_bytes());
        } else {
            let pubkey = secp256k1::PublicKey::from_secret_key(&self.secret_key);
            data[0..33].copy_from_slice(&pubkey.serialize());
        }
        data[33..37].copy_from_slice(&child.to_be_bytes());
        let hmac = hmac_sha512(&self.chain_code, &data);
        let il: [u8; 32] = hmac[0..32].try_into().expect("32 bytes");
        let ir: [u8; 32] = hmac[32..64].try_into().expect("32 bytes");
        let tweak =
            secp256k1::Scalar::from_be_bytes(il).map_err(|_| DescriptorError::DerivationFailed)?;
        let derived = self
            .secret_key
            .add_tweak(&tweak)
            .map_err(|_| DescriptorError::DerivationFailed)?;
        assert_eq!(next_depth, self.depth + 1);
        Ok(Self {
            network: self.network,
            depth: next_depth,
            parent_fingerprint: self.fingerprint(),
            child_number: child,
            chain_code: ir,
            secret_key: derived,
        })
    }

    fn derive_path(&self, path: &[u32]) -> Result<Self, DescriptorError> {
        assert!(path.len() <= DERIVATION_PATH_DEPTH_MAX);
        let mut current = self.clone();
        for &step in path {
            current = current.derive_child(step)?;
        }
        Ok(current)
    }
}

pub(crate) fn decode_hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    assert_eq!(out.len() * 2, text.len());
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_strict_decimal_u32(digits: &str) -> Option<u32> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    digits.parse().ok()
}

fn parse_derivation_step(segment: &str) -> Result<u32, DescriptorError> {
    if segment.is_empty() {
        return Err(DescriptorError::InvalidKey(String::from(
            "Empty derivation step",
        )));
    }
    let (digits, hardened) = if let Some(prefix) = segment.strip_suffix(['\'', 'h', 'H']) {
        (prefix, true)
    } else {
        (segment, false)
    };
    let Some(value) = parse_strict_decimal_u32(digits) else {
        return Err(DescriptorError::InvalidKey(String::from(
            "Invalid derivation step, expected a decimal index with an optional hardened suffix",
        )));
    };
    if value >= BIP32_HARDENED_BIT {
        return Err(DescriptorError::InvalidKey(format!(
            "Derivation index {value} must be less than {BIP32_HARDENED_BIT}"
        )));
    }
    let step = if hardened {
        value | BIP32_HARDENED_BIT
    } else {
        value
    };
    assert_eq!(step & BIP32_HARDENED_BIT != 0, hardened);
    Ok(step)
}

fn parse_key_origin(text: &str) -> Result<KeyOriginInfo, DescriptorError> {
    let mut parts = text.split('/');
    let fp_hex = parts
        .next()
        .ok_or_else(|| DescriptorError::InvalidKey(String::from("Empty key origin")))?;
    if fp_hex.len() != 8 {
        return Err(DescriptorError::InvalidKey(String::from(
            "Key origin fingerprint must be 8 hex characters",
        )));
    }
    let fp_bytes = decode_hex_bytes(fp_hex).ok_or_else(|| {
        DescriptorError::InvalidKey(String::from("Key origin fingerprint is not valid hex"))
    })?;
    let fingerprint: [u8; 4] = fp_bytes.try_into().expect("4 bytes");
    let mut path = Vec::new();
    for segment in parts {
        if path.len() >= DERIVATION_PATH_DEPTH_MAX {
            return Err(DescriptorError::InvalidKey(format!(
                "Key origin derivation path exceeds maximum depth of {DERIVATION_PATH_DEPTH_MAX}"
            )));
        }
        path.push(parse_derivation_step(segment)?);
    }
    assert!(path.len() <= DERIVATION_PATH_DEPTH_MAX);
    Ok(KeyOriginInfo { fingerprint, path })
}

fn format_path_steps(path: &[u32]) -> String {
    let mut out = String::new();
    for &step in path {
        out.push('/');
        if step & BIP32_HARDENED_BIT != 0 {
            let index = step & !BIP32_HARDENED_BIT;
            out.push_str(&format!("{index}'"));
        } else {
            out.push_str(&step.to_string());
        }
    }
    out
}

fn format_origin(origin: &KeyOriginInfo) -> String {
    format!(
        "[{}{}]",
        crate::json::hex_lower(&origin.fingerprint),
        format_path_steps(&origin.path)
    )
}

fn parse_key_expression(text: &str, context: KeyContext) -> Result<KeyExpression, DescriptorError> {
    if text.is_empty() {
        return Err(DescriptorError::InvalidKey(String::from(
            "Empty key expression",
        )));
    }
    let (origin, key_part) = if let Some(rest) = text.strip_prefix('[') {
        let Some((origin_str, after)) = rest.split_once(']') else {
            return Err(DescriptorError::InvalidKey(String::from(
                "Unclosed key origin '['",
            )));
        };
        (Some(parse_key_origin(origin_str)?), after)
    } else {
        (None, text)
    };
    if key_part.is_empty() {
        return Err(DescriptorError::InvalidKey(String::from(
            "Missing key after origin",
        )));
    }

    let (base_key, path_part) = match key_part.split_once('/') {
        Some((base, path)) => (base, Some(path)),
        None => (key_part, None),
    };

    if path_part.is_none() && base_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        let raw = decode_hex_bytes(base_key).ok_or_else(|| {
            DescriptorError::InvalidKey(String::from("Invalid hex public key length"))
        })?;
        match raw.len() {
            32 => {
                if !context.allows_xonly() {
                    return Err(DescriptorError::InvalidKey(String::from(
                        "X-only public keys are only allowed in tr() descriptors",
                    )));
                }
                let bytes: [u8; 32] = raw.try_into().expect("32 bytes");
                let key = secp256k1::XOnlyPublicKey::from_byte_array(bytes).map_err(|_| {
                    DescriptorError::InvalidKey(String::from("Invalid x-only public key"))
                })?;
                return Ok(KeyExpression {
                    origin,
                    material: KeyMaterial::XOnlyPubKey { key },
                });
            }
            33 => {
                if !matches!(raw[0], 0x02 | 0x03) {
                    return Err(DescriptorError::InvalidKey(String::from(
                        "Invalid compressed public key prefix",
                    )));
                }
                let key = secp256k1::PublicKey::from_slice(&raw).map_err(|_| {
                    DescriptorError::InvalidKey(String::from("Invalid compressed public key"))
                })?;
                return Ok(KeyExpression {
                    origin,
                    material: KeyMaterial::Single {
                        key: SingleKey::Public(key),
                        compressed: true,
                    },
                });
            }
            65 => {
                if raw[0] != 0x04 {
                    return Err(DescriptorError::InvalidKey(String::from(
                        "Invalid uncompressed public key prefix",
                    )));
                }
                if !context.allows_uncompressed() {
                    return Err(DescriptorError::InvalidKey(String::from(
                        "Uncompressed public keys are not allowed in SegWit or Taproot contexts",
                    )));
                }
                let key = secp256k1::PublicKey::from_slice(&raw).map_err(|_| {
                    DescriptorError::InvalidKey(String::from("Invalid uncompressed public key"))
                })?;
                return Ok(KeyExpression {
                    origin,
                    material: KeyMaterial::Single {
                        key: SingleKey::Public(key),
                        compressed: false,
                    },
                });
            }
            _ => {
                return Err(DescriptorError::InvalidKey(String::from(
                    "Invalid hex public key length",
                )));
            }
        }
    }

    if let Some(decoded) = base58check_decode(base_key, XKEY_SERIALIZED_LEN) {
        if decoded.len() == XKEY_SERIALIZED_LEN {
            let mut path = Vec::new();
            let mut wildcard = PrivWildcard::None;
            if let Some(path_str) = path_part {
                let mut segments = path_str.split('/').peekable();
                while let Some(segment) = segments.next() {
                    let is_last = segments.peek().is_none();
                    if path.len() >= DERIVATION_PATH_DEPTH_MAX {
                        return Err(DescriptorError::InvalidKey(format!(
                            "Derivation path exceeds maximum depth of {DERIVATION_PATH_DEPTH_MAX}"
                        )));
                    }
                    if is_last && matches!(segment, "*" | "*'" | "*h" | "*H") {
                        wildcard = if segment == "*" {
                            PrivWildcard::Unhardened
                        } else {
                            PrivWildcard::Hardened
                        };
                    } else {
                        path.push(parse_derivation_step(segment)?);
                    }
                }
            }
            let wildcard_step = usize::from(!matches!(wildcard, PrivWildcard::None));
            assert!(path.len() + wildcard_step <= DERIVATION_PATH_DEPTH_MAX);
            let version: [u8; 4] = decoded[0..4].try_into().expect("4 bytes");
            match version {
                XPUB_MAINNET_VERSION | TPUB_TESTNET_VERSION => {
                    if path.iter().any(|&step| step & BIP32_HARDENED_BIT != 0) {
                        return Err(DescriptorError::HardenedDerivationWithPubkey);
                    }
                    let pub_wildcard = match wildcard {
                        PrivWildcard::None => PubWildcard::None,
                        PrivWildcard::Unhardened => PubWildcard::Unhardened,
                        PrivWildcard::Hardened => {
                            return Err(DescriptorError::HardenedDerivationWithPubkey);
                        }
                    };
                    let key = ExtendedPubKey::from_bytes(&decoded)?;
                    return Ok(KeyExpression {
                        origin,
                        material: KeyMaterial::ExtendedPub {
                            key,
                            path,
                            wildcard: pub_wildcard,
                        },
                    });
                }
                XPRV_MAINNET_VERSION | TPRV_TESTNET_VERSION => {
                    let key = ExtendedPrivKey::from_bytes(&decoded)?;
                    return Ok(KeyExpression {
                        origin,
                        material: KeyMaterial::ExtendedPriv {
                            key,
                            path,
                            wildcard,
                        },
                    });
                }
                _ => {}
            }
        } else if path_part.is_none()
            && (decoded.len() == 33 || decoded.len() == 34)
            && matches!(decoded[0], WIF_MAINNET_PREFIX | WIF_TESTNET_PREFIX)
        {
            let compressed = if decoded.len() == 34 {
                if decoded[33] != 0x01 {
                    return Err(DescriptorError::InvalidKey(String::from(
                        "Invalid WIF compression flag",
                    )));
                }
                true
            } else {
                false
            };
            if !compressed && !context.allows_uncompressed() {
                return Err(DescriptorError::InvalidKey(String::from(
                    "Uncompressed private keys are not allowed in SegWit or Taproot contexts",
                )));
            }
            let secret_bytes: [u8; 32] = decoded[1..33].try_into().expect("32 bytes");
            let secret_key =
                secp256k1::SecretKey::from_secret_bytes(secret_bytes).map_err(|_| {
                    DescriptorError::InvalidKey(String::from("Invalid WIF private key"))
                })?;
            return Ok(KeyExpression {
                origin,
                material: KeyMaterial::Single {
                    key: SingleKey::Private(secret_key),
                    compressed,
                },
            });
        }
    }

    Err(DescriptorError::InvalidKey(String::from(
        "Key is not valid",
    )))
}

pub(crate) struct DerivedPrivateKey {
    pub(crate) secret_key: secp256k1::SecretKey,
    pub(crate) compressed: bool,
}

enum KeyExport<'a> {
    PublicOnly,
    Collect {
        remaining: usize,
        keys: &'a mut Vec<DerivedPrivateKey>,
    },
}

impl KeyExport<'_> {
    fn reserve_key(&mut self) -> Result<(), DescriptorError> {
        if let Self::Collect { remaining, .. } = self {
            *remaining = remaining.checked_sub(1).ok_or_else(|| {
                DescriptorError::InvalidRange(format!(
                    "Descriptor expansion exceeds the limit of {DESCRIPTOR_KEYS_TOTAL_MAX} keys"
                ))
            })?;
        }
        Ok(())
    }

    fn record(&mut self, secret_key: secp256k1::SecretKey, compressed: bool) {
        if let Self::Collect { remaining, keys } = self {
            assert!(keys.len() < DESCRIPTOR_KEYS_TOTAL_MAX - *remaining);
            keys.push(DerivedPrivateKey {
                secret_key,
                compressed,
            });
        }
    }
}

impl KeyExpression {
    fn is_range(&self) -> bool {
        matches!(
            self.material,
            KeyMaterial::ExtendedPub {
                wildcard: PubWildcard::Unhardened,
                ..
            } | KeyMaterial::ExtendedPriv {
                wildcard: PrivWildcard::Unhardened | PrivWildcard::Hardened,
                ..
            }
        )
    }

    fn has_private_key(&self) -> bool {
        matches!(
            self.material,
            KeyMaterial::Single {
                key: SingleKey::Private(_),
                ..
            } | KeyMaterial::ExtendedPriv { .. }
        )
    }

    fn is_compressed(&self) -> bool {
        match &self.material {
            KeyMaterial::Single { compressed, .. } => *compressed,
            KeyMaterial::XOnlyPubKey { .. }
            | KeyMaterial::ExtendedPub { .. }
            | KeyMaterial::ExtendedPriv { .. } => true,
        }
    }

    fn canonical_public(&self) -> Result<String, DescriptorError> {
        let mut out = String::new();
        match &self.material {
            KeyMaterial::Single { key, compressed } => {
                let key = key.public_key();
                if let Some(origin) = &self.origin {
                    out.push_str(&format_origin(origin));
                }
                if *compressed {
                    out.push_str(&crate::json::hex_lower(&key.serialize()));
                } else {
                    out.push_str(&crate::json::hex_lower(&key.serialize_uncompressed()));
                }
            }
            KeyMaterial::XOnlyPubKey { key } => {
                if let Some(origin) = &self.origin {
                    out.push_str(&format_origin(origin));
                }
                out.push_str(&crate::json::hex_lower(&key.to_byte_array()));
            }
            KeyMaterial::ExtendedPub {
                key,
                path,
                wildcard,
            } => {
                if let Some(origin) = &self.origin {
                    out.push_str(&format_origin(origin));
                }
                out.push_str(&key.encode());
                out.push_str(&format_path_steps(path));
                match wildcard {
                    PubWildcard::None => {}
                    PubWildcard::Unhardened => out.push_str("/*"),
                }
            }
            KeyMaterial::ExtendedPriv {
                key,
                path,
                wildcard,
            } => {
                let last_hardened = path
                    .iter()
                    .rposition(|&step| step & BIP32_HARDENED_BIT != 0);
                let (hardened_prefix, public_suffix) = match last_hardened {
                    Some(idx) => (&path[..=idx], &path[idx + 1..]),
                    None => (&[][..], &path[..]),
                };
                let derived_priv = key.derive_path(hardened_prefix)?;
                let neutered = derived_priv.to_xpub();
                let mut combined_origin = self.origin.clone();
                if !hardened_prefix.is_empty() {
                    let origin = combined_origin.get_or_insert_with(|| KeyOriginInfo {
                        fingerprint: key.fingerprint(),
                        path: Vec::new(),
                    });
                    origin.path.extend_from_slice(hardened_prefix);
                }
                if let Some(origin) = &combined_origin {
                    out.push_str(&format_origin(origin));
                }
                out.push_str(&neutered.encode());
                out.push_str(&format_path_steps(public_suffix));
                match wildcard {
                    PrivWildcard::None => {}
                    PrivWildcard::Unhardened => out.push_str("/*"),
                    PrivWildcard::Hardened => out.push_str("/*'"),
                }
            }
        }
        assert!(!out.is_empty());
        Ok(out)
    }

    fn derive(
        &self,
        index: u32,
        export: &mut KeyExport<'_>,
    ) -> Result<(DerivedKey, Option<KeyOriginInfo>, String), DescriptorError> {
        export.reserve_key()?;
        let mut derived_origin = self.origin.clone();
        match &self.material {
            KeyMaterial::Single { key, compressed } => {
                if let SingleKey::Private(secret) = key {
                    export.record(*secret, *compressed);
                }
                let key = key.public_key();
                let (xonly, _) = key.x_only_public_key();
                let derived = if *compressed {
                    DerivedKey::Compressed(key.serialize(), xonly.to_byte_array())
                } else {
                    DerivedKey::Uncompressed(key.serialize_uncompressed(), xonly.to_byte_array())
                };
                let hex = crate::json::hex_lower(derived.as_bytes());
                let canonical = match &derived_origin {
                    Some(origin) => format!("{}{hex}", format_origin(origin)),
                    None => hex,
                };
                Ok((derived, derived_origin, canonical))
            }
            KeyMaterial::XOnlyPubKey { key } => {
                let bytes = key.to_byte_array();
                let derived = DerivedKey::XOnly(bytes);
                let hex = crate::json::hex_lower(&bytes);
                let canonical = match &derived_origin {
                    Some(origin) => format!("{}{hex}", format_origin(origin)),
                    None => hex,
                };
                Ok((derived, derived_origin, canonical))
            }
            KeyMaterial::ExtendedPub {
                key,
                path,
                wildcard,
            } => {
                let mut full_steps =
                    Vec::with_capacity(path.len() + usize::from(*wildcard != PubWildcard::None));
                full_steps.extend_from_slice(path);
                match wildcard {
                    PubWildcard::None => {}
                    PubWildcard::Unhardened => {
                        if index >= BIP32_HARDENED_BIT {
                            return Err(DescriptorError::InvalidRange(String::from(
                                "Derivation index out of range",
                            )));
                        }
                        full_steps.push(index);
                    }
                }
                assert!(full_steps.len() <= DERIVATION_PATH_DEPTH_MAX);
                let child = key.derive_path(&full_steps)?;
                let origin = match derived_origin.take() {
                    Some(mut orig) => {
                        orig.path.extend_from_slice(&full_steps);
                        orig
                    }
                    None => KeyOriginInfo {
                        fingerprint: key.fingerprint(),
                        path: full_steps,
                    },
                };
                let serialized = child.public_key.serialize();
                let (xonly, _) = child.public_key.x_only_public_key();
                let derived = DerivedKey::Compressed(serialized, xonly.to_byte_array());
                let canonical = format!(
                    "{}{}",
                    format_origin(&origin),
                    crate::json::hex_lower(&serialized)
                );
                Ok((derived, Some(origin), canonical))
            }
            KeyMaterial::ExtendedPriv {
                key,
                path,
                wildcard,
            } => {
                let mut full_steps =
                    Vec::with_capacity(path.len() + usize::from(*wildcard != PrivWildcard::None));
                full_steps.extend_from_slice(path);
                match wildcard {
                    PrivWildcard::None => {}
                    PrivWildcard::Unhardened => {
                        if index >= BIP32_HARDENED_BIT {
                            return Err(DescriptorError::InvalidRange(String::from(
                                "Derivation index out of range",
                            )));
                        }
                        full_steps.push(index);
                    }
                    PrivWildcard::Hardened => {
                        if index >= BIP32_HARDENED_BIT {
                            return Err(DescriptorError::InvalidRange(String::from(
                                "Derivation index out of range",
                            )));
                        }
                        full_steps.push(index | BIP32_HARDENED_BIT);
                    }
                }
                assert!(full_steps.len() <= DERIVATION_PATH_DEPTH_MAX);
                let child = key.derive_path(&full_steps)?;
                export.record(child.secret_key, true);
                let pubkey = secp256k1::PublicKey::from_secret_key(&child.secret_key);
                let origin = match derived_origin.take() {
                    Some(mut orig) => {
                        orig.path.extend_from_slice(&full_steps);
                        orig
                    }
                    None => KeyOriginInfo {
                        fingerprint: key.fingerprint(),
                        path: full_steps,
                    },
                };
                let serialized = pubkey.serialize();
                let (xonly, _) = pubkey.x_only_public_key();
                let derived = DerivedKey::Compressed(serialized, xonly.to_byte_array());
                let canonical = format!(
                    "{}{}",
                    format_origin(&origin),
                    crate::json::hex_lower(&serialized)
                );
                Ok((derived, Some(origin), canonical))
            }
        }
    }
}

fn split_top_level_args(input: &str) -> Result<Vec<&str>, DescriptorError> {
    let mut args = Vec::new();
    let mut depth_paren = 0usize;
    let mut depth_brace = 0usize;
    let mut start = 0usize;
    for (idx, byte) in input.bytes().enumerate() {
        match byte {
            b'(' => depth_paren += 1,
            b')' => {
                depth_paren = depth_paren
                    .checked_sub(1)
                    .ok_or_else(|| DescriptorError::InvalidSyntax(String::from("Unmatched ')'")))?;
            }
            b'{' => depth_brace += 1,
            b'}' => {
                depth_brace = depth_brace
                    .checked_sub(1)
                    .ok_or_else(|| DescriptorError::InvalidSyntax(String::from("Unmatched '}'")))?;
            }
            b',' if depth_paren == 0 && depth_brace == 0 => {
                args.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth_paren != 0 || depth_brace != 0 {
        return Err(DescriptorError::InvalidSyntax(String::from(
            "Unclosed parenthesis or brace",
        )));
    }
    args.push(&input[start..]);
    assert!(!args.is_empty());
    Ok(args)
}

fn parse_func(input: &str) -> Result<(&str, &str), DescriptorError> {
    let Some((name, rest)) = input.split_once('(') else {
        return Err(DescriptorError::InvalidSyntax(String::from(
            "Invalid descriptor function syntax: expected 'name(...)'",
        )));
    };
    let Some(inner) = rest.strip_suffix(')') else {
        return Err(DescriptorError::InvalidSyntax(String::from(
            "Missing closing ')' in descriptor function",
        )));
    };
    Ok((name, inner))
}

fn parse_multisig_spec(
    name: &str,
    inner: &str,
    key_context: KeyContext,
    max_keys: usize,
    enforce_p2sh_limit: bool,
) -> Result<MultiSpec, DescriptorError> {
    assert!(max_keys > 0 && max_keys <= MULTISIG_KEYS_MAX);
    let sorted = name == "sortedmulti";
    let args = split_top_level_args(inner)?;
    if args.len() < 2 {
        return Err(DescriptorError::InvalidSyntax(format!(
            "{name}() requires a threshold and at least one key"
        )));
    }
    let threshold_raw = parse_strict_decimal_u32(args[0]).ok_or_else(|| {
        DescriptorError::InvalidSyntax(String::from(
            "Invalid multisig threshold, expected a positive decimal integer",
        ))
    })?;
    let threshold_usize = usize::try_from(threshold_raw).expect("u32 fits in usize");
    let key_count = args.len() - 1;
    let Some(threshold) = NonZeroUsize::new(threshold_usize) else {
        return Err(DescriptorError::InvalidSyntax(format!(
            "Multisig threshold 0 is out of range for {key_count} keys"
        )));
    };
    if threshold.get() > key_count {
        return Err(DescriptorError::InvalidSyntax(format!(
            "Multisig threshold {} is out of range for {key_count} keys",
            threshold.get()
        )));
    }
    if key_count > max_keys {
        return Err(DescriptorError::InvalidSyntax(format!(
            "Cannot have more than {max_keys} pubkeys in {name}()"
        )));
    }
    let mut keys = Vec::with_capacity(key_count);
    for arg in &args[1..] {
        keys.push(parse_key_expression(arg, key_context)?);
    }
    if enforce_p2sh_limit {
        let threshold_bytes = if threshold.get() <= 16 { 1 } else { 2 };
        let count_bytes = if key_count <= 16 { 1 } else { 2 };
        let keys_bytes: usize = keys
            .iter()
            .map(|k| if k.is_compressed() { 34 } else { 66 })
            .sum();
        let script_len = threshold_bytes + keys_bytes + count_bytes + 1;
        if script_len > MULTISIG_P2SH_REDEEM_BYTES_MAX {
            return Err(DescriptorError::InvalidScript(String::from(
                "P2SH redeemScript exceeds 520 byte limit",
            )));
        }
    }
    assert_eq!(keys.len(), key_count);
    Ok(MultiSpec {
        threshold,
        keys,
        sorted,
    })
}

fn parse_wsh_inner(input: &str) -> Result<WshInner, DescriptorError> {
    let (name, inner) = parse_func(input)?;
    match name {
        "pk" => Ok(WshInner::Pk(parse_key_expression(
            inner,
            KeyContext::Segwit,
        )?)),
        "pkh" => Ok(WshInner::Pkh(parse_key_expression(
            inner,
            KeyContext::Segwit,
        )?)),
        "multi" | "sortedmulti" => Ok(WshInner::Multi(parse_multisig_spec(
            name,
            inner,
            KeyContext::Segwit,
            MULTISIG_KEYS_MAX,
            false,
        )?)),
        "sh" | "wsh" | "wpkh" | "tr" | "addr" | "raw" | "combo" => Err(
            DescriptorError::InvalidSyntax(String::from("Invalid sub-expression inside wsh()")),
        ),
        _ => Err(DescriptorError::InvalidSyntax(String::from(
            "Unknown descriptor function inside wsh()",
        ))),
    }
}

fn parse_sh_inner(input: &str) -> Result<ShInner, DescriptorError> {
    let (name, inner) = parse_func(input)?;
    match name {
        "pk" => Ok(ShInner::Pk(parse_key_expression(
            inner,
            KeyContext::Legacy,
        )?)),
        "pkh" => Ok(ShInner::Pkh(parse_key_expression(
            inner,
            KeyContext::Legacy,
        )?)),
        "wpkh" => Ok(ShInner::Wpkh(parse_key_expression(
            inner,
            KeyContext::Segwit,
        )?)),
        "wsh" => Ok(ShInner::Wsh(parse_wsh_inner(inner)?)),
        "multi" | "sortedmulti" => Ok(ShInner::Multi(parse_multisig_spec(
            name,
            inner,
            KeyContext::Legacy,
            MULTISIG_KEYS_MAX,
            true,
        )?)),
        "sh" | "tr" | "addr" | "raw" | "combo" => Err(DescriptorError::InvalidSyntax(
            String::from("Invalid sub-expression inside sh()"),
        )),
        _ => Err(DescriptorError::InvalidSyntax(String::from(
            "Unknown descriptor function inside sh()",
        ))),
    }
}

fn parse_tap_leaf(input: &str) -> Result<KeyExpression, DescriptorError> {
    let (name, inner) = parse_func(input)?;
    match name {
        "pk" => parse_key_expression(inner, KeyContext::Taproot),
        "pkh" | "wpkh" | "sh" | "wsh" | "multi" | "sortedmulti" | "tr" | "addr" | "raw"
        | "combo" => Err(DescriptorError::InvalidSyntax(format!(
            "{name}() is not allowed inside tr()"
        ))),
        _ => Err(DescriptorError::InvalidSyntax(String::from(
            "Unknown descriptor function inside tr()",
        ))),
    }
}

fn parse_tap_tree(input: &str) -> Result<TapTree, DescriptorError> {
    enum Frame<'a> {
        Parse { text: &'a str, depth: usize },
        Combine,
    }

    let mut nodes: Vec<TapTreeNode> = Vec::new();
    let mut values: Vec<usize> = Vec::new();
    let mut stack = vec![Frame::Parse {
        text: input,
        depth: 1,
    }];

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Parse { text, depth } => {
                if depth >= DESCRIPTOR_DEPTH_MAX {
                    return Err(DescriptorError::NestingTooDeep {
                        max: DESCRIPTOR_DEPTH_MAX,
                    });
                }
                if let Some(rest) = text.strip_prefix('{') {
                    let Some(inner) = rest.strip_suffix('}') else {
                        return Err(DescriptorError::InvalidSyntax(String::from(
                            "Unclosed '{' in taproot script tree",
                        )));
                    };
                    let parts = split_top_level_args(inner)?;
                    if parts.len() != 2 {
                        return Err(DescriptorError::InvalidSyntax(String::from(
                            "Taproot branch must have exactly two children",
                        )));
                    }
                    stack.push(Frame::Combine);
                    stack.push(Frame::Parse {
                        text: parts[1],
                        depth: depth + 1,
                    });
                    stack.push(Frame::Parse {
                        text: parts[0],
                        depth: depth + 1,
                    });
                } else {
                    if depth + 1 >= DESCRIPTOR_DEPTH_MAX {
                        return Err(DescriptorError::NestingTooDeep {
                            max: DESCRIPTOR_DEPTH_MAX,
                        });
                    }
                    let key = parse_tap_leaf(text)?;
                    let index = nodes.len();
                    nodes.push(TapTreeNode::Leaf(key));
                    values.push(index);
                }
            }
            Frame::Combine => {
                let right = values.pop().expect("right child exists");
                let left = values.pop().expect("left child exists");
                let index = nodes.len();
                nodes.push(TapTreeNode::Branch { left, right });
                values.push(index);
            }
        }
    }

    assert_eq!(values.len(), 1);
    let root = values.pop().expect("root exists");
    assert!(root < nodes.len());
    Ok(TapTree { nodes, root })
}

fn parse_top_descriptor(
    input: &str,
    network: crate::chainparams::Network,
) -> Result<TopDescriptor, DescriptorError> {
    let (name, inner) = parse_func(input)?;
    match name {
        "pk" => Ok(TopDescriptor::Pk(parse_key_expression(
            inner,
            KeyContext::Legacy,
        )?)),
        "pkh" => Ok(TopDescriptor::Pkh(parse_key_expression(
            inner,
            KeyContext::Legacy,
        )?)),
        "wpkh" => Ok(TopDescriptor::Wpkh(parse_key_expression(
            inner,
            KeyContext::Segwit,
        )?)),
        "sh" => Ok(TopDescriptor::Sh(parse_sh_inner(inner)?)),
        "wsh" => Ok(TopDescriptor::Wsh(parse_wsh_inner(inner)?)),
        "multi" | "sortedmulti" => Ok(TopDescriptor::Multi(parse_multisig_spec(
            name,
            inner,
            KeyContext::Legacy,
            MULTISIG_BARE_KEYS_MAX,
            false,
        )?)),
        "tr" => {
            let args = split_top_level_args(inner)?;
            if args.is_empty() || args.len() > 2 {
                return Err(DescriptorError::InvalidSyntax(String::from(
                    "tr() expects 1 or 2 arguments",
                )));
            }
            let internal_key = parse_key_expression(args[0], KeyContext::Taproot)?;
            let tree = if args.len() == 2 {
                Some(parse_tap_tree(args[1])?)
            } else {
                None
            };
            Ok(TopDescriptor::Tr { internal_key, tree })
        }
        "addr" => {
            let decoded = crate::address::decode(inner, network)
                .map_err(|error| DescriptorError::InvalidAddress(String::from(error.reason)))?;
            Ok(TopDescriptor::Addr {
                address: decoded.address().to_owned(),
                script_pubkey: decoded.script_pubkey(),
            })
        }
        "raw" => {
            if inner.is_empty() {
                return Err(DescriptorError::InvalidScript(String::from(
                    "Invalid hex in raw()",
                )));
            }
            let bytes = decode_hex_bytes(inner).ok_or_else(|| {
                DescriptorError::InvalidScript(String::from("Invalid hex in raw()"))
            })?;
            if bytes.len() > crate::script::SCRIPT_SIZE_MAX {
                return Err(DescriptorError::InvalidScript(format!(
                    "Raw script length {} exceeds maximum script size of {} bytes",
                    bytes.len(),
                    crate::script::SCRIPT_SIZE_MAX
                )));
            }
            Ok(TopDescriptor::Raw(bytes))
        }
        "combo" => Ok(TopDescriptor::Combo(parse_key_expression(
            inner,
            KeyContext::Legacy,
        )?)),
        _ => Err(DescriptorError::InvalidSyntax(String::from(
            "Unknown descriptor function",
        ))),
    }
}

impl MultiSpec {
    fn is_range(&self) -> bool {
        self.keys.iter().any(KeyExpression::is_range)
    }

    fn has_private_keys(&self) -> bool {
        self.keys.iter().any(KeyExpression::has_private_key)
    }

    fn canonical_public(&self) -> Result<String, DescriptorError> {
        let name = if self.sorted { "sortedmulti" } else { "multi" };
        let mut rendered = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            rendered.push(key.canonical_public()?);
        }
        Ok(format!(
            "{name}({},{})",
            self.threshold.get(),
            rendered.join(",")
        ))
    }
}

impl WshInner {
    fn is_range(&self) -> bool {
        match self {
            Self::Pk(key) | Self::Pkh(key) => key.is_range(),
            Self::Multi(spec) => spec.is_range(),
        }
    }

    fn has_private_keys(&self) -> bool {
        match self {
            Self::Pk(key) | Self::Pkh(key) => key.has_private_key(),
            Self::Multi(spec) => spec.has_private_keys(),
        }
    }

    fn canonical_public(&self) -> Result<String, DescriptorError> {
        match self {
            Self::Pk(key) => Ok(format!("pk({})", key.canonical_public()?)),
            Self::Pkh(key) => Ok(format!("pkh({})", key.canonical_public()?)),
            Self::Multi(spec) => spec.canonical_public(),
        }
    }
}

impl ShInner {
    fn is_range(&self) -> bool {
        match self {
            Self::Pk(key) | Self::Pkh(key) | Self::Wpkh(key) => key.is_range(),
            Self::Wsh(inner) => inner.is_range(),
            Self::Multi(spec) => spec.is_range(),
        }
    }

    fn has_private_keys(&self) -> bool {
        match self {
            Self::Pk(key) | Self::Pkh(key) | Self::Wpkh(key) => key.has_private_key(),
            Self::Wsh(inner) => inner.has_private_keys(),
            Self::Multi(spec) => spec.has_private_keys(),
        }
    }

    fn canonical_public(&self) -> Result<String, DescriptorError> {
        match self {
            Self::Pk(key) => Ok(format!("pk({})", key.canonical_public()?)),
            Self::Pkh(key) => Ok(format!("pkh({})", key.canonical_public()?)),
            Self::Wpkh(key) => Ok(format!("wpkh({})", key.canonical_public()?)),
            Self::Wsh(inner) => Ok(format!("wsh({})", inner.canonical_public()?)),
            Self::Multi(spec) => spec.canonical_public(),
        }
    }
}

impl TapTree {
    fn is_range(&self) -> bool {
        self.nodes
            .iter()
            .any(|node| matches!(node, TapTreeNode::Leaf(key) if key.is_range()))
    }

    fn has_private_keys(&self) -> bool {
        self.nodes
            .iter()
            .any(|node| matches!(node, TapTreeNode::Leaf(key) if key.has_private_key()))
    }

    fn canonical_public(&self) -> Result<String, DescriptorError> {
        enum Frame {
            Visit(usize),
            Combine,
        }

        let mut stack = vec![Frame::Visit(self.root)];
        let mut rendered: Vec<String> = Vec::new();
        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Visit(index) => match &self.nodes[index] {
                    TapTreeNode::Leaf(key) => {
                        rendered.push(format!("pk({})", key.canonical_public()?));
                    }
                    TapTreeNode::Branch { left, right } => {
                        stack.push(Frame::Combine);
                        stack.push(Frame::Visit(*right));
                        stack.push(Frame::Visit(*left));
                    }
                },
                Frame::Combine => {
                    let right = rendered.pop().expect("right rendered subtree exists");
                    let left = rendered.pop().expect("left rendered subtree exists");
                    rendered.push(format!("{{{left},{right}}}"));
                }
            }
        }
        assert_eq!(rendered.len(), 1);
        Ok(rendered.pop().expect("root rendered string exists"))
    }
}

impl TopDescriptor {
    fn is_range(&self) -> bool {
        match self {
            Self::Pk(key) | Self::Pkh(key) | Self::Wpkh(key) | Self::Combo(key) => key.is_range(),
            Self::Sh(child) => child.is_range(),
            Self::Wsh(child) => child.is_range(),
            Self::Multi(spec) => spec.is_range(),
            Self::Tr { internal_key, tree } => {
                internal_key.is_range() || tree.as_ref().is_some_and(TapTree::is_range)
            }
            Self::Addr { .. } | Self::Raw(_) => false,
        }
    }

    fn is_solvable(&self) -> bool {
        !matches!(self, Self::Addr { .. } | Self::Raw(_))
    }

    fn has_private_keys(&self) -> bool {
        match self {
            Self::Pk(key) | Self::Pkh(key) | Self::Wpkh(key) | Self::Combo(key) => {
                key.has_private_key()
            }
            Self::Sh(child) => child.has_private_keys(),
            Self::Wsh(child) => child.has_private_keys(),
            Self::Multi(spec) => spec.has_private_keys(),
            Self::Tr { internal_key, tree } => {
                internal_key.has_private_key()
                    || tree.as_ref().is_some_and(TapTree::has_private_keys)
            }
            Self::Addr { .. } | Self::Raw(_) => false,
        }
    }

    fn scripts_per_index_max(&self) -> usize {
        match self {
            Self::Combo(key) if key.is_compressed() => 4,
            Self::Combo(_) => 2,
            _ => 1,
        }
    }

    fn canonical_public(&self) -> Result<String, DescriptorError> {
        match self {
            Self::Pk(key) => Ok(format!("pk({})", key.canonical_public()?)),
            Self::Pkh(key) => Ok(format!("pkh({})", key.canonical_public()?)),
            Self::Wpkh(key) => Ok(format!("wpkh({})", key.canonical_public()?)),
            Self::Sh(child) => Ok(format!("sh({})", child.canonical_public()?)),
            Self::Wsh(child) => Ok(format!("wsh({})", child.canonical_public()?)),
            Self::Multi(spec) => spec.canonical_public(),
            Self::Tr { internal_key, tree } => match tree {
                Some(tree) => Ok(format!(
                    "tr({},{})",
                    internal_key.canonical_public()?,
                    tree.canonical_public()?
                )),
                None => Ok(format!("tr({})", internal_key.canonical_public()?)),
            },
            Self::Addr { address, .. } => Ok(format!("addr({address})")),
            Self::Raw(bytes) => Ok(format!("raw({})", crate::json::hex_lower(bytes))),
            Self::Combo(key) => Ok(format!("combo({})", key.canonical_public()?)),
        }
    }
}

fn push_script_bytes(script: &mut Vec<u8>, data: &[u8]) {
    let start_len = script.len();
    let len = data.len();
    if len <= 75 {
        script.push(u8::try_from(len).expect("<= 75 fits in u8"));
    } else if len <= usize::from(u8::MAX) {
        script.push(crate::script::OP_PUSHDATA1);
        script.push(u8::try_from(len).expect("<= 255 fits in u8"));
    } else {
        script.push(crate::script::OP_PUSHDATA2);
        let len_u16 = u16::try_from(len).expect("script push fits in u16");
        script.extend_from_slice(&len_u16.to_le_bytes());
    }
    script.extend_from_slice(data);
    assert!(script.len() > start_len);
}

fn push_small_num(script: &mut Vec<u8>, n: usize) {
    assert!((1..=MULTISIG_KEYS_MAX).contains(&n));
    if n <= 16 {
        script.push(crate::script::OP_1_OFFSET + u8::try_from(n).expect("<= 16 fits in u8"));
    } else {
        script.push(1);
        script.push(u8::try_from(n).expect("<= 20 fits in u8"));
    }
}

pub(crate) fn build_pk_script(pubkey: &[u8]) -> Vec<u8> {
    assert!(matches!(pubkey.len(), 32 | 33 | 65));
    let mut script = Vec::with_capacity(pubkey.len() + 2);
    push_script_bytes(&mut script, pubkey);
    script.push(crate::script::OP_CHECKSIG);
    assert_eq!(script.last().copied(), Some(crate::script::OP_CHECKSIG));
    script
}

pub(crate) fn build_pkh_script(pubkey: &[u8]) -> Vec<u8> {
    assert!(matches!(pubkey.len(), 33 | 65));
    let digest = hash160(pubkey);
    let script = crate::address::AddressPayload::PubKeyHash(digest).script_pubkey();
    assert_eq!(script.len(), 25);
    script
}

pub(crate) fn build_wpkh_script(pubkey: &[u8]) -> Vec<u8> {
    assert_eq!(pubkey.len(), 33);
    let digest = hash160(pubkey);
    let script = crate::address::AddressPayload::WitnessV0KeyHash(digest).script_pubkey();
    assert_eq!(script.len(), 22);
    script
}

pub(crate) fn build_sh_script(redeem_script: &[u8]) -> Vec<u8> {
    assert!(!redeem_script.is_empty());
    let digest = hash160(redeem_script);
    let script = crate::address::AddressPayload::ScriptHash(digest).script_pubkey();
    assert_eq!(script.len(), 23);
    script
}

pub(crate) fn build_wsh_script(witness_script: &[u8]) -> Vec<u8> {
    assert!(!witness_script.is_empty());
    let digest = sha256(witness_script);
    let script = crate::address::AddressPayload::WitnessV0ScriptHash(digest).script_pubkey();
    assert_eq!(script.len(), 34);
    script
}

pub(crate) fn build_multisig_script(threshold: usize, pubkeys: &[Vec<u8>]) -> Vec<u8> {
    assert!((1..=MULTISIG_KEYS_MAX).contains(&pubkeys.len()));
    assert!((1..=pubkeys.len()).contains(&threshold));
    let mut script = Vec::with_capacity(3 + pubkeys.len() * 34);
    push_small_num(&mut script, threshold);
    for key in pubkeys {
        assert!(matches!(key.len(), 33 | 65));
        push_script_bytes(&mut script, key);
    }
    push_small_num(&mut script, pubkeys.len());
    script.push(crate::script::OP_CHECKMULTISIG);
    assert_eq!(
        script.last().copied(),
        Some(crate::script::OP_CHECKMULTISIG)
    );
    script
}

fn tap_leaf_hash(leaf_version: u8, script: &[u8]) -> [u8; 32] {
    assert_eq!(leaf_version & 1, 0);
    let mut engine = bitcoin_hashes::sha256::HashEngine::from_midstate(TAP_LEAF_TAG);
    engine.input(&[leaf_version]);
    let mut len_buf = Vec::new();
    crate::serialize::write_compact_size(&mut len_buf, script.len());
    engine.input(&len_buf);
    engine.input(script);
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

fn tap_branch_hash(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut engine = bitcoin_hashes::sha256::HashEngine::from_midstate(TAP_BRANCH_TAG);
    if left <= right {
        engine.input(&left);
        engine.input(&right);
    } else {
        engine.input(&right);
        engine.input(&left);
    }
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

pub(crate) fn taproot_tweak_bytes(
    internal_key: [u8; 32],
    merkle_root: Option<[u8; 32]>,
) -> [u8; 32] {
    let mut engine = bitcoin_hashes::sha256::HashEngine::from_midstate(TAP_TWEAK_TAG);
    engine.input(&internal_key);
    if let Some(root) = merkle_root {
        engine.input(&root);
    }
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

pub(crate) fn taproot_tweak_pubkey_with_parity(
    internal_key: [u8; 32],
    merkle_root: Option<[u8; 32]>,
) -> Result<([u8; 32], secp256k1::Parity), DescriptorError> {
    let internal = secp256k1::XOnlyPublicKey::from_byte_array(internal_key)
        .map_err(|_| DescriptorError::InvalidKey(String::from("Invalid Taproot internal key")))?;
    let tweak_bytes = taproot_tweak_bytes(internal_key, merkle_root);
    let tweak = secp256k1::Scalar::from_be_bytes(tweak_bytes)
        .map_err(|_| DescriptorError::DerivationFailed)?;
    let (output_key, parity) = internal
        .add_tweak(&tweak)
        .map_err(|_| DescriptorError::DerivationFailed)?;
    Ok((output_key.to_byte_array(), parity))
}

#[cfg(test)]
pub(crate) fn taproot_tweak_pubkey(
    internal_key: [u8; 32],
    merkle_root: Option<[u8; 32]>,
) -> Result<[u8; 32], DescriptorError> {
    taproot_tweak_pubkey_with_parity(internal_key, merkle_root).map(|(key, _)| key)
}

struct DerivedScriptInner {
    script: Vec<u8>,
    canonical: String,
    bip32_derivations: Vec<(Vec<u8>, KeyOriginInfo)>,
}

fn derive_pk_inner(
    key_expr: &KeyExpression,
    index: u32,
    export: &mut KeyExport<'_>,
) -> Result<DerivedScriptInner, DescriptorError> {
    let (key, origin, canonical_key) = key_expr.derive(index, export)?;
    let script = build_pk_script(key.as_bytes());
    let mut bip32 = Vec::new();
    if let Some(origin) = origin {
        bip32.push((key.as_bytes().to_vec(), origin));
    }
    Ok(DerivedScriptInner {
        script,
        canonical: format!("pk({canonical_key})"),
        bip32_derivations: bip32,
    })
}

fn derive_pkh_inner(
    key_expr: &KeyExpression,
    index: u32,
    export: &mut KeyExport<'_>,
) -> Result<DerivedScriptInner, DescriptorError> {
    let (key, origin, canonical_key) = key_expr.derive(index, export)?;
    let script = build_pkh_script(key.as_bytes());
    let mut bip32 = Vec::new();
    if let Some(origin) = origin {
        bip32.push((key.as_bytes().to_vec(), origin));
    }
    Ok(DerivedScriptInner {
        script,
        canonical: format!("pkh({canonical_key})"),
        bip32_derivations: bip32,
    })
}

fn derive_wpkh_inner(
    key_expr: &KeyExpression,
    index: u32,
    export: &mut KeyExport<'_>,
) -> Result<DerivedScriptInner, DescriptorError> {
    let (key, origin, canonical_key) = key_expr.derive(index, export)?;
    let script = build_wpkh_script(key.as_bytes());
    let mut bip32 = Vec::new();
    if let Some(origin) = origin {
        bip32.push((key.as_bytes().to_vec(), origin));
    }
    Ok(DerivedScriptInner {
        script,
        canonical: format!("wpkh({canonical_key})"),
        bip32_derivations: bip32,
    })
}

fn derive_multisig_inner(
    spec: &MultiSpec,
    index: u32,
    export: &mut KeyExport<'_>,
) -> Result<DerivedScriptInner, DescriptorError> {
    assert!((1..=MULTISIG_KEYS_MAX).contains(&spec.keys.len()));
    assert!(spec.threshold.get() <= spec.keys.len());
    let mut derived_keys = Vec::with_capacity(spec.keys.len());
    let mut canonical_keys = Vec::with_capacity(spec.keys.len());
    let mut bip32 = Vec::new();
    for key_expr in &spec.keys {
        let (key, origin, canonical_key) = key_expr.derive(index, export)?;
        let bytes = key.as_bytes().to_vec();
        if let Some(origin) = origin {
            bip32.push((bytes.clone(), origin));
        }
        derived_keys.push((bytes, canonical_key));
    }
    if spec.sorted {
        derived_keys.sort_by(|a, b| a.0.cmp(&b.0));
    }
    let mut raw_keys = Vec::with_capacity(derived_keys.len());
    for (bytes, canonical_key) in derived_keys {
        raw_keys.push(bytes);
        canonical_keys.push(canonical_key);
    }
    let script = build_multisig_script(spec.threshold.get(), &raw_keys);
    let name = if spec.sorted { "sortedmulti" } else { "multi" };
    Ok(DerivedScriptInner {
        script,
        canonical: format!(
            "{name}({},{})",
            spec.threshold.get(),
            canonical_keys.join(",")
        ),
        bip32_derivations: bip32,
    })
}

fn derive_wsh_inner(
    inner: &WshInner,
    index: u32,
    export: &mut KeyExport<'_>,
) -> Result<DerivedScriptInner, DescriptorError> {
    match inner {
        WshInner::Pk(key) => derive_pk_inner(key, index, export),
        WshInner::Pkh(key) => derive_pkh_inner(key, index, export),
        WshInner::Multi(spec) => derive_multisig_inner(spec, index, export),
    }
}

struct DerivedTapLeaf {
    depth: u8,
    leaf_version: u8,
    script: Vec<u8>,
    leaf_hash: [u8; 32],
    merkle_path: Vec<[u8; 32]>,
}

struct DerivedTapTree {
    merkle_root: [u8; 32],
    leaves: Vec<DerivedTapLeaf>,
    tap_bip32: Vec<TapBip32Derivation>,
    canonical: String,
}

fn derive_tap_tree(
    tree: &TapTree,
    index: u32,
    export: &mut KeyExport<'_>,
) -> Result<DerivedTapTree, DescriptorError> {
    enum Frame {
        Visit { node: usize, depth: u8 },
        Combine,
    }

    let mut stack = vec![Frame::Visit {
        node: tree.root,
        depth: 0,
    }];
    let mut results: Vec<DerivedTapTree> = Vec::new();

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Visit { node, depth } => match &tree.nodes[node] {
                TapTreeNode::Leaf(key_expr) => {
                    let (key, origin, canonical_key) = key_expr.derive(index, export)?;
                    let xonly = key.xonly();
                    let script = build_pk_script(&xonly);
                    let leaf_hash = tap_leaf_hash(TAPROOT_LEAF_VERSION, &script);
                    let mut tap_bip32 = Vec::new();
                    if let Some(origin) = origin {
                        tap_bip32.push((xonly, vec![leaf_hash], origin));
                    }
                    results.push(DerivedTapTree {
                        merkle_root: leaf_hash,
                        leaves: vec![DerivedTapLeaf {
                            depth,
                            leaf_version: TAPROOT_LEAF_VERSION,
                            script,
                            leaf_hash,
                            merkle_path: Vec::new(),
                        }],
                        tap_bip32,
                        canonical: format!("pk({canonical_key})"),
                    });
                }
                TapTreeNode::Branch { left, right } => {
                    let next_depth =
                        depth
                            .checked_add(1)
                            .ok_or(DescriptorError::NestingTooDeep {
                                max: DESCRIPTOR_DEPTH_MAX,
                            })?;
                    assert!(usize::from(next_depth) < DESCRIPTOR_DEPTH_MAX);
                    stack.push(Frame::Combine);
                    stack.push(Frame::Visit {
                        node: *right,
                        depth: next_depth,
                    });
                    stack.push(Frame::Visit {
                        node: *left,
                        depth: next_depth,
                    });
                }
            },
            Frame::Combine => {
                let mut right = results.pop().expect("right derived tap subtree exists");
                let mut left = results.pop().expect("left derived tap subtree exists");
                for leaf in &mut left.leaves {
                    leaf.merkle_path.push(right.merkle_root);
                }
                for leaf in &mut right.leaves {
                    leaf.merkle_path.push(left.merkle_root);
                }
                let merkle_root = tap_branch_hash(left.merkle_root, right.merkle_root);
                left.leaves.extend(right.leaves);
                left.tap_bip32.extend(right.tap_bip32);
                results.push(DerivedTapTree {
                    merkle_root,
                    leaves: left.leaves,
                    tap_bip32: left.tap_bip32,
                    canonical: format!("{{{},{}}}", left.canonical, right.canonical),
                });
            }
        }
    }

    assert_eq!(results.len(), 1);
    let derived = results.pop().expect("derived tap tree root exists");
    assert!(!derived.leaves.is_empty());
    Ok(derived)
}

fn merge_tap_bip32_derivations(
    merged: &mut Vec<TapBip32Derivation>,
    entries: Vec<TapBip32Derivation>,
) {
    for (xonly, leaf_hashes, origin) in entries {
        if let Some((_, existing_hashes, _)) = merged.iter_mut().find(|(k, _, _)| *k == xonly) {
            for leaf_hash in leaf_hashes {
                if !existing_hashes.contains(&leaf_hash) {
                    existing_hashes.push(leaf_hash);
                }
            }
        } else {
            let mut deduped = Vec::with_capacity(leaf_hashes.len());
            for leaf_hash in leaf_hashes {
                if !deduped.contains(&leaf_hash) {
                    deduped.push(leaf_hash);
                }
            }
            merged.push((xonly, deduped, origin));
        }
    }
}

impl Descriptor {
    pub(crate) fn parse(
        input: &str,
        network: crate::chainparams::Network,
        require_checksum: bool,
    ) -> Result<Self, DescriptorError> {
        let (body, input_checksum, has_checksum) =
            split_and_verify_checksum(input, require_checksum)?;
        let expr = parse_top_descriptor(body, network)?;
        assert_eq!(input_checksum.len(), DESCRIPTOR_CHECKSUM_LENGTH);
        Ok(Self {
            expr,
            input_checksum,
            has_checksum,
        })
    }

    pub(crate) fn is_range(&self) -> bool {
        self.expr.is_range()
    }

    pub(crate) fn single_script_pubkey(&self) -> Result<Vec<u8>, SingleScriptError> {
        if self.is_range() {
            return Err(SingleScriptError::Ranged);
        }
        let script_pubkey = match &self.expr {
            TopDescriptor::Combo(key_expr) => {
                let (key, _, _) = key_expr
                    .derive(0, &mut KeyExport::PublicOnly)
                    .map_err(SingleScriptError::Descriptor)?;
                if key.is_compressed() {
                    let script = build_wpkh_script(key.as_bytes());
                    assert_eq!(script.len(), 22);
                    script
                } else {
                    let script = build_pkh_script(key.as_bytes());
                    assert_eq!(script.len(), 25);
                    script
                }
            }
            _ => {
                let mut expanded = self
                    .expand_single(0, &mut KeyExport::PublicOnly)
                    .map_err(SingleScriptError::Descriptor)?;
                assert_eq!(expanded.len(), 1);
                expanded
                    .pop()
                    .expect("non-combo descriptor expands to one script")
                    .script_pubkey
            }
        };
        assert!(!script_pubkey.is_empty());
        assert!(script_pubkey.len() <= crate::script::SCRIPT_SIZE_MAX);
        Ok(script_pubkey)
    }

    pub(crate) fn info(&self) -> Result<DescriptorInfo, DescriptorError> {
        let canonical = self.expr.canonical_public()?;
        let canonical_checksum = descriptor_checksum(&canonical)?;
        let descriptor = format!("{canonical}#{canonical_checksum}");
        assert_eq!(self.input_checksum.len(), DESCRIPTOR_CHECKSUM_LENGTH);
        Ok(DescriptorInfo {
            descriptor,
            checksum: self.input_checksum.clone(),
            isrange: self.expr.is_range(),
            issolvable: self.expr.is_solvable(),
            hasprivatekeys: self.expr.has_private_keys(),
        })
    }

    fn expand_single(
        &self,
        index: u32,
        export: &mut KeyExport<'_>,
    ) -> Result<Vec<ExpandedScript>, DescriptorError> {
        match &self.expr {
            TopDescriptor::Pk(key) => {
                let inner = derive_pk_inner(key, index, export)?;
                Ok(vec![ExpandedScript {
                    script_pubkey: inner.script,
                    descriptor: with_checksum(inner.canonical),
                    redeem_script: None,
                    witness_script: None,
                    bip32_derivations: inner.bip32_derivations,
                    tap_internal_key: None,
                    tap_merkle_root: None,
                    tap_tree: None,
                    tap_leaf_scripts: Vec::new(),
                    tap_bip32_derivations: Vec::new(),
                }])
            }
            TopDescriptor::Pkh(key) => {
                let inner = derive_pkh_inner(key, index, export)?;
                Ok(vec![ExpandedScript {
                    script_pubkey: inner.script,
                    descriptor: with_checksum(inner.canonical),
                    redeem_script: None,
                    witness_script: None,
                    bip32_derivations: inner.bip32_derivations,
                    tap_internal_key: None,
                    tap_merkle_root: None,
                    tap_tree: None,
                    tap_leaf_scripts: Vec::new(),
                    tap_bip32_derivations: Vec::new(),
                }])
            }
            TopDescriptor::Wpkh(key) => {
                let inner = derive_wpkh_inner(key, index, export)?;
                Ok(vec![ExpandedScript {
                    script_pubkey: inner.script,
                    descriptor: with_checksum(inner.canonical),
                    redeem_script: None,
                    witness_script: None,
                    bip32_derivations: inner.bip32_derivations,
                    tap_internal_key: None,
                    tap_merkle_root: None,
                    tap_tree: None,
                    tap_leaf_scripts: Vec::new(),
                    tap_bip32_derivations: Vec::new(),
                }])
            }
            TopDescriptor::Multi(spec) => {
                let inner = derive_multisig_inner(spec, index, export)?;
                Ok(vec![ExpandedScript {
                    script_pubkey: inner.script,
                    descriptor: with_checksum(inner.canonical),
                    redeem_script: None,
                    witness_script: None,
                    bip32_derivations: inner.bip32_derivations,
                    tap_internal_key: None,
                    tap_merkle_root: None,
                    tap_tree: None,
                    tap_leaf_scripts: Vec::new(),
                    tap_bip32_derivations: Vec::new(),
                }])
            }
            TopDescriptor::Wsh(child) => {
                let inner = derive_wsh_inner(child, index, export)?;
                let script_pubkey = build_wsh_script(&inner.script);
                Ok(vec![ExpandedScript {
                    script_pubkey,
                    descriptor: with_checksum(format!("wsh({})", inner.canonical)),
                    redeem_script: None,
                    witness_script: Some(inner.script),
                    bip32_derivations: inner.bip32_derivations,
                    tap_internal_key: None,
                    tap_merkle_root: None,
                    tap_tree: None,
                    tap_leaf_scripts: Vec::new(),
                    tap_bip32_derivations: Vec::new(),
                }])
            }
            TopDescriptor::Sh(child) => match child {
                ShInner::Wsh(grandchild) => {
                    let inner = derive_wsh_inner(grandchild, index, export)?;
                    let redeem_script = build_wsh_script(&inner.script);
                    let script_pubkey = build_sh_script(&redeem_script);
                    Ok(vec![ExpandedScript {
                        script_pubkey,
                        descriptor: with_checksum(format!("sh(wsh({}))", inner.canonical)),
                        redeem_script: Some(redeem_script),
                        witness_script: Some(inner.script),
                        bip32_derivations: inner.bip32_derivations,
                        tap_internal_key: None,
                        tap_merkle_root: None,
                        tap_tree: None,
                        tap_leaf_scripts: Vec::new(),
                        tap_bip32_derivations: Vec::new(),
                    }])
                }
                ShInner::Pk(key) => {
                    let inner = derive_pk_inner(key, index, export)?;
                    let script_pubkey = build_sh_script(&inner.script);
                    Ok(vec![ExpandedScript {
                        script_pubkey,
                        descriptor: with_checksum(format!("sh({})", inner.canonical)),
                        redeem_script: Some(inner.script),
                        witness_script: None,
                        bip32_derivations: inner.bip32_derivations,
                        tap_internal_key: None,
                        tap_merkle_root: None,
                        tap_tree: None,
                        tap_leaf_scripts: Vec::new(),
                        tap_bip32_derivations: Vec::new(),
                    }])
                }
                ShInner::Pkh(key) => {
                    let inner = derive_pkh_inner(key, index, export)?;
                    let script_pubkey = build_sh_script(&inner.script);
                    Ok(vec![ExpandedScript {
                        script_pubkey,
                        descriptor: with_checksum(format!("sh({})", inner.canonical)),
                        redeem_script: Some(inner.script),
                        witness_script: None,
                        bip32_derivations: inner.bip32_derivations,
                        tap_internal_key: None,
                        tap_merkle_root: None,
                        tap_tree: None,
                        tap_leaf_scripts: Vec::new(),
                        tap_bip32_derivations: Vec::new(),
                    }])
                }
                ShInner::Wpkh(key) => {
                    let inner = derive_wpkh_inner(key, index, export)?;
                    let script_pubkey = build_sh_script(&inner.script);
                    Ok(vec![ExpandedScript {
                        script_pubkey,
                        descriptor: with_checksum(format!("sh({})", inner.canonical)),
                        redeem_script: Some(inner.script),
                        witness_script: None,
                        bip32_derivations: inner.bip32_derivations,
                        tap_internal_key: None,
                        tap_merkle_root: None,
                        tap_tree: None,
                        tap_leaf_scripts: Vec::new(),
                        tap_bip32_derivations: Vec::new(),
                    }])
                }
                ShInner::Multi(spec) => {
                    let inner = derive_multisig_inner(spec, index, export)?;
                    let script_pubkey = build_sh_script(&inner.script);
                    Ok(vec![ExpandedScript {
                        script_pubkey,
                        descriptor: with_checksum(format!("sh({})", inner.canonical)),
                        redeem_script: Some(inner.script),
                        witness_script: None,
                        bip32_derivations: inner.bip32_derivations,
                        tap_internal_key: None,
                        tap_merkle_root: None,
                        tap_tree: None,
                        tap_leaf_scripts: Vec::new(),
                        tap_bip32_derivations: Vec::new(),
                    }])
                }
            },
            TopDescriptor::Tr { internal_key, tree } => {
                let (key, origin, canonical_key) = internal_key.derive(index, export)?;
                let internal_xonly = key.xonly();
                let mut tap_bip32_derivations = Vec::new();
                if let Some(origin) = origin {
                    tap_bip32_derivations.push((internal_xonly, Vec::new(), origin));
                }
                let derived_tree = match tree {
                    Some(tree) => Some(derive_tap_tree(tree, index, export)?),
                    None => None,
                };
                let merkle_root = derived_tree.as_ref().map(|derived| derived.merkle_root);
                let (output_key, parity) =
                    taproot_tweak_pubkey_with_parity(internal_xonly, merkle_root)?;
                let parity_bit = u8::from(parity == secp256k1::Parity::Odd);
                let (tap_tree, tap_leaf_scripts, canonical) = match derived_tree {
                    Some(derived) => {
                        merge_tap_bip32_derivations(&mut tap_bip32_derivations, derived.tap_bip32);
                        let mut tap_tree = Vec::with_capacity(derived.leaves.len());
                        let mut tap_leaf_scripts = Vec::with_capacity(derived.leaves.len());
                        for leaf in derived.leaves {
                            let mut control_block =
                                Vec::with_capacity(33 + leaf.merkle_path.len() * 32);
                            control_block.push(leaf.leaf_version | parity_bit);
                            control_block.extend_from_slice(&internal_xonly);
                            for sibling in &leaf.merkle_path {
                                control_block.extend_from_slice(sibling);
                            }
                            let parsed_control = crate::script::ControlBlock::parse(&control_block)
                                .expect("derived taproot control block is well-formed");
                            assert!(crate::script::verify_taproot_commitment(
                                &parsed_control,
                                output_key,
                                leaf.leaf_hash
                            ));
                            tap_tree.push((leaf.depth, leaf.leaf_version, leaf.script.clone()));
                            tap_leaf_scripts.push((control_block, leaf.script, leaf.leaf_version));
                        }
                        (
                            Some(tap_tree),
                            tap_leaf_scripts,
                            format!("tr({canonical_key},{})", derived.canonical),
                        )
                    }
                    None => (None, Vec::new(), format!("tr({canonical_key})")),
                };
                let script_pubkey =
                    crate::address::AddressPayload::WitnessV1Taproot(output_key).script_pubkey();
                assert_eq!(script_pubkey.len(), 34);
                Ok(vec![ExpandedScript {
                    script_pubkey,
                    descriptor: with_checksum(canonical),
                    redeem_script: None,
                    witness_script: None,
                    bip32_derivations: Vec::new(),
                    tap_internal_key: Some(internal_xonly),
                    tap_merkle_root: merkle_root,
                    tap_tree,
                    tap_leaf_scripts,
                    tap_bip32_derivations,
                }])
            }
            TopDescriptor::Addr {
                address,
                script_pubkey,
            } => Ok(vec![ExpandedScript {
                script_pubkey: script_pubkey.clone(),
                descriptor: with_checksum(format!("addr({address})")),
                redeem_script: None,
                witness_script: None,
                bip32_derivations: Vec::new(),
                tap_internal_key: None,
                tap_merkle_root: None,
                tap_tree: None,
                tap_leaf_scripts: Vec::new(),
                tap_bip32_derivations: Vec::new(),
            }]),
            TopDescriptor::Raw(bytes) => Ok(vec![ExpandedScript {
                script_pubkey: bytes.clone(),
                descriptor: with_checksum(format!("raw({})", crate::json::hex_lower(bytes))),
                redeem_script: None,
                witness_script: None,
                bip32_derivations: Vec::new(),
                tap_internal_key: None,
                tap_merkle_root: None,
                tap_tree: None,
                tap_leaf_scripts: Vec::new(),
                tap_bip32_derivations: Vec::new(),
            }]),
            TopDescriptor::Combo(key_expr) => {
                let (key, origin, canonical_key) = key_expr.derive(index, export)?;
                let bip32 = origin
                    .map(|orig| vec![(key.as_bytes().to_vec(), orig)])
                    .unwrap_or_default();
                let mut results = Vec::with_capacity(if key.is_compressed() { 4 } else { 2 });
                results.push(ExpandedScript {
                    script_pubkey: build_pk_script(key.as_bytes()),
                    descriptor: with_checksum(format!("pk({canonical_key})")),
                    redeem_script: None,
                    witness_script: None,
                    bip32_derivations: bip32.clone(),
                    tap_internal_key: None,
                    tap_merkle_root: None,
                    tap_tree: None,
                    tap_leaf_scripts: Vec::new(),
                    tap_bip32_derivations: Vec::new(),
                });
                results.push(ExpandedScript {
                    script_pubkey: build_pkh_script(key.as_bytes()),
                    descriptor: with_checksum(format!("pkh({canonical_key})")),
                    redeem_script: None,
                    witness_script: None,
                    bip32_derivations: bip32.clone(),
                    tap_internal_key: None,
                    tap_merkle_root: None,
                    tap_tree: None,
                    tap_leaf_scripts: Vec::new(),
                    tap_bip32_derivations: Vec::new(),
                });
                if key.is_compressed() {
                    let wpkh = build_wpkh_script(key.as_bytes());
                    results.push(ExpandedScript {
                        script_pubkey: wpkh.clone(),
                        descriptor: with_checksum(format!("wpkh({canonical_key})")),
                        redeem_script: None,
                        witness_script: None,
                        bip32_derivations: bip32.clone(),
                        tap_internal_key: None,
                        tap_merkle_root: None,
                        tap_tree: None,
                        tap_leaf_scripts: Vec::new(),
                        tap_bip32_derivations: Vec::new(),
                    });
                    results.push(ExpandedScript {
                        script_pubkey: build_sh_script(&wpkh),
                        descriptor: with_checksum(format!("sh(wpkh({canonical_key}))")),
                        redeem_script: Some(wpkh),
                        witness_script: None,
                        bip32_derivations: bip32,
                        tap_internal_key: None,
                        tap_merkle_root: None,
                        tap_tree: None,
                        tap_leaf_scripts: Vec::new(),
                        tap_bip32_derivations: Vec::new(),
                    });
                }
                assert!(results.len() <= self.expr.scripts_per_index_max());
                Ok(results)
            }
        }
    }

    pub(crate) fn expand_range_bounded(
        &self,
        range: Option<DerivationRange>,
        max_scripts: usize,
    ) -> Result<Vec<ExpandedScript>, DescriptorError> {
        self.expand_range_with_export(range, max_scripts, &mut KeyExport::PublicOnly)
    }

    fn expand_range_with_export(
        &self,
        range: Option<DerivationRange>,
        max_scripts: usize,
        export: &mut KeyExport<'_>,
    ) -> Result<Vec<ExpandedScript>, DescriptorError> {
        assert!(max_scripts <= DESCRIPTOR_SCRIPTS_TOTAL_MAX);
        if self.is_range() {
            let range = range.ok_or_else(|| {
                DescriptorError::InvalidRange(String::from(
                    "Range must be specified for a ranged descriptor",
                ))
            })?;
            let estimated = range
                .count()
                .saturating_mul(self.expr.scripts_per_index_max());
            if estimated > max_scripts {
                return Err(DescriptorError::ScriptBudgetExceeded {
                    requested: estimated,
                    max: max_scripts,
                });
            }
            let mut out = Vec::with_capacity(estimated);
            for index in range.start()..=range.end() {
                out.extend(self.expand_single(index, export)?);
            }
            assert!(out.len() <= max_scripts);
            Ok(out)
        } else {
            if range.is_some() {
                return Err(DescriptorError::InvalidRange(String::from(
                    "Range should not be specified for an un-ranged descriptor",
                )));
            }
            let requested = self.expr.scripts_per_index_max();
            if requested > max_scripts {
                return Err(DescriptorError::ScriptBudgetExceeded {
                    requested,
                    max: max_scripts,
                });
            }
            let out = self.expand_single(0, export)?;
            assert!(out.len() <= max_scripts);
            Ok(out)
        }
    }

    pub(crate) fn expand_range(
        &self,
        range: Option<DerivationRange>,
    ) -> Result<Vec<ExpandedScript>, DescriptorError> {
        self.expand_range_bounded(range, DESCRIPTOR_SCRIPTS_TOTAL_MAX)
    }

    #[cfg(test)]
    pub(crate) fn has_checksum(&self) -> bool {
        self.has_checksum
    }
}

pub(crate) fn parse_range_value(
    value: &crate::json::Value,
) -> Result<DerivationRange, DescriptorError> {
    if let Some(end) = value.as_i64() {
        if end < 0 {
            return Err(DescriptorError::InvalidRange(String::from(
                "End of range is negative",
            )));
        }
        let end = u32::try_from(end)
            .map_err(|_| DescriptorError::InvalidRange(String::from("End of range is too high")))?;
        return DerivationRange::new(0, end);
    }
    match value {
        crate::json::Value::Array(items) => {
            if items.len() != 2 {
                return Err(DescriptorError::InvalidRange(String::from(
                    "Range must be a single integer or a 2-element array [begin, end]",
                )));
            }
            let start_i64 = items[0].as_i64().ok_or_else(|| {
                DescriptorError::InvalidRange(String::from("Range start must be an integer"))
            })?;
            let end_i64 = items[1].as_i64().ok_or_else(|| {
                DescriptorError::InvalidRange(String::from("Range end must be an integer"))
            })?;
            if start_i64 < 0 || end_i64 < 0 {
                return Err(DescriptorError::InvalidRange(String::from(
                    "Range endpoints must be non-negative",
                )));
            }
            let start = u32::try_from(start_i64).map_err(|_| {
                DescriptorError::InvalidRange(String::from("Range start is too high"))
            })?;
            let end = u32::try_from(end_i64).map_err(|_| {
                DescriptorError::InvalidRange(String::from("Range end is too high"))
            })?;
            DerivationRange::new(start, end)
        }
        _ => Err(DescriptorError::InvalidRange(String::from(
            "Range must be a single integer or a 2-element array [begin, end]",
        ))),
    }
}

pub(crate) fn expand_scan_objects(
    items: &[crate::json::Value],
    network: crate::chainparams::Network,
) -> Result<Vec<ExpandedScript>, DescriptorError> {
    expand_scan_objects_with_export(items, network, &mut KeyExport::PublicOnly)
}

pub(crate) fn expand_scan_objects_with_keys(
    items: &[crate::json::Value],
    network: crate::chainparams::Network,
) -> Result<(Vec<ExpandedScript>, Vec<DerivedPrivateKey>), DescriptorError> {
    let mut keys = Vec::new();
    let scripts = expand_scan_objects_with_export(
        items,
        network,
        &mut KeyExport::Collect {
            remaining: DESCRIPTOR_KEYS_TOTAL_MAX,
            keys: &mut keys,
        },
    )?;
    assert!(keys.len() <= DESCRIPTOR_KEYS_TOTAL_MAX);
    Ok((scripts, keys))
}

fn expand_scan_objects_with_export(
    items: &[crate::json::Value],
    network: crate::chainparams::Network,
    export: &mut KeyExport<'_>,
) -> Result<Vec<ExpandedScript>, DescriptorError> {
    if items.len() > DESCRIPTOR_SCRIPTS_TOTAL_MAX {
        return Err(DescriptorError::TooManyScanObjects {
            count: items.len(),
            max: DESCRIPTOR_SCRIPTS_TOTAL_MAX,
        });
    }
    let mut expanded = Vec::new();
    for item in items {
        let (desc_str, explicit_range) = match item {
            crate::json::Value::String(s) => (s.as_str(), None),
            crate::json::Value::Object(entries) => {
                let mut desc = None;
                let mut range = None;
                for (key, value) in entries {
                    match key.as_str() {
                        "desc" => {
                            let s = value.as_str().ok_or_else(|| {
                                DescriptorError::InvalidSyntax(String::from(
                                    "desc field must be a string",
                                ))
                            })?;
                            desc = Some(s);
                        }
                        "range" => {
                            range = Some(parse_range_value(value)?);
                        }
                        _ => {
                            return Err(DescriptorError::InvalidSyntax(String::from(
                                "Unexpected scan object field, expected 'desc' or 'range'",
                            )));
                        }
                    }
                }
                let desc = desc.ok_or_else(|| {
                    DescriptorError::InvalidSyntax(String::from(
                        "Scan object is missing required 'desc' field",
                    ))
                })?;
                (desc, range)
            }
            _ => {
                return Err(DescriptorError::InvalidSyntax(String::from(
                    "Scan object must be a descriptor string or object",
                )));
            }
        };
        let descriptor = Descriptor::parse(desc_str, network, false)?;
        let range = if descriptor.is_range() {
            Some(explicit_range.unwrap_or_else(DerivationRange::default_scan))
        } else {
            if explicit_range.is_some() {
                return Err(DescriptorError::InvalidRange(String::from(
                    "Range should not be specified for an un-ranged descriptor",
                )));
            }
            None
        };
        let remaining = DESCRIPTOR_SCRIPTS_TOTAL_MAX
            .checked_sub(expanded.len())
            .expect("expanded len stays within budget");
        let scripts = descriptor.expand_range_with_export(range, remaining, export)?;
        expanded.extend(scripts);
        assert!(expanded.len() <= DESCRIPTOR_SCRIPTS_TOTAL_MAX);
    }
    assert!(expanded.len() <= DESCRIPTOR_SCRIPTS_TOTAL_MAX);
    Ok(expanded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chainparams::Network;

    const BIP32_VECTOR1_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    const BIP32_VECTOR1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    const BIP32_VECTOR1_M_0H_XPUB: &str = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw";
    const BIP32_VECTOR1_M_0H_1_XPUB: &str = "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ";
    const SAMPLE_PUBKEY_COMPRESSED: &str =
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const SAMPLE_PUBKEY_UNCOMPRESSED: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
    const SAMPLE_PUBKEY_2: &str =
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const SAMPLE_XONLY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    #[test]
    fn bip380_checksum_matches_bitcoin_core_vectors() {
        assert_eq!(
            descriptor_checksum(
                "wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)"
            )
            .unwrap(),
            "8zl0zxma"
        );
        assert_eq!(
            descriptor_checksum(&format!("pkh({SAMPLE_PUBKEY_COMPRESSED})")).unwrap(),
            "e48zzw02"
        );
        assert_eq!(descriptor_checksum("raw(deadbeef)").unwrap(), "89f8spxm");
    }

    #[test]
    fn bip32_derivation_matches_official_test_vector_1() {
        let xprv_bytes = base58check_decode(BIP32_VECTOR1_XPRV, XKEY_SERIALIZED_LEN).unwrap();
        let xprv = ExtendedPrivKey::from_bytes(&xprv_bytes).unwrap();
        assert_eq!(xprv.to_xpub().encode(), BIP32_VECTOR1_XPUB);

        let m_0h = xprv.derive_child(BIP32_HARDENED_BIT).unwrap();
        assert_eq!(m_0h.to_xpub().encode(), BIP32_VECTOR1_M_0H_XPUB);

        let m_0h_1_from_priv = m_0h.derive_child(1).unwrap();
        assert_eq!(
            m_0h_1_from_priv.to_xpub().encode(),
            BIP32_VECTOR1_M_0H_1_XPUB
        );

        let m_0h_xpub_bytes =
            base58check_decode(BIP32_VECTOR1_M_0H_XPUB, XKEY_SERIALIZED_LEN).unwrap();
        let m_0h_xpub = ExtendedPubKey::from_bytes(&m_0h_xpub_bytes).unwrap();
        let m_0h_1_from_pub = m_0h_xpub.derive_child(1).unwrap();
        assert_eq!(m_0h_1_from_pub.encode(), BIP32_VECTOR1_M_0H_1_XPUB);
        assert_eq!(
            m_0h_xpub.derive_child(BIP32_HARDENED_BIT),
            Err(DescriptorError::HardenedDerivationWithPubkey)
        );
    }

    #[test]
    fn taproot_key_path_tweak_matches_bip341_vector() {
        let internal: [u8; 32] =
            decode_hex_bytes("d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d")
                .unwrap()
                .try_into()
                .unwrap();
        let output = taproot_tweak_pubkey(internal, None).unwrap();
        assert_eq!(
            crate::json::hex_lower(&output),
            "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343"
        );
    }

    #[test]
    fn canonical_info_and_expansion_cover_all_supported_expressions() {
        let wpkh = Descriptor::parse(
            &format!("wpkh({SAMPLE_PUBKEY_COMPRESSED})"),
            Network::Mainnet,
            false,
        )
        .unwrap();
        let info = wpkh.info().unwrap();
        assert!(!info.isrange);
        assert!(info.issolvable);
        assert!(!info.hasprivatekeys);
        let expanded = wpkh.expand_range(None).unwrap();
        assert_eq!(expanded.len(), 1);
        assert_eq!(
            crate::address::from_script_pubkey(&expanded[0].script_pubkey, Network::Mainnet)
                .as_deref(),
            Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        );

        let pkh = Descriptor::parse(
            &format!("pkh({SAMPLE_PUBKEY_COMPRESSED})"),
            Network::Mainnet,
            false,
        )
        .unwrap();
        let pkh_scripts = pkh.expand_range(None).unwrap();
        assert_eq!(
            crate::address::from_script_pubkey(&pkh_scripts[0].script_pubkey, Network::Mainnet)
                .as_deref(),
            Some("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")
        );

        let sh_wpkh = Descriptor::parse(
            &format!("sh(wpkh({SAMPLE_PUBKEY_COMPRESSED}))"),
            Network::Mainnet,
            false,
        )
        .unwrap();
        let sh_wpkh_scripts = sh_wpkh.expand_range(None).unwrap();
        assert!(sh_wpkh_scripts[0].redeem_script.is_some());
        assert_eq!(
            crate::address::from_script_pubkey(&sh_wpkh_scripts[0].script_pubkey, Network::Mainnet)
                .as_deref(),
            Some("3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN")
        );

        let sorted = Descriptor::parse(
            &format!("wsh(sortedmulti(1,{SAMPLE_PUBKEY_2},{SAMPLE_PUBKEY_COMPRESSED}))"),
            Network::Mainnet,
            false,
        )
        .unwrap();
        let unsorted = Descriptor::parse(
            &format!("wsh(multi(1,{SAMPLE_PUBKEY_COMPRESSED},{SAMPLE_PUBKEY_2}))"),
            Network::Mainnet,
            false,
        )
        .unwrap();
        assert_eq!(
            sorted.expand_range(None).unwrap()[0].script_pubkey,
            unsorted.expand_range(None).unwrap()[0].script_pubkey
        );

        let combo_compressed = Descriptor::parse(
            &format!("combo({SAMPLE_PUBKEY_COMPRESSED})"),
            Network::Mainnet,
            false,
        )
        .unwrap();
        assert_eq!(combo_compressed.expand_range(None).unwrap().len(), 4);

        let combo_uncompressed = Descriptor::parse(
            &format!("combo({SAMPLE_PUBKEY_UNCOMPRESSED})"),
            Network::Mainnet,
            false,
        )
        .unwrap();
        assert_eq!(
            combo_uncompressed
                .expand_range_bounded(None, 2)
                .unwrap()
                .len(),
            2
        );

        let tr_key =
            Descriptor::parse(&format!("tr({SAMPLE_XONLY})"), Network::Mainnet, false).unwrap();
        let tr_expanded = tr_key.expand_range(None).unwrap();
        assert_eq!(tr_expanded[0].script_pubkey.len(), 34);
        assert_eq!(tr_expanded[0].script_pubkey[0], crate::script::OP_1);
        assert_eq!(tr_expanded[0].script_pubkey[1], 32);
        assert_eq!(
            tr_expanded[0].tap_internal_key,
            Some(decode_hex_bytes(SAMPLE_XONLY).unwrap().try_into().unwrap())
        );

        let tr_tree = Descriptor::parse(
            &format!("tr({SAMPLE_XONLY},{{pk({SAMPLE_PUBKEY_COMPRESSED}),pk({SAMPLE_PUBKEY_2})}})"),
            Network::Mainnet,
            false,
        )
        .unwrap();
        let tr_tree_expanded = tr_tree.expand_range(None).unwrap();
        assert!(tr_tree_expanded[0].tap_merkle_root.is_some());
        assert_eq!(tr_tree_expanded[0].tap_tree.as_ref().unwrap().len(), 2);
        assert_eq!(tr_tree_expanded[0].tap_leaf_scripts.len(), 2);

        let addr_desc = Descriptor::parse(
            "addr(bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4)",
            Network::Mainnet,
            false,
        )
        .unwrap();
        assert!(!addr_desc.info().unwrap().issolvable);
        assert_eq!(
            addr_desc.expand_range(None).unwrap()[0].script_pubkey,
            expanded[0].script_pubkey
        );

        let raw_desc = Descriptor::parse("raw(6a04deadbeef)", Network::Mainnet, false).unwrap();
        assert!(!raw_desc.info().unwrap().issolvable);
        assert_eq!(
            raw_desc.expand_range(None).unwrap()[0].script_pubkey,
            vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef]
        );
    }

    #[test]
    fn ranged_xpub_and_xprv_neuter_and_derive() {
        let input_desc = format!("wpkh({BIP32_VECTOR1_XPRV}/0h/1/*)");
        let desc = Descriptor::parse(&input_desc, Network::Mainnet, false).unwrap();
        let info = desc.info().unwrap();
        assert!(info.isrange);
        assert!(info.issolvable);
        assert!(info.hasprivatekeys);
        assert!(info.descriptor.contains(BIP32_VECTOR1_M_0H_XPUB));
        assert!(info.descriptor.contains("/0']xpub"));
        assert!(info.descriptor.contains("/1/*)"));
        assert_eq!(info.checksum, descriptor_checksum(&input_desc).unwrap());
        assert!(
            Descriptor::parse(
                &format!("{input_desc}#{}", info.checksum),
                Network::Mainnet,
                true
            )
            .is_ok()
        );

        let range = DerivationRange::new(0, 2).unwrap();
        let from_priv = desc.expand_range(Some(range)).unwrap();
        let pub_desc = Descriptor::parse(&info.descriptor, Network::Mainnet, true).unwrap();
        assert!(pub_desc.has_checksum());
        let from_pub = pub_desc.expand_range(Some(range)).unwrap();
        assert_eq!(from_priv.len(), 3);
        for (a, b) in from_priv.iter().zip(from_pub.iter()) {
            assert_eq!(a.script_pubkey, b.script_pubkey);
            assert_eq!(a.bip32_derivations, b.bip32_derivations);
        }
    }

    #[test]
    fn rejects_max_depth_plus_wildcard_empty_raw_and_non_canonical_thresholds() {
        let deep_steps = vec!["0"; DERIVATION_PATH_DEPTH_MAX].join("/");
        let deep_with_wildcard = format!("wpkh({BIP32_VECTOR1_M_0H_XPUB}/{deep_steps}/*)");
        assert!(matches!(
            Descriptor::parse(&deep_with_wildcard, Network::Mainnet, false),
            Err(DescriptorError::InvalidKey(_))
        ));

        let exact_steps = vec!["0"; DERIVATION_PATH_DEPTH_MAX - 1].join("/");
        let ok_with_wildcard = format!("wpkh({BIP32_VECTOR1_M_0H_XPUB}/{exact_steps}/*)");
        let parsed = Descriptor::parse(&ok_with_wildcard, Network::Mainnet, false).unwrap();
        assert_eq!(
            parsed
                .expand_range(Some(DerivationRange::new(0, 0).unwrap()))
                .unwrap()
                .len(),
            1
        );

        assert!(matches!(
            Descriptor::parse("raw()", Network::Mainnet, false),
            Err(DescriptorError::InvalidScript(_))
        ));
        assert!(matches!(
            Descriptor::parse(
                &format!("multi(+1,{SAMPLE_PUBKEY_COMPRESSED})"),
                Network::Mainnet,
                false
            ),
            Err(DescriptorError::InvalidSyntax(_))
        ));
        assert!(matches!(
            Descriptor::parse(
                &format!("multi(01,{SAMPLE_PUBKEY_COMPRESSED})"),
                Network::Mainnet,
                false
            ),
            Err(DescriptorError::InvalidSyntax(_))
        ));

        let combo_xpub = Descriptor::parse(
            &format!("combo({BIP32_VECTOR1_M_0H_XPUB}/0/*)"),
            Network::Mainnet,
            false,
        )
        .unwrap();
        assert_eq!(
            combo_xpub.expand_range(Some(DerivationRange::new(0, 99_999).unwrap())),
            Err(DescriptorError::ScriptBudgetExceeded {
                requested: 400_000,
                max: DESCRIPTOR_SCRIPTS_TOTAL_MAX,
            })
        );
    }

    #[test]
    fn merges_tap_bip32_derivations_for_reused_xonly_keys() {
        let desc = Descriptor::parse(
            &format!(
                "tr([11223344/86'/0'/0']{BIP32_VECTOR1_M_0H_XPUB}/0/*,{{pk([11223344/86'/0'/0']{BIP32_VECTOR1_M_0H_XPUB}/0/*),pk({SAMPLE_PUBKEY_2})}})"
            ),
            Network::Mainnet,
            false,
        )
        .unwrap();
        let expanded = desc
            .expand_range(Some(DerivationRange::new(0, 0).unwrap()))
            .unwrap();
        assert_eq!(expanded[0].tap_leaf_scripts.len(), 2);
        assert_eq!(expanded[0].tap_bip32_derivations.len(), 1);
        assert_eq!(expanded[0].tap_bip32_derivations[0].1.len(), 1);
    }

    #[test]
    fn rejects_invalid_checksums_and_uncompressed_segwit_keys() {
        assert_eq!(
            Descriptor::parse(
                &format!("wpkh({SAMPLE_PUBKEY_COMPRESSED})"),
                Network::Mainnet,
                true
            ),
            Err(DescriptorError::MissingChecksum)
        );
        let body = format!("wpkh({SAMPLE_PUBKEY_COMPRESSED})");
        let expected_checksum = descriptor_checksum(&body).unwrap();
        let bad_checksum_err =
            Descriptor::parse(&format!("{body}#aaaaaaaa"), Network::Mainnet, false).unwrap_err();
        assert_eq!(
            bad_checksum_err,
            DescriptorError::InvalidChecksum {
                provided: String::from("aaaaaaaa"),
                expected: expected_checksum.clone(),
            }
        );
        let checksum_msg = bad_checksum_err.to_string();
        assert!(checksum_msg.contains("aaaaaaaa"));
        assert!(checksum_msg.contains(&expected_checksum));
        assert!(matches!(
            Descriptor::parse(
                &format!("wpkh({SAMPLE_PUBKEY_UNCOMPRESSED})"),
                Network::Mainnet,
                false
            ),
            Err(DescriptorError::InvalidKey(_))
        ));
    }

    #[test]
    fn redacts_private_keys_in_malformed_descriptors() {
        let mistyped_wif = "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENX";
        let wif_err = Descriptor::parse(&format!("wpkh({mistyped_wif})"), Network::Mainnet, false)
            .unwrap_err();
        assert!(matches!(wif_err, DescriptorError::InvalidKey(_)));
        assert!(!wif_err.to_string().contains(mistyped_wif));

        let mistyped_xprv = format!("{}X", &BIP32_VECTOR1_XPRV[..BIP32_VECTOR1_XPRV.len() - 1]);
        let xprv_err = Descriptor::parse(
            &format!("wpkh({mistyped_xprv}/0/*)"),
            Network::Mainnet,
            false,
        )
        .unwrap_err();
        assert!(matches!(xprv_err, DescriptorError::InvalidKey(_)));
        assert!(!xprv_err.to_string().contains(&mistyped_xprv));

        let mistyped_tprv = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmOBWwx811X";
        let tprv_err = Descriptor::parse(
            &format!("wpkh({mistyped_tprv}/0/*)"),
            Network::Testnet4,
            false,
        )
        .unwrap_err();
        assert!(matches!(tprv_err, DescriptorError::InvalidKey(_)));
        assert!(!tprv_err.to_string().contains(mistyped_tprv));

        let unclosed_err =
            Descriptor::parse(&format!("wpkh({mistyped_wif}"), Network::Mainnet, false)
                .unwrap_err();
        assert!(matches!(unclosed_err, DescriptorError::InvalidSyntax(_)));
        assert!(!unclosed_err.to_string().contains(mistyped_wif));

        let bare_secret_err = Descriptor::parse(mistyped_wif, Network::Mainnet, false).unwrap_err();
        assert!(matches!(bare_secret_err, DescriptorError::InvalidSyntax(_)));
        assert!(!bare_secret_err.to_string().contains(mistyped_wif));

        for input in [
            format!("{mistyped_wif}()"),
            format!("sh({mistyped_wif}())"),
            format!("wsh({mistyped_wif}())"),
            format!("tr({SAMPLE_XONLY},{mistyped_wif}())"),
            format!("multi({mistyped_wif},{SAMPLE_PUBKEY_COMPRESSED})"),
            format!("wpkh([11223344/{mistyped_wif}]{SAMPLE_PUBKEY_COMPRESSED})"),
            format!("wpkh({BIP32_VECTOR1_M_0H_XPUB}/{mistyped_wif})"),
        ] {
            let error = Descriptor::parse(&input, Network::Mainnet, false).unwrap_err();
            assert!(!error.to_string().contains(mistyped_wif));
            assert!(!format!("{error:?}").contains(mistyped_wif));
        }
    }

    #[test]
    fn distinguishes_disallowed_nested_functions_from_unknown_names() {
        for (input, reason) in [
            (
                String::from("wsh(sh())"),
                "Invalid sub-expression inside wsh()",
            ),
            (
                String::from("sh(sh())"),
                "Invalid sub-expression inside sh()",
            ),
            (
                format!("tr({SAMPLE_XONLY},wpkh())"),
                "wpkh() is not allowed inside tr()",
            ),
        ] {
            let error = Descriptor::parse(&input, Network::Mainnet, false).unwrap_err();
            assert_eq!(error, DescriptorError::InvalidSyntax(String::from(reason)));
        }
    }

    #[test]
    fn reports_invalid_bytes_without_echoing_malformed_checksums() {
        for (checksum, byte, index) in [
            ("a\nabcdef", b'\n', 1),
            ("aaaaaaa\x1b", 0x1b, 7),
            ("éaaaaaa", 0xc3, 0),
        ] {
            let input = format!("raw(51)#{checksum}");
            let error = Descriptor::parse(&input, Network::Mainnet, true).unwrap_err();
            assert_eq!(
                error,
                DescriptorError::InvalidCharacter {
                    byte,
                    offset: "raw(51)#".len() + index,
                }
            );
            assert!(!error.to_string().contains(checksum));
        }

        let invalid_char_err =
            Descriptor::parse("wpkh(02\n)", Network::Mainnet, false).unwrap_err();
        assert_eq!(
            invalid_char_err,
            DescriptorError::InvalidCharacter {
                byte: b'\n',
                offset: 7,
            }
        );
        let invalid_char_msg = invalid_char_err.to_string();
        assert!(invalid_char_msg.contains("0x0a"));
        assert!(invalid_char_msg.contains('7'));
    }

    #[test]
    fn reports_descriptor_size_and_depth_limits() {
        let exact_length = format!(
            "raw({})",
            "00".repeat((DESCRIPTOR_LENGTH_MAX - "raw()#aaaaaaaa".len()) / 2)
        );
        let exact_length = with_checksum(exact_length);
        assert_eq!(exact_length.len(), DESCRIPTOR_LENGTH_MAX);
        assert!(Descriptor::parse(&exact_length, Network::Mainnet, true).is_ok());
        let too_long_input = format!("{exact_length}a");
        let too_long_err = Descriptor::parse(&too_long_input, Network::Mainnet, false).unwrap_err();
        assert_eq!(
            too_long_err,
            DescriptorError::TooLong {
                len: DESCRIPTOR_LENGTH_MAX + 1,
                max: DESCRIPTOR_LENGTH_MAX,
            }
        );
        let too_long_msg = too_long_err.to_string();
        assert!(too_long_msg.contains(&(DESCRIPTOR_LENGTH_MAX + 1).to_string()));
        assert!(too_long_msg.contains(&DESCRIPTOR_LENGTH_MAX.to_string()));

        let mut deep_tree = format!("pk({SAMPLE_XONLY})");
        for _ in 0..DESCRIPTOR_DEPTH_MAX - 3 {
            deep_tree = format!("{{{deep_tree},pk({SAMPLE_XONLY})}}");
        }
        assert!(
            Descriptor::parse(
                &format!("tr({SAMPLE_XONLY},{deep_tree})"),
                Network::Mainnet,
                false
            )
            .is_ok()
        );
        let deep_tree = format!("{{{deep_tree},pk({SAMPLE_XONLY})}}");
        let deep_err = Descriptor::parse(
            &format!("tr({SAMPLE_XONLY},{deep_tree})"),
            Network::Mainnet,
            false,
        )
        .unwrap_err();
        assert_eq!(
            deep_err,
            DescriptorError::NestingTooDeep {
                max: DESCRIPTOR_DEPTH_MAX,
            }
        );
        assert!(
            deep_err
                .to_string()
                .contains(&DESCRIPTOR_DEPTH_MAX.to_string())
        );

        let deep_path = "/0".repeat(DERIVATION_PATH_DEPTH_MAX + 1);
        let deep_origin_err = Descriptor::parse(
            &format!("wpkh([11223344{deep_path}]{SAMPLE_PUBKEY_COMPRESSED})"),
            Network::Mainnet,
            false,
        )
        .unwrap_err();
        assert!(matches!(deep_origin_err, DescriptorError::InvalidKey(_)));
        assert!(
            deep_origin_err
                .to_string()
                .contains(&DERIVATION_PATH_DEPTH_MAX.to_string())
        );

        let deep_xpub_err = Descriptor::parse(
            &format!("wpkh({BIP32_VECTOR1_M_0H_XPUB}{deep_path})"),
            Network::Mainnet,
            false,
        )
        .unwrap_err();
        assert!(matches!(deep_xpub_err, DescriptorError::InvalidKey(_)));
        assert!(
            deep_xpub_err
                .to_string()
                .contains(&DERIVATION_PATH_DEPTH_MAX.to_string())
        );

        let max_raw = format!("raw({})", "00".repeat(crate::script::SCRIPT_SIZE_MAX));
        assert!(parse_top_descriptor(&max_raw, Network::Mainnet).is_ok());
        let oversized_raw = format!("raw({})", "00".repeat(crate::script::SCRIPT_SIZE_MAX + 1));
        let raw_err = parse_top_descriptor(&oversized_raw, Network::Mainnet).unwrap_err();
        assert!(matches!(raw_err, DescriptorError::InvalidScript(_)));
        let raw_msg = raw_err.to_string();
        assert!(raw_msg.contains(&(crate::script::SCRIPT_SIZE_MAX + 1).to_string()));
        assert!(raw_msg.contains(&crate::script::SCRIPT_SIZE_MAX.to_string()));
    }

    #[test]
    fn distinguishes_range_script_and_scan_object_limits() {
        let range_err = DerivationRange::new(0, DESCRIPTOR_RANGE_MAX).unwrap_err();
        assert_eq!(
            range_err,
            DescriptorError::RangeTooLarge {
                span: u64::from(DESCRIPTOR_RANGE_MAX) + 1,
                max: DESCRIPTOR_RANGE_MAX,
            }
        );
        let range_msg = range_err.to_string();
        assert!(range_msg.contains(&(u64::from(DESCRIPTOR_RANGE_MAX) + 1).to_string()));
        assert!(range_msg.contains(&DESCRIPTOR_RANGE_MAX.to_string()));

        let combo_single = Descriptor::parse(
            &format!("combo({SAMPLE_PUBKEY_COMPRESSED})"),
            Network::Mainnet,
            false,
        )
        .unwrap();
        assert_eq!(combo_single.expand_range_bounded(None, 4).unwrap().len(), 4);
        let budget_err = combo_single.expand_range_bounded(None, 3).unwrap_err();
        assert_eq!(
            budget_err,
            DescriptorError::ScriptBudgetExceeded {
                requested: 4,
                max: 3,
            }
        );
        let budget_msg = budget_err.to_string();
        assert!(budget_msg.contains('4'));
        assert!(budget_msg.contains('3'));

        let ranged = Descriptor::parse(
            &format!("combo({BIP32_VECTOR1_XPUB}/*)"),
            Network::Mainnet,
            false,
        )
        .unwrap();
        let range = DerivationRange::new(1, 2).unwrap();
        assert_eq!(
            ranged.expand_range_bounded(Some(range), 8).unwrap().len(),
            8
        );

        let too_many_items = vec![crate::json::Value::Null; DESCRIPTOR_SCRIPTS_TOTAL_MAX + 1];
        assert!(matches!(
            expand_scan_objects(
                &too_many_items[..DESCRIPTOR_SCRIPTS_TOTAL_MAX],
                Network::Mainnet
            ),
            Err(DescriptorError::InvalidSyntax(_))
        ));
        let scan_objects_err = expand_scan_objects(&too_many_items, Network::Mainnet).unwrap_err();
        assert_eq!(
            scan_objects_err,
            DescriptorError::TooManyScanObjects {
                count: DESCRIPTOR_SCRIPTS_TOTAL_MAX + 1,
                max: DESCRIPTOR_SCRIPTS_TOTAL_MAX,
            }
        );
        let scan_objects_msg = scan_objects_err.to_string();
        assert!(scan_objects_msg.contains(&(DESCRIPTOR_SCRIPTS_TOTAL_MAX + 1).to_string()));
        assert!(scan_objects_msg.contains(&DESCRIPTOR_SCRIPTS_TOTAL_MAX.to_string()));
    }

    #[test]
    fn descriptor_signing_budget_counts_public_and_private_keys_across_scripts() {
        let wif = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
        let item =
            crate::json::Value::String(format!("wsh(multi(2,{SAMPLE_PUBKEY_COMPRESSED},{wif}))"));
        let mut keys = Vec::new();
        let mut export = KeyExport::Collect {
            remaining: 2,
            keys: &mut keys,
        };
        let items = [item];
        let scripts =
            expand_scan_objects_with_export(&items, Network::Regtest, &mut export).unwrap();
        assert_eq!(scripts.len(), 1);
        assert!(matches!(
            expand_scan_objects_with_export(&items, Network::Regtest, &mut export),
            Err(DescriptorError::InvalidRange(_))
        ));
        assert_eq!(keys.len(), 1);
    }

    #[test]
    fn expand_scan_objects_with_keys_exports_wif_and_ranged_xprv_private_keys() {
        let wif = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
        let items = vec![
            crate::json::Value::String(format!("wpkh({wif})")),
            crate::json::Value::Object(vec![
                (
                    String::from("desc"),
                    crate::json::Value::String(format!("wpkh({BIP32_VECTOR1_XPRV}/0/*)")),
                ),
                (String::from("range"), crate::json::Value::unsigned(2)),
            ]),
            crate::json::Value::String(format!("wpkh({SAMPLE_PUBKEY_COMPRESSED})")),
        ];

        let (scripts, keys) = expand_scan_objects_with_keys(&items, Network::Regtest).unwrap();
        assert_eq!(
            scripts,
            expand_scan_objects(&items, Network::Regtest).unwrap()
        );
        assert_eq!(scripts.len(), 5);
        assert_eq!(keys.len(), 4);
        for entry in &scripts {
            assert!(!entry.descriptor.contains(wif));
            assert!(!entry.descriptor.contains(BIP32_VECTOR1_XPRV));
        }
        for (entry, key) in scripts.iter().zip(&keys) {
            assert!(key.compressed);
            let public = secp256k1::PublicKey::from_secret_key(&key.secret_key).serialize();
            assert_eq!(entry.script_pubkey, build_wpkh_script(&public));
        }
        assert_ne!(keys[1].secret_key, keys[2].secret_key);

        let combo = [crate::json::Value::String(format!("combo({wif})"))];
        let (scripts, keys) = expand_scan_objects_with_keys(&combo, Network::Regtest).unwrap();
        assert_eq!(scripts.len(), 4);
        assert_eq!(keys.len(), 1);
    }

    #[test]
    fn single_script_pubkey_selects_expected_script_and_rejects_ranged() {
        let compressed_combo = Descriptor::parse(
            &format!("combo({SAMPLE_PUBKEY_COMPRESSED})"),
            Network::Regtest,
            false,
        )
        .unwrap();
        let expanded_compressed = compressed_combo
            .expand_single(0, &mut KeyExport::PublicOnly)
            .unwrap();
        assert_eq!(expanded_compressed.len(), 4);
        assert_eq!(
            compressed_combo.single_script_pubkey().unwrap(),
            expanded_compressed[2].script_pubkey
        );

        let uncompressed_combo = Descriptor::parse(
            &format!("combo({SAMPLE_PUBKEY_UNCOMPRESSED})"),
            Network::Regtest,
            false,
        )
        .unwrap();
        let expanded_uncompressed = uncompressed_combo
            .expand_single(0, &mut KeyExport::PublicOnly)
            .unwrap();
        assert_eq!(expanded_uncompressed.len(), 2);
        assert_eq!(
            uncompressed_combo.single_script_pubkey().unwrap(),
            expanded_uncompressed[1].script_pubkey
        );

        for text in [
            format!("pk({SAMPLE_PUBKEY_COMPRESSED})"),
            format!("pkh({SAMPLE_PUBKEY_UNCOMPRESSED})"),
            format!("wpkh({SAMPLE_PUBKEY_COMPRESSED})"),
            format!("sh(wpkh({SAMPLE_PUBKEY_COMPRESSED}))"),
            format!("tr({SAMPLE_PUBKEY_COMPRESSED})"),
            format!("wpkh({BIP32_VECTOR1_XPUB}/0/0)"),
            String::from("raw(51)"),
        ] {
            let parsed = Descriptor::parse(&text, Network::Regtest, false).unwrap();
            let expanded = parsed.expand_single(0, &mut KeyExport::PublicOnly).unwrap();
            assert_eq!(expanded.len(), 1);
            assert_eq!(
                parsed.single_script_pubkey().unwrap(),
                expanded[0].script_pubkey
            );
        }

        for ranged in [
            format!("wpkh({BIP32_VECTOR1_XPUB}/0/*)"),
            format!("combo({BIP32_VECTOR1_XPUB}/*)"),
            format!("tr({BIP32_VECTOR1_XPUB}/0/*)"),
        ] {
            let parsed = Descriptor::parse(&ranged, Network::Regtest, false).unwrap();
            assert_eq!(
                parsed.single_script_pubkey(),
                Err(SingleScriptError::Ranged)
            );
        }
    }
}

pub(crate) const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const HRP_MAINNET: &str = "bc";

const HRP_TESTNET: &str = "tb";

const HRP_REGTEST: &str = "bcrt";

const BECH32_CHECKSUM_LENGTH: usize = 6;

const BECH32_LENGTH_MAX: usize =
    HRP_REGTEST.len() + 2 + (PROGRAM_LENGTH_MAX * 8).div_ceil(5) + BECH32_CHECKSUM_LENGTH;

const BECH32_SPEC_LENGTH_MAX: usize = 90;

const BECH32_ERROR_MASKS_PER_SYMBOL: usize = BECH32_CHARSET.len() - 1;

const BECH32_ERROR_MASK_MAX: u8 = 31;

const BECH32_ERROR_ENTRIES_MAX: usize = BECH32_LENGTH_MAX * BECH32_ERROR_MASKS_PER_SYMBOL;

const BECH32_POLYMOD_LIMIT: u32 = 1 << 30;

const BECH32_CONSTANT: u32 = 1;

const BECH32M_CONSTANT: u32 = 0x2bc8_30a3;

const BASE58_LENGTH_MAX: usize = 35;

const BASE58_CHECKSUM_LENGTH: usize = 4;

const BASE58_PAYLOAD_LENGTH: usize = 1 + HASH_LENGTH;

const HASH_LENGTH: usize = 20;

const WITNESS_V0_SCRIPTHASH_LENGTH: usize = 32;

const WITNESS_V1_TAPROOT_LENGTH: usize = 32;

const PAY_TO_ANCHOR_PROGRAM: [u8; 2] = [0x4e, 0x73];

const VERSION_PUBKEY_HASH_MAINNET: u8 = 0;

const VERSION_SCRIPT_HASH_MAINNET: u8 = 5;

const VERSION_PUBKEY_HASH: u8 = 111;

const VERSION_SCRIPT_HASH: u8 = 196;

const WITNESS_VERSION_MAX: u8 = 16;

const PROGRAM_LENGTH_MIN: usize = 2;

const PROGRAM_LENGTH_MAX: usize = 40;

const _: () = assert!(BASE58_PAYLOAD_LENGTH + BASE58_CHECKSUM_LENGTH == 25);
const _: () = assert!(BECH32_LENGTH_MAX == 76);
const _: () = assert!(BECH32_LENGTH_MAX <= u8::MAX as usize);
const _: () = assert!(BECH32_LENGTH_MAX < BECH32_SPEC_LENGTH_MAX);
const _: () = assert!(BASE58_LENGTH_MAX < BECH32_LENGTH_MAX);
const _: () = assert!(BECH32_ERROR_MASK_MAX as usize == BECH32_ERROR_MASKS_PER_SYMBOL);
const _: () = assert!(BECH32_CONSTANT < BECH32_POLYMOD_LIMIT);
const _: () = assert!(BECH32M_CONSTANT < BECH32_POLYMOD_LIMIT);
const _: () = assert!(PAY_TO_ANCHOR_PROGRAM.len() == PROGRAM_LENGTH_MIN);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnknownWitnessProgram {
    version: u8,
    program: Vec<u8>,
}

impl UnknownWitnessProgram {
    pub(crate) fn version(&self) -> u8 {
        assert!((1..=WITNESS_VERSION_MAX).contains(&self.version));
        self.version
    }

    pub(crate) fn program(&self) -> &[u8] {
        assert!((PROGRAM_LENGTH_MIN..=PROGRAM_LENGTH_MAX).contains(&self.program.len()));
        &self.program
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AddressPayload {
    PubKeyHash([u8; HASH_LENGTH]),
    ScriptHash([u8; HASH_LENGTH]),
    WitnessV0KeyHash([u8; HASH_LENGTH]),
    WitnessV0ScriptHash([u8; WITNESS_V0_SCRIPTHASH_LENGTH]),
    WitnessV1Taproot([u8; WITNESS_V1_TAPROOT_LENGTH]),
    PayToAnchor,
    WitnessUnknown(UnknownWitnessProgram),
}

impl AddressPayload {
    pub(crate) fn script_pubkey(&self) -> Vec<u8> {
        use crate::script::{
            OP_0, OP_1, OP_1_OFFSET, OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160,
        };
        let hash_push = u8::try_from(HASH_LENGTH).expect("a hash fits in a direct push");
        match self {
            Self::PubKeyHash(hash) => {
                let mut script = Vec::with_capacity(HASH_LENGTH + 5);
                script.extend_from_slice(&[OP_DUP, OP_HASH160, hash_push]);
                script.extend_from_slice(hash);
                script.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
                assert_eq!(script.len(), HASH_LENGTH + 5);
                script
            }
            Self::ScriptHash(hash) => {
                let mut script = Vec::with_capacity(HASH_LENGTH + 3);
                script.extend_from_slice(&[OP_HASH160, hash_push]);
                script.extend_from_slice(hash);
                script.push(OP_EQUAL);
                assert_eq!(script.len(), HASH_LENGTH + 3);
                script
            }
            Self::WitnessV0KeyHash(hash) => {
                let mut script = Vec::with_capacity(HASH_LENGTH + 2);
                script.extend_from_slice(&[OP_0, hash_push]);
                script.extend_from_slice(hash);
                assert_eq!(script.len(), HASH_LENGTH + 2);
                script
            }
            Self::WitnessV0ScriptHash(hash) => {
                let push = u8::try_from(WITNESS_V0_SCRIPTHASH_LENGTH)
                    .expect("a witness script hash fits in a direct push");
                let mut script = Vec::with_capacity(WITNESS_V0_SCRIPTHASH_LENGTH + 2);
                script.extend_from_slice(&[OP_0, push]);
                script.extend_from_slice(hash);
                assert_eq!(script.len(), WITNESS_V0_SCRIPTHASH_LENGTH + 2);
                script
            }
            Self::WitnessV1Taproot(key) => {
                let push = u8::try_from(WITNESS_V1_TAPROOT_LENGTH)
                    .expect("a taproot key fits in a direct push");
                let mut script = Vec::with_capacity(WITNESS_V1_TAPROOT_LENGTH + 2);
                script.extend_from_slice(&[OP_1, push]);
                script.extend_from_slice(key);
                assert_eq!(script.len(), WITNESS_V1_TAPROOT_LENGTH + 2);
                script
            }
            Self::PayToAnchor => {
                let push = u8::try_from(PAY_TO_ANCHOR_PROGRAM.len())
                    .expect("an anchor program fits in a direct push");
                let mut script = Vec::with_capacity(PAY_TO_ANCHOR_PROGRAM.len() + 2);
                script.extend_from_slice(&[OP_1, push]);
                script.extend_from_slice(&PAY_TO_ANCHOR_PROGRAM);
                assert_eq!(script.len(), PAY_TO_ANCHOR_PROGRAM.len() + 2);
                script
            }
            Self::WitnessUnknown(unknown) => {
                let version = unknown.version();
                let program = unknown.program();
                let push =
                    u8::try_from(program.len()).expect("a witness program fits in a direct push");
                let mut script = Vec::with_capacity(program.len() + 2);
                script.extend_from_slice(&[OP_1_OFFSET + version, push]);
                script.extend_from_slice(program);
                assert_eq!(script.len(), program.len() + 2);
                script
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DecodedAddress {
    address: String,
    payload: AddressPayload,
}

impl DecodedAddress {
    pub(crate) fn address(&self) -> &str {
        assert!(!self.address.is_empty());
        assert!(self.address.len() <= BECH32_LENGTH_MAX);
        &self.address
    }

    pub(crate) fn payload(&self) -> &AddressPayload {
        &self.payload
    }

    pub(crate) fn script_pubkey(&self) -> Vec<u8> {
        self.payload.script_pubkey()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AddressError {
    pub(crate) reason: &'static str,
    pub(crate) locations: Vec<usize>,
}

fn network_params(network: crate::chainparams::Network) -> (&'static str, u8, u8) {
    use crate::chainparams::Network;
    match network {
        Network::Mainnet => (
            HRP_MAINNET,
            VERSION_PUBKEY_HASH_MAINNET,
            VERSION_SCRIPT_HASH_MAINNET,
        ),
        Network::Testnet4 | Network::Signet | Network::CustomSignet(_) => {
            (HRP_TESTNET, VERSION_PUBKEY_HASH, VERSION_SCRIPT_HASH)
        }
        Network::Regtest => (HRP_REGTEST, VERSION_PUBKEY_HASH, VERSION_SCRIPT_HASH),
    }
}

pub(crate) fn decode(
    address: &str,
    network: crate::chainparams::Network,
) -> Result<DecodedAddress, AddressError> {
    if address.is_empty() {
        return Err(AddressError {
            reason: "Invalid address",
            locations: Vec::new(),
        });
    }
    let (hrp, version_pubkey_hash, version_script_hash) = network_params(network);
    if has_bech32_prefix(address, hrp) {
        return decode_segwit(address, hrp);
    }
    if [HRP_MAINNET, HRP_TESTNET, HRP_REGTEST]
        .into_iter()
        .any(|candidate| has_bech32_prefix(address, candidate))
    {
        return Err(AddressError {
            reason: "Invalid prefix for Bech32 address",
            locations: Vec::new(),
        });
    }
    match decode_base58(address, version_pubkey_hash, version_script_hash) {
        Ok(decoded) => Ok(decoded),
        Err(error) => {
            if has_unknown_bech32_prefix(address) {
                Err(AddressError {
                    reason: "Invalid prefix for Bech32 address",
                    locations: Vec::new(),
                })
            } else {
                Err(error)
            }
        }
    }
}

pub(crate) fn regtest_script_pubkey(address: &str) -> Option<Vec<u8>> {
    decode(address, crate::chainparams::Network::Regtest)
        .ok()
        .map(|decoded| decoded.script_pubkey())
}

pub(crate) fn from_script_pubkey(
    script: &[u8],
    network: crate::chainparams::Network,
) -> Option<String> {
    use crate::script::{
        OP_1_OFFSET, OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, WitnessProgram,
    };
    let (hrp, version_pubkey_hash, version_script_hash) = network_params(network);
    match script {
        [
            OP_DUP,
            OP_HASH160,
            20,
            hash @ ..,
            OP_EQUALVERIFY,
            OP_CHECKSIG,
        ] => Some(base58_address(version_pubkey_hash, hash.try_into().ok()?)),
        [OP_HASH160, 20, hash @ .., OP_EQUAL] => {
            Some(base58_address(version_script_hash, hash.try_into().ok()?))
        }
        [version, _, program @ ..] => match crate::script::witness_program(script)? {
            WitnessProgram::WrongLength => None,
            WitnessProgram::KeyHash(_)
            | WitnessProgram::ScriptHash(_)
            | WitnessProgram::Taproot(_)
            | WitnessProgram::Upgradable => Some(segwit_address(
                hrp,
                version.saturating_sub(OP_1_OFFSET),
                program,
            )),
        },
        _ => None,
    }
}

fn has_bech32_prefix(address: &str, hrp: &str) -> bool {
    let bytes = address.as_bytes();
    bytes.len() > hrp.len()
        && bytes[..hrp.len()].eq_ignore_ascii_case(hrp.as_bytes())
        && bytes[hrp.len()] == b'1'
}

fn has_unknown_bech32_prefix(address: &str) -> bool {
    assert!(!address.is_empty());
    let bytes = address.as_bytes();
    if bytes.len() > BECH32_SPEC_LENGTH_MAX {
        return false;
    }
    let Some(separator) = bytes.iter().rposition(|&byte| byte == b'1') else {
        return false;
    };
    if separator == 0 {
        return false;
    }
    let hrp = &bytes[..separator];
    if !hrp.iter().all(|byte| (33..=126).contains(byte)) {
        return false;
    }
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
    if has_lower && has_upper {
        return false;
    }
    let data = &bytes[separator + 1..];
    assert_eq!(hrp.len() + 1 + data.len(), bytes.len());
    if data.len() < BECH32_CHECKSUM_LENGTH {
        return false;
    }
    if bytes.len() > BASE58_LENGTH_MAX {
        return data
            .iter()
            .all(|byte| BECH32_CHARSET.contains(&byte.to_ascii_lowercase()));
    }
    let mut values = [0_u8; BASE58_LENGTH_MAX];
    assert!(data.len() <= values.len());
    for (slot, &byte) in values.iter_mut().zip(data.iter()) {
        let lower = byte.to_ascii_lowercase();
        let Some(position) = BECH32_CHARSET.iter().position(|&symbol| symbol == lower) else {
            return false;
        };
        *slot = u8::try_from(position).expect("bech32 charset fits in u8");
    }
    let mut lower_hrp = [0_u8; BASE58_LENGTH_MAX];
    assert!(hrp.len() <= lower_hrp.len());
    for (slot, &byte) in lower_hrp.iter_mut().zip(hrp.iter()) {
        *slot = byte.to_ascii_lowercase();
    }
    let residue = bech32_polymod(&lower_hrp[..hrp.len()], &values[..data.len()]);
    residue == BECH32_CONSTANT || residue == BECH32M_CONSTANT
}

fn decode_segwit(address: &str, hrp: &str) -> Result<DecodedAddress, AddressError> {
    assert!(has_bech32_prefix(address, hrp));
    let max_len = hrp.len() + 2 + (PROGRAM_LENGTH_MAX * 8).div_ceil(5) + BECH32_CHECKSUM_LENGTH;
    assert!(max_len <= BECH32_LENGTH_MAX);
    if address.len() > max_len {
        return Err(AddressError {
            reason: "Invalid length for Bech32 address",
            locations: Vec::new(),
        });
    }
    let bytes = address.as_bytes();
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
    if has_lower && has_upper {
        return Err(AddressError {
            reason: "Mixed case in Bech32 address",
            locations: Vec::new(),
        });
    }
    let canonical = address.to_ascii_lowercase();
    assert!(canonical.len() <= max_len);
    let data = &canonical[hrp.len() + 1..];
    let mut values = Vec::with_capacity(data.len());
    let mut invalid_locations = Vec::new();
    for (index, ch) in data.chars().enumerate() {
        let byte = u8::try_from(ch).ok();
        let position =
            byte.and_then(|byte| BECH32_CHARSET.iter().position(|symbol| *symbol == byte));
        if let Some(position) = position {
            values.push(u8::try_from(position).expect("bech32 charset fits in u8"));
        } else {
            invalid_locations.push(hrp.len() + 1 + index);
        }
    }
    assert!(invalid_locations.len() <= max_len);
    if !invalid_locations.is_empty() {
        return Err(AddressError {
            reason: "Invalid character in Bech32 address",
            locations: invalid_locations,
        });
    }
    let Some((payload, _)) = values.split_last_chunk::<BECH32_CHECKSUM_LENGTH>() else {
        return Err(AddressError {
            reason: "Invalid length for Bech32 address",
            locations: Vec::new(),
        });
    };
    let Some((&version, program_values)) = payload.split_first() else {
        return Err(AddressError {
            reason: "Invalid length for Bech32 address",
            locations: Vec::new(),
        });
    };
    let residue = bech32_polymod(hrp.as_bytes(), &values);
    if version > WITNESS_VERSION_MAX {
        if residue == BECH32_CONSTANT || residue == BECH32M_CONSTANT {
            return Err(AddressError {
                reason: "Invalid witness version",
                locations: Vec::new(),
            });
        }
        let locations = locate_bech32_errors(Bech32ErrorSearch {
            data_offset: hrp.len() + 1,
            values_len: values.len(),
            version,
            syndrome: residue ^ BECH32M_CONSTANT,
        });
        return Err(AddressError {
            reason: "Invalid Bech32m checksum",
            locations,
        });
    }
    let (expected_constant, alternate_constant) = if version == 0 {
        (BECH32_CONSTANT, BECH32M_CONSTANT)
    } else {
        (BECH32M_CONSTANT, BECH32_CONSTANT)
    };
    if residue != expected_constant {
        if residue == alternate_constant {
            let reason = if version == 0 {
                "Version 0 witness address must use Bech32 checksum"
            } else {
                "Version 1+ witness address must use Bech32m checksum"
            };
            return Err(AddressError {
                reason,
                locations: Vec::new(),
            });
        }
        let reason = if version == 0 {
            "Invalid Bech32 checksum"
        } else {
            "Invalid Bech32m checksum"
        };
        let locations = locate_bech32_errors(Bech32ErrorSearch {
            data_offset: hrp.len() + 1,
            values_len: values.len(),
            version,
            syndrome: residue ^ expected_constant,
        });
        return Err(AddressError { reason, locations });
    }
    let Some(program) = bytes_from_base32(program_values) else {
        return Err(AddressError {
            reason: "Invalid padding in Bech32 address",
            locations: Vec::new(),
        });
    };
    if !(PROGRAM_LENGTH_MIN..=PROGRAM_LENGTH_MAX).contains(&program.len()) {
        return Err(AddressError {
            reason: "Invalid witness program length",
            locations: Vec::new(),
        });
    }
    let payload = if version == 0 {
        if let Ok(hash) = <[u8; HASH_LENGTH]>::try_from(program.as_slice()) {
            AddressPayload::WitnessV0KeyHash(hash)
        } else if let Ok(hash) = <[u8; WITNESS_V0_SCRIPTHASH_LENGTH]>::try_from(program.as_slice())
        {
            AddressPayload::WitnessV0ScriptHash(hash)
        } else {
            return Err(AddressError {
                reason: "Invalid witness program length",
                locations: Vec::new(),
            });
        }
    } else if version == 1 {
        if let Ok(key) = <[u8; WITNESS_V1_TAPROOT_LENGTH]>::try_from(program.as_slice()) {
            AddressPayload::WitnessV1Taproot(key)
        } else if program.as_slice() == PAY_TO_ANCHOR_PROGRAM {
            AddressPayload::PayToAnchor
        } else {
            AddressPayload::WitnessUnknown(UnknownWitnessProgram { version, program })
        }
    } else {
        assert!((2..=WITNESS_VERSION_MAX).contains(&version));
        AddressPayload::WitnessUnknown(UnknownWitnessProgram { version, program })
    };
    Ok(DecodedAddress {
        address: canonical,
        payload,
    })
}

fn bech32_polymod(hrp: &[u8], data: &[u8]) -> u32 {
    let high = hrp.iter().map(|byte| byte >> 5);
    let low = hrp.iter().map(|byte| byte & 0x1f);
    high.chain(std::iter::once(0))
        .chain(low)
        .chain(data.iter().copied())
        .fold(1, bech32_polymod_step)
}

fn bech32_polymod_step(checksum: u32, value: u8) -> u32 {
    assert!(checksum < BECH32_POLYMOD_LIMIT);
    assert!(usize::from(value) < BECH32_CHARSET.len());
    let top = checksum >> 25;
    let shifted = ((checksum & 0x01ff_ffff) << 5) ^ u32::from(value);
    let next = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ]
    .into_iter()
    .enumerate()
    .filter(|(bit, _)| (top >> bit) & 1 == 1)
    .fold(shifted, |next, (_, generator)| next ^ generator);
    assert!(next < BECH32_POLYMOD_LIMIT);
    next
}

struct Bech32ErrorSearch {
    data_offset: usize,
    values_len: usize,
    version: u8,
    syndrome: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ErrorMatch<T> {
    None,
    Unique(T),
    Ambiguous,
}

impl<T: Copy + Eq> ErrorMatch<T> {
    fn record(&mut self, candidate: T) {
        *self = match *self {
            Self::None => Self::Unique(candidate),
            Self::Unique(existing) if existing == candidate => Self::Unique(existing),
            Self::Unique(_) | Self::Ambiguous => Self::Ambiguous,
        };
    }
}

fn locate_bech32_errors(search: Bech32ErrorSearch) -> Vec<usize> {
    assert!(search.data_offset > HRP_MAINNET.len());
    assert!(search.values_len > BECH32_CHECKSUM_LENGTH);
    assert!(search.data_offset + search.values_len <= BECH32_LENGTH_MAX);
    assert!(usize::from(search.version) < BECH32_CHARSET.len());
    assert!(search.syndrome != 0);
    assert!(search.syndrome < BECH32_POLYMOD_LIMIT);
    assert_ne!(search.syndrome, BECH32_CONSTANT ^ BECH32M_CONSTANT);

    let requires_version_fix = search.version > WITNESS_VERSION_MAX;
    let mut entries: Vec<(u32, u8)> =
        Vec::with_capacity(search.values_len * BECH32_ERROR_MASKS_PER_SYMBOL);
    let mut basis = [1_u32, 2, 4, 8, 16];
    let mut single_match = ErrorMatch::None;

    for distance in 0..search.values_len {
        let position = u8::try_from(search.values_len - 1 - distance)
            .expect("bech32 data position fits in u8");
        for error_mask in 1_u8..=BECH32_ERROR_MASK_MAX {
            let mut contribution = 0_u32;
            for (bit, &basis_value) in basis.iter().enumerate() {
                if (error_mask >> bit) & 1 == 1 {
                    contribution ^= basis_value;
                }
            }
            if position == 0 {
                let corrected_version = search.version ^ error_mask;
                if corrected_version > WITNESS_VERSION_MAX {
                    continue;
                }
                if (corrected_version == 0) != (search.version == 0) {
                    contribution ^= BECH32_CONSTANT ^ BECH32M_CONSTANT;
                }
            }
            if contribution == search.syndrome && (!requires_version_fix || position == 0) {
                single_match.record(position);
            }
            entries.push((contribution, position));
        }
        for basis_value in &mut basis {
            *basis_value = bech32_polymod_step(*basis_value, 0);
        }
    }

    assert!(entries.len() <= BECH32_ERROR_ENTRIES_MAX);
    match single_match {
        ErrorMatch::Ambiguous => return Vec::new(),
        ErrorMatch::Unique(position) => {
            let index = search.data_offset + usize::from(position);
            assert!(index < search.data_offset + search.values_len);
            return vec![index];
        }
        ErrorMatch::None => {}
    }

    entries.sort_unstable();
    let mut double_match = ErrorMatch::None;
    for &(contribution, first_position) in &entries {
        let needed = contribution ^ search.syndrome;
        if needed <= contribution {
            continue;
        }
        let start = entries.partition_point(|&(value, _)| value < needed);
        for &(matched_value, second_position) in &entries[start..] {
            if matched_value != needed {
                break;
            }
            if first_position == second_position {
                continue;
            }
            if requires_version_fix && first_position != 0 && second_position != 0 {
                continue;
            }
            let pair = if first_position < second_position {
                (first_position, second_position)
            } else {
                (second_position, first_position)
            };
            double_match.record(pair);
            if double_match == ErrorMatch::Ambiguous {
                return Vec::new();
            }
        }
    }

    match double_match {
        ErrorMatch::Unique((first, second)) => {
            assert!(first < second);
            let first_index = search.data_offset + usize::from(first);
            let second_index = search.data_offset + usize::from(second);
            assert!(second_index < search.data_offset + search.values_len);
            vec![first_index, second_index]
        }
        ErrorMatch::None | ErrorMatch::Ambiguous => Vec::new(),
    }
}

fn bytes_from_base32(values: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(values.len() * 5 / 8);
    let mut accumulator: u32 = 0;
    let mut bits: u32 = 0;
    for &value in values {
        assert!(value < 32);
        accumulator = (accumulator << 5) + u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((accumulator >> bits).to_le_bytes()[0]);
            accumulator &= (1 << bits) - 1;
        }
    }
    (bits < 5 && accumulator == 0).then_some(bytes)
}

fn decode_base58(
    address: &str,
    version_pubkey_hash: u8,
    version_script_hash: u8,
) -> Result<DecodedAddress, AddressError> {
    if address.len() > BASE58_LENGTH_MAX {
        return Err(AddressError {
            reason: "Invalid length for Base58-encoded address",
            locations: Vec::new(),
        });
    }
    assert!(address.len() <= BASE58_LENGTH_MAX);
    let invalid_locations: Vec<usize> = address
        .chars()
        .enumerate()
        .filter_map(|(index, ch)| {
            let is_valid = u8::try_from(ch)
                .ok()
                .is_some_and(|byte| BASE58_ALPHABET.contains(&byte));
            (!is_valid).then_some(index)
        })
        .collect();
    assert!(invalid_locations.len() <= BASE58_LENGTH_MAX);
    if !invalid_locations.is_empty() {
        return Err(AddressError {
            reason: "Invalid character in Base58-encoded address",
            locations: invalid_locations,
        });
    }
    let payload = base58check_payload(address.as_bytes())?;
    let (&version, hash) = payload.split_first().expect("base58 payload is non-empty");
    let hash: [u8; HASH_LENGTH] = hash.try_into().expect("base58 payload has a 20-byte hash");
    let payload = if version == version_pubkey_hash {
        AddressPayload::PubKeyHash(hash)
    } else if version == version_script_hash {
        AddressPayload::ScriptHash(hash)
    } else {
        return Err(AddressError {
            reason: "Invalid prefix for Base58-encoded address",
            locations: Vec::new(),
        });
    };
    Ok(DecodedAddress {
        address: String::from(address),
        payload,
    })
}

fn base58check_payload(address: &[u8]) -> Result<[u8; BASE58_PAYLOAD_LENGTH], AddressError> {
    assert!(address.len() <= BASE58_LENGTH_MAX);
    let mut decoded = [0_u8; BASE58_PAYLOAD_LENGTH + BASE58_CHECKSUM_LENGTH];
    for symbol in address {
        let digit = BASE58_ALPHABET
            .iter()
            .position(|byte| byte == symbol)
            .expect("base58 alphabet checked before decoding");
        let mut carry = u32::try_from(digit).expect("a base58 digit fits in u32");
        for byte in decoded.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = carry.to_le_bytes()[0];
            carry >>= 8;
        }
        if carry != 0 {
            return Err(AddressError {
                reason: "Invalid length for Base58-encoded address",
                locations: Vec::new(),
            });
        }
    }
    let zeros = decoded.iter().take_while(|byte| **byte == 0).count();
    let ones = address.iter().take_while(|symbol| **symbol == b'1').count();
    if zeros != ones {
        return Err(AddressError {
            reason: "Invalid length for Base58-encoded address",
            locations: Vec::new(),
        });
    }
    let (payload, checksum) = decoded
        .split_first_chunk::<BASE58_PAYLOAD_LENGTH>()
        .expect("decoded base58 buffer holds payload and checksum");
    let hash = bitcoin_hashes::sha256d::Hash::hash(payload).to_byte_array();
    if hash.starts_with(checksum) {
        Ok(*payload)
    } else {
        Err(AddressError {
            reason: "Invalid checksum in Base58-encoded address",
            locations: Vec::new(),
        })
    }
}

pub(crate) fn decode_base58check(encoded: &str, max_payload_bytes: usize) -> Option<Vec<u8>> {
    assert!(max_payload_bytes > 0);
    let max_bytes = max_payload_bytes.checked_add(BASE58_CHECKSUM_LENGTH)?;
    let max_chars = max_bytes.checked_mul(138)? / 100 + 2;
    if encoded.is_empty() || encoded.len() > max_chars {
        return None;
    }
    let mut digits = Vec::with_capacity(max_bytes);
    for &symbol in encoded.as_bytes() {
        let digit = BASE58_ALPHABET.iter().position(|byte| *byte == symbol)?;
        let mut carry = u32::try_from(digit).ok()?;
        for byte in digits.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = carry.to_le_bytes()[0];
            carry >>= 8;
        }
        while carry > 0 {
            if digits.len() >= max_bytes {
                return None;
            }
            digits.insert(0, carry.to_le_bytes()[0]);
            carry >>= 8;
        }
    }
    let leading_ones = encoded.bytes().take_while(|byte| *byte == b'1').count();
    let total_len = leading_ones.checked_add(digits.len())?;
    if total_len < BASE58_CHECKSUM_LENGTH || total_len > max_bytes {
        return None;
    }
    let mut decoded = vec![0_u8; leading_ones];
    decoded.extend_from_slice(&digits);
    let payload_len = decoded.len() - BASE58_CHECKSUM_LENGTH;
    let (payload, checksum) = decoded.split_at(payload_len);
    let hash = bitcoin_hashes::sha256d::Hash::hash(payload).to_byte_array();
    if hash.starts_with(checksum) {
        Some(payload.to_vec())
    } else {
        None
    }
}

fn base32_from_bytes(bytes: &[u8]) -> Vec<u8> {
    let bit = |index: usize| {
        bytes
            .get(index / 8)
            .map_or(0, |byte| (byte >> (7 - index % 8)) & 1)
    };
    (0..(bytes.len() * 8).div_ceil(5))
        .map(|value| (0..5).fold(0, |sum, offset| sum * 2 + bit(value * 5 + offset)))
        .collect()
}

fn segwit_address(hrp: &str, version: u8, program: &[u8]) -> String {
    let mut values = vec![version];
    values.extend(base32_from_bytes(program));
    let constant = if version == 0 {
        BECH32_CONSTANT
    } else {
        BECH32M_CONSTANT
    };
    let body = values.len();
    values.extend([0; BECH32_CHECKSUM_LENGTH]);
    let checksum = bech32_polymod(hrp.as_bytes(), &values) ^ constant;
    for (index, value) in values[body..].iter_mut().rev().enumerate() {
        *value = ((checksum >> (5 * index)) & 0x1f).to_le_bytes()[0];
    }
    let symbols = values
        .iter()
        .map(|value| char::from(BECH32_CHARSET[usize::from(*value)]));
    hrp.chars()
        .chain(std::iter::once('1'))
        .chain(symbols)
        .collect()
}

fn base58_address(version: u8, hash: &[u8; HASH_LENGTH]) -> String {
    let mut bytes = vec![version];
    bytes.extend(hash);
    let checksum = bitcoin_hashes::sha256d::Hash::hash(&bytes).to_byte_array();
    bytes.extend(&checksum[..BASE58_CHECKSUM_LENGTH]);
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(BASE58_LENGTH_MAX);
    for byte in bytes {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) * 256;
            *digit = (carry % 58).to_le_bytes()[0];
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58).to_le_bytes()[0]);
            carry /= 58;
        }
    }
    std::iter::repeat_n('1', zeros)
        .chain(
            digits
                .iter()
                .rev()
                .map(|digit| char::from(BASE58_ALPHABET[usize::from(*digit)])),
        )
        .collect()
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    pub fn address(data: &[u8]) {
        if let Ok(text) = std::str::from_utf8(data) {
            match super::decode(text, crate::chainparams::Network::Regtest) {
                Ok(decoded) => {
                    let script = decoded.script_pubkey();
                    assert_eq!(decoded.address(), canonical(text));
                    assert_eq!(encoded(&script), decoded.address());
                    assert_eq!(super::regtest_script_pubkey(text), Some(script));
                }
                Err(error) => {
                    let char_count = text.chars().count();
                    assert!(error.locations.len() <= super::BECH32_LENGTH_MAX);
                    assert!(error.locations.windows(2).all(|pair| pair[0] < pair[1]));
                    assert!(error.locations.iter().all(|&index| index < char_count));
                    assert_eq!(super::regtest_script_pubkey(text), None);
                }
            }
        }
        let Some((&kind, rest)) = data.split_first() else {
            return;
        };
        if let Some(hash) = rest.first_chunk::<20>() {
            for version in [super::VERSION_PUBKEY_HASH, super::VERSION_SCRIPT_HASH] {
                let address = super::base58_address(version, hash);
                let script = super::regtest_script_pubkey(&address);
                assert_eq!(script.as_deref().map(encoded), Some(address));
            }
        }
        let version = kind % 32;
        let is_valid = version <= super::WITNESS_VERSION_MAX
            && (super::PROGRAM_LENGTH_MIN..=super::PROGRAM_LENGTH_MAX).contains(&rest.len())
            && (version != 0 || rest.len() == 20 || rest.len() == 32);
        if rest.len() <= 50 {
            let address = super::segwit_address(super::HRP_REGTEST, version, rest);
            let script = super::regtest_script_pubkey(&address);
            assert_eq!(script.is_some(), is_valid);
            if let Some(script) = script {
                assert_eq!(&script[2..], rest);
                assert_eq!(encoded(&script), address);
            }
        }
    }

    fn canonical(text: &str) -> String {
        let lower = text.to_ascii_lowercase();
        if lower.starts_with("bcrt1") {
            lower
        } else {
            String::from(text)
        }
    }

    fn encoded(script: &[u8]) -> String {
        match *script {
            [0x76, 0xa9, 20, ref hash @ .., 0x88, 0xac] => {
                super::base58_address(super::VERSION_PUBKEY_HASH, hash.try_into().unwrap())
            }
            [0xa9, 20, ref hash @ .., 0x87] => {
                super::base58_address(super::VERSION_SCRIPT_HASH, hash.try_into().unwrap())
            }
            [opcode, _, ref program @ ..] => {
                super::segwit_address(super::HRP_REGTEST, opcode.saturating_sub(0x50), program)
            }
            _ => panic!("no address encodes {script:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn regtest_addresses_give_their_script() {
        let cases = [
            (
                "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
                "76a914243f1394f44554f4ce3fd68649c19adc483ce92488ac",
            ),
            (
                "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc",
                "a9144e9f39ca4688ff102128ea4ccda34105324305b087",
            ),
            (
                "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
                "0014751e76e8199196d454941c45d1b3a323f1433bd6",
            ),
            (
                "BCRT1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KYGT080",
                "0014751e76e8199196d454941c45d1b3a323f1433bd6",
            ),
            (
                "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6",
                "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            ),
        ];
        for (address, script) in cases {
            assert_eq!(
                super::regtest_script_pubkey(address),
                Some(crate::fixtures::hex(script)),
                "{address}"
            );
        }
    }

    #[test]
    fn each_base58_version_has_its_script_and_others_have_none() {
        for (version, script_length) in [(111, Some(25)), (196, Some(23)), (0, None), (5, None)] {
            let address = super::base58_address(version, &[9; 20]);
            let script = super::regtest_script_pubkey(&address);
            assert_eq!(
                script.map(|script| script.len()),
                script_length,
                "{version}"
            );
        }
    }

    #[test]
    fn invalid_and_foreign_addresses_are_refused() {
        for address in [
            "",
            "1",
            "bcrt1",
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt081",
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7Kygt080",
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7bygt080",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "bcrtqw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfo",
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRf",
            "1mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRf0",
            " mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
            "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "\u{e9}",
        ] {
            assert_eq!(super::regtest_script_pubkey(address), None, "{address}");
        }
    }

    #[test]
    fn witness_programs_have_a_version_and_a_bounded_length() {
        let cases = [
            (0, 19, false),
            (0, 20, true),
            (0, 21, false),
            (0, 32, true),
            (0, 33, false),
            (1, 1, false),
            (1, 2, true),
            (1, 32, true),
            (16, 40, true),
            (16, 41, false),
            (17, 32, false),
        ];
        for (version, length, valid) in cases {
            let program = vec![0xa5; length];
            let address = super::segwit_address(super::HRP_REGTEST, version, &program);
            let script = super::regtest_script_pubkey(&address);
            assert_eq!(script.is_some(), valid, "{version} {length}");
            if let Some(script) = script {
                assert_eq!(&script[2..], program);
            }
        }
    }

    #[test]
    fn a_checksum_of_the_other_bech32_form_is_refused() {
        let taproot = super::segwit_address(super::HRP_REGTEST, 1, &[7; 32]);
        let mut values: Vec<u8> = taproot.as_bytes()[5..]
            .iter()
            .map(|symbol| {
                let index = super::BECH32_CHARSET.iter().position(|byte| byte == symbol);
                u8::try_from(index.unwrap()).unwrap()
            })
            .collect();
        let difference = super::BECH32_CONSTANT ^ super::BECH32M_CONSTANT;
        let body = values.len() - super::BECH32_CHECKSUM_LENGTH;
        for (index, value) in values[body..].iter_mut().enumerate() {
            *value ^= u8::try_from((difference >> (5 * (5 - index))) & 0x1f).unwrap();
        }
        assert_eq!(
            super::bech32_polymod(super::HRP_REGTEST.as_bytes(), &values),
            super::BECH32_CONSTANT
        );
        let address: String = "bcrt1"
            .chars()
            .chain(
                values
                    .iter()
                    .map(|value| char::from(super::BECH32_CHARSET[usize::from(*value)])),
            )
            .collect();
        assert!(super::regtest_script_pubkey(&taproot).is_some());
        assert_eq!(super::regtest_script_pubkey(&address), None);
    }

    #[test]
    fn nonzero_padding_is_refused() {
        let address = super::segwit_address(super::HRP_REGTEST, 1, &[7; 33]);
        assert!(super::regtest_script_pubkey(&address).is_some());
        let mut values = vec![1];
        values.extend([0; 3]);
        values.push(1);
        assert_eq!(super::bytes_from_base32(&values[1..]), None);
        assert_eq!(super::bytes_from_base32(&[0; 4]), Some(vec![0; 2]));
        assert_eq!(super::bytes_from_base32(&[0; 3]), None);
        assert_eq!(super::bytes_from_base32(&[0; 9]), None);
        assert_eq!(super::regtest_script_pubkey(""), None);
    }

    #[test]
    fn decode_supports_all_networks_and_returns_metadata() {
        use crate::chainparams::Network;

        let p2pkh = crate::fixtures::hex("76a914243f1394f44554f4ce3fd68649c19adc483ce92488ac");
        let p2sh = crate::fixtures::hex("a9144e9f39ca4688ff102128ea4ccda34105324305b087");
        let p2wpkh = crate::fixtures::hex("0014751e76e8199196d454941c45d1b3a323f1433bd6");
        let p2wsh = crate::fixtures::hex(
            "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
        );
        let p2tr = crate::fixtures::hex(
            "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        );
        let anchor = crate::fixtures::hex("51024e73");
        let witness_v1_unknown = crate::fixtures::hex("5104deadbeef");
        let witness_v2 = crate::fixtures::hex("5204deadbeef");

        for network in [
            Network::Mainnet,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ] {
            for (script, expected_payload, uppercase_witness) in [
                (
                    &p2pkh,
                    super::AddressPayload::PubKeyHash(p2pkh[3..23].try_into().unwrap()),
                    false,
                ),
                (
                    &p2sh,
                    super::AddressPayload::ScriptHash(p2sh[2..22].try_into().unwrap()),
                    false,
                ),
                (
                    &p2wpkh,
                    super::AddressPayload::WitnessV0KeyHash(p2wpkh[2..].try_into().unwrap()),
                    true,
                ),
                (
                    &p2wsh,
                    super::AddressPayload::WitnessV0ScriptHash(p2wsh[2..].try_into().unwrap()),
                    true,
                ),
                (
                    &p2tr,
                    super::AddressPayload::WitnessV1Taproot(p2tr[2..].try_into().unwrap()),
                    true,
                ),
                (&anchor, super::AddressPayload::PayToAnchor, true),
                (
                    &witness_v1_unknown,
                    super::AddressPayload::WitnessUnknown(super::UnknownWitnessProgram {
                        version: 1,
                        program: witness_v1_unknown[2..].to_vec(),
                    }),
                    true,
                ),
                (
                    &witness_v2,
                    super::AddressPayload::WitnessUnknown(super::UnknownWitnessProgram {
                        version: 2,
                        program: witness_v2[2..].to_vec(),
                    }),
                    true,
                ),
            ] {
                let encoded = super::from_script_pubkey(script, network).unwrap();
                let decoded = super::decode(&encoded, network).unwrap();
                assert_eq!(decoded.address(), encoded);
                assert_eq!(decoded.script_pubkey(), *script);
                assert_eq!(decoded.payload(), &expected_payload);
                if uppercase_witness {
                    let upper = encoded.to_ascii_uppercase();
                    let decoded_upper = super::decode(&upper, network).unwrap();
                    assert_eq!(decoded_upper.address(), encoded);
                    assert_eq!(decoded_upper.script_pubkey(), *script);
                    assert_eq!(decoded_upper.payload(), &expected_payload);
                }
            }
        }
    }

    #[test]
    fn decode_reports_diagnostics_and_error_locations() {
        use crate::chainparams::Network;

        let wrong_bech32_prefix = super::decode(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Network::Regtest,
        )
        .unwrap_err();
        assert_eq!(
            wrong_bech32_prefix.reason,
            "Invalid prefix for Bech32 address"
        );
        assert!(wrong_bech32_prefix.locations.is_empty());

        let wrong_base58_prefix =
            super::decode("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", Network::Regtest).unwrap_err();
        assert_eq!(
            wrong_base58_prefix.reason,
            "Invalid prefix for Base58-encoded address"
        );

        let mixed_case = super::decode(
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7Kygt080",
            Network::Regtest,
        )
        .unwrap_err();
        assert_eq!(mixed_case.reason, "Mixed case in Bech32 address");

        let bad_bech32_char = super::decode(
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7bygt080",
            Network::Regtest,
        )
        .unwrap_err();
        assert_eq!(
            bad_bech32_char.reason,
            "Invalid character in Bech32 address"
        );
        assert_eq!(bad_bech32_char.locations, vec![37]);

        let bad_base58_char =
            super::decode("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRf0", Network::Regtest).unwrap_err();
        assert_eq!(
            bad_base58_char.reason,
            "Invalid character in Base58-encoded address"
        );
        assert_eq!(bad_base58_char.locations, vec![33]);

        let oversized_invalid_base58 =
            super::decode(&"0".repeat(1_000), Network::Regtest).unwrap_err();
        assert_eq!(
            oversized_invalid_base58.reason,
            "Invalid length for Base58-encoded address"
        );
        assert!(oversized_invalid_base58.locations.is_empty());

        let bad_base58_checksum =
            super::decode("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfo", Network::Regtest).unwrap_err();
        assert_eq!(
            bad_base58_checksum.reason,
            "Invalid checksum in Base58-encoded address"
        );

        let bad_bech32_checksum = super::decode(
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt08q",
            Network::Regtest,
        )
        .unwrap_err();
        assert_eq!(bad_bech32_checksum.reason, "Invalid Bech32 checksum");
        assert_eq!(bad_bech32_checksum.locations, vec![43]);

        let empty = super::decode("", Network::Mainnet).unwrap_err();
        assert_eq!(empty.reason, "Invalid address");
    }

    fn replace_bech32_char(address: &str, index: usize, replacement: char) -> String {
        let mut chars: Vec<char> = address.chars().collect();
        assert_ne!(chars[index], replacement);
        chars[index] = replacement;
        chars.into_iter().collect()
    }

    fn flip_bech32_checksum_form(address: &str, hrp: &str) -> String {
        let mut values: Vec<u8> = address.as_bytes()[hrp.len() + 1..]
            .iter()
            .map(|symbol| {
                let index = super::BECH32_CHARSET.iter().position(|byte| byte == symbol);
                u8::try_from(index.unwrap()).unwrap()
            })
            .collect();
        let difference = super::BECH32_CONSTANT ^ super::BECH32M_CONSTANT;
        let body = values.len() - super::BECH32_CHECKSUM_LENGTH;
        for (index, value) in values[body..].iter_mut().enumerate() {
            *value ^= u8::try_from((difference >> (5 * (5 - index))) & 0x1f).unwrap();
        }
        hrp.chars()
            .chain(std::iter::once('1'))
            .chain(
                values
                    .iter()
                    .map(|value| char::from(super::BECH32_CHARSET[usize::from(*value)])),
            )
            .collect()
    }

    #[test]
    fn bech32_checksum_locates_single_and_double_substitution_typos() {
        use crate::chainparams::Network;

        let v0 = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        for (index, replacement, expected_reason) in [
            (5, 'p', "Invalid Bech32m checksum"),
            (5, '3', "Invalid Bech32m checksum"),
            (5, 'l', "Invalid Bech32m checksum"),
            (6, 'q', "Invalid Bech32 checksum"),
            (20, 'q', "Invalid Bech32 checksum"),
            (43, 'q', "Invalid Bech32 checksum"),
        ] {
            let mutated = replace_bech32_char(v0, index, replacement);
            let error = super::decode(&mutated, Network::Regtest).unwrap_err();
            assert_eq!(error.reason, expected_reason, "{mutated}");
            assert_eq!(error.locations, vec![index], "{mutated}");
        }

        let upper_v0 = replace_bech32_char(&v0.to_ascii_uppercase(), 17, 'Q');
        let upper_error = super::decode(&upper_v0, Network::Regtest).unwrap_err();
        assert_eq!(upper_error.reason, "Invalid Bech32 checksum");
        assert_eq!(upper_error.locations, vec![17]);

        let v0_double = replace_bech32_char(&replace_bech32_char(v0, 8, 'p'), 39, 'p');
        let v0_double_error = super::decode(&v0_double, Network::Regtest).unwrap_err();
        assert_eq!(v0_double_error.reason, "Invalid Bech32 checksum");
        assert_eq!(v0_double_error.locations, vec![8, 39]);

        let v0_version_and_checksum =
            replace_bech32_char(&replace_bech32_char(v0, 5, 'p'), 43, 'q');
        let v0_version_and_checksum_error =
            super::decode(&v0_version_and_checksum, Network::Regtest).unwrap_err();
        assert_eq!(
            v0_version_and_checksum_error.reason,
            "Invalid Bech32m checksum"
        );
        assert_eq!(v0_version_and_checksum_error.locations, vec![5, 43]);

        let v0_out_of_range_version_and_checksum =
            replace_bech32_char(&replace_bech32_char(v0, 5, '3'), 43, 'q');
        let v0_out_of_range_version_and_checksum_error =
            super::decode(&v0_out_of_range_version_and_checksum, Network::Regtest).unwrap_err();
        assert_eq!(
            v0_out_of_range_version_and_checksum_error.reason,
            "Invalid Bech32m checksum"
        );
        assert_eq!(
            v0_out_of_range_version_and_checksum_error.locations,
            vec![5, 43]
        );

        let v1 = "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6";
        for (index, replacement, expected_reason) in [
            (5, 'q', "Invalid Bech32 checksum"),
            (5, 'l', "Invalid Bech32m checksum"),
            (10, 'q', "Invalid Bech32m checksum"),
            (63, 'q', "Invalid Bech32m checksum"),
        ] {
            let mutated = replace_bech32_char(v1, index, replacement);
            let error = super::decode(&mutated, Network::Regtest).unwrap_err();
            assert_eq!(error.reason, expected_reason, "{mutated}");
            assert_eq!(error.locations, vec![index], "{mutated}");
        }

        let valid_v17 = super::segwit_address(super::HRP_REGTEST, 17, &[0xa5; 32]);
        let valid_v17_error = super::decode(&valid_v17, Network::Regtest).unwrap_err();
        assert_eq!(valid_v17_error.reason, "Invalid witness version");
        assert!(valid_v17_error.locations.is_empty());

        let valid_v17_bech32 = flip_bech32_checksum_form(&valid_v17, super::HRP_REGTEST);
        let valid_v17_bech32_error =
            super::decode(&valid_v17_bech32, Network::Regtest).unwrap_err();
        assert_eq!(valid_v17_bech32_error.reason, "Invalid witness version");
        assert!(valid_v17_bech32_error.locations.is_empty());

        let v17_body_typo = replace_bech32_char(&valid_v17, 10, 'q');
        let v17_body_typo_error = super::decode(&v17_body_typo, Network::Regtest).unwrap_err();
        assert_eq!(v17_body_typo_error.reason, "Invalid Bech32m checksum");
        assert!(v17_body_typo_error.locations.is_empty());

        let v17_double_body_typo =
            replace_bech32_char(&replace_bech32_char(&valid_v17, 10, 'q'), 20, 'q');
        let v17_double_body_typo_error =
            super::decode(&v17_double_body_typo, Network::Regtest).unwrap_err();
        assert_eq!(
            v17_double_body_typo_error.reason,
            "Invalid Bech32m checksum"
        );
        assert!(v17_double_body_typo_error.locations.is_empty());

        let v0_ambiguous_double = replace_bech32_char(&replace_bech32_char(v0, 38, '0'), 40, 'd');
        let v0_ambiguous_double_error =
            super::decode(&v0_ambiguous_double, Network::Regtest).unwrap_err();
        assert_eq!(v0_ambiguous_double_error.reason, "Invalid Bech32 checksum");
        assert!(v0_ambiguous_double_error.locations.is_empty());

        let v1_double = replace_bech32_char(&replace_bech32_char(v1, 7, 'q'), 58, 'p');
        let v1_double_error = super::decode(&v1_double, Network::Regtest).unwrap_err();
        assert_eq!(v1_double_error.reason, "Invalid Bech32m checksum");
        assert_eq!(v1_double_error.locations, vec![7, 58]);

        let v2 = "bcrt1zm6kmamc3nn4nq";
        let v2_double = replace_bech32_char(&replace_bech32_char(v2, 6, 'q'), 16, 'p');
        let v2_double_error = super::decode(&v2_double, Network::Regtest).unwrap_err();
        assert_eq!(v2_double_error.reason, "Invalid Bech32m checksum");
        assert_eq!(v2_double_error.locations, vec![6, 16]);

        let v0_triple = replace_bech32_char(
            &replace_bech32_char(&replace_bech32_char(v0, 6, 'q'), 15, 'q'),
            30,
            'q',
        );
        let v0_triple_error = super::decode(&v0_triple, Network::Regtest).unwrap_err();
        assert_eq!(v0_triple_error.reason, "Invalid Bech32 checksum");
        assert!(v0_triple_error.locations.is_empty());

        let truncated = &v0[..v0.len() - 1];
        let truncated_error = super::decode(truncated, Network::Regtest).unwrap_err();
        assert_eq!(truncated_error.reason, "Invalid Bech32 checksum");
        assert!(truncated_error.locations.is_empty());
    }

    #[test]
    fn bech32_and_bech32m_encoding_mismatches_report_specific_errors() {
        use crate::chainparams::Network;

        let v0 = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        let v0_with_bech32m = flip_bech32_checksum_form(v0, super::HRP_REGTEST);
        let v0_error = super::decode(&v0_with_bech32m, Network::Regtest).unwrap_err();
        assert_eq!(
            v0_error.reason,
            "Version 0 witness address must use Bech32 checksum"
        );
        assert!(v0_error.locations.is_empty());

        let v1 = "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6";
        let v1_with_bech32 = flip_bech32_checksum_form(v1, super::HRP_REGTEST);
        let v1_error = super::decode(&v1_with_bech32, Network::Regtest).unwrap_err();
        assert_eq!(
            v1_error.reason,
            "Version 1+ witness address must use Bech32m checksum"
        );
        assert!(v1_error.locations.is_empty());

        let v2 = "bcrt1zm6kmamc3nn4nq";
        let v2_with_bech32 = flip_bech32_checksum_form(v2, super::HRP_REGTEST);
        let v2_error = super::decode(&v2_with_bech32, Network::Regtest).unwrap_err();
        assert_eq!(
            v2_error.reason,
            "Version 1+ witness address must use Bech32m checksum"
        );
        assert!(v2_error.locations.is_empty());
    }

    #[test]
    fn unknown_and_mistyped_bech32_prefixes_report_bech32_prefix_error() {
        use crate::chainparams::Network;

        let ltc_v0 = super::segwit_address("ltc", 0, &[7; 20]);
        let ltc_v0_error = super::decode(&ltc_v0, Network::Mainnet).unwrap_err();
        assert_eq!(ltc_v0_error.reason, "Invalid prefix for Bech32 address");
        assert!(ltc_v0_error.locations.is_empty());

        let ltc_upper = ltc_v0.to_ascii_uppercase();
        let ltc_upper_error = super::decode(&ltc_upper, Network::Mainnet).unwrap_err();
        assert_eq!(ltc_upper_error.reason, "Invalid prefix for Bech32 address");
        assert!(ltc_upper_error.locations.is_empty());

        let ltc_short_v1 = super::segwit_address("ltc", 1, &super::PAY_TO_ANCHOR_PROGRAM);
        assert!(ltc_short_v1.len() <= super::BASE58_LENGTH_MAX);
        let ltc_short_error = super::decode(&ltc_short_v1, Network::Mainnet).unwrap_err();
        assert_eq!(ltc_short_error.reason, "Invalid prefix for Bech32 address");
        assert!(ltc_short_error.locations.is_empty());

        let mistyped_prefix = super::decode(
            "bv1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Network::Mainnet,
        )
        .unwrap_err();
        assert_eq!(mistyped_prefix.reason, "Invalid prefix for Bech32 address");
        assert!(mistyped_prefix.locations.is_empty());

        let mixed_case_unknown = super::decode(
            "Bv1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Network::Mainnet,
        )
        .unwrap_err();
        assert_eq!(
            mixed_case_unknown.reason,
            "Invalid length for Base58-encoded address"
        );

        let invalid_char_unknown = super::decode(
            "bv1bw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Network::Mainnet,
        )
        .unwrap_err();
        assert_eq!(
            invalid_char_unknown.reason,
            "Invalid length for Base58-encoded address"
        );
        assert!(invalid_char_unknown.locations.is_empty());

        let oversized_with_separator = format!("{}1qqqqqq", "a".repeat(90));
        let oversized_error =
            super::decode(&oversized_with_separator, Network::Mainnet).unwrap_err();
        assert_eq!(
            oversized_error.reason,
            "Invalid length for Base58-encoded address"
        );
        assert!(oversized_error.locations.is_empty());

        assert!(super::decode("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", Network::Mainnet).is_ok());
    }
}

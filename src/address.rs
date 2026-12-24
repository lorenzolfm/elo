pub(crate) const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const HRP_MAINNET: &str = "bc";

const HRP_TESTNET: &str = "tb";

const HRP_REGTEST: &str = "bcrt";

const BECH32_CHECKSUM_LENGTH: usize = 6;

const BECH32_LENGTH_MAX: usize =
    HRP_REGTEST.len() + 2 + (PROGRAM_LENGTH_MAX * 8).div_ceil(5) + BECH32_CHECKSUM_LENGTH;

const BECH32_CONSTANT: u32 = 1;

const BECH32M_CONSTANT: u32 = 0x2bc8_30a3;

const BASE58_LENGTH_MAX: usize = 35;

const BASE58_CHECKSUM_LENGTH: usize = 4;

const BASE58_PAYLOAD_LENGTH: usize = 1 + HASH_LENGTH;

const HASH_LENGTH: usize = 20;

const VERSION_PUBKEY_HASH_MAINNET: u8 = 0;

const VERSION_SCRIPT_HASH_MAINNET: u8 = 5;

const VERSION_PUBKEY_HASH: u8 = 111;

const VERSION_SCRIPT_HASH: u8 = 196;

const WITNESS_VERSION_MAX: u8 = 16;

const PROGRAM_LENGTH_MIN: usize = 2;

const PROGRAM_LENGTH_MAX: usize = 40;

const _: () = assert!(BASE58_PAYLOAD_LENGTH + BASE58_CHECKSUM_LENGTH == 25);
const _: () = assert!(BECH32_LENGTH_MAX == 76);

pub(crate) fn regtest_script_pubkey(address: &str) -> Option<Vec<u8>> {
    segwit_script_pubkey(address.as_bytes()).or_else(|| base58_script_pubkey(address.as_bytes()))
}

pub(crate) fn from_script_pubkey(
    script: &[u8],
    network: crate::chainparams::Network,
) -> Option<String> {
    use crate::chainparams::Network;
    use crate::script::{
        OP_1_OFFSET, OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, WitnessProgram,
    };
    let (hrp, version_pubkey_hash, version_script_hash) = match network {
        Network::Mainnet => (
            HRP_MAINNET,
            VERSION_PUBKEY_HASH_MAINNET,
            VERSION_SCRIPT_HASH_MAINNET,
        ),
        Network::Testnet4 | Network::Signet | Network::CustomSignet(_) => {
            (HRP_TESTNET, VERSION_PUBKEY_HASH, VERSION_SCRIPT_HASH)
        }
        Network::Regtest => (HRP_REGTEST, VERSION_PUBKEY_HASH, VERSION_SCRIPT_HASH),
    };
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

fn segwit_script_pubkey(address: &[u8]) -> Option<Vec<u8>> {
    if address.len() > BECH32_LENGTH_MAX {
        return None;
    }
    let has_lower = address.iter().any(u8::is_ascii_lowercase);
    let has_upper = address.iter().any(u8::is_ascii_uppercase);
    if has_lower && has_upper {
        return None;
    }
    let address = address.to_ascii_lowercase();
    let data = address
        .strip_prefix(HRP_REGTEST.as_bytes())?
        .strip_prefix(b"1")?;
    let values = data
        .iter()
        .map(|byte| {
            let index = BECH32_CHARSET.iter().position(|symbol| symbol == byte)?;
            u8::try_from(index).ok()
        })
        .collect::<Option<Vec<u8>>>()?;
    let (payload, _) = values.split_last_chunk::<BECH32_CHECKSUM_LENGTH>()?;
    let (&version, program) = payload.split_first()?;
    let constant = if version == 0 {
        BECH32_CONSTANT
    } else {
        BECH32M_CONSTANT
    };
    if bech32_polymod(HRP_REGTEST.as_bytes(), &values) != constant || version > WITNESS_VERSION_MAX
    {
        return None;
    }
    let program = bytes_from_base32(program)?;
    if program.len() < PROGRAM_LENGTH_MIN || program.len() > PROGRAM_LENGTH_MAX {
        return None;
    }
    if version == 0 && program.len() != HASH_LENGTH && program.len() != 32 {
        return None;
    }
    let version_opcode = if version == 0 {
        0
    } else {
        crate::script::OP_1_OFFSET + version
    };
    let push = u8::try_from(program.len()).expect("a witness program fits in a direct push");
    let mut script = vec![version_opcode, push];
    script.extend_from_slice(&program);
    Some(script)
}

fn bech32_polymod(hrp: &[u8], data: &[u8]) -> u32 {
    let high = hrp.iter().map(|byte| byte >> 5);
    let low = hrp.iter().map(|byte| byte & 0x1f);
    high.chain(std::iter::once(0))
        .chain(low)
        .chain(data.iter().copied())
        .fold(1, |checksum, value| {
            assert!(value < 32);
            let top = checksum >> 25;
            let shifted = ((checksum & 0x01ff_ffff) << 5) + u32::from(value);
            [
                0x3b6a_57b2,
                0x2650_8e6d,
                0x1ea1_19fa,
                0x3d42_33dd,
                0x2a14_62b3,
            ]
            .into_iter()
            .enumerate()
            .filter(|(bit, _)| (top >> bit) & 1 == 1)
            .fold(shifted, |next, (_, generator)| next ^ generator)
        })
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

fn base58_script_pubkey(address: &[u8]) -> Option<Vec<u8>> {
    let payload = base58check_payload(address)?;
    let (&version, hash) = payload.split_first()?;
    assert_eq!(hash.len(), HASH_LENGTH);
    let push = u8::try_from(HASH_LENGTH).expect("a hash fits in a direct push");
    let mut script = Vec::with_capacity(HASH_LENGTH + 5);
    match version {
        VERSION_PUBKEY_HASH => {
            script.extend_from_slice(&[crate::script::OP_DUP, crate::script::OP_HASH160, push]);
            script.extend_from_slice(hash);
            script.extend_from_slice(&[crate::script::OP_EQUALVERIFY, crate::script::OP_CHECKSIG]);
        }
        VERSION_SCRIPT_HASH => {
            script.extend_from_slice(&[crate::script::OP_HASH160, push]);
            script.extend_from_slice(hash);
            script.push(crate::script::OP_EQUAL);
        }
        _ => return None,
    }
    Some(script)
}

fn base58check_payload(address: &[u8]) -> Option<[u8; BASE58_PAYLOAD_LENGTH]> {
    if address.len() > BASE58_LENGTH_MAX {
        return None;
    }
    let mut decoded = [0_u8; BASE58_PAYLOAD_LENGTH + BASE58_CHECKSUM_LENGTH];
    for symbol in address {
        let digit = BASE58_ALPHABET.iter().position(|byte| byte == symbol)?;
        let mut carry = u32::try_from(digit).expect("a base58 digit fits in u32");
        for byte in decoded.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = carry.to_le_bytes()[0];
            carry >>= 8;
        }
        if carry != 0 {
            return None;
        }
    }
    let zeros = decoded.iter().take_while(|byte| **byte == 0).count();
    let ones = address.iter().take_while(|symbol| **symbol == b'1').count();
    if zeros != ones {
        return None;
    }
    let (payload, checksum) = decoded.split_first_chunk::<BASE58_PAYLOAD_LENGTH>()?;
    let hash = bitcoin_hashes::sha256d::Hash::hash(payload).to_byte_array();
    hash.starts_with(checksum).then_some(*payload)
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
        if let Ok(text) = std::str::from_utf8(data)
            && let Some(script) = super::regtest_script_pubkey(text)
        {
            assert_eq!(encoded(&script), canonical(text));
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
}

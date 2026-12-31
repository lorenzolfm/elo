use crate::serialize::Decode;

const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);

pub(crate) const VARINT_BYTES_MAX: usize = 10;

const AMOUNT_EXPONENT_MAX: u64 = 9;

pub(crate) const MONEY_MAX_SATOSHIS: u64 = crate::transaction::MONEY_MAX as u64;

const SPECIAL_SCRIPTS_COUNT: u64 = 6;

const SCRIPT_TYPE_P2PKH: u64 = 0;

const SCRIPT_TYPE_P2SH: u64 = 1;

const SCRIPT_TYPE_P2PK_COMPRESSED_EVEN: u64 = 2;

const SCRIPT_TYPE_P2PK_COMPRESSED_ODD: u64 = 3;

const SCRIPT_TYPE_P2PK_UNCOMPRESSED_EVEN: u64 = 4;

const SCRIPT_TYPE_P2PK_UNCOMPRESSED_ODD: u64 = 5;

const P2PKH_SCRIPT_SIZE: usize = 25;

const P2SH_SCRIPT_SIZE: usize = 23;

const P2PK_COMPRESSED_SCRIPT_SIZE: usize = 35;

const P2PK_UNCOMPRESSED_SCRIPT_SIZE: usize = 67;

const HASH160_SIZE: usize = 20;

const PUBKEY_X_SIZE: usize = 32;

pub(crate) const SPECIAL_SCRIPT_PAYLOAD_SIZE_MAX: usize = PUBKEY_X_SIZE;

const PUBKEY_COMPRESSED_SIZE: usize = 33;

const PUBKEY_UNCOMPRESSED_SIZE: usize = 65;

const OP_DUP: u8 = 0x76;

const OP_HASH160: u8 = 0xa9;

const OP_EQUAL: u8 = 0x87;

const OP_EQUALVERIFY: u8 = 0x88;

const OP_PUSH_20: u8 = 20;

const OP_PUSH_33: u8 = 33;

const OP_PUSH_65: u8 = 65;

const PUBKEY_PREFIX_EVEN: u8 = 0x02;

const PUBKEY_PREFIX_ODD: u8 = 0x03;

const PUBKEY_PREFIX_UNCOMPRESSED: u8 = 0x04;

const _: () = assert!(MONEY_MAX_SATOSHIS == 2_100_000_000_000_000);
const _: () = assert!(P2PKH_SCRIPT_SIZE == 3 + HASH160_SIZE + 2);
const _: () = assert!(P2SH_SCRIPT_SIZE == 2 + HASH160_SIZE + 1);
const _: () = assert!(P2PK_COMPRESSED_SCRIPT_SIZE == 1 + PUBKEY_COMPRESSED_SIZE + 1);
const _: () = assert!(P2PK_UNCOMPRESSED_SCRIPT_SIZE == 1 + PUBKEY_UNCOMPRESSED_SIZE + 1);
const _: () = assert!(PUBKEY_COMPRESSED_SIZE == 1 + PUBKEY_X_SIZE);
const _: () = assert!(PUBKEY_UNCOMPRESSED_SIZE == 1 + 2 * PUBKEY_X_SIZE);
const _: () = assert!(HASH160_SIZE <= SPECIAL_SCRIPT_PAYLOAD_SIZE_MAX);
const _: () = assert!(PUBKEY_X_SIZE <= SPECIAL_SCRIPT_PAYLOAD_SIZE_MAX);
const _: () = assert!(P2PK_UNCOMPRESSED_SCRIPT_SIZE <= crate::script::SCRIPT_SIZE_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompressionError {
    UnexpectedEnd,
    VarIntOverflow,
    AmountOverflow,
    AmountOutOfRange(u64),
    ScriptTooLarge(u64),
    NonCanonicalScript,
    InvalidCompressedPubKey,
}

impl std::fmt::Display for CompressionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompressionError::UnexpectedEnd => write!(f, "input ended inside a field"),
            CompressionError::VarIntOverflow => write!(f, "varint overflows u64"),
            CompressionError::AmountOverflow => write!(f, "compressed amount overflows u64"),
            CompressionError::AmountOutOfRange(amount) => {
                write!(f, "amount {amount} exceeds {MONEY_MAX_SATOSHIS}")
            }
            CompressionError::ScriptTooLarge(length) => {
                write!(
                    f,
                    "script length {length} exceeds {}",
                    crate::script::SCRIPT_SIZE_MAX
                )
            }
            CompressionError::NonCanonicalScript => {
                write!(f, "script with a special form is stored in full")
            }
            CompressionError::InvalidCompressedPubKey => {
                write!(f, "compressed public key is not a valid secp256k1 point")
            }
        }
    }
}

impl std::error::Error for CompressionError {}

pub(crate) fn encode_varint_array(mut value: u64) -> ([u8; VARINT_BYTES_MAX], usize) {
    let mut reversed = [0u8; VARINT_BYTES_MAX];
    let mut length = 0usize;
    for (slot, target) in reversed.iter_mut().enumerate() {
        let continuation = if slot > 0 { 0x80 } else { 0x00 };
        let low = u8::try_from(value & 0x7f).expect("7-bit value fits in u8");
        *target = low + continuation;
        length = slot + 1;
        if value <= 0x7f {
            break;
        }
        value = (value >> 7) - 1;
    }
    assert!(value <= 0x7f);
    assert!(length >= 1);
    assert!(length <= VARINT_BYTES_MAX);
    let mut bytes = [0u8; VARINT_BYTES_MAX];
    for index in 0..length {
        bytes[index] = reversed[length - 1 - index];
    }
    (bytes, length)
}

pub(crate) fn encode_varint(out: &mut Vec<u8>, value: u64) {
    let start = out.len();
    let (bytes, length) = encode_varint_array(value);
    out.extend_from_slice(&bytes[..length]);
    assert_eq!(out.len() - start, length);
}

pub(crate) fn decode_varint(input: &mut &[u8]) -> Result<u64, CompressionError> {
    let start_len = input.len();
    let mut value = 0u64;
    for _ in 0..VARINT_BYTES_MAX {
        let byte = u8::decode(input).map_err(|_| CompressionError::UnexpectedEnd)?;
        if value > (u64::MAX >> 7) {
            return Err(CompressionError::VarIntOverflow);
        }
        value = (value << 7) + u64::from(byte & 0x7f);
        if (byte & 0x80) != 0 {
            value = value
                .checked_add(1)
                .ok_or(CompressionError::VarIntOverflow)?;
        } else {
            let consumed = start_len - input.len();
            assert!(consumed >= 1);
            assert!(consumed <= VARINT_BYTES_MAX);
            return Ok(value);
        }
    }
    Err(CompressionError::VarIntOverflow)
}

pub(crate) fn compress_amount(amount: u64) -> Result<u64, CompressionError> {
    if amount > MONEY_MAX_SATOSHIS {
        return Err(CompressionError::AmountOutOfRange(amount));
    }
    if amount == 0 {
        return Ok(0);
    }
    let mut value = amount;
    let mut exponent = 0u64;
    for _ in 0..AMOUNT_EXPONENT_MAX {
        if !value.is_multiple_of(10) {
            break;
        }
        value /= 10;
        exponent += 1;
    }
    assert!(exponent <= AMOUNT_EXPONENT_MAX);
    let compressed = if exponent < AMOUNT_EXPONENT_MAX {
        let last_digit = value % 10;
        assert!((1..=9).contains(&last_digit));
        value /= 10;
        1 + (value * 9 + last_digit - 1) * 10 + exponent
    } else {
        assert!(value >= 1);
        1 + (value - 1) * 10 + AMOUNT_EXPONENT_MAX
    };
    assert_eq!(decompress_amount(compressed), Ok(amount));
    Ok(compressed)
}

pub(crate) fn decompress_amount(compressed: u64) -> Result<u64, CompressionError> {
    if compressed == 0 {
        return Ok(0);
    }
    let mut remaining = compressed - 1;
    let exponent = remaining % 10;
    remaining /= 10;
    assert!(exponent <= AMOUNT_EXPONENT_MAX);
    let mut value = if exponent < AMOUNT_EXPONENT_MAX {
        let last_digit = (remaining % 9) + 1;
        remaining /= 9;
        assert!(remaining <= u64::MAX / 90);
        remaining * 10 + last_digit
    } else {
        assert!(remaining <= u64::MAX / 10);
        remaining + 1
    };
    for _ in 0..exponent {
        value = value
            .checked_mul(10)
            .ok_or(CompressionError::AmountOverflow)?;
    }
    if value > MONEY_MAX_SATOSHIS {
        return Err(CompressionError::AmountOutOfRange(value));
    }
    Ok(value)
}

enum SpecialScript<'a> {
    Hash160 {
        code: u64,
        hash: &'a [u8; HASH160_SIZE],
    },
    PublicKey {
        code: u64,
        x: &'a [u8; PUBKEY_X_SIZE],
    },
}

fn special_script(script: &[u8]) -> Option<SpecialScript<'_>> {
    match script {
        [
            OP_DUP,
            OP_HASH160,
            OP_PUSH_20,
            hash @ ..,
            OP_EQUALVERIFY,
            crate::script::OP_CHECKSIG,
        ] => Some(SpecialScript::Hash160 {
            code: SCRIPT_TYPE_P2PKH,
            hash: hash.try_into().ok()?,
        }),
        [OP_HASH160, OP_PUSH_20, hash @ .., OP_EQUAL] => Some(SpecialScript::Hash160 {
            code: SCRIPT_TYPE_P2SH,
            hash: hash.try_into().ok()?,
        }),
        [
            OP_PUSH_33,
            prefix @ (PUBKEY_PREFIX_EVEN | PUBKEY_PREFIX_ODD),
            x @ ..,
            crate::script::OP_CHECKSIG,
        ] => Some(SpecialScript::PublicKey {
            code: if *prefix == PUBKEY_PREFIX_EVEN {
                SCRIPT_TYPE_P2PK_COMPRESSED_EVEN
            } else {
                SCRIPT_TYPE_P2PK_COMPRESSED_ODD
            },
            x: x.try_into().ok()?,
        }),
        [OP_PUSH_65, public_key @ .., crate::script::OP_CHECKSIG] => {
            let public_key: &[u8; PUBKEY_UNCOMPRESSED_SIZE] = public_key.try_into().ok()?;
            let [PUBKEY_PREFIX_UNCOMPRESSED, point @ ..] = public_key else {
                return None;
            };
            let (x, y) = point.split_first_chunk()?;
            secp256k1::PublicKey::from_slice(public_key).ok()?;
            Some(SpecialScript::PublicKey {
                code: if y.last()?.is_multiple_of(2) {
                    SCRIPT_TYPE_P2PK_UNCOMPRESSED_EVEN
                } else {
                    SCRIPT_TYPE_P2PK_UNCOMPRESSED_ODD
                },
                x,
            })
        }
        _ => None,
    }
}

pub(crate) fn compress_script(script: &[u8], out: &mut Vec<u8>) -> Result<(), CompressionError> {
    let script_len_u64 = u64::try_from(script.len()).expect("usize fits in u64");
    if script.len() > crate::script::SCRIPT_SIZE_MAX {
        return Err(CompressionError::ScriptTooLarge(script_len_u64));
    }
    match special_script(script) {
        Some(SpecialScript::Hash160 { code, hash }) => {
            encode_varint(out, code);
            out.extend_from_slice(hash);
        }
        Some(SpecialScript::PublicKey { code, x }) => {
            encode_varint(out, code);
            out.extend_from_slice(x);
        }
        None => {
            encode_varint(out, script_len_u64 + SPECIAL_SCRIPTS_COUNT);
            out.extend_from_slice(script);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompressedScriptKind {
    P2pkh,
    P2sh,
    P2pkCompressedEven,
    P2pkCompressedOdd,
    P2pkUncompressedEven,
    P2pkUncompressedOdd,
    Raw { len: usize },
}

impl CompressedScriptKind {
    pub(crate) fn from_code(script_code: u64) -> Result<CompressedScriptKind, CompressionError> {
        match script_code {
            SCRIPT_TYPE_P2PKH => Ok(CompressedScriptKind::P2pkh),
            SCRIPT_TYPE_P2SH => Ok(CompressedScriptKind::P2sh),
            SCRIPT_TYPE_P2PK_COMPRESSED_EVEN => Ok(CompressedScriptKind::P2pkCompressedEven),
            SCRIPT_TYPE_P2PK_COMPRESSED_ODD => Ok(CompressedScriptKind::P2pkCompressedOdd),
            SCRIPT_TYPE_P2PK_UNCOMPRESSED_EVEN => Ok(CompressedScriptKind::P2pkUncompressedEven),
            SCRIPT_TYPE_P2PK_UNCOMPRESSED_ODD => Ok(CompressedScriptKind::P2pkUncompressedOdd),
            raw_code => {
                assert!(raw_code >= SPECIAL_SCRIPTS_COUNT);
                let length_u64 = raw_code - SPECIAL_SCRIPTS_COUNT;
                let script_size_max_u64 =
                    u64::try_from(crate::script::SCRIPT_SIZE_MAX).expect("usize fits in u64");
                if length_u64 > script_size_max_u64 {
                    return Err(CompressionError::ScriptTooLarge(length_u64));
                }
                let len = usize::try_from(length_u64).expect("bounded script length fits in usize");
                assert!(len <= crate::script::SCRIPT_SIZE_MAX);
                Ok(CompressedScriptKind::Raw { len })
            }
        }
    }

    pub(crate) const fn payload_len(self) -> usize {
        match self {
            CompressedScriptKind::P2pkh | CompressedScriptKind::P2sh => HASH160_SIZE,
            CompressedScriptKind::P2pkCompressedEven
            | CompressedScriptKind::P2pkCompressedOdd
            | CompressedScriptKind::P2pkUncompressedEven
            | CompressedScriptKind::P2pkUncompressedOdd => PUBKEY_X_SIZE,
            CompressedScriptKind::Raw { len } => len,
        }
    }
}

pub(crate) fn decompress_script_payload(
    kind: CompressedScriptKind,
    payload: &[u8],
) -> Result<Vec<u8>, CompressionError> {
    assert_eq!(payload.len(), kind.payload_len());
    let script = match kind {
        CompressedScriptKind::P2pkh => {
            let mut script = Vec::with_capacity(P2PKH_SCRIPT_SIZE);
            script.push(OP_DUP);
            script.push(OP_HASH160);
            script.push(OP_PUSH_20);
            script.extend_from_slice(payload);
            script.push(OP_EQUALVERIFY);
            script.push(crate::script::OP_CHECKSIG);
            assert_eq!(script.len(), P2PKH_SCRIPT_SIZE);
            script
        }
        CompressedScriptKind::P2sh => {
            let mut script = Vec::with_capacity(P2SH_SCRIPT_SIZE);
            script.push(OP_HASH160);
            script.push(OP_PUSH_20);
            script.extend_from_slice(payload);
            script.push(OP_EQUAL);
            assert_eq!(script.len(), P2SH_SCRIPT_SIZE);
            script
        }
        CompressedScriptKind::P2pkCompressedEven | CompressedScriptKind::P2pkCompressedOdd => {
            let prefix = if kind == CompressedScriptKind::P2pkCompressedEven {
                PUBKEY_PREFIX_EVEN
            } else {
                PUBKEY_PREFIX_ODD
            };
            let mut script = Vec::with_capacity(P2PK_COMPRESSED_SCRIPT_SIZE);
            script.push(OP_PUSH_33);
            script.push(prefix);
            script.extend_from_slice(payload);
            script.push(crate::script::OP_CHECKSIG);
            assert_eq!(script.len(), P2PK_COMPRESSED_SCRIPT_SIZE);
            script
        }
        CompressedScriptKind::P2pkUncompressedEven | CompressedScriptKind::P2pkUncompressedOdd => {
            let mut compressed = [0u8; PUBKEY_COMPRESSED_SIZE];
            compressed[0] = if kind == CompressedScriptKind::P2pkUncompressedEven {
                PUBKEY_PREFIX_EVEN
            } else {
                PUBKEY_PREFIX_ODD
            };
            compressed[1..].copy_from_slice(payload);
            let public_key = secp256k1::PublicKey::from_slice(&compressed)
                .map_err(|_| CompressionError::InvalidCompressedPubKey)?;
            let uncompressed = public_key.serialize_uncompressed();
            assert_eq!(uncompressed.len(), PUBKEY_UNCOMPRESSED_SIZE);
            assert_eq!(uncompressed[0], PUBKEY_PREFIX_UNCOMPRESSED);
            let mut script = Vec::with_capacity(P2PK_UNCOMPRESSED_SCRIPT_SIZE);
            script.push(OP_PUSH_65);
            script.extend_from_slice(&uncompressed);
            script.push(crate::script::OP_CHECKSIG);
            assert_eq!(script.len(), P2PK_UNCOMPRESSED_SCRIPT_SIZE);
            script
        }
        CompressedScriptKind::Raw { .. } => {
            if special_script(payload).is_some() {
                return Err(CompressionError::NonCanonicalScript);
            }
            payload.to_vec()
        }
    };
    assert!(script.len() <= crate::script::SCRIPT_SIZE_MAX);
    Ok(script)
}

pub(crate) fn decompress_script(input: &mut &[u8]) -> Result<Vec<u8>, CompressionError> {
    let script_code = decode_varint(input)?;
    let kind = CompressedScriptKind::from_code(script_code)?;
    let (payload, rest) = input
        .split_at_checked(kind.payload_len())
        .ok_or(CompressionError::UnexpectedEnd)?;
    let script = decompress_script_payload(kind, payload)?;
    *input = rest;
    Ok(script)
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    pub(crate) fn check_varint(data: &[u8]) {
        let mut input = data;
        if let Ok(value) = super::decode_varint(&mut input) {
            let consumed = data.len() - input.len();
            assert!((1..=super::VARINT_BYTES_MAX).contains(&consumed));
            let mut encoded = Vec::new();
            super::encode_varint(&mut encoded, value);
            assert_eq!(encoded, &data[..consumed]);
        }
        let sample = crate::swiftsync::fuzz::first_u64(data);
        let mut encoded = Vec::new();
        super::encode_varint(&mut encoded, sample);
        let mut cursor = encoded.as_slice();
        assert_eq!(super::decode_varint(&mut cursor), Ok(sample));
        assert!(cursor.is_empty());
    }

    pub(crate) fn check_amount(data: &[u8]) {
        let raw = crate::swiftsync::fuzz::first_u64(data);
        if let Ok(amount) = super::decompress_amount(raw) {
            assert!(amount <= super::MONEY_MAX_SATOSHIS);
            assert_eq!(super::compress_amount(amount), Ok(raw));
        }
        let bounded = raw % (super::MONEY_MAX_SATOSHIS + 1);
        let Ok(compressed) = super::compress_amount(bounded) else {
            panic!("bounded amount must compress");
        };
        assert_eq!(super::decompress_amount(compressed), Ok(bounded));
        if raw > super::MONEY_MAX_SATOSHIS {
            assert_eq!(
                super::compress_amount(raw),
                Err(super::CompressionError::AmountOutOfRange(raw))
            );
        }
    }

    pub(crate) fn check_script(data: &[u8]) {
        let mut input = data;
        if let Ok(script) = super::decompress_script(&mut input) {
            let consumed = data.len() - input.len();
            assert!(consumed >= 1);
            assert!(script.len() <= crate::script::SCRIPT_SIZE_MAX);
            let mut reencoded = Vec::new();
            assert_eq!(super::compress_script(&script, &mut reencoded), Ok(()));
            assert_eq!(reencoded, &data[..consumed]);
            let mut cursor = reencoded.as_slice();
            assert_eq!(super::decompress_script(&mut cursor), Ok(script));
            assert!(cursor.is_empty());
        }
        if data.len() <= crate::script::SCRIPT_SIZE_MAX {
            let mut compressed = Vec::new();
            assert_eq!(super::compress_script(data, &mut compressed), Ok(()));
            let mut cursor = compressed.as_slice();
            assert_eq!(super::decompress_script(&mut cursor), Ok(data.to_vec()));
            assert!(cursor.is_empty());
        } else {
            let data_len_u64 = u64::try_from(data.len()).expect("usize fits in u64");
            assert_eq!(
                super::compress_script(data, &mut Vec::new()),
                Err(super::CompressionError::ScriptTooLarge(data_len_u64))
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) fn p2pkh_script(hash: [u8; 20]) -> Vec<u8> {
        let mut script = Vec::with_capacity(25);
        script.extend_from_slice(&[0x76, 0xa9, 0x14]);
        script.extend_from_slice(&hash);
        script.extend_from_slice(&[0x88, 0xac]);
        script
    }

    pub(crate) fn p2sh_script(hash: [u8; 20]) -> Vec<u8> {
        let mut script = Vec::with_capacity(23);
        script.extend_from_slice(&[0xa9, 0x14]);
        script.extend_from_slice(&hash);
        script.push(0x87);
        script
    }

    pub(crate) fn p2pk_compressed_script(prefix: u8, x: [u8; 32]) -> Vec<u8> {
        let mut script = Vec::with_capacity(35);
        script.push(33);
        script.push(prefix);
        script.extend_from_slice(&x);
        script.push(0xac);
        script
    }

    pub(crate) fn p2pk_uncompressed_script(secret_seed: u8) -> (Vec<u8>, bool) {
        let secret = secp256k1::SecretKey::from_secret_bytes([secret_seed; 32]).unwrap();
        let pubkey = secp256k1::PublicKey::from_secret_key(&secret);
        let uncompressed = pubkey.serialize_uncompressed();
        let is_odd = (uncompressed[64] & 1) != 0;
        let mut script = Vec::with_capacity(67);
        script.push(65);
        script.extend_from_slice(&uncompressed);
        script.push(0xac);
        (script, is_odd)
    }

    #[test]
    fn varint_matches_bitcoin_core_vectors_and_rejects_overflow() {
        let vectors: [(u64, &[u8]); 9] = [
            (0, &[0x00]),
            (127, &[0x7f]),
            (128, &[0x80, 0x00]),
            (206, &[0x80, 0x4e]),
            (255, &[0x80, 0x7f]),
            (256, &[0x81, 0x00]),
            (16_511, &[0xff, 0x7f]),
            (16_512, &[0x80, 0x80, 0x00]),
            (4_274_998_022, &[0x8e, 0xf5, 0xbc, 0x95, 0x06]),
        ];
        for (value, expected) in vectors {
            let mut encoded = Vec::new();
            super::encode_varint(&mut encoded, value);
            assert_eq!(encoded, expected, "encode {value}");
            let mut cursor = expected;
            assert_eq!(super::decode_varint(&mut cursor), Ok(value));
            assert!(cursor.is_empty());
        }

        for value in [u32::MAX as u64, (1u64 << 56) - 1, u64::MAX - 1, u64::MAX] {
            let mut encoded = Vec::new();
            super::encode_varint(&mut encoded, value);
            assert!(encoded.len() <= super::VARINT_BYTES_MAX);
            let mut cursor = encoded.as_slice();
            assert_eq!(super::decode_varint(&mut cursor), Ok(value));
            assert!(cursor.is_empty());
        }

        assert_eq!(
            super::decode_varint(&mut &[][..]),
            Err(super::CompressionError::UnexpectedEnd)
        );
        assert_eq!(
            super::decode_varint(&mut &[0x80u8][..]),
            Err(super::CompressionError::UnexpectedEnd)
        );

        let mut max_encoded = Vec::new();
        super::encode_varint(&mut max_encoded, u64::MAX);
        assert_eq!(max_encoded.len(), super::VARINT_BYTES_MAX);
        let mut overflow_continuation = max_encoded.clone();
        *overflow_continuation.last_mut().unwrap() |= 0x80;
        overflow_continuation.push(0x00);
        assert_eq!(
            super::decode_varint(&mut overflow_continuation.as_slice()),
            Err(super::CompressionError::VarIntOverflow)
        );

        let overflow_shift: [u8; 10] = [0x82, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
        assert_eq!(
            super::decode_varint(&mut overflow_shift.as_slice()),
            Err(super::CompressionError::VarIntOverflow)
        );

        let ten_continuations: [u8; 11] = [0x80; 11];
        assert_eq!(
            super::decode_varint(&mut ten_continuations.as_slice()),
            Err(super::CompressionError::VarIntOverflow)
        );
    }

    #[test]
    fn amount_compression_matches_bitcoin_core_and_rejects_invalid_values() {
        let vectors: [(u64, u64); 15] = [
            (0, 0),
            (1, 1),
            (10, 2),
            (100, 3),
            (1_000, 4),
            (10_000, 5),
            (100_000, 6),
            (1_000_000, 7),
            (10_000_000, 8),
            (100_000_000, 9),
            (1_000_000_000, 10),
            (250_000_000, 228),
            (5_000_000_000, 50),
            (4_749_997_810, 4_274_998_022),
            (super::MONEY_MAX_SATOSHIS, 21_000_000),
        ];
        for (amount, expected_compressed) in vectors {
            assert_eq!(super::compress_amount(amount), Ok(expected_compressed));
            assert_eq!(super::decompress_amount(expected_compressed), Ok(amount));
        }

        for amount in [2u64, 9, 11, 99, 123_456_789, super::MONEY_MAX_SATOSHIS - 1] {
            let compressed = super::compress_amount(amount).unwrap();
            assert_eq!(super::decompress_amount(compressed), Ok(amount));
        }

        assert_eq!(
            super::compress_amount(super::MONEY_MAX_SATOSHIS + 1),
            Err(super::CompressionError::AmountOutOfRange(
                super::MONEY_MAX_SATOSHIS + 1
            ))
        );
        assert_eq!(
            super::compress_amount(super::MONEY_MAX_SATOSHIS + 2),
            Err(super::CompressionError::AmountOutOfRange(
                super::MONEY_MAX_SATOSHIS + 2
            ))
        );
        assert_eq!(
            super::decompress_amount(21_000_010),
            Err(super::CompressionError::AmountOutOfRange(
                2_100_001_000_000_000
            ))
        );
        assert_eq!(
            super::decompress_amount(21_000_020),
            Err(super::CompressionError::AmountOutOfRange(
                2_100_002_000_000_000
            ))
        );
        assert_eq!(
            super::decompress_amount(u64::MAX),
            Err(super::CompressionError::AmountOverflow)
        );
        assert_eq!(
            super::decompress_amount(u64::MAX - 1),
            Err(super::CompressionError::AmountOverflow)
        );
    }

    #[test]
    fn script_compression_covers_all_types_and_rejects_corruption() {
        let p2pkh = p2pkh_script([0xab; 20]);
        let mut encoded = Vec::new();
        super::compress_script(&p2pkh, &mut encoded).unwrap();
        assert_eq!(encoded.len(), 21);
        assert_eq!(encoded[0], 0);
        assert_eq!(super::decompress_script(&mut encoded.as_slice()), Ok(p2pkh));

        let p2sh = p2sh_script([0xcd; 20]);
        encoded.clear();
        super::compress_script(&p2sh, &mut encoded).unwrap();
        assert_eq!(encoded.len(), 21);
        assert_eq!(encoded[0], 1);
        assert_eq!(super::decompress_script(&mut encoded.as_slice()), Ok(p2sh));

        let p2pk_even = p2pk_compressed_script(0x02, [0x44; 32]);
        encoded.clear();
        super::compress_script(&p2pk_even, &mut encoded).unwrap();
        assert_eq!(encoded.len(), 33);
        assert_eq!(encoded[0], 2);
        assert_eq!(
            super::decompress_script(&mut encoded.as_slice()),
            Ok(p2pk_even)
        );

        let p2pk_odd = p2pk_compressed_script(0x03, [0x55; 32]);
        encoded.clear();
        super::compress_script(&p2pk_odd, &mut encoded).unwrap();
        assert_eq!(encoded.len(), 33);
        assert_eq!(encoded[0], 3);
        assert_eq!(
            super::decompress_script(&mut encoded.as_slice()),
            Ok(p2pk_odd)
        );

        let mut saw_even = false;
        let mut saw_odd = false;
        for seed in 1..=20u8 {
            let (script, is_odd) = p2pk_uncompressed_script(seed);
            encoded.clear();
            super::compress_script(&script, &mut encoded).unwrap();
            assert_eq!(encoded.len(), 33);
            assert_eq!(encoded[0], if is_odd { 5 } else { 4 });
            assert_eq!(
                super::decompress_script(&mut encoded.as_slice()),
                Ok(script)
            );
            if is_odd {
                saw_odd = true;
            } else {
                saw_even = true;
            }
            if saw_even && saw_odd {
                break;
            }
        }
        assert!(saw_even);
        assert!(saw_odd);

        let mut invalid_uncompressed_p2pk = vec![65, 0x04];
        invalid_uncompressed_p2pk.extend_from_slice(&[0xff; 64]);
        invalid_uncompressed_p2pk.push(0xac);
        encoded.clear();
        super::compress_script(&invalid_uncompressed_p2pk, &mut encoded).unwrap();
        assert_eq!(encoded[0], (67 + 6) as u8);
        assert_eq!(
            super::decompress_script(&mut encoded.as_slice()),
            Ok(invalid_uncompressed_p2pk)
        );

        let (valid_uncompressed_p2pk, _) = p2pk_uncompressed_script(1);
        for (template, positions) in [
            (p2pkh_script([0x11; 20]), &[0usize, 1, 2, 23, 24][..]),
            (p2sh_script([0x22; 20]), &[0usize, 1, 22][..]),
            (
                p2pk_compressed_script(0x02, [0x33; 32]),
                &[0usize, 1, 34][..],
            ),
            (valid_uncompressed_p2pk, &[0usize, 1, 66][..]),
        ] {
            for &pos in positions {
                let mut mutated = template.clone();
                mutated[pos] ^= 0x04;
                encoded.clear();
                super::compress_script(&mutated, &mut encoded).unwrap();
                assert_eq!(
                    encoded[0],
                    (mutated.len() + (super::SPECIAL_SCRIPTS_COUNT as usize)) as u8
                );
                assert_eq!(
                    super::decompress_script(&mut encoded.as_slice()),
                    Ok(mutated)
                );
            }
        }

        for raw in [
            Vec::new(),
            vec![
                0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
            ],
            vec![0x51; crate::script::SCRIPT_SIZE_MAX],
        ] {
            encoded.clear();
            super::compress_script(&raw, &mut encoded).unwrap();
            assert_eq!(super::decompress_script(&mut encoded.as_slice()), Ok(raw));
        }

        let oversized = vec![0x51; crate::script::SCRIPT_SIZE_MAX + 1];
        assert_eq!(
            super::compress_script(&oversized, &mut Vec::new()),
            Err(super::CompressionError::ScriptTooLarge(
                (crate::script::SCRIPT_SIZE_MAX + 1) as u64
            ))
        );
        let oversized_two = vec![0x51; crate::script::SCRIPT_SIZE_MAX + 2];
        assert_eq!(
            super::compress_script(&oversized_two, &mut Vec::new()),
            Err(super::CompressionError::ScriptTooLarge(
                (crate::script::SCRIPT_SIZE_MAX + 2) as u64
            ))
        );

        let mut oversized_raw = Vec::new();
        super::encode_varint(
            &mut oversized_raw,
            (crate::script::SCRIPT_SIZE_MAX as u64) + 1 + super::SPECIAL_SCRIPTS_COUNT,
        );
        assert_eq!(
            super::decompress_script(&mut oversized_raw.as_slice()),
            Err(super::CompressionError::ScriptTooLarge(
                (crate::script::SCRIPT_SIZE_MAX + 1) as u64
            ))
        );
        let mut oversized_raw_two = Vec::new();
        super::encode_varint(
            &mut oversized_raw_two,
            (crate::script::SCRIPT_SIZE_MAX as u64) + 2 + super::SPECIAL_SCRIPTS_COUNT,
        );
        assert_eq!(
            super::decompress_script(&mut oversized_raw_two.as_slice()),
            Err(super::CompressionError::ScriptTooLarge(
                (crate::script::SCRIPT_SIZE_MAX + 2) as u64
            ))
        );

        for special in [
            p2pkh_script([0x11; 20]),
            p2sh_script([0x22; 20]),
            p2pk_compressed_script(0x02, [0x33; 32]),
            p2pk_compressed_script(0x03, [0x44; 32]),
            p2pk_uncompressed_script(1).0,
        ] {
            let mut in_full = Vec::new();
            super::encode_varint(
                &mut in_full,
                special.len() as u64 + super::SPECIAL_SCRIPTS_COUNT,
            );
            in_full.extend_from_slice(&special);
            assert_eq!(
                super::decompress_script(&mut in_full.as_slice()),
                Err(super::CompressionError::NonCanonicalScript)
            );
        }

        for invalid_code in [4u8, 5u8] {
            let mut bad_curve = vec![invalid_code];
            bad_curve.extend_from_slice(&[0xff; 32]);
            assert_eq!(
                super::decompress_script(&mut bad_curve.as_slice()),
                Err(super::CompressionError::InvalidCompressedPubKey)
            );
        }

        for truncated in [
            &[0u8, 1, 2][..],
            &[1u8, 1, 2][..],
            &[2u8, 1, 2][..],
            &[4u8, 1, 2][..],
            &[10u8, 1, 2][..],
        ] {
            assert_eq!(
                super::decompress_script(&mut &*truncated),
                Err(super::CompressionError::UnexpectedEnd)
            );
        }
    }

    #[test]
    fn compressed_script_kind_and_decompress_script_payload_cover_all_tags() {
        assert_eq!(
            super::CompressedScriptKind::from_code(0),
            Ok(super::CompressedScriptKind::P2pkh)
        );
        assert_eq!(super::CompressedScriptKind::P2pkh.payload_len(), 20);
        assert_eq!(
            super::CompressedScriptKind::from_code(1),
            Ok(super::CompressedScriptKind::P2sh)
        );
        assert_eq!(super::CompressedScriptKind::P2sh.payload_len(), 20);
        assert_eq!(
            super::CompressedScriptKind::from_code(2),
            Ok(super::CompressedScriptKind::P2pkCompressedEven)
        );
        assert_eq!(
            super::CompressedScriptKind::P2pkCompressedEven.payload_len(),
            32
        );
        assert_eq!(
            super::CompressedScriptKind::from_code(3),
            Ok(super::CompressedScriptKind::P2pkCompressedOdd)
        );
        assert_eq!(
            super::CompressedScriptKind::P2pkCompressedOdd.payload_len(),
            32
        );
        assert_eq!(
            super::CompressedScriptKind::from_code(4),
            Ok(super::CompressedScriptKind::P2pkUncompressedEven)
        );
        assert_eq!(
            super::CompressedScriptKind::P2pkUncompressedEven.payload_len(),
            32
        );
        assert_eq!(
            super::CompressedScriptKind::from_code(5),
            Ok(super::CompressedScriptKind::P2pkUncompressedOdd)
        );
        assert_eq!(
            super::CompressedScriptKind::P2pkUncompressedOdd.payload_len(),
            32
        );
        assert_eq!(
            super::CompressedScriptKind::from_code(6),
            Ok(super::CompressedScriptKind::Raw { len: 0 })
        );
        assert_eq!(super::CompressedScriptKind::Raw { len: 0 }.payload_len(), 0);
        assert_eq!(
            super::CompressedScriptKind::from_code(
                crate::script::SCRIPT_SIZE_MAX as u64 + super::SPECIAL_SCRIPTS_COUNT
            ),
            Ok(super::CompressedScriptKind::Raw {
                len: crate::script::SCRIPT_SIZE_MAX
            })
        );
        assert_eq!(
            super::CompressedScriptKind::from_code(
                crate::script::SCRIPT_SIZE_MAX as u64 + 1 + super::SPECIAL_SCRIPTS_COUNT
            ),
            Err(super::CompressionError::ScriptTooLarge(
                crate::script::SCRIPT_SIZE_MAX as u64 + 1
            ))
        );

        let hash = [0x42; 20];
        assert_eq!(
            super::decompress_script_payload(super::CompressedScriptKind::P2pkh, &hash),
            Ok(p2pkh_script(hash))
        );
        assert_eq!(
            super::decompress_script_payload(super::CompressedScriptKind::P2sh, &hash),
            Ok(p2sh_script(hash))
        );
        let x = [0x33; 32];
        assert_eq!(
            super::decompress_script_payload(super::CompressedScriptKind::P2pkCompressedEven, &x),
            Ok(p2pk_compressed_script(0x02, x))
        );
        assert_eq!(
            super::decompress_script_payload(super::CompressedScriptKind::P2pkCompressedOdd, &x),
            Ok(p2pk_compressed_script(0x03, x))
        );
        for seed in 1..=20u8 {
            let (script, is_odd) = p2pk_uncompressed_script(seed);
            let kind = if is_odd {
                super::CompressedScriptKind::P2pkUncompressedOdd
            } else {
                super::CompressedScriptKind::P2pkUncompressedEven
            };
            assert_eq!(
                super::decompress_script_payload(kind, &script[2..34]),
                Ok(script)
            );
        }

        assert_eq!(
            super::decompress_script_payload(super::CompressedScriptKind::Raw { len: 0 }, &[]),
            Ok(Vec::new())
        );
        let raw = vec![0x00, 0x14, 0xaa, 0xbb, 0xcc];
        assert_eq!(
            super::decompress_script_payload(
                super::CompressedScriptKind::Raw { len: raw.len() },
                &raw
            ),
            Ok(raw.clone())
        );

        let canonical_p2pkh = p2pkh_script([0x99; 20]);
        assert_eq!(
            super::decompress_script_payload(
                super::CompressedScriptKind::Raw {
                    len: canonical_p2pkh.len()
                },
                &canonical_p2pkh
            ),
            Err(super::CompressionError::NonCanonicalScript)
        );
        assert_eq!(
            super::decompress_script_payload(
                super::CompressedScriptKind::P2pkUncompressedEven,
                &[0xff; 32]
            ),
            Err(super::CompressionError::InvalidCompressedPubKey)
        );
        assert_eq!(
            super::decompress_script_payload(
                super::CompressedScriptKind::P2pkUncompressedOdd,
                &[0xff; 32]
            ),
            Err(super::CompressionError::InvalidCompressedPubKey)
        );
    }
}

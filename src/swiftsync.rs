#[cfg(any(test, fuzzing))]
use crate::serialize::{CompactSizeReadError, Decode, Encode, read_compact_u64, write_compact_u64};
#[cfg(test)]
use bitcoin_hashes::HashEngine;

const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);

#[cfg(any(test, fuzzing))]
const ELIAS_FANO_COUNT_MAX: usize = 131_072;

#[cfg(any(test, fuzzing))]
const ELIAS_FANO_LOW_WIDTH_MAX: u32 = 63;

#[cfg(any(test, fuzzing))]
const HINTSFILE_MAGIC: [u8; 4] = *b"UTXO";

#[cfg(any(test, fuzzing))]
const HINTSFILE_VERSION: u8 = 0;

#[cfg(any(test, fuzzing))]
const HINTSFILE_HEADER_SIZE: usize = 9;

#[cfg(any(test, fuzzing))]
const HINTSFILE_HEIGHT_MAX: u32 = 2_000_000;

const SPENT_BITSET_PAGE_WORDS: usize = 512;

const SPENT_BITSET_PAGE_BITS: usize = SPENT_BITSET_PAGE_WORDS * (u64::BITS as usize);

const SPENT_BITSET_PAGE_BITS_U32: u32 = SPENT_BITSET_PAGE_BITS as u32;

const SPENT_BITSET_PAGE_BITS_U64: u64 = SPENT_BITSET_PAGE_BITS as u64;

#[cfg(any(test, fuzzing))]
const _: () = assert!(HINTSFILE_HEADER_SIZE == HINTSFILE_MAGIC.len() + 1 + size_of::<u32>());
#[cfg(any(test, fuzzing))]
const _: () = assert!(ELIAS_FANO_COUNT_MAX > crate::transaction::TX_OUTPUTS_COUNT_MAX);
#[cfg(any(test, fuzzing))]
const _: () = assert!(ELIAS_FANO_COUNT_MAX <= (usize::MAX / 3) / 64);
#[cfg(any(test, fuzzing))]
const _: () = assert!(ELIAS_FANO_LOW_WIDTH_MAX < u64::BITS);
const _: () = assert!(SPENT_BITSET_PAGE_WORDS * size_of::<u64>() == 4096);
const _: () = assert!(SPENT_BITSET_PAGE_BITS == 32_768);
const _: () = assert!(SPENT_BITSET_PAGE_BITS_U32 as usize == SPENT_BITSET_PAGE_BITS);

#[cfg(any(test, fuzzing))]
const SNAPSHOT_MAGIC: [u8; 5] = *b"utxo\xff";

#[cfg(any(test, fuzzing))]
const SNAPSHOT_VERSION: u16 = 2;

#[cfg(any(test, fuzzing))]
const SNAPSHOT_HEADER_SIZE: usize = 51;

#[cfg(any(test, fuzzing))]
const SNAPSHOT_COINS_COUNT_MAX: u64 = u32::MAX as u64;

#[cfg(any(test, fuzzing))]
const VARINT_BYTES_MAX: usize = 10;

#[cfg(any(test, fuzzing))]
const AMOUNT_EXPONENT_MAX: u64 = 9;

#[cfg(any(test, fuzzing))]
const MONEY_MAX_SATOSHIS: u64 = crate::transaction::MONEY_MAX as u64;

#[cfg(any(test, fuzzing))]
const COIN_HEIGHT_MAX: u32 = u32::MAX >> 1;

#[cfg(any(test, fuzzing))]
const SPECIAL_SCRIPTS_COUNT: u64 = 6;

#[cfg(any(test, fuzzing))]
const SCRIPT_TYPE_P2PKH: u64 = 0;

#[cfg(any(test, fuzzing))]
const SCRIPT_TYPE_P2SH: u64 = 1;

#[cfg(any(test, fuzzing))]
const SCRIPT_TYPE_P2PK_COMPRESSED_EVEN: u64 = 2;

#[cfg(any(test, fuzzing))]
const SCRIPT_TYPE_P2PK_COMPRESSED_ODD: u64 = 3;

#[cfg(any(test, fuzzing))]
const SCRIPT_TYPE_P2PK_UNCOMPRESSED_EVEN: u64 = 4;

#[cfg(any(test, fuzzing))]
const SCRIPT_TYPE_P2PK_UNCOMPRESSED_ODD: u64 = 5;

#[cfg(any(test, fuzzing))]
const P2PKH_SCRIPT_SIZE: usize = 25;

#[cfg(any(test, fuzzing))]
const P2SH_SCRIPT_SIZE: usize = 23;

#[cfg(any(test, fuzzing))]
const P2PK_COMPRESSED_SCRIPT_SIZE: usize = 35;

#[cfg(any(test, fuzzing))]
const P2PK_UNCOMPRESSED_SCRIPT_SIZE: usize = 67;

#[cfg(any(test, fuzzing))]
const HASH160_SIZE: usize = 20;

#[cfg(any(test, fuzzing))]
const PUBKEY_X_SIZE: usize = 32;

#[cfg(any(test, fuzzing))]
const PUBKEY_COMPRESSED_SIZE: usize = 33;

#[cfg(any(test, fuzzing))]
const PUBKEY_UNCOMPRESSED_SIZE: usize = 65;

#[cfg(any(test, fuzzing))]
const OP_DUP: u8 = 0x76;

#[cfg(any(test, fuzzing))]
const OP_HASH160: u8 = 0xa9;

#[cfg(any(test, fuzzing))]
const OP_EQUAL: u8 = 0x87;

#[cfg(any(test, fuzzing))]
const OP_EQUALVERIFY: u8 = 0x88;

#[cfg(any(test, fuzzing))]
const OP_PUSH_20: u8 = 20;

#[cfg(any(test, fuzzing))]
const OP_PUSH_33: u8 = 33;

#[cfg(any(test, fuzzing))]
const OP_PUSH_65: u8 = 65;

#[cfg(any(test, fuzzing))]
const PUBKEY_PREFIX_EVEN: u8 = 0x02;

#[cfg(any(test, fuzzing))]
const PUBKEY_PREFIX_ODD: u8 = 0x03;

#[cfg(any(test, fuzzing))]
const PUBKEY_PREFIX_UNCOMPRESSED: u8 = 0x04;

#[cfg(any(test, fuzzing))]
const _: () = assert!(
    SNAPSHOT_HEADER_SIZE
        == SNAPSHOT_MAGIC.len()
            + size_of::<u16>()
            + crate::chainparams::MAGIC_SIZE
            + 32
            + size_of::<u64>()
);
#[cfg(any(test, fuzzing))]
const _: () = assert!(MONEY_MAX_SATOSHIS == 2_100_000_000_000_000);
#[cfg(any(test, fuzzing))]
const _: () = assert!(COIN_HEIGHT_MAX == 0x7fff_ffff);
#[cfg(any(test, fuzzing))]
const _: () = assert!(P2PKH_SCRIPT_SIZE == 3 + HASH160_SIZE + 2);
#[cfg(any(test, fuzzing))]
const _: () = assert!(P2SH_SCRIPT_SIZE == 2 + HASH160_SIZE + 1);
#[cfg(any(test, fuzzing))]
const _: () = assert!(P2PK_COMPRESSED_SCRIPT_SIZE == 1 + PUBKEY_COMPRESSED_SIZE + 1);
#[cfg(any(test, fuzzing))]
const _: () = assert!(P2PK_UNCOMPRESSED_SCRIPT_SIZE == 1 + PUBKEY_UNCOMPRESSED_SIZE + 1);
#[cfg(any(test, fuzzing))]
const _: () = assert!(PUBKEY_COMPRESSED_SIZE == 1 + PUBKEY_X_SIZE);
#[cfg(any(test, fuzzing))]
const _: () = assert!(PUBKEY_UNCOMPRESSED_SIZE == 1 + 2 * PUBKEY_X_SIZE);
#[cfg(any(test, fuzzing))]
const _: () = assert!(P2PK_UNCOMPRESSED_SCRIPT_SIZE <= crate::script::SCRIPT_SIZE_MAX);

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EliasFanoError {
    UnexpectedEnd,
    NonCanonicalCompactSize,
    CountTooLarge(u64),
    NotMonotone,
    NonZeroPadding,
    HighBitsCountMismatch { expected: usize, actual: usize },
    MaxValueMismatch,
}

#[cfg(any(test, fuzzing))]
impl std::fmt::Display for EliasFanoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EliasFanoError::UnexpectedEnd => write!(f, "elias-fano input ended unexpectedly"),
            EliasFanoError::NonCanonicalCompactSize => {
                write!(f, "elias-fano non-canonical compact size")
            }
            EliasFanoError::CountTooLarge(count) => {
                write!(
                    f,
                    "elias-fano element count {count} exceeds {ELIAS_FANO_COUNT_MAX}"
                )
            }
            EliasFanoError::NotMonotone => write!(f, "elias-fano sequence is not monotone"),
            EliasFanoError::NonZeroPadding => {
                write!(f, "elias-fano trailing padding bits are nonzero")
            }
            EliasFanoError::HighBitsCountMismatch { expected, actual } => {
                write!(
                    f,
                    "elias-fano high-bit popcount {actual} does not match count {expected}"
                )
            }
            EliasFanoError::MaxValueMismatch => {
                write!(
                    f,
                    "elias-fano decoded maximum does not match header max value"
                )
            }
        }
    }
}

#[cfg(any(test, fuzzing))]
impl std::error::Error for EliasFanoError {}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintsfileError {
    UnexpectedEnd,
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    HeightTooLarge(u64),
    TrailingData,
    BlockRecord { height: u32, error: EliasFanoError },
}

#[cfg(any(test, fuzzing))]
impl std::fmt::Display for HintsfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HintsfileError::UnexpectedEnd => write!(f, "hintsfile ended unexpectedly"),
            HintsfileError::InvalidMagic(magic) => write!(f, "hintsfile invalid magic {magic:?}"),
            HintsfileError::UnsupportedVersion(version) => {
                write!(f, "hintsfile unsupported version {version}")
            }
            HintsfileError::HeightTooLarge(height) => {
                write!(
                    f,
                    "hintsfile height {height} exceeds {HINTSFILE_HEIGHT_MAX}"
                )
            }
            HintsfileError::TrailingData => write!(f, "hintsfile has trailing bytes"),
            HintsfileError::BlockRecord { height, error } => {
                write!(f, "hintsfile block {height} record invalid: {error}")
            }
        }
    }
}

#[cfg(any(test, fuzzing))]
impl std::error::Error for HintsfileError {}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SnapshotError {
    UnexpectedEnd,
    InvalidMagic([u8; 5]),
    UnsupportedVersion(u16),
    UnknownNetworkMagic([u8; 4]),
    CoinsCountTooLarge(u64),
    NonCanonicalCompactSize,
    EmptyTxidGroup,
    UnsortedOrDuplicateTxid,
    UnsortedOrDuplicateVout,
    VoutOutOfRange(u64),
    NullOutPoint,
    CoinCountMismatch,
    VarIntOverflow,
    CoinCodeOverflow(u64),
    ZeroCoinHeight,
    CoinHeightTooLarge(u32),
    AmountOverflow,
    AmountOutOfRange(u64),
    ScriptTooLarge(u64),
    UnspendableScript,
    InvalidCompressedPubKey,
    TrailingData,
}

#[cfg(any(test, fuzzing))]
impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnapshotError::UnexpectedEnd => write!(f, "snapshot ended unexpectedly"),
            SnapshotError::InvalidMagic(magic) => write!(f, "snapshot invalid magic {magic:?}"),
            SnapshotError::UnsupportedVersion(version) => {
                write!(f, "snapshot unsupported version {version}")
            }
            SnapshotError::UnknownNetworkMagic(magic) => {
                write!(f, "snapshot unknown network magic {magic:?}")
            }
            SnapshotError::CoinsCountTooLarge(count) => {
                write!(
                    f,
                    "snapshot coins count {count} exceeds {SNAPSHOT_COINS_COUNT_MAX}"
                )
            }
            SnapshotError::NonCanonicalCompactSize => {
                write!(f, "snapshot non-canonical compact size")
            }
            SnapshotError::EmptyTxidGroup => write!(f, "snapshot txid group has zero coins"),
            SnapshotError::UnsortedOrDuplicateTxid => {
                write!(f, "snapshot txid is duplicate or out of order")
            }
            SnapshotError::UnsortedOrDuplicateVout => {
                write!(f, "snapshot vout is duplicate or out of order")
            }
            SnapshotError::VoutOutOfRange(vout) => {
                write!(f, "snapshot vout {vout} exceeds u32::MAX")
            }
            SnapshotError::NullOutPoint => write!(f, "snapshot coin has null outpoint"),
            SnapshotError::CoinCountMismatch => {
                write!(f, "snapshot coin group exceeds declared coin count")
            }
            SnapshotError::VarIntOverflow => write!(f, "snapshot varint overflows u64"),
            SnapshotError::CoinCodeOverflow(code) => {
                write!(f, "snapshot coin code {code} exceeds u32::MAX")
            }
            SnapshotError::ZeroCoinHeight => write!(f, "snapshot coin height is zero"),
            SnapshotError::CoinHeightTooLarge(height) => {
                write!(f, "snapshot coin height {height} exceeds {COIN_HEIGHT_MAX}")
            }
            SnapshotError::AmountOverflow => write!(f, "snapshot compressed amount overflows u64"),
            SnapshotError::AmountOutOfRange(amount) => {
                write!(f, "snapshot amount {amount} exceeds {MONEY_MAX_SATOSHIS}")
            }
            SnapshotError::ScriptTooLarge(length) => {
                write!(
                    f,
                    "snapshot script length {length} exceeds {}",
                    crate::script::SCRIPT_SIZE_MAX
                )
            }
            SnapshotError::UnspendableScript => {
                write!(f, "snapshot coin script is unspendable")
            }
            SnapshotError::InvalidCompressedPubKey => {
                write!(
                    f,
                    "snapshot compressed public key is not a valid secp256k1 point"
                )
            }
            SnapshotError::TrailingData => write!(f, "snapshot has trailing bytes"),
        }
    }
}

#[cfg(any(test, fuzzing))]
impl std::error::Error for SnapshotError {}

#[cfg(any(test, fuzzing))]
impl From<CompactSizeReadError> for EliasFanoError {
    fn from(error: CompactSizeReadError) -> Self {
        match error {
            CompactSizeReadError::UnexpectedEnd => Self::UnexpectedEnd,
            CompactSizeReadError::NonCanonical => Self::NonCanonicalCompactSize,
        }
    }
}

#[cfg(any(test, fuzzing))]
impl From<CompactSizeReadError> for SnapshotError {
    fn from(error: CompactSizeReadError) -> Self {
        match error {
            CompactSizeReadError::UnexpectedEnd => Self::UnexpectedEnd,
            CompactSizeReadError::NonCanonical => Self::NonCanonicalCompactSize,
        }
    }
}

#[cfg(any(test, fuzzing))]
fn low_bits_width(count: usize, max_value: u64) -> u32 {
    assert!(count > 0);
    assert!(count <= ELIAS_FANO_COUNT_MAX);
    let count_u64 = u64::try_from(count).expect("usize fits in u64");
    let ratio = (u128::from(max_value) + 1) / u128::from(count_u64);
    let width = if ratio <= 1 {
        0
    } else {
        ratio.ilog2().min(ELIAS_FANO_LOW_WIDTH_MAX)
    };
    assert!(width <= ELIAS_FANO_LOW_WIDTH_MAX);
    assert!((max_value >> width) < 2 * count_u64);
    width
}

#[cfg(any(test, fuzzing))]
fn write_low_bits(buf: &mut [u8], bit_offset: usize, width: u32, value: u64) {
    assert!(width <= ELIAS_FANO_LOW_WIDTH_MAX);
    if width == 0 {
        assert_eq!(value, 0);
        return;
    }
    let width_usize = usize::try_from(width).expect("u32 fits in usize");
    assert!(value < (1u64 << width));
    assert!(bit_offset + width_usize <= buf.len() * 8);
    let mut remaining_bits = width;
    let mut remaining_value = value;
    let mut bit_in_byte = u32::try_from(bit_offset % 8).expect("remainder mod 8 fits in u32");
    for byte_index in (bit_offset / 8..).take(9) {
        if remaining_bits == 0 {
            break;
        }
        let take = remaining_bits.min(8 - bit_in_byte);
        let mask = u8::try_from((1u16 << take) - 1).expect("take is in 1..=8");
        let chunk =
            u8::try_from(remaining_value & u64::from(mask)).expect("masked byte fits in u8");
        assert_eq!(buf[byte_index] & (mask << bit_in_byte), 0);
        buf[byte_index] |= chunk << bit_in_byte;
        remaining_value >>= take;
        remaining_bits -= take;
        bit_in_byte = 0;
    }
    assert_eq!(remaining_bits, 0);
    assert_eq!(remaining_value, 0);
}

#[cfg(any(test, fuzzing))]
fn read_low_bits(buf: &[u8], bit_offset: usize, width: u32) -> u64 {
    assert!(width <= ELIAS_FANO_LOW_WIDTH_MAX);
    if width == 0 {
        return 0;
    }
    let width_usize = usize::try_from(width).expect("u32 fits in usize");
    assert!(bit_offset + width_usize <= buf.len() * 8);
    let mut result = 0u64;
    let mut written_bits = 0u32;
    let mut bit_in_byte = u32::try_from(bit_offset % 8).expect("remainder mod 8 fits in u32");
    for byte_index in (bit_offset / 8..).take(9) {
        if written_bits == width {
            break;
        }
        let take = (width - written_bits).min(8 - bit_in_byte);
        let mask = u8::try_from((1u16 << take) - 1).expect("take is in 1..=8");
        let chunk = (buf[byte_index] >> bit_in_byte) & mask;
        result |= u64::from(chunk) << written_bits;
        written_bits += take;
        bit_in_byte = 0;
    }
    assert_eq!(written_bits, width);
    assert!(result < (1u64 << width));
    result
}

#[cfg(any(test, fuzzing))]
fn trailing_padding_is_zero(bytes: &[u8], used_bits: usize) -> bool {
    assert_eq!(bytes.len(), used_bits.div_ceil(8));
    let remainder = used_bits % 8;
    if remainder == 0 {
        return true;
    }
    let &last = bytes
        .last()
        .expect("nonzero remainder implies nonempty slice");
    (last >> remainder) == 0
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug)]
struct EliasFanoLayout {
    low_width: u32,
    low_bit_count: usize,
    high_bit_count: usize,
}

#[cfg(any(test, fuzzing))]
fn elias_fano_bit_layouts(count: usize, max_value: u64) -> EliasFanoLayout {
    assert!(count > 0);
    assert!(count <= ELIAS_FANO_COUNT_MAX);
    let count_u64 = u64::try_from(count).expect("usize fits in u64");
    let low_width = low_bits_width(count, max_value);
    let low_width_usize = usize::try_from(low_width).expect("u32 fits in usize");
    let low_bit_count = count * low_width_usize;
    let high_max = max_value >> low_width;
    assert!(high_max < 2 * count_u64);
    let high_max_usize = usize::try_from(high_max).expect("high_max fits in usize");
    let high_bit_count = count + high_max_usize;
    assert!(high_bit_count >= count);
    EliasFanoLayout {
        low_width,
        low_bit_count,
        high_bit_count,
    }
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct NonEmptyEliasFano {
    count: std::num::NonZeroUsize,
    max_value: u64,
    low_width: u32,
    low_bits: Vec<u8>,
    high_bits: Vec<u8>,
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EliasFano(Option<NonEmptyEliasFano>);

#[cfg(any(test, fuzzing))]
const _: () = assert!(size_of::<EliasFano>() == size_of::<NonEmptyEliasFano>());

#[cfg(any(test, fuzzing))]
impl EliasFano {
    pub fn empty() -> EliasFano {
        EliasFano(None)
    }

    pub fn from_sorted(values: &[u64]) -> Result<EliasFano, EliasFanoError> {
        let Some(count_nz) = std::num::NonZeroUsize::new(values.len()) else {
            return Ok(EliasFano::empty());
        };
        let count = count_nz.get();
        if count > ELIAS_FANO_COUNT_MAX {
            return Err(EliasFanoError::CountTooLarge(
                u64::try_from(count).expect("usize fits in u64"),
            ));
        }
        let mut prev = values[0];
        for &value in &values[1..] {
            if value < prev {
                return Err(EliasFanoError::NotMonotone);
            }
            prev = value;
        }
        let max_value = prev;
        let layout = elias_fano_bit_layouts(count, max_value);
        let low_mask = if layout.low_width == 0 {
            0
        } else {
            (1u64 << layout.low_width) - 1
        };
        let low_width_usize = usize::try_from(layout.low_width).expect("u32 fits in usize");
        let mut low_bits = vec![0u8; layout.low_bit_count.div_ceil(8)];
        let mut high_bits = vec![0u8; layout.high_bit_count.div_ceil(8)];
        for (index, &value) in values.iter().enumerate() {
            let low = value & low_mask;
            write_low_bits(
                &mut low_bits,
                index * low_width_usize,
                layout.low_width,
                low,
            );
            let high = usize::try_from(value >> layout.low_width).expect("high fits in usize");
            let bit_pos = index + high;
            assert!(bit_pos < layout.high_bit_count);
            high_bits[bit_pos / 8] |= 1u8 << (bit_pos % 8);
        }
        assert!(trailing_padding_is_zero(&low_bits, layout.low_bit_count));
        assert!(trailing_padding_is_zero(&high_bits, layout.high_bit_count));
        assert!(!high_bits.is_empty());
        Ok(EliasFano(Some(NonEmptyEliasFano {
            count: count_nz,
            max_value,
            low_width: layout.low_width,
            low_bits,
            high_bits,
        })))
    }

    pub fn len(&self) -> usize {
        self.0.as_ref().map_or(0, |inner| inner.count.get())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    pub fn max_value(&self) -> Option<u64> {
        self.0.as_ref().map(|inner| inner.max_value)
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let Some(inner) = &self.0 else {
            out.push(0);
            return;
        };
        assert!(!inner.high_bits.is_empty());
        write_compact_u64(
            out,
            u64::try_from(inner.count.get()).expect("usize fits in u64"),
        );
        write_compact_u64(out, inner.max_value);
        out.extend_from_slice(&inner.low_bits);
        out.extend_from_slice(&inner.high_bits);
    }

    pub fn decode(input: &mut &[u8]) -> Result<EliasFano, EliasFanoError> {
        let count_u64 = read_compact_u64(input)?;
        if count_u64 == 0 {
            return Ok(EliasFano::empty());
        }
        if count_u64 > u64::try_from(ELIAS_FANO_COUNT_MAX).expect("usize fits in u64") {
            return Err(EliasFanoError::CountTooLarge(count_u64));
        }
        let count = usize::try_from(count_u64).expect("bounded count fits in usize");
        let count_nz = std::num::NonZeroUsize::new(count).expect("count is nonzero");
        let max_value = read_compact_u64(input)?;
        let layout = elias_fano_bit_layouts(count, max_value);
        let low_byte_len = layout.low_bit_count.div_ceil(8);
        let high_byte_len = layout.high_bit_count.div_ceil(8);
        let (low_bytes, rest) = input
            .split_at_checked(low_byte_len)
            .ok_or(EliasFanoError::UnexpectedEnd)?;
        let (high_bytes, rest) = rest
            .split_at_checked(high_byte_len)
            .ok_or(EliasFanoError::UnexpectedEnd)?;
        *input = rest;

        if !trailing_padding_is_zero(low_bytes, layout.low_bit_count)
            || !trailing_padding_is_zero(high_bytes, layout.high_bit_count)
        {
            return Err(EliasFanoError::NonZeroPadding);
        }

        let ones: usize = high_bytes
            .iter()
            .map(|byte| usize::try_from(byte.count_ones()).expect("u32 fits in usize"))
            .sum();
        if ones != count {
            return Err(EliasFanoError::HighBitsCountMismatch {
                expected: count,
                actual: ones,
            });
        }

        validate_elias_fano_values(count, max_value, layout.low_width, low_bytes, high_bytes)?;
        assert_eq!(low_bytes.len(), low_byte_len);
        assert_eq!(high_bytes.len(), high_byte_len);
        assert!(!high_bytes.is_empty());

        Ok(EliasFano(Some(NonEmptyEliasFano {
            count: count_nz,
            max_value,
            low_width: layout.low_width,
            low_bits: low_bytes.to_vec(),
            high_bits: high_bytes.to_vec(),
        })))
    }

    pub fn iter(&self) -> EliasFanoIter<'_> {
        let inner = self.0.as_ref().map(|sequence| {
            assert!(!sequence.high_bits.is_empty());
            NonEmptyEliasFanoIter {
                sequence,
                index: 0,
                byte_index: 0,
                current_byte: sequence.high_bits[0],
            }
        });
        EliasFanoIter(inner)
    }
}

#[cfg(any(test, fuzzing))]
fn validate_elias_fano_values(
    count: usize,
    max_value: u64,
    low_width: u32,
    low_bits: &[u8],
    high_bits: &[u8],
) -> Result<(), EliasFanoError> {
    assert!(count > 0);
    assert!(!high_bits.is_empty());
    let high_max = max_value >> low_width;
    let low_width_usize = usize::try_from(low_width).expect("u32 fits in usize");
    let mut index = 0usize;
    let mut prev_value: Option<u64> = None;
    for (byte_index, &byte) in high_bits.iter().enumerate() {
        let mut remaining = byte;
        for _ in 0..8 {
            if remaining == 0 {
                break;
            }
            let bit_in_byte =
                usize::try_from(remaining.trailing_zeros()).expect("u32 fits in usize");
            remaining &= remaining - 1;
            let bit_pos = byte_index * 8 + bit_in_byte;
            assert!(bit_pos >= index);
            let high = u64::try_from(bit_pos - index).expect("usize fits in u64");
            assert!(high <= high_max);
            let low = read_low_bits(low_bits, index * low_width_usize, low_width);
            let value = (high << low_width) + low;
            if let Some(prev) = prev_value
                && value < prev
            {
                return Err(EliasFanoError::NotMonotone);
            }
            prev_value = Some(value);
            index += 1;
        }
    }
    assert_eq!(index, count);
    if prev_value != Some(max_value) {
        return Err(EliasFanoError::MaxValueMismatch);
    }
    Ok(())
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug)]
struct NonEmptyEliasFanoIter<'a> {
    sequence: &'a NonEmptyEliasFano,
    index: usize,
    byte_index: usize,
    current_byte: u8,
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug)]
pub struct EliasFanoIter<'a>(Option<NonEmptyEliasFanoIter<'a>>);

#[cfg(any(test, fuzzing))]
impl Iterator for EliasFanoIter<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        let iter = self.0.as_mut()?;
        if iter.index == iter.sequence.count.get() {
            return None;
        }
        for _ in 0..iter.sequence.high_bits.len() {
            if iter.current_byte != 0 {
                break;
            }
            iter.byte_index += 1;
            assert!(iter.byte_index < iter.sequence.high_bits.len());
            iter.current_byte = iter.sequence.high_bits[iter.byte_index];
        }
        assert_ne!(iter.current_byte, 0);
        let bit_in_byte =
            usize::try_from(iter.current_byte.trailing_zeros()).expect("u32 fits in usize");
        iter.current_byte &= iter.current_byte - 1;
        let bit_pos = iter.byte_index * 8 + bit_in_byte;
        assert!(bit_pos >= iter.index);
        let high = u64::try_from(bit_pos - iter.index).expect("usize fits in u64");
        assert!(high <= (iter.sequence.max_value >> iter.sequence.low_width));
        let low_width_usize = usize::try_from(iter.sequence.low_width).expect("u32 fits in usize");
        let low = read_low_bits(
            &iter.sequence.low_bits,
            iter.index * low_width_usize,
            iter.sequence.low_width,
        );
        iter.index += 1;
        let value = (high << iter.sequence.low_width) + low;
        assert!(value <= iter.sequence.max_value);
        Some(value)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self
            .0
            .as_ref()
            .map_or(0, |iter| iter.sequence.count.get() - iter.index);
        (remaining, Some(remaining))
    }
}

#[cfg(any(test, fuzzing))]
impl ExactSizeIterator for EliasFanoIter<'_> {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockOutRange {
    first_out_num: u64,
    out_count: std::num::NonZeroU32,
}

impl BlockOutRange {
    pub fn new(first_out_num: u64, out_count: std::num::NonZeroU32) -> Option<BlockOutRange> {
        let count_usize = usize::try_from(out_count.get()).expect("u32 fits in usize");
        if count_usize > crate::transaction::TX_OUTPUTS_COUNT_MAX {
            return None;
        }
        let end = first_out_num.checked_add(u64::from(out_count.get()))?;
        if end > crate::utxo_forest::OUT_NUM_COUNT_MAX {
            return None;
        }
        Some(BlockOutRange {
            first_out_num,
            out_count,
        })
    }

    pub fn first_out_num(self) -> u64 {
        self.first_out_num
    }

    pub fn out_count(self) -> std::num::NonZeroU32 {
        self.out_count
    }

    pub fn end_out_num(self) -> u64 {
        let end = self
            .first_out_num
            .checked_add(u64::from(self.out_count.get()))
            .expect("validated block out range fits in u64");
        assert!(end <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        end
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PageSpend {
    Retained,
    Evict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PageTruncate {
    Retained { removed: u32 },
    Evict { removed: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BitsetPage {
    words: [u64; SPENT_BITSET_PAGE_WORDS],
    unspent_count: std::num::NonZeroU32,
}

impl BitsetPage {
    fn with_single_unspent(local_bit: usize) -> Box<BitsetPage> {
        assert!(local_bit < SPENT_BITSET_PAGE_BITS);
        let mut page = Box::new(BitsetPage {
            words: [u64::MAX; SPENT_BITSET_PAGE_WORDS],
            unspent_count: std::num::NonZeroU32::MIN,
        });
        page.words[local_bit / 64] &= !(1u64 << (local_bit % 64));
        assert!(!page.is_spent(local_bit));
        page
    }

    fn is_spent(&self, local_bit: usize) -> bool {
        assert!(local_bit < SPENT_BITSET_PAGE_BITS);
        (self.words[local_bit / 64] & (1u64 << (local_bit % 64))) != 0
    }

    fn mark_spent(&mut self, local_bit: usize) -> PageSpend {
        assert!(local_bit < SPENT_BITSET_PAGE_BITS);
        let mask = 1u64 << (local_bit % 64);
        let word = &mut self.words[local_bit / 64];
        assert_eq!(*word & mask, 0);
        *word |= mask;
        match std::num::NonZeroU32::new(self.unspent_count.get() - 1) {
            Some(remaining) => {
                self.unspent_count = remaining;
                PageSpend::Retained
            }
            None => PageSpend::Evict,
        }
    }

    fn mark_unspent(&mut self, local_bit: usize) {
        assert!(local_bit < SPENT_BITSET_PAGE_BITS);
        let mask = 1u64 << (local_bit % 64);
        let word = &mut self.words[local_bit / 64];
        assert_ne!(*word & mask, 0);
        *word &= !mask;
        let next = self
            .unspent_count
            .checked_add(1)
            .expect("page unspent count fits in u32");
        assert!(next.get() <= SPENT_BITSET_PAGE_BITS_U32);
        self.unspent_count = next;
    }

    fn truncate_from(&mut self, local_bit: usize) -> PageTruncate {
        assert!(local_bit >= 1);
        assert!(local_bit < SPENT_BITSET_PAGE_BITS);
        let start_word = local_bit / 64;
        let bit_in_word = local_bit % 64;
        let keep_mask = (1u64 << bit_in_word) - 1;
        let set_mask = !keep_mask;
        let mut removed = ((!self.words[start_word]) & set_mask).count_ones();
        self.words[start_word] |= set_mask;
        for word in &mut self.words[start_word + 1..] {
            removed += (!*word).count_ones();
            *word = u64::MAX;
        }
        assert!(removed <= self.unspent_count.get());
        match std::num::NonZeroU32::new(self.unspent_count.get() - removed) {
            Some(remaining) => {
                self.unspent_count = remaining;
                PageTruncate::Retained { removed }
            }
            None => PageTruncate::Evict { removed },
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpentBitset {
    len: u64,
    unspent_count: u64,
    pages: std::collections::BTreeMap<u64, Box<BitsetPage>>,
}

impl SpentBitset {
    pub fn new() -> SpentBitset {
        SpentBitset {
            len: 0,
            unspent_count: 0,
            pages: std::collections::BTreeMap::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn all_spent(len: u64) -> SpentBitset {
        assert!(len <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        SpentBitset {
            len,
            unspent_count: 0,
            pages: std::collections::BTreeMap::new(),
        }
    }

    pub fn len(&self) -> u64 {
        assert!(self.len <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        self.len
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn unspent_count(&self) -> u64 {
        assert!(self.unspent_count <= self.len);
        self.unspent_count
    }

    #[cfg(test)]
    pub fn spent_count(&self) -> u64 {
        assert!(self.unspent_count <= self.len);
        self.len - self.unspent_count
    }

    pub fn is_spent(&self, out_num: u64) -> bool {
        assert!(out_num < self.len);
        let page_index = out_num / SPENT_BITSET_PAGE_BITS_U64;
        let local_bit =
            usize::try_from(out_num % SPENT_BITSET_PAGE_BITS_U64).expect("remainder fits in usize");
        match self.pages.get(&page_index) {
            Some(page) => page.is_spent(local_bit),
            None => true,
        }
    }

    pub(crate) fn mark_unspent(&mut self, out_num: crate::utxo_forest::OutNum) {
        let index = out_num.get();
        assert!(index < self.len);
        let page_index = index / SPENT_BITSET_PAGE_BITS_U64;
        let local_bit =
            usize::try_from(index % SPENT_BITSET_PAGE_BITS_U64).expect("remainder fits in usize");
        match self.pages.entry(page_index) {
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                entry.get_mut().mark_unspent(local_bit);
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(BitsetPage::with_single_unspent(local_bit));
            }
        }
        self.unspent_count += 1;
        assert!(self.unspent_count <= self.len);
        debug_assert!(!self.is_spent(index));
    }

    pub(crate) fn mark_spent(&mut self, out_num: crate::utxo_forest::OutNum) {
        let index = out_num.get();
        assert!(index < self.len);
        let page_index = index / SPENT_BITSET_PAGE_BITS_U64;
        let local_bit =
            usize::try_from(index % SPENT_BITSET_PAGE_BITS_U64).expect("remainder fits in usize");
        let std::collections::btree_map::Entry::Occupied(mut entry) = self.pages.entry(page_index)
        else {
            panic!("cannot mark already-spent output as spent");
        };
        match entry.get_mut().mark_spent(local_bit) {
            PageSpend::Retained => {}
            PageSpend::Evict => {
                entry.remove();
            }
        }
        assert!(self.unspent_count >= 1);
        self.unspent_count -= 1;
        debug_assert!(self.is_spent(index));
    }

    pub(crate) fn connect_block(
        &mut self,
        block: BlockOutRange,
        unspent_new: impl IntoIterator<Item = crate::utxo_forest::OutNum>,
        spent_prior: impl IntoIterator<Item = crate::utxo_forest::OutNum>,
    ) {
        let first_out_num = block.first_out_num();
        assert_eq!(first_out_num, self.len);
        let next_len = block.end_out_num();
        self.len = next_len;
        let mut iter = unspent_new.into_iter().peekable();
        while let Some(first_in_page) = iter.next() {
            let index = first_in_page.get();
            assert!(index >= first_out_num);
            assert!(index < self.len);
            let page_index = index / SPENT_BITSET_PAGE_BITS_U64;
            let local_bit = usize::try_from(index % SPENT_BITSET_PAGE_BITS_U64)
                .expect("remainder fits in usize");
            let page = match self.pages.entry(page_index) {
                std::collections::btree_map::Entry::Occupied(entry) => {
                    let page = entry.into_mut();
                    page.mark_unspent(local_bit);
                    page.as_mut()
                }
                std::collections::btree_map::Entry::Vacant(entry) => entry
                    .insert(BitsetPage::with_single_unspent(local_bit))
                    .as_mut(),
            };
            debug_assert!(!page.is_spent(local_bit));
            self.unspent_count += 1;
            assert!(self.unspent_count <= self.len);
            while let Some(&next_out) = iter.peek() {
                let next_index = next_out.get();
                if next_index / SPENT_BITSET_PAGE_BITS_U64 != page_index {
                    break;
                }
                let _ = iter.next();
                assert!(next_index >= first_out_num);
                assert!(next_index < self.len);
                let next_local_bit = usize::try_from(next_index % SPENT_BITSET_PAGE_BITS_U64)
                    .expect("remainder fits in usize");
                page.mark_unspent(next_local_bit);
                debug_assert!(!page.is_spent(next_local_bit));
                self.unspent_count += 1;
                assert!(self.unspent_count <= self.len);
            }
        }
        for out_num in spent_prior {
            assert!(out_num.get() < first_out_num);
            self.mark_spent(out_num);
        }
        assert!(self.unspent_count <= self.len);
    }

    pub(crate) fn disconnect_block(
        &mut self,
        block: BlockOutRange,
        restored_prior: impl IntoIterator<Item = crate::utxo_forest::OutNum>,
    ) -> u64 {
        let first_out_num = block.first_out_num();
        assert_eq!(block.end_out_num(), self.len);
        let removed_unspent = self.truncate(first_out_num);
        for out_num in restored_prior {
            assert!(out_num.get() < first_out_num);
            self.mark_unspent(out_num);
        }
        assert_eq!(self.len, first_out_num);
        assert!(self.unspent_count <= self.len);
        removed_unspent
    }

    fn truncate(&mut self, new_len: u64) -> u64 {
        assert!(new_len <= self.len);
        let mut removed_unspent: u64 = 0;
        let drop_from_page = new_len.div_ceil(SPENT_BITSET_PAGE_BITS_U64);
        let dropped = self.pages.split_off(&drop_from_page);
        for page in dropped.values() {
            removed_unspent += u64::from(page.unspent_count.get());
        }
        let remainder =
            usize::try_from(new_len % SPENT_BITSET_PAGE_BITS_U64).expect("remainder fits in usize");
        if remainder != 0 {
            let last_page_index = new_len / SPENT_BITSET_PAGE_BITS_U64;
            if let std::collections::btree_map::Entry::Occupied(mut entry) =
                self.pages.entry(last_page_index)
            {
                let removed = match entry.get_mut().truncate_from(remainder) {
                    PageTruncate::Retained { removed } => removed,
                    PageTruncate::Evict { removed } => {
                        entry.remove();
                        removed
                    }
                };
                removed_unspent += u64::from(removed);
            }
        }
        assert!(removed_unspent <= self.unspent_count);
        self.unspent_count -= removed_unspent;
        self.len = new_len;
        if new_len == 0 {
            assert!(self.pages.is_empty());
            assert_eq!(self.unspent_count, 0);
        }
        assert!(self.unspent_count <= self.len);
        removed_unspent
    }

    #[cfg(any(test, fuzzing))]
    pub fn unspent_offsets_in_block(&self, block: BlockOutRange, out: &mut Vec<u64>) {
        let first_out_num = block.first_out_num();
        let end = block.end_out_num();
        assert!(end <= self.len);
        let start_page = first_out_num / SPENT_BITSET_PAGE_BITS_U64;
        let end_page = (end - 1) / SPENT_BITSET_PAGE_BITS_U64;
        for (&page_index, page) in self.pages.range(start_page..=end_page) {
            let page_base = page_index * SPENT_BITSET_PAGE_BITS_U64;
            let local_start = usize::try_from(first_out_num.saturating_sub(page_base))
                .expect("local bit offset fits in usize");
            let local_end = usize::try_from((end - page_base).min(SPENT_BITSET_PAGE_BITS_U64))
                .expect("local bit offset fits in usize");
            assert!(local_start < local_end);
            assert!(local_end <= SPENT_BITSET_PAGE_BITS);
            let first_word = local_start / 64;
            let last_word = (local_end - 1) / 64;
            for (word_index, &word) in
                (first_word..=last_word).zip(&page.words[first_word..=last_word])
            {
                let low_mask = if word_index == first_word {
                    u64::MAX << (local_start % 64)
                } else {
                    u64::MAX
                };
                let high_mask = if word_index == last_word {
                    let high_bits = local_end - word_index * 64;
                    assert!(high_bits >= 1);
                    assert!(high_bits <= 64);
                    if high_bits == 64 {
                        u64::MAX
                    } else {
                        (1u64 << high_bits) - 1
                    }
                } else {
                    u64::MAX
                };
                let mut unspent = (!word) & low_mask & high_mask;
                for _ in 0..u64::BITS {
                    if unspent == 0 {
                        break;
                    }
                    let bit = u64::from(unspent.trailing_zeros());
                    unspent &= unspent - 1;
                    let word_index_u64 = u64::try_from(word_index).expect("word index fits in u64");
                    let global_out_num = page_base + word_index_u64 * 64 + bit;
                    assert!(global_out_num >= first_out_num);
                    assert!(global_out_num < end);
                    out.push(global_out_num - first_out_num);
                }
            }
        }
    }
}

#[cfg(any(test, fuzzing))]
pub(crate) fn check_hintsfile_height(height: usize) -> Result<(), HintsfileError> {
    let height_max = usize::try_from(HINTSFILE_HEIGHT_MAX).expect("u32 fits in usize");
    if height > height_max {
        return Err(HintsfileError::HeightTooLarge(
            u64::try_from(height).expect("usize fits in u64"),
        ));
    }
    Ok(())
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hintsfile {
    blocks: Vec<EliasFano>,
}

#[cfg(any(test, fuzzing))]
impl Hintsfile {
    #[cfg(test)]
    pub fn new(blocks: Vec<EliasFano>) -> Result<Hintsfile, HintsfileError> {
        check_hintsfile_height(blocks.len())?;
        Ok(Hintsfile { blocks })
    }

    pub fn from_spent_bitset(
        bitset: &SpentBitset,
        blocks: &[BlockOutRange],
    ) -> Result<Hintsfile, HintsfileError> {
        check_hintsfile_height(blocks.len())?;
        let mut expected_first: u64 = 0;
        let mut unspent_offsets = Vec::new();
        let mut records = Vec::with_capacity(blocks.len());
        let mut total_unspent: u64 = 0;
        for &block in blocks {
            assert_eq!(block.first_out_num(), expected_first);
            expected_first = block.end_out_num();
            assert!(expected_first <= bitset.len());
            unspent_offsets.clear();
            bitset.unspent_offsets_in_block(block, &mut unspent_offsets);
            let record = EliasFano::from_sorted(&unspent_offsets)
                .expect("block unspent offsets are sorted and bounded");
            total_unspent += u64::try_from(record.len()).expect("usize fits in u64");
            records.push(record);
        }
        assert_eq!(expected_first, bitset.len());
        assert_eq!(total_unspent, bitset.unspent_count());
        assert_eq!(records.len(), blocks.len());
        Ok(Hintsfile { blocks: records })
    }

    pub fn stop_height(&self) -> u32 {
        let height_max = usize::try_from(HINTSFILE_HEIGHT_MAX).expect("u32 fits in usize");
        assert!(self.blocks.len() <= height_max);
        u32::try_from(self.blocks.len()).expect("bounded height fits in u32")
    }

    pub fn block_hints(&self, height: std::num::NonZeroU32) -> Option<&EliasFano> {
        let index = usize::try_from(height.get() - 1).expect("u32 fits in usize");
        self.blocks.get(index)
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        HINTSFILE_MAGIC.encode(out);
        HINTSFILE_VERSION.encode(out);
        self.stop_height().encode(out);
        assert_eq!(out.len() - start, HINTSFILE_HEADER_SIZE);
        for block in &self.blocks {
            block.encode(out);
        }
    }

    pub fn decode(mut input: &[u8]) -> Result<Hintsfile, HintsfileError> {
        let magic = <[u8; 4]>::decode(&mut input).map_err(|_| HintsfileError::UnexpectedEnd)?;
        if magic != HINTSFILE_MAGIC {
            return Err(HintsfileError::InvalidMagic(magic));
        }
        let version = u8::decode(&mut input).map_err(|_| HintsfileError::UnexpectedEnd)?;
        if version != HINTSFILE_VERSION {
            return Err(HintsfileError::UnsupportedVersion(version));
        }
        let stop_height = u32::decode(&mut input).map_err(|_| HintsfileError::UnexpectedEnd)?;
        if stop_height > HINTSFILE_HEIGHT_MAX {
            return Err(HintsfileError::HeightTooLarge(u64::from(stop_height)));
        }
        let height_count = usize::try_from(stop_height).expect("u32 fits in usize");
        if input.len() < height_count {
            return Err(HintsfileError::UnexpectedEnd);
        }
        let mut blocks = Vec::with_capacity(height_count);
        for index in 0..height_count {
            let height = u32::try_from(index + 1).expect("bounded height fits in u32");
            let record = EliasFano::decode(&mut input)
                .map_err(|error| HintsfileError::BlockRecord { height, error })?;
            blocks.push(record);
        }
        if !input.is_empty() {
            return Err(HintsfileError::TrailingData);
        }
        assert_eq!(blocks.len(), height_count);
        Ok(Hintsfile { blocks })
    }
}

#[cfg(test)]
fn limbs_from_le_bytes(bytes: [u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
    ]
}

#[cfg(test)]
fn limbs_to_le_bytes(limbs: [u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, limb) in limbs.into_iter().enumerate() {
        let start = index * 8;
        out[start..start + 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

#[cfg(test)]
fn add_limbs(lhs: [u64; 4], rhs: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = false;
    for index in 0..4 {
        let (sum, next_carry) = lhs[index].carrying_add(rhs[index], carry);
        out[index] = sum;
        carry = next_carry;
    }
    out
}

#[cfg(test)]
fn sub_limbs(lhs: [u64; 4], rhs: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for index in 0..4 {
        let (diff, next_borrow) = lhs[index].borrowing_sub(rhs[index], borrow);
        out[index] = diff;
        borrow = next_borrow;
    }
    out
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SwiftSyncAccumulator {
    salt: [u8; 32],
    limbs: [u64; 4],
}

#[cfg(test)]
impl SwiftSyncAccumulator {
    pub(crate) fn new(salt: [u8; 32]) -> SwiftSyncAccumulator {
        SwiftSyncAccumulator {
            salt,
            limbs: [0; 4],
        }
    }

    pub(crate) fn salt(&self) -> [u8; 32] {
        self.salt
    }

    pub(crate) fn limbs(&self) -> [u64; 4] {
        self.limbs
    }

    pub(crate) fn to_le_bytes(self) -> [u8; 32] {
        limbs_to_le_bytes(self.limbs)
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.limbs == [0; 4]
    }

    pub(crate) fn hash_coin(&self, coin: &SnapshotCoin) -> [u64; 4] {
        assert!(
            !crate::transaction::OutPoint {
                txid: coin.txid,
                vout: coin.vout,
            }
            .is_null()
        );
        assert!(coin.height.get() <= COIN_HEIGHT_MAX);
        assert!(coin.amount <= MONEY_MAX_SATOSHIS);
        let script_bytes = coin.script_pubkey.as_slice();
        assert!(script_bytes.len() <= crate::script::SCRIPT_SIZE_MAX);
        let script_len_u64 = u64::try_from(script_bytes.len()).expect("usize fits in u64");
        let mut engine = bitcoin_hashes::sha256::Hash::engine();
        engine.input(&self.salt);
        engine.input(&coin.height.get().to_le_bytes());
        engine.input(&[u8::from(coin.is_coinbase)]);
        engine.input(&script_len_u64.to_le_bytes());
        engine.input(script_bytes);
        engine.input(&coin.amount.to_le_bytes());
        engine.input(coin.txid.as_byte_array());
        engine.input(&coin.vout.to_le_bytes());
        let digest = bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array();
        limbs_from_le_bytes(digest)
    }

    pub(crate) fn add_coin(&mut self, coin: &SnapshotCoin) {
        let digest = self.hash_coin(coin);
        let before = self.limbs;
        self.limbs = add_limbs(before, digest);
        assert_eq!(sub_limbs(self.limbs, digest), before);
    }

    pub(crate) fn sub_coin(&mut self, coin: &SnapshotCoin) {
        let digest = self.hash_coin(coin);
        let before = self.limbs;
        self.limbs = sub_limbs(before, digest);
        assert_eq!(add_limbs(self.limbs, digest), before);
    }

    pub(crate) fn merge(&mut self, other: &SwiftSyncAccumulator) {
        assert_eq!(self.salt, other.salt);
        let before = self.limbs;
        self.limbs = add_limbs(before, other.limbs);
        assert_eq!(sub_limbs(self.limbs, other.limbs), before);
    }
}

#[cfg(any(test, fuzzing))]
const ALL_NETWORKS: [crate::chainparams::Network; 4] = [
    crate::chainparams::Network::Mainnet,
    crate::chainparams::Network::Testnet4,
    crate::chainparams::Network::Signet,
    crate::chainparams::Network::Regtest,
];

#[cfg(any(test, fuzzing))]
const _: () = match ALL_NETWORKS[0] {
    crate::chainparams::Network::Mainnet
    | crate::chainparams::Network::Testnet4
    | crate::chainparams::Network::Signet
    | crate::chainparams::Network::Regtest => {}
};

#[cfg(any(test, fuzzing))]
fn network_from_magic(
    magic: [u8; crate::chainparams::MAGIC_SIZE],
) -> Option<crate::chainparams::Network> {
    ALL_NETWORKS
        .into_iter()
        .find(|&network| network.magic() == magic)
}

#[cfg(any(test, fuzzing))]
const VARINT_U32_BYTES_MAX: usize = 5;

#[cfg(any(test, fuzzing))]
fn encode_varint_array(mut value: u64) -> ([u8; VARINT_BYTES_MAX], usize) {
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

#[cfg(any(test, fuzzing))]
fn vout_varint_order(lhs: u32, rhs: u32) -> std::cmp::Ordering {
    let (lhs_bytes, lhs_len) = encode_varint_array(u64::from(lhs));
    let (rhs_bytes, rhs_len) = encode_varint_array(u64::from(rhs));
    assert!(lhs_len <= VARINT_U32_BYTES_MAX);
    assert!(rhs_len <= VARINT_U32_BYTES_MAX);
    lhs_bytes[..lhs_len].cmp(&rhs_bytes[..rhs_len])
}

#[cfg(any(test, fuzzing))]
pub(crate) fn encode_varint(out: &mut Vec<u8>, value: u64) {
    let start = out.len();
    let (bytes, length) = encode_varint_array(value);
    out.extend_from_slice(&bytes[..length]);
    assert_eq!(out.len() - start, length);
}

#[cfg(any(test, fuzzing))]
pub(crate) fn decode_varint(input: &mut &[u8]) -> Result<u64, SnapshotError> {
    let start_len = input.len();
    let mut value = 0u64;
    for _ in 0..VARINT_BYTES_MAX {
        let byte = u8::decode(input).map_err(|_| SnapshotError::UnexpectedEnd)?;
        if value > (u64::MAX >> 7) {
            return Err(SnapshotError::VarIntOverflow);
        }
        value = (value << 7) + u64::from(byte & 0x7f);
        if (byte & 0x80) != 0 {
            value = value.checked_add(1).ok_or(SnapshotError::VarIntOverflow)?;
        } else {
            let consumed = start_len - input.len();
            assert!(consumed >= 1);
            assert!(consumed <= VARINT_BYTES_MAX);
            return Ok(value);
        }
    }
    Err(SnapshotError::VarIntOverflow)
}

#[cfg(any(test, fuzzing))]
pub(crate) fn compress_amount(amount: u64) -> Result<u64, SnapshotError> {
    if amount > MONEY_MAX_SATOSHIS {
        return Err(SnapshotError::AmountOutOfRange(amount));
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

#[cfg(any(test, fuzzing))]
pub(crate) fn decompress_amount(compressed: u64) -> Result<u64, SnapshotError> {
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
        value = value.checked_mul(10).ok_or(SnapshotError::AmountOverflow)?;
    }
    if value > MONEY_MAX_SATOSHIS {
        return Err(SnapshotError::AmountOutOfRange(value));
    }
    Ok(value)
}

#[cfg(any(test, fuzzing))]
pub(crate) fn compress_script(script: &[u8], out: &mut Vec<u8>) -> Result<(), SnapshotError> {
    if script.len() > crate::script::SCRIPT_SIZE_MAX {
        return Err(SnapshotError::ScriptTooLarge(
            u64::try_from(script.len()).expect("usize fits in u64"),
        ));
    }
    let start = out.len();
    if script.len() == P2PKH_SCRIPT_SIZE
        && script[0] == OP_DUP
        && script[1] == OP_HASH160
        && script[2] == OP_PUSH_20
        && script[23] == OP_EQUALVERIFY
        && script[24] == crate::script::OP_CHECKSIG
    {
        encode_varint(out, SCRIPT_TYPE_P2PKH);
        out.extend_from_slice(&script[3..23]);
        assert_eq!(out.len() - start, 1 + HASH160_SIZE);
        return Ok(());
    }
    if script.len() == P2SH_SCRIPT_SIZE
        && script[0] == OP_HASH160
        && script[1] == OP_PUSH_20
        && script[22] == OP_EQUAL
    {
        encode_varint(out, SCRIPT_TYPE_P2SH);
        out.extend_from_slice(&script[2..22]);
        assert_eq!(out.len() - start, 1 + HASH160_SIZE);
        return Ok(());
    }
    if script.len() == P2PK_COMPRESSED_SCRIPT_SIZE
        && script[0] == OP_PUSH_33
        && script[34] == crate::script::OP_CHECKSIG
        && (script[1] == PUBKEY_PREFIX_EVEN || script[1] == PUBKEY_PREFIX_ODD)
    {
        let script_type = if script[1] == PUBKEY_PREFIX_EVEN {
            SCRIPT_TYPE_P2PK_COMPRESSED_EVEN
        } else {
            SCRIPT_TYPE_P2PK_COMPRESSED_ODD
        };
        encode_varint(out, script_type);
        out.extend_from_slice(&script[2..34]);
        assert_eq!(out.len() - start, 1 + PUBKEY_X_SIZE);
        return Ok(());
    }
    if script.len() == P2PK_UNCOMPRESSED_SCRIPT_SIZE
        && script[0] == OP_PUSH_65
        && script[1] == PUBKEY_PREFIX_UNCOMPRESSED
        && script[66] == crate::script::OP_CHECKSIG
        && secp256k1::PublicKey::from_slice(&script[1..66]).is_ok()
    {
        let script_type = if (script[65] & 1) == 0 {
            SCRIPT_TYPE_P2PK_UNCOMPRESSED_EVEN
        } else {
            SCRIPT_TYPE_P2PK_UNCOMPRESSED_ODD
        };
        encode_varint(out, script_type);
        out.extend_from_slice(&script[2..34]);
        assert_eq!(out.len() - start, 1 + PUBKEY_X_SIZE);
        return Ok(());
    }
    let script_len_u64 = u64::try_from(script.len()).expect("usize fits in u64");
    encode_varint(out, script_len_u64 + SPECIAL_SCRIPTS_COUNT);
    out.extend_from_slice(script);
    assert!(out.len() - start > script.len());
    Ok(())
}

#[cfg(any(test, fuzzing))]
pub(crate) fn decompress_script(input: &mut &[u8]) -> Result<Vec<u8>, SnapshotError> {
    let script_code = decode_varint(input)?;
    match script_code {
        SCRIPT_TYPE_P2PKH => {
            let hash =
                <[u8; HASH160_SIZE]>::decode(input).map_err(|_| SnapshotError::UnexpectedEnd)?;
            let mut script = Vec::with_capacity(P2PKH_SCRIPT_SIZE);
            script.push(OP_DUP);
            script.push(OP_HASH160);
            script.push(OP_PUSH_20);
            script.extend_from_slice(&hash);
            script.push(OP_EQUALVERIFY);
            script.push(crate::script::OP_CHECKSIG);
            assert_eq!(script.len(), P2PKH_SCRIPT_SIZE);
            Ok(script)
        }
        SCRIPT_TYPE_P2SH => {
            let hash =
                <[u8; HASH160_SIZE]>::decode(input).map_err(|_| SnapshotError::UnexpectedEnd)?;
            let mut script = Vec::with_capacity(P2SH_SCRIPT_SIZE);
            script.push(OP_HASH160);
            script.push(OP_PUSH_20);
            script.extend_from_slice(&hash);
            script.push(OP_EQUAL);
            assert_eq!(script.len(), P2SH_SCRIPT_SIZE);
            Ok(script)
        }
        SCRIPT_TYPE_P2PK_COMPRESSED_EVEN | SCRIPT_TYPE_P2PK_COMPRESSED_ODD => {
            let x =
                <[u8; PUBKEY_X_SIZE]>::decode(input).map_err(|_| SnapshotError::UnexpectedEnd)?;
            let prefix = if script_code == SCRIPT_TYPE_P2PK_COMPRESSED_EVEN {
                PUBKEY_PREFIX_EVEN
            } else {
                PUBKEY_PREFIX_ODD
            };
            let mut script = Vec::with_capacity(P2PK_COMPRESSED_SCRIPT_SIZE);
            script.push(OP_PUSH_33);
            script.push(prefix);
            script.extend_from_slice(&x);
            script.push(crate::script::OP_CHECKSIG);
            assert_eq!(script.len(), P2PK_COMPRESSED_SCRIPT_SIZE);
            Ok(script)
        }
        SCRIPT_TYPE_P2PK_UNCOMPRESSED_EVEN | SCRIPT_TYPE_P2PK_UNCOMPRESSED_ODD => {
            let x =
                <[u8; PUBKEY_X_SIZE]>::decode(input).map_err(|_| SnapshotError::UnexpectedEnd)?;
            let mut compressed = [0u8; PUBKEY_COMPRESSED_SIZE];
            compressed[0] = if script_code == SCRIPT_TYPE_P2PK_UNCOMPRESSED_EVEN {
                PUBKEY_PREFIX_EVEN
            } else {
                PUBKEY_PREFIX_ODD
            };
            compressed[1..].copy_from_slice(&x);
            let public_key = secp256k1::PublicKey::from_slice(&compressed)
                .map_err(|_| SnapshotError::InvalidCompressedPubKey)?;
            let uncompressed = public_key.serialize_uncompressed();
            assert_eq!(uncompressed.len(), PUBKEY_UNCOMPRESSED_SIZE);
            assert_eq!(uncompressed[0], PUBKEY_PREFIX_UNCOMPRESSED);
            let mut script = Vec::with_capacity(P2PK_UNCOMPRESSED_SCRIPT_SIZE);
            script.push(OP_PUSH_65);
            script.extend_from_slice(&uncompressed);
            script.push(crate::script::OP_CHECKSIG);
            assert_eq!(script.len(), P2PK_UNCOMPRESSED_SCRIPT_SIZE);
            Ok(script)
        }
        raw_code => {
            assert!(raw_code >= SPECIAL_SCRIPTS_COUNT);
            let length_u64 = raw_code - SPECIAL_SCRIPTS_COUNT;
            let script_size_max_u64 =
                u64::try_from(crate::script::SCRIPT_SIZE_MAX).expect("usize fits in u64");
            if length_u64 > script_size_max_u64 {
                return Err(SnapshotError::ScriptTooLarge(length_u64));
            }
            let length = usize::try_from(length_u64).expect("bounded script length fits in usize");
            let (raw, rest) = input
                .split_at_checked(length)
                .ok_or(SnapshotError::UnexpectedEnd)?;
            *input = rest;
            assert_eq!(raw.len(), length);
            Ok(raw.to_vec())
        }
    }
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotHeader {
    network: crate::chainparams::Network,
    base_blockhash: bitcoin_hashes::sha256d::Hash,
    coins_count: u64,
}

#[cfg(any(test, fuzzing))]
impl SnapshotHeader {
    #[cfg(test)]
    pub(crate) fn new(
        network: crate::chainparams::Network,
        base_blockhash: bitcoin_hashes::sha256d::Hash,
        coins_count: u64,
    ) -> Result<SnapshotHeader, SnapshotError> {
        if coins_count > SNAPSHOT_COINS_COUNT_MAX {
            return Err(SnapshotError::CoinsCountTooLarge(coins_count));
        }
        Ok(SnapshotHeader {
            network,
            base_blockhash,
            coins_count,
        })
    }

    #[cfg(test)]
    pub(crate) fn network(&self) -> crate::chainparams::Network {
        self.network
    }

    #[cfg(test)]
    pub(crate) fn base_blockhash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.base_blockhash
    }

    pub(crate) fn coins_count(&self) -> u64 {
        self.coins_count
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        assert!(self.coins_count <= SNAPSHOT_COINS_COUNT_MAX);
        let start = out.len();
        SNAPSHOT_MAGIC.encode(out);
        SNAPSHOT_VERSION.encode(out);
        self.network.magic().encode(out);
        self.base_blockhash.encode(out);
        self.coins_count.encode(out);
        assert_eq!(out.len() - start, SNAPSHOT_HEADER_SIZE);
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<SnapshotHeader, SnapshotError> {
        let start_len = input.len();
        let magic = <[u8; 5]>::decode(input).map_err(|_| SnapshotError::UnexpectedEnd)?;
        if magic != SNAPSHOT_MAGIC {
            return Err(SnapshotError::InvalidMagic(magic));
        }
        let version = u16::decode(input).map_err(|_| SnapshotError::UnexpectedEnd)?;
        if version != SNAPSHOT_VERSION {
            return Err(SnapshotError::UnsupportedVersion(version));
        }
        let network_magic = <[u8; crate::chainparams::MAGIC_SIZE]>::decode(input)
            .map_err(|_| SnapshotError::UnexpectedEnd)?;
        let network = network_from_magic(network_magic)
            .ok_or(SnapshotError::UnknownNetworkMagic(network_magic))?;
        let base_blockhash = bitcoin_hashes::sha256d::Hash::decode(input)
            .map_err(|_| SnapshotError::UnexpectedEnd)?;
        let coins_count = u64::decode(input).map_err(|_| SnapshotError::UnexpectedEnd)?;
        if coins_count > SNAPSHOT_COINS_COUNT_MAX {
            return Err(SnapshotError::CoinsCountTooLarge(coins_count));
        }
        assert_eq!(start_len - input.len(), SNAPSHOT_HEADER_SIZE);
        Ok(SnapshotHeader {
            network,
            base_blockhash,
            coins_count,
        })
    }
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotCoin {
    txid: bitcoin_hashes::sha256d::Hash,
    vout: u32,
    height: std::num::NonZeroU32,
    is_coinbase: bool,
    amount: u64,
    script_pubkey: crate::transaction::SpendableScript,
}

#[cfg(any(test, fuzzing))]
impl SnapshotCoin {
    pub(crate) fn new(
        txid: bitcoin_hashes::sha256d::Hash,
        vout: u32,
        height: std::num::NonZeroU32,
        is_coinbase: bool,
        amount: u64,
        script_pubkey: Vec<u8>,
    ) -> Result<SnapshotCoin, SnapshotError> {
        let outpoint = crate::transaction::OutPoint { txid, vout };
        if outpoint.is_null() {
            return Err(SnapshotError::NullOutPoint);
        }
        if height.get() > COIN_HEIGHT_MAX {
            return Err(SnapshotError::CoinHeightTooLarge(height.get()));
        }
        if amount > MONEY_MAX_SATOSHIS {
            return Err(SnapshotError::AmountOutOfRange(amount));
        }
        if script_pubkey.len() > crate::script::SCRIPT_SIZE_MAX {
            return Err(SnapshotError::ScriptTooLarge(
                u64::try_from(script_pubkey.len()).expect("usize fits in u64"),
            ));
        }
        let spendable_script = crate::transaction::SpendableScript::new(script_pubkey)
            .map_err(|_| SnapshotError::UnspendableScript)?;
        Ok(SnapshotCoin {
            txid,
            vout,
            height,
            is_coinbase,
            amount,
            script_pubkey: spendable_script,
        })
    }

    pub(crate) fn txid(&self) -> bitcoin_hashes::sha256d::Hash {
        self.txid
    }

    pub(crate) fn vout(&self) -> u32 {
        self.vout
    }

    pub(crate) fn height(&self) -> std::num::NonZeroU32 {
        self.height
    }

    #[cfg(test)]
    pub(crate) fn is_coinbase(&self) -> bool {
        self.is_coinbase
    }

    pub(crate) fn amount(&self) -> u64 {
        self.amount
    }

    pub(crate) fn script_pubkey(&self) -> &[u8] {
        self.script_pubkey.as_slice()
    }
}

#[cfg(any(test, fuzzing))]
pub(crate) fn encode_snapshot(
    header: SnapshotHeader,
    coins: &[SnapshotCoin],
    out: &mut Vec<u8>,
) -> Result<(), SnapshotError> {
    assert!(header.coins_count() <= SNAPSHOT_COINS_COUNT_MAX);
    let coins_len_u64 = u64::try_from(coins.len()).expect("usize fits in u64");
    if header.coins_count() != coins_len_u64 {
        return Err(SnapshotError::CoinCountMismatch);
    }
    let mut prev_key: Option<([u8; 32], u32)> = None;
    for coin in coins {
        let key = (coin.txid.to_byte_array(), coin.vout);
        if let Some((prev_txid, prev_vout)) = prev_key {
            if key.0 < prev_txid {
                return Err(SnapshotError::UnsortedOrDuplicateTxid);
            }
            if key.0 == prev_txid
                && vout_varint_order(key.1, prev_vout) != std::cmp::Ordering::Greater
            {
                return Err(SnapshotError::UnsortedOrDuplicateVout);
            }
        }
        prev_key = Some(key);
    }
    header.encode(out);
    for group in coins.chunk_by(|lhs, rhs| lhs.txid == rhs.txid) {
        assert!(!group.is_empty());
        let txid = group[0].txid;
        txid.encode(out);
        write_compact_u64(out, u64::try_from(group.len()).expect("usize fits in u64"));
        for coin in group {
            assert_eq!(coin.txid, txid);
            assert!(coin.height.get() <= COIN_HEIGHT_MAX);
            write_compact_u64(out, u64::from(coin.vout));
            let code = (coin.height.get() << 1) + u32::from(coin.is_coinbase);
            encode_varint(out, u64::from(code));
            let compressed_amount = compress_amount(coin.amount)
                .expect("SnapshotCoin enforces amount <= MONEY_MAX_SATOSHIS");
            encode_varint(out, compressed_amount);
            compress_script(coin.script_pubkey.as_slice(), out)
                .expect("SnapshotCoin enforces script_pubkey <= SCRIPT_SIZE_MAX");
        }
    }
    Ok(())
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug)]
enum SnapshotReaderState {
    BetweenGroups {
        prev_txid: Option<bitcoin_hashes::sha256d::Hash>,
        coins_remaining: std::num::NonZeroU64,
    },
    InGroup {
        txid: bitcoin_hashes::sha256d::Hash,
        group_remaining: std::num::NonZeroU64,
        last_vout: Option<u32>,
        coins_remaining: std::num::NonZeroU64,
    },
    Done,
    Failed {
        error: SnapshotError,
        coins_remaining: std::num::NonZeroU64,
    },
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug)]
pub(crate) struct SnapshotReader<'a> {
    header: SnapshotHeader,
    input: &'a [u8],
    state: SnapshotReaderState,
}

#[cfg(any(test, fuzzing))]
impl<'a> SnapshotReader<'a> {
    pub(crate) fn open(mut bytes: &'a [u8]) -> Result<SnapshotReader<'a>, SnapshotError> {
        let header = SnapshotHeader::decode(&mut bytes)?;
        let state = match std::num::NonZeroU64::new(header.coins_count) {
            None => {
                if !bytes.is_empty() {
                    return Err(SnapshotError::TrailingData);
                }
                SnapshotReaderState::Done
            }
            Some(coins_remaining) => SnapshotReaderState::BetweenGroups {
                prev_txid: None,
                coins_remaining,
            },
        };
        Ok(SnapshotReader {
            header,
            input: bytes,
            state,
        })
    }

    pub(crate) fn header(&self) -> SnapshotHeader {
        self.header
    }

    pub(crate) fn coins_remaining(&self) -> u64 {
        match self.state {
            SnapshotReaderState::BetweenGroups {
                coins_remaining, ..
            }
            | SnapshotReaderState::InGroup {
                coins_remaining, ..
            }
            | SnapshotReaderState::Failed {
                coins_remaining, ..
            } => coins_remaining.get(),
            SnapshotReaderState::Done => 0,
        }
    }

    pub(crate) fn next_coin(&mut self) -> Result<Option<SnapshotCoin>, SnapshotError> {
        match self.state {
            SnapshotReaderState::Done => {
                assert!(self.input.is_empty());
                Ok(None)
            }
            SnapshotReaderState::Failed { error, .. } => Err(error),
            SnapshotReaderState::BetweenGroups {
                prev_txid,
                coins_remaining,
            } => match self.read_group_and_coin(prev_txid, coins_remaining) {
                Ok((coin, next_state)) => {
                    self.state = next_state;
                    Ok(Some(coin))
                }
                Err(error) => {
                    self.state = SnapshotReaderState::Failed {
                        error,
                        coins_remaining,
                    };
                    Err(error)
                }
            },
            SnapshotReaderState::InGroup {
                txid,
                group_remaining,
                last_vout,
                coins_remaining,
            } => match self.read_coin_in_group(txid, group_remaining, last_vout, coins_remaining) {
                Ok((coin, next_state)) => {
                    self.state = next_state;
                    Ok(Some(coin))
                }
                Err(error) => {
                    self.state = SnapshotReaderState::Failed {
                        error,
                        coins_remaining,
                    };
                    Err(error)
                }
            },
        }
    }

    fn read_group_and_coin(
        &mut self,
        prev_txid: Option<bitcoin_hashes::sha256d::Hash>,
        coins_remaining: std::num::NonZeroU64,
    ) -> Result<(SnapshotCoin, SnapshotReaderState), SnapshotError> {
        let txid = bitcoin_hashes::sha256d::Hash::decode(&mut self.input)
            .map_err(|_| SnapshotError::UnexpectedEnd)?;
        if let Some(previous) = prev_txid
            && txid.as_byte_array() <= previous.as_byte_array()
        {
            return Err(SnapshotError::UnsortedOrDuplicateTxid);
        }
        let group_count_raw = read_compact_u64(&mut self.input)?;
        let group_remaining =
            std::num::NonZeroU64::new(group_count_raw).ok_or(SnapshotError::EmptyTxidGroup)?;
        if group_remaining > coins_remaining {
            return Err(SnapshotError::CoinCountMismatch);
        }
        self.read_coin_in_group(txid, group_remaining, None, coins_remaining)
    }

    fn read_coin_in_group(
        &mut self,
        txid: bitcoin_hashes::sha256d::Hash,
        group_remaining: std::num::NonZeroU64,
        last_vout: Option<u32>,
        coins_remaining: std::num::NonZeroU64,
    ) -> Result<(SnapshotCoin, SnapshotReaderState), SnapshotError> {
        assert!(group_remaining <= coins_remaining);
        let vout_u64 = read_compact_u64(&mut self.input)?;
        let vout = u32::try_from(vout_u64).map_err(|_| SnapshotError::VoutOutOfRange(vout_u64))?;
        if let Some(prev_vout) = last_vout
            && vout_varint_order(vout, prev_vout) != std::cmp::Ordering::Greater
        {
            return Err(SnapshotError::UnsortedOrDuplicateVout);
        }
        let code_u64 = decode_varint(&mut self.input)?;
        let code =
            u32::try_from(code_u64).map_err(|_| SnapshotError::CoinCodeOverflow(code_u64))?;
        let is_coinbase = (code & 1) != 0;
        let height = std::num::NonZeroU32::new(code >> 1).ok_or(SnapshotError::ZeroCoinHeight)?;
        let compressed_amount = decode_varint(&mut self.input)?;
        let amount = decompress_amount(compressed_amount)?;
        let script_pubkey = decompress_script(&mut self.input)?;
        let coin = SnapshotCoin::new(txid, vout, height, is_coinbase, amount, script_pubkey)?;
        let next_state = match std::num::NonZeroU64::new(coins_remaining.get() - 1) {
            None => {
                assert_eq!(group_remaining.get(), 1);
                if !self.input.is_empty() {
                    return Err(SnapshotError::TrailingData);
                }
                SnapshotReaderState::Done
            }
            Some(next_coins_remaining) => {
                match std::num::NonZeroU64::new(group_remaining.get() - 1) {
                    Some(next_group_remaining) => {
                        assert!(next_group_remaining <= next_coins_remaining);
                        SnapshotReaderState::InGroup {
                            txid,
                            group_remaining: next_group_remaining,
                            last_vout: Some(vout),
                            coins_remaining: next_coins_remaining,
                        }
                    }
                    None => SnapshotReaderState::BetweenGroups {
                        prev_txid: Some(txid),
                        coins_remaining: next_coins_remaining,
                    },
                }
            }
        };
        Ok((coin, next_state))
    }
}

#[cfg(any(test, fuzzing))]
impl Iterator for SnapshotReader<'_> {
    type Item = Result<SnapshotCoin, SnapshotError>;

    fn next(&mut self) -> Option<Self::Item> {
        if matches!(self.state, SnapshotReaderState::Failed { .. }) {
            return None;
        }
        self.next_coin().transpose()
    }
}

#[cfg(fuzzing)]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const _: () = assert!(usize::BITS >= u32::BITS);
    const _: () = assert!(usize::BITS <= u64::BITS);

    fn first_u64(data: &[u8]) -> u64 {
        let mut bytes = [0u8; 8];
        for (slot, &byte) in bytes.iter_mut().zip(data) {
            *slot = byte;
        }
        u64::from_le_bytes(bytes)
    }

    fn check_compact_size(data: &[u8]) {
        let mut input = data;
        if let Ok(value) = crate::serialize::read_compact_u64(&mut input) {
            let consumed = data.len() - input.len();
            assert!(matches!(consumed, 1 | 3 | 5 | 9));
            let mut encoded = Vec::new();
            crate::serialize::write_compact_u64(&mut encoded, value);
            assert_eq!(encoded, &data[..consumed]);
        }
        let sample = first_u64(data);
        let mut encoded = Vec::new();
        crate::serialize::write_compact_u64(&mut encoded, sample);
        let mut cursor = encoded.as_slice();
        let Ok(decoded) = crate::serialize::read_compact_u64(&mut cursor) else {
            panic!("written compact size must decode");
        };
        assert_eq!(decoded, sample);
        assert!(cursor.is_empty());
    }

    fn check_varint(data: &[u8]) {
        let mut input = data;
        if let Ok(value) = super::decode_varint(&mut input) {
            let consumed = data.len() - input.len();
            assert!((1..=super::VARINT_BYTES_MAX).contains(&consumed));
            let mut encoded = Vec::new();
            super::encode_varint(&mut encoded, value);
            assert_eq!(encoded, &data[..consumed]);
        }
        let sample = first_u64(data);
        let mut encoded = Vec::new();
        super::encode_varint(&mut encoded, sample);
        let mut cursor = encoded.as_slice();
        assert_eq!(super::decode_varint(&mut cursor), Ok(sample));
        assert!(cursor.is_empty());
    }

    fn check_amount(data: &[u8]) {
        let raw = first_u64(data);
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
                Err(super::SnapshotError::AmountOutOfRange(raw))
            );
        }
    }

    fn check_script(data: &[u8]) {
        let mut input = data;
        if let Ok(script) = super::decompress_script(&mut input) {
            let consumed = data.len() - input.len();
            assert!(consumed >= 1);
            assert!(script.len() <= crate::script::SCRIPT_SIZE_MAX);
            let mut reencoded = Vec::new();
            assert_eq!(super::compress_script(&script, &mut reencoded), Ok(()));
            assert!(reencoded.len() <= consumed);
            if u64::from(data[0]) < super::SPECIAL_SCRIPTS_COUNT {
                assert_eq!(reencoded, &data[..consumed]);
            }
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
                Err(super::SnapshotError::ScriptTooLarge(data_len_u64))
            );
        }
    }

    fn check_elias_fano(data: &[u8]) {
        let mut input = data;
        if let Ok(ef) = super::EliasFano::decode(&mut input) {
            let consumed = data.len() - input.len();
            assert!(ef.len() <= super::ELIAS_FANO_COUNT_MAX);
            assert_eq!(ef.is_empty(), ef.max_value().is_none());
            let mut encoded = Vec::new();
            ef.encode(&mut encoded);
            assert_eq!(encoded, &data[..consumed]);
            let iter = ef.iter();
            assert_eq!(iter.len(), ef.len());
            let values: Vec<u64> = iter.collect();
            assert_eq!(values.len(), ef.len());
            assert_eq!(values.last().copied(), ef.max_value());
            for pair in values.windows(2) {
                assert!(pair[0] <= pair[1]);
            }
            assert_eq!(super::EliasFano::from_sorted(&values), Ok(ef));
        }
    }

    fn check_hintsfile(data: &[u8]) {
        if let Ok(hints) = super::Hintsfile::decode(data) {
            let stop_height = hints.stop_height();
            assert!(stop_height <= super::HINTSFILE_HEIGHT_MAX);
            let mut encoded = Vec::new();
            hints.encode(&mut encoded);
            assert_eq!(encoded, data);
            for height_raw in 1..=stop_height {
                let height = std::num::NonZeroU32::new(height_raw).expect("height starts at 1");
                let block = hints
                    .block_hints(height)
                    .expect("hintsfile contains every height up to stop_height");
                assert!(block.len() <= super::ELIAS_FANO_COUNT_MAX);
            }
            if let Some(past) = stop_height
                .checked_add(1)
                .and_then(std::num::NonZeroU32::new)
            {
                assert_eq!(hints.block_hints(past), None);
            }
        }
    }

    fn check_snapshot(data: &[u8]) {
        let mut header_input = data;
        if let Ok(header) = super::SnapshotHeader::decode(&mut header_input) {
            assert_eq!(data.len() - header_input.len(), super::SNAPSHOT_HEADER_SIZE);
            assert!(header.coins_count() <= super::SNAPSHOT_COINS_COUNT_MAX);
            let mut encoded = Vec::new();
            header.encode(&mut encoded);
            assert_eq!(encoded, &data[..super::SNAPSHOT_HEADER_SIZE]);
        }

        let Ok(mut reader) = super::SnapshotReader::open(data) else {
            return;
        };
        let header = reader.header();
        let mut coins = Vec::new();
        let mut expected_remaining = header.coins_count();
        let mut finished = false;
        for _ in 0..=data.len() {
            assert_eq!(reader.coins_remaining(), expected_remaining);
            match reader.next_coin() {
                Ok(Some(coin)) => {
                    assert!(expected_remaining >= 1);
                    expected_remaining -= 1;
                    assert!(coin.height().get() <= super::COIN_HEIGHT_MAX);
                    assert!(coin.amount() <= super::MONEY_MAX_SATOSHIS);
                    assert!(coin.script_pubkey().len() <= crate::script::SCRIPT_SIZE_MAX);
                    let outpoint = crate::transaction::OutPoint {
                        txid: coin.txid(),
                        vout: coin.vout(),
                    };
                    assert!(!outpoint.is_null());
                    coins.push(coin);
                }
                Ok(None) => {
                    assert_eq!(expected_remaining, 0);
                    assert_eq!(reader.coins_remaining(), 0);
                    let coins_len_u64 = u64::try_from(coins.len()).expect("usize fits in u64");
                    assert_eq!(coins_len_u64, header.coins_count());
                    let mut reencoded = Vec::new();
                    assert_eq!(
                        super::encode_snapshot(header, &coins, &mut reencoded),
                        Ok(())
                    );
                    assert!(reencoded.len() <= data.len());
                    let Ok(mut reparsed_reader) = super::SnapshotReader::open(&reencoded) else {
                        panic!("reencoded snapshot must open");
                    };
                    assert_eq!(reparsed_reader.header(), header);
                    let mut reparsed_coins = Vec::with_capacity(coins.len());
                    for _ in 0..coins.len() {
                        let coin = match reparsed_reader.next_coin() {
                            Ok(Some(item)) => item,
                            Ok(None) => panic!("reencoded snapshot ended early"),
                            Err(error) => panic!("reencoded snapshot failed: {error}"),
                        };
                        reparsed_coins.push(coin);
                    }
                    assert_eq!(reparsed_reader.next_coin(), Ok(None));
                    assert_eq!(reparsed_coins, coins);
                    let mut reencoded_second = Vec::new();
                    assert_eq!(
                        super::encode_snapshot(header, &reparsed_coins, &mut reencoded_second),
                        Ok(())
                    );
                    assert_eq!(reencoded_second, reencoded);
                    finished = true;
                    break;
                }
                Err(error) => {
                    assert_eq!(reader.coins_remaining(), expected_remaining);
                    assert_eq!(reader.next_coin(), Err(error));
                    assert_eq!(reader.next(), None);
                    finished = true;
                    break;
                }
            }
        }
        assert!(finished);
    }

    pub fn swiftsync(data: &[u8]) {
        check_compact_size(data);
        check_varint(data);
        check_amount(data);
        check_script(data);
        check_elias_fano(data);
        check_hintsfile(data);
        check_snapshot(data);
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;

    fn next_u64(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    fn test_hash(seed: u8) -> bitcoin_hashes::sha256d::Hash {
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = seed.wrapping_add((index as u8).wrapping_mul(7));
        }
        bitcoin_hashes::sha256d::Hash::from_byte_array(bytes)
    }

    fn p2pkh_script(hash: [u8; 20]) -> Vec<u8> {
        let mut script = Vec::with_capacity(25);
        script.extend_from_slice(&[0x76, 0xa9, 0x14]);
        script.extend_from_slice(&hash);
        script.extend_from_slice(&[0x88, 0xac]);
        script
    }

    fn p2sh_script(hash: [u8; 20]) -> Vec<u8> {
        let mut script = Vec::with_capacity(23);
        script.extend_from_slice(&[0xa9, 0x14]);
        script.extend_from_slice(&hash);
        script.push(0x87);
        script
    }

    fn p2pk_compressed_script(prefix: u8, x: [u8; 32]) -> Vec<u8> {
        let mut script = Vec::with_capacity(35);
        script.push(33);
        script.push(prefix);
        script.extend_from_slice(&x);
        script.push(0xac);
        script
    }

    fn p2pk_uncompressed_script(secret_seed: u8) -> (Vec<u8>, bool) {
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

    fn collect_elias_fano(ef: &super::EliasFano, expected_len: usize) -> Vec<u64> {
        ef.iter().take(expected_len + 1).collect()
    }

    fn make_coin(
        txid_byte: u8,
        vout: u32,
        height: u32,
        is_coinbase: bool,
        amount: u64,
        script_pubkey: Vec<u8>,
    ) -> super::SnapshotCoin {
        super::SnapshotCoin::new(
            bitcoin_hashes::sha256d::Hash::from_byte_array([txid_byte; 32]),
            vout,
            std::num::NonZeroU32::new(height).unwrap(),
            is_coinbase,
            amount,
            script_pubkey,
        )
        .unwrap()
    }

    #[test]
    fn elias_fano_empty_round_trips() {
        let empty = super::EliasFano::from_sorted(&[]).unwrap();
        assert_eq!(empty, super::EliasFano::empty());
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
        assert_eq!(empty.max_value(), None);
        let iter = empty.iter();
        assert_eq!(iter.size_hint(), (0, Some(0)));
        assert_eq!(iter.len(), 0);
        assert_eq!(iter.take(1).collect::<Vec<_>>(), Vec::<u64>::new());

        let mut encoded = Vec::new();
        empty.encode(&mut encoded);
        assert_eq!(encoded, vec![0x00]);

        let mut cursor = encoded.as_slice();
        let decoded = super::EliasFano::decode(&mut cursor).unwrap();
        assert!(cursor.is_empty());
        assert_eq!(decoded, empty);
    }

    #[test]
    fn elias_fano_single_element_boundaries_round_trip() {
        let cases: [u64; 14] = [
            0,
            1,
            2,
            3,
            7,
            0xfc,
            0xfd,
            0xffff,
            0x1_0000,
            0xffff_ffff,
            0x1_0000_0000,
            1u64 << 62,
            u64::MAX - 1,
            u64::MAX,
        ];
        for value in cases {
            let ef = super::EliasFano::from_sorted(&[value]).unwrap();
            assert_eq!(ef.len(), 1);
            assert!(!ef.is_empty());
            assert_eq!(ef.max_value(), Some(value));
            let mut iter = ef.iter();
            assert_eq!(iter.len(), 1);
            assert_eq!(iter.next(), Some(value));
            assert_eq!(iter.len(), 0);
            assert_eq!(iter.next(), None);

            let mut encoded = Vec::new();
            ef.encode(&mut encoded);
            let mut cursor = encoded.as_slice();
            let decoded = super::EliasFano::decode(&mut cursor).unwrap();
            assert!(cursor.is_empty());
            assert_eq!(decoded, ef);
            assert_eq!(collect_elias_fano(&decoded, 1), vec![value]);
        }
    }

    #[test]
    fn elias_fano_known_sequence_matches_exact_wire_encoding() {
        let values = [2u64, 3, 5, 7, 11, 13, 24];
        let ef = super::EliasFano::from_sorted(&values).unwrap();
        let mut encoded = Vec::new();
        ef.encode(&mut encoded);
        assert_eq!(
            encoded,
            vec![7, 24, 0b0011_1110, 0b0101_0110, 0b0000_1010, 0b0000_0100]
        );

        let one = super::EliasFano::from_sorted(&[1]).unwrap();
        let mut one_encoded = Vec::new();
        one.encode(&mut one_encoded);
        assert_eq!(one_encoded, vec![1, 1, 0b0000_0001, 0b0000_0001]);

        let three = super::EliasFano::from_sorted(&[3]).unwrap();
        let mut three_encoded = Vec::new();
        three.encode(&mut three_encoded);
        assert_eq!(three_encoded, vec![1, 3, 0b0000_0011, 0b0000_0001]);

        let mut cursor = encoded.as_slice();
        let decoded = super::EliasFano::decode(&mut cursor).unwrap();
        assert!(cursor.is_empty());
        assert_eq!(collect_elias_fano(&decoded, values.len()), values);
    }

    #[test]
    fn elias_fano_dense_duplicates_and_large_gaps_round_trip() {
        let cases: [&[u64]; 6] = [
            &[0, 0, 0, 0],
            &[0, 1, 2, 3, 4, 5, 6, 7],
            &[5, 5, 5, 5, 5],
            &[0, 0, 1, 1, 2, 3, 3, 7],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1000],
            &[0, 1, 10, 100, 10_000, 1_000_000, u64::MAX / 2, u64::MAX],
        ];
        for values in cases {
            let ef = super::EliasFano::from_sorted(values).unwrap();
            assert_eq!(collect_elias_fano(&ef, values.len()), values);
            let mut encoded = Vec::new();
            ef.encode(&mut encoded);
            let mut cursor = encoded.as_slice();
            let decoded = super::EliasFano::decode(&mut cursor).unwrap();
            assert!(cursor.is_empty());
            assert_eq!(collect_elias_fano(&decoded, values.len()), values);
        }
    }

    #[test]
    fn elias_fano_all_low_widths_and_bit_alignments_round_trip() {
        for shift in 0..=63u32 {
            let max_val = if shift == 63 {
                u64::MAX
            } else {
                (1u64 << shift) * 2
            };
            let mut values = [
                0,
                max_val / 9,
                max_val / 5,
                max_val / 3,
                max_val / 2,
                (max_val / 4) * 3,
                max_val - 1,
                max_val,
                max_val,
            ];
            values.sort_unstable();
            let ef = super::EliasFano::from_sorted(&values).unwrap();
            let mut encoded = Vec::new();
            ef.encode(&mut encoded);
            let mut cursor = encoded.as_slice();
            let decoded = super::EliasFano::decode(&mut cursor).unwrap();
            assert!(cursor.is_empty());
            assert_eq!(collect_elias_fano(&decoded, values.len()), values);
        }
    }

    #[test]
    fn elias_fano_deterministic_prng_hintsets_round_trip_and_compress() {
        let mut state = 0x1234_5678_9abc_def1u64;
        for step_mask in [0x03u64, 0x3f, 0xfff, 0xfffff] {
            let mut values = Vec::with_capacity(512);
            let mut current = 0u64;
            for _ in 0..512 {
                current = current.saturating_add(1 + (next_u64(&mut state) & step_mask));
                values.push(current);
            }
            let ef = super::EliasFano::from_sorted(&values).unwrap();
            let mut encoded = Vec::new();
            ef.encode(&mut encoded);
            assert!(encoded.len() < values.len() * size_of::<u64>());
            let mut cursor = encoded.as_slice();
            let decoded = super::EliasFano::decode(&mut cursor).unwrap();
            assert!(cursor.is_empty());
            assert_eq!(collect_elias_fano(&decoded, values.len()), values);
        }
    }

    #[test]
    fn elias_fano_rejects_corrupt_and_out_of_bounds_inputs() {
        assert_eq!(
            super::EliasFano::from_sorted(&[1, 0]),
            Err(super::EliasFanoError::NotMonotone)
        );
        assert_eq!(
            super::EliasFano::from_sorted(&[1, 5, 4]),
            Err(super::EliasFanoError::NotMonotone)
        );

        let valid = super::EliasFano::from_sorted(&[2, 3, 5, 7, 11, 13, 24]).unwrap();
        let mut valid_bytes = Vec::new();
        valid.encode(&mut valid_bytes);
        for truncate_len in 0..valid_bytes.len() {
            let mut cursor = &valid_bytes[..truncate_len];
            assert_eq!(
                super::EliasFano::decode(&mut cursor),
                Err(super::EliasFanoError::UnexpectedEnd),
                "truncate_len={truncate_len}"
            );
        }

        let mut non_canonical_count: &[u8] = &[0xfd, 0x01, 0x00];
        assert_eq!(
            super::EliasFano::decode(&mut non_canonical_count),
            Err(super::EliasFanoError::NonCanonicalCompactSize)
        );
        let mut non_canonical_u32: &[u8] = &[0xfe, 0xff, 0xff, 0x00, 0x00];
        assert_eq!(
            super::EliasFano::decode(&mut non_canonical_u32),
            Err(super::EliasFanoError::NonCanonicalCompactSize)
        );
        let mut non_canonical_u64: &[u8] = &[0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(
            super::EliasFano::decode(&mut non_canonical_u64),
            Err(super::EliasFanoError::NonCanonicalCompactSize)
        );
        let mut non_canonical_max: &[u8] = &[0x01, 0xfd, 0x01, 0x00];
        assert_eq!(
            super::EliasFano::decode(&mut non_canonical_max),
            Err(super::EliasFanoError::NonCanonicalCompactSize)
        );

        let mut too_many = Vec::new();
        crate::serialize::write_compact_u64(
            &mut too_many,
            (super::ELIAS_FANO_COUNT_MAX as u64) + 1,
        );
        assert_eq!(
            super::EliasFano::decode(&mut too_many.as_slice()),
            Err(super::EliasFanoError::CountTooLarge(
                (super::ELIAS_FANO_COUNT_MAX as u64) + 1
            ))
        );
        let mut too_many_two = Vec::new();
        crate::serialize::write_compact_u64(
            &mut too_many_two,
            (super::ELIAS_FANO_COUNT_MAX as u64) + 2,
        );
        assert_eq!(
            super::EliasFano::decode(&mut too_many_two.as_slice()),
            Err(super::EliasFanoError::CountTooLarge(
                (super::ELIAS_FANO_COUNT_MAX as u64) + 2
            ))
        );

        let mut bad_low_pad = valid_bytes.clone();
        bad_low_pad[2] |= 0x80;
        assert_eq!(
            super::EliasFano::decode(&mut bad_low_pad.as_slice()),
            Err(super::EliasFanoError::NonZeroPadding)
        );

        let mut bad_high_pad = valid_bytes.clone();
        bad_high_pad[5] |= 0x80;
        assert_eq!(
            super::EliasFano::decode(&mut bad_high_pad.as_slice()),
            Err(super::EliasFanoError::NonZeroPadding)
        );

        let mut too_few_ones = valid_bytes.clone();
        too_few_ones[3] &= !0x02;
        assert_eq!(
            super::EliasFano::decode(&mut too_few_ones.as_slice()),
            Err(super::EliasFanoError::HighBitsCountMismatch {
                expected: 7,
                actual: 6,
            })
        );

        let mut too_many_ones = valid_bytes.clone();
        too_many_ones[3] |= 0x01;
        assert_eq!(
            super::EliasFano::decode(&mut too_many_ones.as_slice()),
            Err(super::EliasFanoError::HighBitsCountMismatch {
                expected: 7,
                actual: 8,
            })
        );

        let mut unsorted_low = valid_bytes.clone();
        unsorted_low[2] ^= 0b0000_0011;
        assert_eq!(
            super::EliasFano::decode(&mut unsorted_low.as_slice()),
            Err(super::EliasFanoError::NotMonotone)
        );

        let mut wrong_max_low = valid_bytes.clone();
        wrong_max_low[2] ^= 0b0100_0000;
        assert_eq!(
            super::EliasFano::decode(&mut wrong_max_low.as_slice()),
            Err(super::EliasFanoError::MaxValueMismatch)
        );

        let mut wrong_max_high = valid_bytes;
        wrong_max_high[5] = 0b0000_0010;
        assert_eq!(
            super::EliasFano::decode(&mut wrong_max_high.as_slice()),
            Err(super::EliasFanoError::MaxValueMismatch)
        );

        let at_max_values = vec![0u64; super::ELIAS_FANO_COUNT_MAX];
        let at_max = super::EliasFano::from_sorted(&at_max_values).unwrap();
        assert_eq!(at_max.len(), super::ELIAS_FANO_COUNT_MAX);
        let mut at_max_encoded = Vec::new();
        at_max.encode(&mut at_max_encoded);
        let mut at_max_cursor = at_max_encoded.as_slice();
        let at_max_decoded = super::EliasFano::decode(&mut at_max_cursor).unwrap();
        assert!(at_max_cursor.is_empty());
        assert_eq!(at_max_decoded.len(), super::ELIAS_FANO_COUNT_MAX);

        let over_max_one = vec![0u64; super::ELIAS_FANO_COUNT_MAX + 1];
        assert_eq!(
            super::EliasFano::from_sorted(&over_max_one),
            Err(super::EliasFanoError::CountTooLarge(
                (super::ELIAS_FANO_COUNT_MAX as u64) + 1
            ))
        );
        let over_max_two = vec![0u64; super::ELIAS_FANO_COUNT_MAX + 2];
        assert_eq!(
            super::EliasFano::from_sorted(&over_max_two),
            Err(super::EliasFanoError::CountTooLarge(
                (super::ELIAS_FANO_COUNT_MAX as u64) + 2
            ))
        );
    }

    #[test]
    fn hintsfile_round_trips_and_validates_strictly() {
        let empty = super::Hintsfile::new(Vec::new()).unwrap();
        assert_eq!(empty.stop_height(), 0);
        assert_eq!(
            empty.block_hints(std::num::NonZeroU32::new(1).unwrap()),
            None
        );
        let mut encoded_empty = Vec::new();
        empty.encode(&mut encoded_empty);
        assert_eq!(encoded_empty, b"UTXO\x00\x00\x00\x00\x00");
        assert_eq!(super::Hintsfile::decode(&encoded_empty), Ok(empty));

        let b1 = super::EliasFano::from_sorted(&[0, 5, 19]).unwrap();
        let b2 = super::EliasFano::empty();
        let b3 = super::EliasFano::from_sorted(&[42, 1000, 999_999]).unwrap();
        let hints = super::Hintsfile::new(vec![b1.clone(), b2.clone(), b3.clone()]).unwrap();
        assert_eq!(hints.stop_height(), 3);
        assert_eq!(
            hints.block_hints(std::num::NonZeroU32::new(1).unwrap()),
            Some(&b1)
        );
        assert_eq!(
            hints.block_hints(std::num::NonZeroU32::new(2).unwrap()),
            Some(&b2)
        );
        assert_eq!(
            hints.block_hints(std::num::NonZeroU32::new(3).unwrap()),
            Some(&b3)
        );
        assert_eq!(
            hints.block_hints(std::num::NonZeroU32::new(4).unwrap()),
            None
        );

        let mut encoded = Vec::new();
        hints.encode(&mut encoded);
        assert_eq!(&encoded[..9], b"UTXO\x00\x03\x00\x00\x00");
        assert_eq!(super::Hintsfile::decode(&encoded), Ok(hints));

        for truncate_len in 0..9 {
            assert_eq!(
                super::Hintsfile::decode(&encoded[..truncate_len]),
                Err(super::HintsfileError::UnexpectedEnd)
            );
        }

        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            super::Hintsfile::decode(&bad_magic),
            Err(super::HintsfileError::InvalidMagic(*b"XTXO"))
        );

        let mut bad_version = encoded.clone();
        bad_version[4] = 1;
        assert_eq!(
            super::Hintsfile::decode(&bad_version),
            Err(super::HintsfileError::UnsupportedVersion(1))
        );

        let mut huge_height = b"UTXO\x00".to_vec();
        (super::HINTSFILE_HEIGHT_MAX + 1).encode(&mut huge_height);
        assert_eq!(
            super::Hintsfile::decode(&huge_height),
            Err(super::HintsfileError::HeightTooLarge(
                u64::from(super::HINTSFILE_HEIGHT_MAX) + 1
            ))
        );
        let mut huge_height_two = b"UTXO\x00".to_vec();
        (super::HINTSFILE_HEIGHT_MAX + 2).encode(&mut huge_height_two);
        assert_eq!(
            super::Hintsfile::decode(&huge_height_two),
            Err(super::HintsfileError::HeightTooLarge(
                u64::from(super::HINTSFILE_HEIGHT_MAX) + 2
            ))
        );

        let mut short_body = b"UTXO\x00".to_vec();
        3u32.encode(&mut short_body);
        short_body.extend_from_slice(&[0, 0]);
        assert_eq!(
            super::Hintsfile::decode(&short_body),
            Err(super::HintsfileError::UnexpectedEnd)
        );

        let mut trailing = encoded.clone();
        trailing.push(0x00);
        assert_eq!(
            super::Hintsfile::decode(&trailing),
            Err(super::HintsfileError::TrailingData)
        );

        let mut corrupt_block = b"UTXO\x00".to_vec();
        2u32.encode(&mut corrupt_block);
        corrupt_block.push(0x00);
        corrupt_block.extend_from_slice(&[0xfd, 0x01, 0x00]);
        assert_eq!(
            super::Hintsfile::decode(&corrupt_block),
            Err(super::HintsfileError::BlockRecord {
                height: 2,
                error: super::EliasFanoError::NonCanonicalCompactSize,
            })
        );

        let mut at_max_hints = Vec::with_capacity(
            super::HINTSFILE_HEADER_SIZE + (super::HINTSFILE_HEIGHT_MAX as usize),
        );
        at_max_hints.extend_from_slice(b"UTXO\x00");
        super::HINTSFILE_HEIGHT_MAX.encode(&mut at_max_hints);
        at_max_hints.resize(
            super::HINTSFILE_HEADER_SIZE + (super::HINTSFILE_HEIGHT_MAX as usize),
            0x00,
        );
        let decoded_max_hints = super::Hintsfile::decode(&at_max_hints).unwrap();
        assert_eq!(decoded_max_hints.stop_height(), super::HINTSFILE_HEIGHT_MAX);
        drop(decoded_max_hints);
        drop(at_max_hints);
        assert_eq!(
            super::Hintsfile::new(vec![
                super::EliasFano::empty();
                (super::HINTSFILE_HEIGHT_MAX as usize) + 1
            ]),
            Err(super::HintsfileError::HeightTooLarge(
                u64::from(super::HINTSFILE_HEIGHT_MAX) + 1
            ))
        );
        assert_eq!(
            super::Hintsfile::new(vec![
                super::EliasFano::empty();
                (super::HINTSFILE_HEIGHT_MAX as usize) + 2
            ]),
            Err(super::HintsfileError::HeightTooLarge(
                u64::from(super::HINTSFILE_HEIGHT_MAX) + 2
            ))
        );
    }

    #[test]
    fn accumulator_256_bit_arithmetic_handles_carries_borrows_and_wraparound() {
        assert_eq!(
            super::add_limbs([u64::MAX, u64::MAX, u64::MAX, u64::MAX], [1, 0, 0, 0]),
            [0, 0, 0, 0]
        );
        assert_eq!(
            super::sub_limbs([0, 0, 0, 0], [1, 0, 0, 0]),
            [u64::MAX, u64::MAX, u64::MAX, u64::MAX]
        );
        assert_eq!(
            super::add_limbs([u64::MAX, u64::MAX, 0, 0], [1, 0, 0, 0]),
            [0, 0, 1, 0]
        );
        assert_eq!(
            super::sub_limbs([0, 0, 1, 0], [1, 0, 0, 0]),
            [u64::MAX, u64::MAX, 0, 0]
        );
        assert_eq!(
            super::add_limbs([u64::MAX, 0, u64::MAX, 0], [u64::MAX, 0, 1, 0]),
            [u64::MAX - 1, 1, 0, 1]
        );
        assert_eq!(
            super::sub_limbs([u64::MAX - 1, 1, 0, 1], [u64::MAX, 0, 1, 0]),
            [u64::MAX, 0, u64::MAX, 0]
        );

        let limbs = [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x1122_3344_5566_7788,
            0x99aa_bbcc_ddee_ff00,
        ];
        let bytes = super::limbs_to_le_bytes(limbs);
        assert_eq!(super::limbs_from_le_bytes(bytes), limbs);
    }

    #[test]
    fn accumulator_hashes_salt_and_every_coin_field_uniquely() {
        let salt_a = [0x11u8; 32];
        let salt_b = [0x22u8; 32];
        let acc_a = super::SwiftSyncAccumulator::new(salt_a);
        let acc_b = super::SwiftSyncAccumulator::new(salt_b);
        assert_eq!(acc_a.salt(), salt_a);
        assert_eq!(acc_a.limbs(), [0; 4]);
        assert_eq!(acc_a.to_le_bytes(), [0; 32]);
        assert!(acc_a.is_zero());

        let base = make_coin(0xaa, 0, 100, true, 5_000_000_000, p2pkh_script([0x33; 20]));
        let base_hash = acc_a.hash_coin(&base);

        let mut expected_preimage = Vec::new();
        expected_preimage.extend_from_slice(&salt_a);
        expected_preimage.extend_from_slice(&100u32.to_le_bytes());
        expected_preimage.push(1);
        expected_preimage.extend_from_slice(&(base.script_pubkey().len() as u64).to_le_bytes());
        expected_preimage.extend_from_slice(base.script_pubkey());
        expected_preimage.extend_from_slice(&5_000_000_000u64.to_le_bytes());
        expected_preimage.extend_from_slice(base.txid().as_byte_array());
        expected_preimage.extend_from_slice(&0u32.to_le_bytes());
        let expected_digest =
            bitcoin_hashes::sha256::Hash::hash(&expected_preimage).to_byte_array();
        assert_eq!(base_hash, super::limbs_from_le_bytes(expected_digest));

        assert_ne!(base_hash, acc_b.hash_coin(&base));
        assert_ne!(
            base_hash,
            acc_a.hash_coin(&make_coin(
                0xab,
                0,
                100,
                true,
                5_000_000_000,
                p2pkh_script([0x33; 20])
            ))
        );
        assert_ne!(
            base_hash,
            acc_a.hash_coin(&make_coin(
                0xaa,
                1,
                100,
                true,
                5_000_000_000,
                p2pkh_script([0x33; 20])
            ))
        );
        assert_ne!(
            base_hash,
            acc_a.hash_coin(&make_coin(
                0xaa,
                0,
                101,
                true,
                5_000_000_000,
                p2pkh_script([0x33; 20])
            ))
        );
        assert_ne!(
            base_hash,
            acc_a.hash_coin(&make_coin(
                0xaa,
                0,
                100,
                false,
                5_000_000_000,
                p2pkh_script([0x33; 20])
            ))
        );
        assert_ne!(
            base_hash,
            acc_a.hash_coin(&make_coin(
                0xaa,
                0,
                100,
                true,
                4_999_999_999,
                p2pkh_script([0x33; 20])
            ))
        );
        assert_ne!(
            base_hash,
            acc_a.hash_coin(&make_coin(
                0xaa,
                0,
                100,
                true,
                5_000_000_000,
                p2pkh_script([0x34; 20])
            ))
        );
        assert_ne!(
            base_hash,
            acc_a.hash_coin(&make_coin(0xaa, 0, 100, true, 5_000_000_000, vec![0x51]))
        );
    }

    #[test]
    fn accumulator_is_commutative_cancels_to_zero_and_merges_shards() {
        let salt = [0x5au8; 32];
        let coins: Vec<super::SnapshotCoin> = (0..16u8)
            .map(|i| {
                make_coin(
                    i + 1,
                    u32::from(i % 4),
                    u32::from(i) + 1,
                    i % 3 == 0,
                    u64::from(i + 1) * 100_000,
                    p2pkh_script([i; 20]),
                )
            })
            .collect();

        let mut forward = super::SwiftSyncAccumulator::new(salt);
        for coin in &coins {
            forward.add_coin(coin);
        }
        assert!(!forward.is_zero());
        assert_eq!(
            forward.to_le_bytes(),
            super::limbs_to_le_bytes(forward.limbs())
        );

        let mut reverse = super::SwiftSyncAccumulator::new(salt);
        for coin in coins.iter().rev() {
            reverse.add_coin(coin);
        }
        assert_eq!(forward, reverse);

        let mut sharded = super::SwiftSyncAccumulator::new(salt);
        for chunk in coins.chunks(4) {
            let mut worker = super::SwiftSyncAccumulator::new(salt);
            for coin in chunk {
                worker.add_coin(coin);
            }
            sharded.merge(&worker);
        }
        assert_eq!(forward, sharded);

        let mut sub_first = super::SwiftSyncAccumulator::new(salt);
        for coin in coins.iter().rev() {
            sub_first.sub_coin(coin);
        }
        assert!(!sub_first.is_zero());
        for coin in &coins {
            sub_first.add_coin(coin);
        }
        assert!(sub_first.is_zero());

        for coin in coins.iter().rev() {
            forward.sub_coin(coin);
        }
        assert!(forward.is_zero());
    }

    #[test]
    #[should_panic]
    fn accumulator_merge_rejects_mismatched_salt() {
        let mut lhs = super::SwiftSyncAccumulator::new([0x01; 32]);
        let rhs = super::SwiftSyncAccumulator::new([0x02; 32]);
        lhs.merge(&rhs);
    }

    #[test]
    fn accumulator_matches_live_utxo_set_and_swiftsync_hints_out_of_order() {
        let salt = [0x99u8; 32];
        let mut live_utxo: std::collections::BTreeMap<([u8; 32], u32), super::SnapshotCoin> =
            std::collections::BTreeMap::new();
        let mut block_events: Vec<(Vec<super::SnapshotCoin>, Vec<super::SnapshotCoin>)> =
            Vec::new();

        for height in 1..=8u32 {
            let mut created = Vec::new();
            let mut spent = Vec::new();
            let coinbase = make_coin(
                (height * 10) as u8,
                0,
                height,
                true,
                5_000_000_000,
                p2pkh_script([(height * 3) as u8; 20]),
            );
            live_utxo.insert(
                (coinbase.txid().to_byte_array(), coinbase.vout()),
                coinbase.clone(),
            );
            created.push(coinbase);

            if height >= 2 {
                let first_key = *live_utxo.keys().next().unwrap();
                let spent_coin = live_utxo.remove(&first_key).unwrap();
                spent.push(spent_coin.clone());

                for vout in 0..2u32 {
                    let child = make_coin(
                        (height * 10 + 1) as u8,
                        vout,
                        height,
                        false,
                        spent_coin.amount() / 2 - 1000,
                        p2sh_script([(height as u8) ^ (vout as u8); 20]),
                    );
                    live_utxo.insert((child.txid().to_byte_array(), child.vout()), child.clone());
                    created.push(child);
                }
            }
            block_events.push((created, spent));
        }

        let mut hint_records = Vec::with_capacity(block_events.len());
        for (created, _) in &block_events {
            let mut unspent_indices = Vec::new();
            for (index, coin) in created.iter().enumerate() {
                if live_utxo.contains_key(&(coin.txid().to_byte_array(), coin.vout())) {
                    unspent_indices.push(index as u64);
                }
            }
            hint_records.push(super::EliasFano::from_sorted(&unspent_indices).unwrap());
        }
        let hintsfile = super::Hintsfile::new(hint_records).unwrap();
        let mut hints_bytes = Vec::new();
        hintsfile.encode(&mut hints_bytes);
        let decoded_hints = super::Hintsfile::decode(&hints_bytes).unwrap();

        let replay_order = [5usize, 1, 7, 0, 3, 6, 2, 4];

        let mut replay_acc = super::SwiftSyncAccumulator::new(salt);
        for &block_idx in &replay_order {
            let (created, spent) = &block_events[block_idx];
            for coin in created {
                replay_acc.add_coin(coin);
            }
            for coin in spent {
                replay_acc.sub_coin(coin);
            }
        }
        let mut live_acc = super::SwiftSyncAccumulator::new(salt);
        for coin in live_utxo.values() {
            live_acc.add_coin(coin);
        }
        assert_eq!(replay_acc, live_acc);
        for coin in live_utxo.values() {
            replay_acc.sub_coin(coin);
        }
        assert!(replay_acc.is_zero());

        let mut hinted_acc = super::SwiftSyncAccumulator::new(salt);
        let mut hinted_utxo: std::collections::BTreeMap<([u8; 32], u32), super::SnapshotCoin> =
            std::collections::BTreeMap::new();
        for &block_idx in &replay_order {
            let (created, spent) = &block_events[block_idx];
            let block_hint = decoded_hints
                .block_hints(std::num::NonZeroU32::new((block_idx + 1) as u32).unwrap())
                .unwrap();
            let unspent_indices = collect_elias_fano(block_hint, created.len());
            assert_eq!(unspent_indices.len(), block_hint.len());
            let unspent_set: std::collections::BTreeSet<u64> =
                unspent_indices.into_iter().collect();
            for (output_index, coin) in created.iter().enumerate() {
                if unspent_set.contains(&(output_index as u64)) {
                    hinted_utxo.insert((coin.txid().to_byte_array(), coin.vout()), coin.clone());
                } else {
                    hinted_acc.add_coin(coin);
                }
            }
            for coin in spent {
                hinted_acc.sub_coin(coin);
            }
        }
        assert!(hinted_acc.is_zero());
        assert_eq!(hinted_utxo, live_utxo);

        let mut bad_hint_acc = hinted_acc;
        let forged = live_utxo.values().next().unwrap();
        bad_hint_acc.add_coin(forged);
        assert!(!bad_hint_acc.is_zero());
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
            Err(super::SnapshotError::UnexpectedEnd)
        );
        assert_eq!(
            super::decode_varint(&mut &[0x80u8][..]),
            Err(super::SnapshotError::UnexpectedEnd)
        );

        let mut max_encoded = Vec::new();
        super::encode_varint(&mut max_encoded, u64::MAX);
        assert_eq!(max_encoded.len(), super::VARINT_BYTES_MAX);
        let mut overflow_continuation = max_encoded.clone();
        *overflow_continuation.last_mut().unwrap() |= 0x80;
        overflow_continuation.push(0x00);
        assert_eq!(
            super::decode_varint(&mut overflow_continuation.as_slice()),
            Err(super::SnapshotError::VarIntOverflow)
        );

        let overflow_shift: [u8; 10] = [0x82, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
        assert_eq!(
            super::decode_varint(&mut overflow_shift.as_slice()),
            Err(super::SnapshotError::VarIntOverflow)
        );

        let ten_continuations: [u8; 11] = [0x80; 11];
        assert_eq!(
            super::decode_varint(&mut ten_continuations.as_slice()),
            Err(super::SnapshotError::VarIntOverflow)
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
            Err(super::SnapshotError::AmountOutOfRange(
                super::MONEY_MAX_SATOSHIS + 1
            ))
        );
        assert_eq!(
            super::compress_amount(super::MONEY_MAX_SATOSHIS + 2),
            Err(super::SnapshotError::AmountOutOfRange(
                super::MONEY_MAX_SATOSHIS + 2
            ))
        );
        assert_eq!(
            super::decompress_amount(21_000_010),
            Err(super::SnapshotError::AmountOutOfRange(
                2_100_001_000_000_000
            ))
        );
        assert_eq!(
            super::decompress_amount(21_000_020),
            Err(super::SnapshotError::AmountOutOfRange(
                2_100_002_000_000_000
            ))
        );
        assert_eq!(
            super::decompress_amount(u64::MAX),
            Err(super::SnapshotError::AmountOverflow)
        );
        assert_eq!(
            super::decompress_amount(u64::MAX - 1),
            Err(super::SnapshotError::AmountOverflow)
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
            Err(super::SnapshotError::ScriptTooLarge(
                (crate::script::SCRIPT_SIZE_MAX + 1) as u64
            ))
        );
        let oversized_two = vec![0x51; crate::script::SCRIPT_SIZE_MAX + 2];
        assert_eq!(
            super::compress_script(&oversized_two, &mut Vec::new()),
            Err(super::SnapshotError::ScriptTooLarge(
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
            Err(super::SnapshotError::ScriptTooLarge(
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
            Err(super::SnapshotError::ScriptTooLarge(
                (crate::script::SCRIPT_SIZE_MAX + 2) as u64
            ))
        );

        for invalid_code in [4u8, 5u8] {
            let mut bad_curve = vec![invalid_code];
            bad_curve.extend_from_slice(&[0xff; 32]);
            assert_eq!(
                super::decompress_script(&mut bad_curve.as_slice()),
                Err(super::SnapshotError::InvalidCompressedPubKey)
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
                Err(super::SnapshotError::UnexpectedEnd)
            );
        }
    }

    #[test]
    fn snapshot_parses_real_bitcoind_v32_dumptxoutset_v2_bytes() {
        let raw = crate::fixtures::hex(
            "7574786fff0200fabfb5da52a88ba700f33f5d5c7867346d5a77d5f1cb297587cd454e6aecfe116030c82d\
             0300000000000000\
             2088bee0e00cd32e2239c2ce8547a43a32545ca80e025f9b21f7506c6e5314450100033200c8e69ced5b0d\
             2ca0d163a37ad6240972e22b80eb\
             3816dc366bae8f74e8b1da964061b8f09940d96251db086f2b6564d8eec785eb010007321c00140e343715\
             e32873953c8353f1396d7c33f272aca1\
             a687efd0ffe88a260f7a43a0ffbad52bb53d31ddac2290cb2a279603cb150baf0100053201205765c1cfe3\
             2cb2dc406affb7103ef5ded6804a",
        );
        let mut reader = super::SnapshotReader::open(&raw).unwrap();
        let header = reader.header();
        assert_eq!(header.network(), crate::chainparams::Network::Regtest);
        assert_eq!(
            header.base_blockhash(),
            crate::fixtures::hash_from_display_hex(
                "2dc8306011feec6a4e45cd877529cbf1d5775a6d3467785c5d3ff300a78ba852"
            )
        );
        assert_eq!(header.coins_count(), 3);
        assert_eq!(reader.coins_remaining(), 3);

        let coins: Vec<super::SnapshotCoin> =
            reader.by_ref().take(4).map(|item| item.unwrap()).collect();
        assert_eq!(reader.coins_remaining(), 0);
        assert_eq!(reader.next_coin(), Ok(None));
        assert_eq!(coins.len(), 3);

        assert_eq!(coins[0].height().get(), 1);
        assert!(coins[0].is_coinbase());
        assert_eq!(coins[0].amount(), 5_000_000_000);
        assert_eq!(coins[0].script_pubkey().len(), 25);
        assert_eq!(coins[0].script_pubkey()[0], 0x76);

        assert_eq!(coins[1].height().get(), 3);
        assert!(coins[1].is_coinbase());
        assert_eq!(coins[1].amount(), 5_000_000_000);
        assert_eq!(coins[1].script_pubkey().len(), 22);
        assert_eq!(&coins[1].script_pubkey()[..2], &[0x00, 0x14]);

        assert_eq!(coins[2].height().get(), 2);
        assert!(coins[2].is_coinbase());
        assert_eq!(coins[2].amount(), 5_000_000_000);
        assert_eq!(coins[2].script_pubkey().len(), 23);
        assert_eq!(coins[2].script_pubkey()[0], 0xa9);

        let mut reencoded = Vec::new();
        super::encode_snapshot(header, &coins, &mut reencoded).unwrap();
        assert_eq!(reencoded, raw);
    }

    #[test]
    fn snapshot_round_trips_all_networks_multi_vout_and_streams_into_accumulator() {
        for network in [
            crate::chainparams::Network::Mainnet,
            crate::chainparams::Network::Testnet4,
            crate::chainparams::Network::Signet,
            crate::chainparams::Network::Regtest,
        ] {
            let header = super::SnapshotHeader::new(network, test_hash(7), 0).unwrap();
            let mut bytes = Vec::new();
            super::encode_snapshot(header, &[], &mut bytes).unwrap();
            assert_eq!(bytes.len(), super::SNAPSHOT_HEADER_SIZE);
            let mut reader = super::SnapshotReader::open(&bytes).unwrap();
            assert_eq!(reader.header(), header);
            assert_eq!(reader.next_coin(), Ok(None));
            assert!(reader.next().is_none());
        }

        let (uncompressed_script, _) = p2pk_uncompressed_script(5);
        let coins = vec![
            make_coin(0x01, 0, 1, true, 5_000_000_000, p2pkh_script([0x10; 20])),
            make_coin(0x01, 255, 1, false, 123_456, p2sh_script([0x20; 20])),
            make_coin(
                0x01,
                16_512,
                1,
                false,
                546,
                p2pk_compressed_script(0x03, [0x31; 32]),
            ),
            make_coin(
                0x01,
                256,
                1,
                false,
                0,
                p2pk_compressed_script(0x02, [0x30; 32]),
            ),
            make_coin(
                0x02,
                0,
                500_000,
                false,
                super::MONEY_MAX_SATOSHIS,
                uncompressed_script,
            ),
        ];
        let header = super::SnapshotHeader::new(
            crate::chainparams::Network::Mainnet,
            test_hash(42),
            coins.len() as u64,
        )
        .unwrap();
        let mut bytes = Vec::new();
        super::encode_snapshot(header, &coins, &mut bytes).unwrap();

        let salt = [0x77u8; 32];
        let mut streamed_acc = super::SwiftSyncAccumulator::new(salt);
        let mut reader = super::SnapshotReader::open(&bytes).unwrap();
        let mut decoded = Vec::new();
        for item in reader.by_ref().take(coins.len() + 1) {
            let coin = item.unwrap();
            streamed_acc.add_coin(&coin);
            decoded.push(coin);
        }
        assert_eq!(decoded, coins);
        for coin in &coins {
            streamed_acc.sub_coin(coin);
        }
        assert!(streamed_acc.is_zero());
    }

    #[test]
    fn snapshot_rejects_corrupt_headers_groups_and_coins() {
        let max_count_header = super::SnapshotHeader::new(
            crate::chainparams::Network::Regtest,
            test_hash(1),
            super::SNAPSHOT_COINS_COUNT_MAX,
        )
        .unwrap();
        let mut max_count_bytes = Vec::new();
        max_count_header.encode(&mut max_count_bytes);
        let decoded_max_header =
            super::SnapshotHeader::decode(&mut max_count_bytes.as_slice()).unwrap();
        assert_eq!(decoded_max_header, max_count_header);

        assert_eq!(
            super::SnapshotHeader::new(
                crate::chainparams::Network::Regtest,
                test_hash(1),
                super::SNAPSHOT_COINS_COUNT_MAX + 1
            ),
            Err(super::SnapshotError::CoinsCountTooLarge(
                super::SNAPSHOT_COINS_COUNT_MAX + 1
            ))
        );
        assert_eq!(
            super::SnapshotHeader::new(
                crate::chainparams::Network::Regtest,
                test_hash(1),
                super::SNAPSHOT_COINS_COUNT_MAX + 2
            ),
            Err(super::SnapshotError::CoinsCountTooLarge(
                super::SNAPSHOT_COINS_COUNT_MAX + 2
            ))
        );

        let empty_header =
            super::SnapshotHeader::new(crate::chainparams::Network::Regtest, test_hash(2), 0)
                .unwrap();
        let mut empty_bytes = Vec::new();
        empty_header.encode(&mut empty_bytes);
        for truncate_len in 0..empty_bytes.len() {
            assert_eq!(
                super::SnapshotReader::open(&empty_bytes[..truncate_len]).err(),
                Some(super::SnapshotError::UnexpectedEnd)
            );
        }

        let mut bad_magic = empty_bytes.clone();
        bad_magic[4] = 0x00;
        assert_eq!(
            super::SnapshotReader::open(&bad_magic).err(),
            Some(super::SnapshotError::InvalidMagic(*b"utxo\x00"))
        );

        let mut bad_version = empty_bytes.clone();
        bad_version[5] = 1;
        assert_eq!(
            super::SnapshotReader::open(&bad_version).err(),
            Some(super::SnapshotError::UnsupportedVersion(1))
        );

        let mut bad_network = empty_bytes.clone();
        bad_network[7..11].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            super::SnapshotReader::open(&bad_network).err(),
            Some(super::SnapshotError::UnknownNetworkMagic([
                0xde, 0xad, 0xbe, 0xef
            ]))
        );

        let mut bad_count = empty_bytes.clone();
        bad_count[43..51].copy_from_slice(&(super::SNAPSHOT_COINS_COUNT_MAX + 1).to_le_bytes());
        assert_eq!(
            super::SnapshotReader::open(&bad_count).err(),
            Some(super::SnapshotError::CoinsCountTooLarge(
                super::SNAPSHOT_COINS_COUNT_MAX + 1
            ))
        );
        let mut bad_count_two = empty_bytes.clone();
        bad_count_two[43..51].copy_from_slice(&(super::SNAPSHOT_COINS_COUNT_MAX + 2).to_le_bytes());
        assert_eq!(
            super::SnapshotReader::open(&bad_count_two).err(),
            Some(super::SnapshotError::CoinsCountTooLarge(
                super::SNAPSHOT_COINS_COUNT_MAX + 2
            ))
        );

        let mut empty_trailing = empty_bytes.clone();
        empty_trailing.push(0x00);
        assert_eq!(
            super::SnapshotReader::open(&empty_trailing).err(),
            Some(super::SnapshotError::TrailingData)
        );

        assert_eq!(
            super::SnapshotCoin::new(
                bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                u32::MAX,
                std::num::NonZeroU32::new(1).unwrap(),
                false,
                1,
                vec![0x51]
            ),
            Err(super::SnapshotError::NullOutPoint)
        );
        let max_coin = super::SnapshotCoin::new(
            test_hash(1),
            0,
            std::num::NonZeroU32::new(super::COIN_HEIGHT_MAX).unwrap(),
            false,
            super::MONEY_MAX_SATOSHIS,
            vec![0x51; crate::script::SCRIPT_SIZE_MAX],
        )
        .unwrap();
        assert_eq!(max_coin.height().get(), super::COIN_HEIGHT_MAX);
        assert!(!max_coin.is_coinbase());
        assert_eq!(max_coin.amount(), super::MONEY_MAX_SATOSHIS);
        assert_eq!(
            max_coin.script_pubkey().len(),
            crate::script::SCRIPT_SIZE_MAX
        );

        assert_eq!(
            super::SnapshotCoin::new(
                test_hash(1),
                0,
                std::num::NonZeroU32::new(super::COIN_HEIGHT_MAX + 1).unwrap(),
                false,
                1,
                vec![0x51]
            ),
            Err(super::SnapshotError::CoinHeightTooLarge(
                super::COIN_HEIGHT_MAX + 1
            ))
        );
        assert_eq!(
            super::SnapshotCoin::new(
                test_hash(1),
                0,
                std::num::NonZeroU32::new(super::COIN_HEIGHT_MAX + 2).unwrap(),
                false,
                1,
                vec![0x51]
            ),
            Err(super::SnapshotError::CoinHeightTooLarge(
                super::COIN_HEIGHT_MAX + 2
            ))
        );
        assert_eq!(
            super::SnapshotCoin::new(
                test_hash(1),
                0,
                std::num::NonZeroU32::new(1).unwrap(),
                false,
                super::MONEY_MAX_SATOSHIS + 1,
                vec![0x51]
            ),
            Err(super::SnapshotError::AmountOutOfRange(
                super::MONEY_MAX_SATOSHIS + 1
            ))
        );
        assert_eq!(
            super::SnapshotCoin::new(
                test_hash(1),
                0,
                std::num::NonZeroU32::new(1).unwrap(),
                false,
                super::MONEY_MAX_SATOSHIS + 2,
                vec![0x51]
            ),
            Err(super::SnapshotError::AmountOutOfRange(
                super::MONEY_MAX_SATOSHIS + 2
            ))
        );
        assert_eq!(
            super::SnapshotCoin::new(
                test_hash(1),
                0,
                std::num::NonZeroU32::new(1).unwrap(),
                false,
                1,
                vec![0x51; crate::script::SCRIPT_SIZE_MAX + 1]
            ),
            Err(super::SnapshotError::ScriptTooLarge(
                (crate::script::SCRIPT_SIZE_MAX + 1) as u64
            ))
        );
        assert_eq!(
            super::SnapshotCoin::new(
                test_hash(1),
                0,
                std::num::NonZeroU32::new(1).unwrap(),
                false,
                1,
                vec![0x51; crate::script::SCRIPT_SIZE_MAX + 2]
            ),
            Err(super::SnapshotError::ScriptTooLarge(
                (crate::script::SCRIPT_SIZE_MAX + 2) as u64
            ))
        );

        assert_eq!(
            super::SnapshotCoin::new(
                test_hash(1),
                0,
                std::num::NonZeroU32::new(1).unwrap(),
                false,
                1,
                vec![crate::script::OP_RETURN, 0x01, 0x02]
            ),
            Err(super::SnapshotError::UnspendableScript)
        );

        let c1 = make_coin(0x01, 0, 1, true, 100, vec![0x51]);
        let c2 = make_coin(0x02, 0, 1, true, 100, vec![0x51]);
        assert_eq!(
            super::encode_snapshot(empty_header, std::slice::from_ref(&c1), &mut Vec::new()),
            Err(super::SnapshotError::CoinCountMismatch)
        );
        let h2 = super::SnapshotHeader::new(crate::chainparams::Network::Regtest, test_hash(2), 2)
            .unwrap();
        assert_eq!(
            super::encode_snapshot(h2, &[c2.clone(), c1.clone()], &mut Vec::new()),
            Err(super::SnapshotError::UnsortedOrDuplicateTxid)
        );
        assert_eq!(
            super::encode_snapshot(h2, &[c1.clone(), c1.clone()], &mut Vec::new()),
            Err(super::SnapshotError::UnsortedOrDuplicateVout)
        );
        let c1_vout5 = make_coin(0x01, 5, 1, true, 100, vec![0x51]);
        assert_eq!(
            super::encode_snapshot(h2, &[c1_vout5, c1.clone()], &mut Vec::new()),
            Err(super::SnapshotError::UnsortedOrDuplicateVout)
        );
        let c1_vout256 = make_coin(0x01, 256, 1, false, 100, vec![0x51]);
        let c1_vout16512 = make_coin(0x01, 16_512, 1, false, 100, vec![0x51]);
        assert_eq!(
            super::encode_snapshot(
                h2,
                &[c1_vout256.clone(), c1_vout16512.clone()],
                &mut Vec::new()
            ),
            Err(super::SnapshotError::UnsortedOrDuplicateVout)
        );
        assert_eq!(
            super::encode_snapshot(
                h2,
                &[c1_vout16512.clone(), c1_vout16512.clone()],
                &mut Vec::new()
            ),
            Err(super::SnapshotError::UnsortedOrDuplicateVout)
        );
        let mut varint_ordered_vouts = Vec::new();
        super::encode_snapshot(h2, &[c1_vout16512, c1_vout256], &mut varint_ordered_vouts).unwrap();
        let mut varint_reader = super::SnapshotReader::open(&varint_ordered_vouts).unwrap();
        assert_eq!(varint_reader.next_coin().unwrap().unwrap().vout(), 16_512);
        assert_eq!(varint_reader.next_coin().unwrap().unwrap().vout(), 256);
        assert_eq!(varint_reader.next_coin(), Ok(None));

        let h1 = super::SnapshotHeader::new(crate::chainparams::Network::Regtest, test_hash(2), 1)
            .unwrap();
        let mut valid_one = Vec::new();
        super::encode_snapshot(h1, std::slice::from_ref(&c1), &mut valid_one).unwrap();
        let mut with_trailing = valid_one.clone();
        with_trailing.push(0xff);
        let mut reader = super::SnapshotReader::open(&with_trailing).unwrap();
        assert_eq!(reader.next_coin(), Err(super::SnapshotError::TrailingData));
        assert_eq!(reader.coins_remaining(), 1);
        assert_eq!(reader.next_coin(), Err(super::SnapshotError::TrailingData));
        assert!(reader.next().is_none());

        let mut empty_group = Vec::new();
        h1.encode(&mut empty_group);
        [0x01u8; 32].encode(&mut empty_group);
        empty_group.push(0x00);
        assert_eq!(
            super::SnapshotReader::open(&empty_group)
                .unwrap()
                .next_coin(),
            Err(super::SnapshotError::EmptyTxidGroup)
        );

        for group_count in [2u8, 3u8] {
            let mut group_overflow = Vec::new();
            h1.encode(&mut group_overflow);
            [0x01u8; 32].encode(&mut group_overflow);
            group_overflow.push(group_count);
            assert_eq!(
                super::SnapshotReader::open(&group_overflow)
                    .unwrap()
                    .next_coin(),
                Err(super::SnapshotError::CoinCountMismatch)
            );
        }

        let mut non_canonical_group = Vec::new();
        h1.encode(&mut non_canonical_group);
        [0x01u8; 32].encode(&mut non_canonical_group);
        non_canonical_group.extend_from_slice(&[0xfd, 0x01, 0x00]);
        assert_eq!(
            super::SnapshotReader::open(&non_canonical_group)
                .unwrap()
                .next_coin(),
            Err(super::SnapshotError::NonCanonicalCompactSize)
        );

        for second_txid in [[0x05u8; 32], [0x04u8; 32]] {
            let mut bad_txid_order = Vec::new();
            h2.encode(&mut bad_txid_order);
            for txid_bytes in [[0x05u8; 32], second_txid] {
                txid_bytes.encode(&mut bad_txid_order);
                bad_txid_order.push(0x01);
                bad_txid_order.push(0x00);
                super::encode_varint(&mut bad_txid_order, 2);
                super::encode_varint(&mut bad_txid_order, 1);
                super::encode_varint(&mut bad_txid_order, 7);
                bad_txid_order.push(0x51);
            }
            let mut reader = super::SnapshotReader::open(&bad_txid_order).unwrap();
            assert!(reader.next_coin().unwrap().is_some());
            assert_eq!(
                reader.next_coin(),
                Err(super::SnapshotError::UnsortedOrDuplicateTxid)
            );
        }

        for (first_vout, second_vout) in [(3u32, 3u32), (3, 2), (256, 16_512), (16_512, 16_512)] {
            let mut bad_vout_order = Vec::new();
            h2.encode(&mut bad_vout_order);
            [0x05u8; 32].encode(&mut bad_vout_order);
            bad_vout_order.push(0x02);
            for vout in [first_vout, second_vout] {
                crate::serialize::write_compact_u64(&mut bad_vout_order, u64::from(vout));
                super::encode_varint(&mut bad_vout_order, 2);
                super::encode_varint(&mut bad_vout_order, 1);
                super::encode_varint(&mut bad_vout_order, 7);
                bad_vout_order.push(0x51);
            }
            let mut reader = super::SnapshotReader::open(&bad_vout_order).unwrap();
            assert!(reader.next_coin().unwrap().is_some());
            assert_eq!(reader.coins_remaining(), 1);
            assert_eq!(
                reader.next_coin(),
                Err(super::SnapshotError::UnsortedOrDuplicateVout)
            );
            assert_eq!(reader.coins_remaining(), 1);
            assert_eq!(
                reader.next_coin(),
                Err(super::SnapshotError::UnsortedOrDuplicateVout)
            );
        }

        let mut op_return_coin = Vec::new();
        h1.encode(&mut op_return_coin);
        [0x05u8; 32].encode(&mut op_return_coin);
        op_return_coin.push(0x01);
        op_return_coin.push(0x00);
        super::encode_varint(&mut op_return_coin, 2);
        super::encode_varint(&mut op_return_coin, 1);
        super::encode_varint(&mut op_return_coin, 7);
        op_return_coin.push(crate::script::OP_RETURN);
        assert_eq!(
            super::SnapshotReader::open(&op_return_coin)
                .unwrap()
                .next_coin(),
            Err(super::SnapshotError::UnspendableScript)
        );

        let mut vout_overflow = Vec::new();
        h1.encode(&mut vout_overflow);
        [0x05u8; 32].encode(&mut vout_overflow);
        vout_overflow.push(0x01);
        crate::serialize::write_compact_u64(&mut vout_overflow, u64::from(u32::MAX) + 1);
        assert_eq!(
            super::SnapshotReader::open(&vout_overflow)
                .unwrap()
                .next_coin(),
            Err(super::SnapshotError::VoutOutOfRange(
                u64::from(u32::MAX) + 1
            ))
        );

        let mut code_overflow = Vec::new();
        h1.encode(&mut code_overflow);
        [0x05u8; 32].encode(&mut code_overflow);
        code_overflow.push(0x01);
        code_overflow.push(0x00);
        super::encode_varint(&mut code_overflow, u64::from(u32::MAX) + 1);
        assert_eq!(
            super::SnapshotReader::open(&code_overflow)
                .unwrap()
                .next_coin(),
            Err(super::SnapshotError::CoinCodeOverflow(
                u64::from(u32::MAX) + 1
            ))
        );

        for zero_code in [0u64, 1u64] {
            let mut zero_height = Vec::new();
            h1.encode(&mut zero_height);
            [0x05u8; 32].encode(&mut zero_height);
            zero_height.push(0x01);
            zero_height.push(0x00);
            super::encode_varint(&mut zero_height, zero_code);
            assert_eq!(
                super::SnapshotReader::open(&zero_height)
                    .unwrap()
                    .next_coin(),
                Err(super::SnapshotError::ZeroCoinHeight)
            );
        }

        let mut null_outpoint = Vec::new();
        h1.encode(&mut null_outpoint);
        [0x00u8; 32].encode(&mut null_outpoint);
        null_outpoint.push(0x01);
        crate::serialize::write_compact_u64(&mut null_outpoint, u64::from(u32::MAX));
        super::encode_varint(&mut null_outpoint, 2);
        super::encode_varint(&mut null_outpoint, 1);
        super::encode_varint(&mut null_outpoint, 7);
        null_outpoint.push(0x51);
        assert_eq!(
            super::SnapshotReader::open(&null_outpoint)
                .unwrap()
                .next_coin(),
            Err(super::SnapshotError::NullOutPoint)
        );

        let mut truncated_txid = Vec::new();
        h1.encode(&mut truncated_txid);
        truncated_txid.extend_from_slice(&[0x01; 10]);
        let mut truncated_reader = super::SnapshotReader::open(&truncated_txid).unwrap();
        assert_eq!(
            truncated_reader.next(),
            Some(Err(super::SnapshotError::UnexpectedEnd))
        );
        assert_eq!(truncated_reader.coins_remaining(), 1);
        assert!(truncated_reader.next().is_none());

        let mut truncated_group_count = Vec::new();
        h1.encode(&mut truncated_group_count);
        [0x01u8; 32].encode(&mut truncated_group_count);
        truncated_group_count.push(0xfd);
        assert_eq!(
            super::SnapshotReader::open(&truncated_group_count)
                .unwrap()
                .next_coin(),
            Err(super::SnapshotError::UnexpectedEnd)
        );
    }

    #[test]
    fn error_display_messages_are_non_empty_and_distinct() {
        let ef_errors = [
            super::EliasFanoError::UnexpectedEnd,
            super::EliasFanoError::NonCanonicalCompactSize,
            super::EliasFanoError::CountTooLarge(99),
            super::EliasFanoError::NotMonotone,
            super::EliasFanoError::NonZeroPadding,
            super::EliasFanoError::HighBitsCountMismatch {
                expected: 3,
                actual: 2,
            },
            super::EliasFanoError::MaxValueMismatch,
        ];
        let ef_strings: std::collections::BTreeSet<String> =
            ef_errors.iter().map(|error| error.to_string()).collect();
        assert_eq!(ef_strings.len(), ef_errors.len());
        assert!(ef_strings.iter().all(|s| !s.is_empty()));

        let hf_errors = [
            super::HintsfileError::UnexpectedEnd,
            super::HintsfileError::InvalidMagic(*b"NOPE"),
            super::HintsfileError::UnsupportedVersion(9),
            super::HintsfileError::HeightTooLarge(123),
            super::HintsfileError::TrailingData,
            super::HintsfileError::BlockRecord {
                height: 4,
                error: super::EliasFanoError::NotMonotone,
            },
        ];
        let hf_strings: std::collections::BTreeSet<String> =
            hf_errors.iter().map(|error| error.to_string()).collect();
        assert_eq!(hf_strings.len(), hf_errors.len());
        assert!(hf_strings.iter().all(|s| !s.is_empty()));

        let snap_errors = [
            super::SnapshotError::UnexpectedEnd,
            super::SnapshotError::InvalidMagic(*b"bad!!"),
            super::SnapshotError::UnsupportedVersion(3),
            super::SnapshotError::UnknownNetworkMagic([1, 2, 3, 4]),
            super::SnapshotError::CoinsCountTooLarge(5),
            super::SnapshotError::NonCanonicalCompactSize,
            super::SnapshotError::EmptyTxidGroup,
            super::SnapshotError::UnsortedOrDuplicateTxid,
            super::SnapshotError::UnsortedOrDuplicateVout,
            super::SnapshotError::VoutOutOfRange(6),
            super::SnapshotError::NullOutPoint,
            super::SnapshotError::CoinCountMismatch,
            super::SnapshotError::VarIntOverflow,
            super::SnapshotError::CoinCodeOverflow(7),
            super::SnapshotError::ZeroCoinHeight,
            super::SnapshotError::CoinHeightTooLarge(8),
            super::SnapshotError::AmountOverflow,
            super::SnapshotError::AmountOutOfRange(9),
            super::SnapshotError::ScriptTooLarge(10),
            super::SnapshotError::UnspendableScript,
            super::SnapshotError::InvalidCompressedPubKey,
            super::SnapshotError::TrailingData,
        ];
        let snap_strings: std::collections::BTreeSet<String> =
            snap_errors.iter().map(|error| error.to_string()).collect();
        assert_eq!(snap_strings.len(), snap_errors.len());
        assert!(snap_strings.iter().all(|s| !s.is_empty()));
    }

    #[test]
    fn spent_bitset_and_block_out_range_cover_word_page_truncation_and_hintsfile_bounds() {
        let nz = |value: u32| std::num::NonZeroU32::new(value).unwrap();
        let range = |first: u64, count: u32| super::BlockOutRange::new(first, nz(count)).unwrap();
        let out_num = |value: u64| crate::utxo_forest::OutNum::new(value).unwrap();

        let min_range = range(0, 1);
        assert_eq!(min_range.first_out_num(), 0);
        assert_eq!(min_range.out_count(), nz(1));
        assert_eq!(min_range.end_out_num(), 1);
        let max_count = u32::try_from(crate::transaction::TX_OUTPUTS_COUNT_MAX).unwrap();
        let max_count_range = super::BlockOutRange::new(10, nz(max_count)).unwrap();
        assert_eq!(max_count_range.end_out_num(), 10 + u64::from(max_count));
        assert_eq!(super::BlockOutRange::new(0, nz(max_count + 1)), None);
        let top_range =
            super::BlockOutRange::new(crate::utxo_forest::OUT_NUM_COUNT_MAX - 1, nz(1)).unwrap();
        assert_eq!(
            top_range.end_out_num(),
            crate::utxo_forest::OUT_NUM_COUNT_MAX
        );
        assert_eq!(
            super::BlockOutRange::new(crate::utxo_forest::OUT_NUM_COUNT_MAX, nz(1)),
            None
        );
        assert_eq!(
            super::BlockOutRange::new(crate::utxo_forest::OUT_NUM_COUNT_MAX - 1, nz(2)),
            None
        );
        assert_eq!(super::BlockOutRange::new(u64::MAX, nz(1)), None);
        assert_eq!(super::check_hintsfile_height(0), Ok(()));
        assert_eq!(
            super::check_hintsfile_height(super::HINTSFILE_HEIGHT_MAX as usize),
            Ok(())
        );
        assert_eq!(
            super::check_hintsfile_height((super::HINTSFILE_HEIGHT_MAX as usize) + 1),
            Err(super::HintsfileError::HeightTooLarge(
                u64::from(super::HINTSFILE_HEIGHT_MAX) + 1
            ))
        );

        let empty = super::SpentBitset::new();
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
        assert_eq!(empty.unspent_count(), 0);
        assert_eq!(empty.spent_count(), 0);
        let empty_hints = super::Hintsfile::from_spent_bitset(&empty, &[]).unwrap();
        assert_eq!(empty_hints.stop_height(), 0);
        let mut empty_bytes = Vec::new();
        empty_hints.encode(&mut empty_bytes);
        assert_eq!(super::Hintsfile::decode(&empty_bytes), Ok(empty_hints));

        let mut bitset = super::SpentBitset::new();
        bitset.connect_block(
            range(0, 130),
            [0, 1, 63, 64, 65, 127, 128, 129].into_iter().map(out_num),
            std::iter::empty(),
        );
        assert!(!bitset.is_empty());
        assert_eq!(bitset.len(), 130);
        assert_eq!(bitset.unspent_count(), 8);
        assert_eq!(bitset.spent_count(), 122);
        assert!(!bitset.is_spent(0));
        assert!(bitset.is_spent(2));
        assert!(!bitset.is_spent(63));
        assert!(!bitset.is_spent(64));
        assert!(!bitset.is_spent(127));
        assert!(!bitset.is_spent(128));

        let mut sub_word = Vec::new();
        bitset.unspent_offsets_in_block(range(1, 62), &mut sub_word);
        assert_eq!(sub_word, vec![0]);

        let mut exact_word = Vec::new();
        bitset.unspent_offsets_in_block(range(0, 64), &mut exact_word);
        assert_eq!(exact_word, vec![0, 1, 63]);

        let mut multi_word = Vec::new();
        bitset.unspent_offsets_in_block(range(1, 127), &mut multi_word);
        assert_eq!(multi_word, vec![0, 62, 63, 64, 126]);

        let mut full_last_word = Vec::new();
        bitset.unspent_offsets_in_block(range(63, 65), &mut full_last_word);
        assert_eq!(full_last_word, vec![0, 1, 2, 64]);

        let page_bits = super::SPENT_BITSET_PAGE_BITS_U64;
        let mut paged = super::SpentBitset::all_spent(page_bits - 5);
        paged.connect_block(
            range(page_bits - 5, 10),
            [page_bits - 5, page_bits - 1, page_bits, page_bits + 4]
                .into_iter()
                .map(out_num),
            std::iter::empty(),
        );
        assert_eq!(paged.len(), page_bits + 5);
        assert_eq!(paged.unspent_count(), 4);
        assert_eq!(paged.spent_count(), page_bits + 1);
        assert!(!paged.is_spent(page_bits - 1));
        assert!(!paged.is_spent(page_bits));
        assert!(paged.is_spent(page_bits + 1));

        let mut cross_page = Vec::new();
        paged.unspent_offsets_in_block(range(page_bits - 5, 10), &mut cross_page);
        assert_eq!(cross_page, vec![0, 4, 5, 9]);

        let mut first_page_only = Vec::new();
        paged.unspent_offsets_in_block(range(page_bits - 5, 5), &mut first_page_only);
        assert_eq!(first_page_only, vec![0, 4]);

        let mut second_page_prefix = Vec::new();
        paged.unspent_offsets_in_block(range(page_bits - 5, 9), &mut second_page_prefix);
        assert_eq!(second_page_prefix, vec![0, 4, 5]);

        let after_first = paged.clone();
        paged.connect_block(
            range(page_bits + 5, 120),
            [page_bits + 64, page_bits + 124].into_iter().map(out_num),
            [page_bits - 5, page_bits - 1].into_iter().map(out_num),
        );
        assert!(paged.is_spent(page_bits - 5));
        assert!(paged.is_spent(page_bits - 1));
        assert_eq!(paged.unspent_count(), 4);
        let removed = paged.disconnect_block(
            range(page_bits + 5, 120),
            [page_bits - 5, page_bits - 1].into_iter().map(out_num),
        );
        assert_eq!(removed, 2);
        assert_eq!(paged, after_first);

        let before_page2 = paged.clone();
        paged.connect_block(
            range(page_bits + 5, super::SPENT_BITSET_PAGE_BITS_U32),
            [page_bits + 5, 2 * page_bits + 4].into_iter().map(out_num),
            [page_bits, page_bits + 4].into_iter().map(out_num),
        );
        assert_eq!(paged.unspent_count(), 4);
        let removed_multi_page = paged.disconnect_block(
            range(page_bits + 5, super::SPENT_BITSET_PAGE_BITS_U32),
            [page_bits, page_bits + 4].into_iter().map(out_num),
        );
        assert_eq!(removed_multi_page, 2);
        assert_eq!(paged, before_page2);

        let mut exact_page_trunc = super::SpentBitset::all_spent(page_bits);
        exact_page_trunc.mark_unspent(out_num(page_bits - 1));
        let expected_at_page = exact_page_trunc.clone();
        exact_page_trunc.connect_block(
            range(page_bits, 3),
            [page_bits, page_bits + 2].into_iter().map(out_num),
            std::iter::empty(),
        );
        assert_eq!(
            exact_page_trunc.disconnect_block(range(page_bits, 3), std::iter::empty()),
            2
        );
        assert_eq!(exact_page_trunc, expected_at_page);

        let mut word_boundary_trunc = super::SpentBitset::new();
        word_boundary_trunc.connect_block(range(0, 64), [0, 63].into_iter().map(out_num), []);
        let at_64 = word_boundary_trunc.clone();
        word_boundary_trunc.connect_block(range(64, 10), [64, 73].into_iter().map(out_num), []);
        assert_eq!(word_boundary_trunc.disconnect_block(range(64, 10), []), 2);
        assert_eq!(word_boundary_trunc, at_64);

        let mut evict_on_trunc = super::SpentBitset::new();
        evict_on_trunc.connect_block(range(0, 5), [], []);
        let empty_five = evict_on_trunc.clone();
        evict_on_trunc.connect_block(range(5, 3), [5, 7].into_iter().map(out_num), []);
        assert_eq!(evict_on_trunc.disconnect_block(range(5, 3), []), 2);
        assert_eq!(evict_on_trunc, empty_five);

        let mut mid_page_trunc = super::SpentBitset::new();
        mid_page_trunc.connect_block(range(0, 1), [0].into_iter().map(out_num), []);
        let at_1 = mid_page_trunc.clone();
        mid_page_trunc.connect_block(range(1, 129), [1, 63, 64, 129].into_iter().map(out_num), []);
        assert_eq!(mid_page_trunc.disconnect_block(range(1, 129), []), 4);
        assert_eq!(mid_page_trunc, at_1);

        let mut spent_all_pages = super::SpentBitset::new();
        spent_all_pages.connect_block(range(0, 2), [0].into_iter().map(out_num), []);
        spent_all_pages.connect_block(range(2, 2), [], [0].into_iter().map(out_num));
        assert_eq!(spent_all_pages, super::SpentBitset::all_spent(4));

        let ranges = vec![range(0, 2), range(2, 2)];
        let all_spent_hints =
            super::Hintsfile::from_spent_bitset(&spent_all_pages, &ranges).unwrap();
        assert_eq!(all_spent_hints.stop_height(), 2);
        assert!(all_spent_hints.block_hints(nz(1)).unwrap().is_empty());
        assert!(all_spent_hints.block_hints(nz(2)).unwrap().is_empty());

        let too_many_blocks: Vec<super::BlockOutRange> = (0..=(super::HINTSFILE_HEIGHT_MAX as u64))
            .map(|index| range(index, 1))
            .collect();
        let dummy_bitset = super::SpentBitset::all_spent(too_many_blocks.len() as u64);
        assert_eq!(
            super::Hintsfile::from_spent_bitset(&dummy_bitset, &too_many_blocks),
            Err(super::HintsfileError::HeightTooLarge(
                u64::from(super::HINTSFILE_HEIGHT_MAX) + 1
            ))
        );
    }

    #[test]
    fn spent_bitset_connect_block_page_caching_matches_per_output_updates() {
        let nz = |value: u32| std::num::NonZeroU32::new(value).unwrap();
        let range = |first: u64, count: u32| super::BlockOutRange::new(first, nz(count)).unwrap();
        let out_num = |value: u64| crate::utxo_forest::OutNum::new(value).unwrap();
        let page_bits = super::SPENT_BITSET_PAGE_BITS_U64;

        let mut cached = super::SpentBitset::new();
        let mut baseline = super::SpentBitset::new();

        let first_count = u32::try_from(page_bits * 2 + 137).unwrap();
        let first_range = range(0, first_count);
        let first_unspent: Vec<_> = (0..u64::from(first_count))
            .filter(|index| index % 3 != 0)
            .map(out_num)
            .collect();

        cached.connect_block(first_range, first_unspent.iter().copied(), []);
        baseline.len = first_range.end_out_num();
        for &o in &first_unspent {
            baseline.mark_unspent(o);
        }
        assert_eq!(cached, baseline);

        let second_start = first_range.end_out_num();
        let second_count = u32::try_from(page_bits + 200).unwrap();
        let second_range = range(second_start, second_count);
        let second_unspent = vec![
            out_num(second_start + page_bits + 10),
            out_num(second_start + 5),
            out_num(second_start + 7),
            out_num(second_start + page_bits + 11),
            out_num(second_start + page_bits + 199),
            out_num(second_start),
        ];

        let spent_prior: Vec<_> = first_unspent.iter().step_by(5).copied().collect();

        cached.connect_block(
            second_range,
            second_unspent.iter().copied(),
            spent_prior.iter().copied(),
        );
        baseline.len = second_range.end_out_num();
        for &o in &second_unspent {
            baseline.mark_unspent(o);
        }
        for &o in &spent_prior {
            baseline.mark_spent(o);
        }
        assert_eq!(cached, baseline);
    }
}

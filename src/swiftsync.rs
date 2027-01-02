use crate::serialize::{CompactSizeReadError, Decode, Encode, read_compact_u64, write_compact_u64};
use bitcoin_hashes::HashEngine;

const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);

const ELIAS_FANO_COUNT_MAX: usize = 131_072;

const ELIAS_FANO_LOW_WIDTH_MAX: u32 = 63;

pub const HINTSFILE_MAGIC: [u8; 4] = *b"UTXO";

pub const HINTSFILE_VERSION: u8 = 0;

pub const HINTSFILE_VERSION_NETWORK: u8 = 1;

pub const HINTSFILE_HEADER_SIZE: usize = 9;

pub const HINTSFILE_NETWORK_HEADER_SIZE: usize = 13;

pub const HINTSFILE_HEIGHT_MAX: u32 = 2_000_000;

pub(crate) const HINTSFILE_WRITE_BUFFER_BYTES: usize = 64 * 1024;

const HINTSFILE_BLOCK_LOW_WIDTH_MAX: u32 =
    (crate::transaction::TX_OUTPUTS_COUNT_MAX as u32).ilog2();

pub(crate) const HINTSFILE_BLOCK_RECORD_BYTES_MAX: usize = 18
    + (crate::transaction::TX_OUTPUTS_COUNT_MAX * (HINTSFILE_BLOCK_LOW_WIDTH_MAX as usize))
        .div_ceil(8)
    + (3 * crate::transaction::TX_OUTPUTS_COUNT_MAX).div_ceil(8);

pub const HINTSFILE_STREAM_SCRATCH_BYTES_MAX: usize = 2 * 1024 * 1024;

const SPENT_BITSET_PAGE_WORDS: usize = 512;

const SPENT_BITSET_PAGE_BITS: usize = SPENT_BITSET_PAGE_WORDS * (u64::BITS as usize);

const SPENT_BITSET_PAGE_BITS_U32: u32 = SPENT_BITSET_PAGE_BITS as u32;

const SPENT_BITSET_PAGE_BITS_U64: u64 = SPENT_BITSET_PAGE_BITS as u64;

const _: () = assert!(HINTSFILE_HEADER_SIZE == HINTSFILE_MAGIC.len() + 1 + size_of::<u32>());
const _: () = assert!(
    HINTSFILE_NETWORK_HEADER_SIZE
        == HINTSFILE_MAGIC.len() + 1 + crate::chainparams::MAGIC_SIZE + size_of::<u32>()
);
const _: () = assert!(ELIAS_FANO_COUNT_MAX > crate::transaction::TX_OUTPUTS_COUNT_MAX);
const _: () = assert!(ELIAS_FANO_COUNT_MAX <= (usize::MAX / 3) / 64);
const _: () = assert!(ELIAS_FANO_LOW_WIDTH_MAX < u64::BITS);
const _: () = assert!(
    HINTSFILE_WRITE_BUFFER_BYTES
        + crate::transaction::TX_OUTPUTS_COUNT_MAX * size_of::<u64>()
        + 2 * HINTSFILE_BLOCK_RECORD_BYTES_MAX
        <= HINTSFILE_STREAM_SCRATCH_BYTES_MAX
);
const _: () = assert!(SPENT_BITSET_PAGE_WORDS * size_of::<u64>() == 4096);
const _: () = assert!(SPENT_BITSET_PAGE_BITS == 32_768);
const _: () = assert!(SPENT_BITSET_PAGE_BITS_U32 as usize == SPENT_BITSET_PAGE_BITS);

const SNAPSHOT_MAGIC: [u8; 5] = *b"utxo\xff";

const SNAPSHOT_VERSION: u16 = 2;

const SNAPSHOT_HEADER_SIZE: usize = 51;

const SNAPSHOT_COINS_COUNT_MAX: u64 = u32::MAX as u64;

const SNAPSHOT_GROUP_INITIAL_CAPACITY_MAX: usize = 1024;

const COIN_HEIGHT_MAX: u32 = crate::undo::COIN_HEIGHT_MAX;

const _: () = assert!(
    SNAPSHOT_HEADER_SIZE
        == SNAPSHOT_MAGIC.len()
            + size_of::<u16>()
            + crate::chainparams::MAGIC_SIZE
            + 32
            + size_of::<u64>()
);
const _: () = assert!(COIN_HEIGHT_MAX == 0x7fff_ffff);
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

impl std::error::Error for EliasFanoError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HintsfileError {
    UnexpectedEnd,
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    HeightTooLarge(u64),
    TrailingData,
    BlockRecord { height: u32, error: EliasFanoError },
}

impl std::fmt::Display for HintsfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HintsfileError::UnexpectedEnd => write!(f, "hintsfile ended unexpectedly"),
            HintsfileError::InvalidMagic(magic) => write!(
                f,
                "hintsfile invalid magic {magic:02x?}, expected {} ({HINTSFILE_MAGIC:02x?})",
                HINTSFILE_MAGIC.escape_ascii()
            ),
            HintsfileError::UnsupportedVersion(version) => {
                write!(
                    f,
                    "hintsfile unsupported version {version}, expected {HINTSFILE_VERSION} or {HINTSFILE_VERSION_NETWORK}"
                )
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

impl std::error::Error for HintsfileError {}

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
    NonCanonicalScript,
    UnspendableScript,
    InvalidCompressedPubKey,
    TrailingData,
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnapshotError::UnexpectedEnd => write!(f, "snapshot ended unexpectedly"),
            SnapshotError::InvalidMagic(magic) => write!(
                f,
                "snapshot invalid magic {magic:02x?}, expected {} ({SNAPSHOT_MAGIC:02x?})",
                SNAPSHOT_MAGIC.escape_ascii()
            ),
            SnapshotError::UnsupportedVersion(version) => {
                write!(
                    f,
                    "snapshot unsupported version {version}, expected {SNAPSHOT_VERSION}"
                )
            }
            SnapshotError::UnknownNetworkMagic(magic) => {
                write!(f, "snapshot unknown network magic {magic:02x?}")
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
                write!(
                    f,
                    "snapshot amount {amount} exceeds {}",
                    crate::coin_compression::MONEY_MAX_SATOSHIS
                )
            }
            SnapshotError::ScriptTooLarge(length) => {
                write!(
                    f,
                    "snapshot script length {length} exceeds {}",
                    crate::script::SCRIPT_SIZE_MAX
                )
            }
            SnapshotError::NonCanonicalScript => {
                write!(f, "snapshot script with a special form is stored in full")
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

impl std::error::Error for SnapshotError {}

impl From<crate::coin_compression::CompressionError> for SnapshotError {
    fn from(error: crate::coin_compression::CompressionError) -> SnapshotError {
        use crate::coin_compression::CompressionError;

        match error {
            CompressionError::UnexpectedEnd => SnapshotError::UnexpectedEnd,
            CompressionError::VarIntOverflow => SnapshotError::VarIntOverflow,
            CompressionError::AmountOverflow => SnapshotError::AmountOverflow,
            CompressionError::AmountOutOfRange(amount) => SnapshotError::AmountOutOfRange(amount),
            CompressionError::ScriptTooLarge(length) => SnapshotError::ScriptTooLarge(length),
            CompressionError::NonCanonicalScript => SnapshotError::NonCanonicalScript,
            CompressionError::InvalidCompressedPubKey => SnapshotError::InvalidCompressedPubKey,
        }
    }
}

impl From<CompactSizeReadError> for EliasFanoError {
    fn from(error: CompactSizeReadError) -> Self {
        match error {
            CompactSizeReadError::UnexpectedEnd => Self::UnexpectedEnd,
            CompactSizeReadError::NonCanonical => Self::NonCanonicalCompactSize,
        }
    }
}

impl From<CompactSizeReadError> for SnapshotError {
    fn from(error: CompactSizeReadError) -> Self {
        match error {
            CompactSizeReadError::UnexpectedEnd => Self::UnexpectedEnd,
            CompactSizeReadError::NonCanonical => Self::NonCanonicalCompactSize,
        }
    }
}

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

#[derive(Clone, Copy, Debug)]
struct EliasFanoLayout {
    low_width: u32,
    low_bit_count: usize,
    high_bit_count: usize,
}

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

#[derive(Clone, Debug, PartialEq, Eq)]
struct NonEmptyEliasFano {
    count: std::num::NonZeroUsize,
    max_value: u64,
    low_width: u32,
    low_bits: Vec<u8>,
    high_bits: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EliasFano(Option<NonEmptyEliasFano>);

const _: () = assert!(size_of::<EliasFano>() == size_of::<NonEmptyEliasFano>());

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

#[derive(Clone, Debug)]
struct NonEmptyEliasFanoIter<'a> {
    sequence: &'a NonEmptyEliasFano,
    index: usize,
    byte_index: usize,
    current_byte: u8,
}

#[derive(Clone, Debug)]
pub struct EliasFanoIter<'a>(Option<NonEmptyEliasFanoIter<'a>>);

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

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PageSpend {
    Retained,
    Evict,
}

#[cfg(any(test, fuzzing))]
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

    #[cfg(any(test, fuzzing))]
    fn mark_spent(&mut self, local_bit: usize) -> PageSpend {
        assert!(local_bit < SPENT_BITSET_PAGE_BITS);
        let mask = 1u64 << (local_bit % 64);
        let word = &mut self.words[local_bit / 64];
        assert_eq!(*word & mask, 0);
        *word |= mask;
        assert!(self.is_spent(local_bit));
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
        assert!(!self.is_spent(local_bit));
        let next = self
            .unspent_count
            .checked_add(1)
            .expect("page unspent count fits in u32");
        assert!(next.get() <= SPENT_BITSET_PAGE_BITS_U32);
        self.unspent_count = next;
    }

    #[cfg(any(test, fuzzing))]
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

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn unspent_count(&self) -> u64 {
        assert!(self.unspent_count <= self.len);
        self.unspent_count
    }

    pub fn spent_count(&self) -> u64 {
        assert!(self.unspent_count <= self.len);
        self.len - self.unspent_count
    }

    pub fn is_spent(&self, out_num: u64) -> bool {
        assert!(out_num < self.len);
        let page_index = out_num / SPENT_BITSET_PAGE_BITS_U64;
        let local_bit =
            usize::try_from(out_num % SPENT_BITSET_PAGE_BITS_U64).expect("remainder fits in usize");
        self.pages
            .get(&page_index)
            .is_none_or(|page| page.is_spent(local_bit))
    }

    fn mark_unspent_in_page(
        pages: &mut std::collections::BTreeMap<u64, Box<BitsetPage>>,
        page_index: u64,
        local_bit: usize,
    ) -> &mut BitsetPage {
        match pages.entry(page_index) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let page = entry.into_mut();
                page.mark_unspent(local_bit);
                page
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(BitsetPage::with_single_unspent(local_bit))
            }
        }
    }

    pub(crate) fn mark_unspent(&mut self, out_num: crate::utxo_forest::OutNum) {
        let index = out_num.get();
        assert!(index < self.len);
        let page_index = index / SPENT_BITSET_PAGE_BITS_U64;
        let local_bit =
            usize::try_from(index % SPENT_BITSET_PAGE_BITS_U64).expect("remainder fits in usize");
        SpentBitset::mark_unspent_in_page(&mut self.pages, page_index, local_bit);
        self.unspent_count += 1;
        assert!(self.unspent_count <= self.len);
    }

    #[cfg(any(test, fuzzing))]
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
    }

    #[cfg(any(test, fuzzing))]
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
        let mut page_recent: Option<(u64, &mut BitsetPage)> = None;
        for out_num in unspent_new {
            let index = out_num.get();
            assert!(index >= first_out_num);
            assert!(index < self.len);
            let page_index = index / SPENT_BITSET_PAGE_BITS_U64;
            let local_bit = usize::try_from(index % SPENT_BITSET_PAGE_BITS_U64)
                .expect("remainder fits in usize");
            let page = if let Some((page_index_recent, page)) = page_recent
                && page_index_recent == page_index
            {
                page.mark_unspent(local_bit);
                page
            } else {
                SpentBitset::mark_unspent_in_page(&mut self.pages, page_index, local_bit)
            };
            page_recent = Some((page_index, page));
            self.unspent_count += 1;
            assert!(self.unspent_count <= self.len);
        }
        for out_num in spent_prior {
            assert!(out_num.get() < first_out_num);
            self.mark_spent(out_num);
        }
        assert!(self.unspent_count <= self.len);
    }

    #[cfg(any(test, fuzzing))]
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

    #[cfg(any(test, fuzzing))]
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

pub fn validate_hintsfile_for_network(
    path: &std::path::Path,
    network: crate::chainparams::Network,
) -> Result<u32, String> {
    let file = std::fs::File::open(path)
        .map_err(|error| format!("swiftsync hintsfile {}: {error}", path.display()))?;
    let reader = HintsfileFileReader::open(std::io::BufReader::with_capacity(
        HINTSFILE_WRITE_BUFFER_BYTES,
        file,
    ))
    .map_err(|error| format!("swiftsync hintsfile {}: {error}", path.display()))?;
    let expected_magic = network.magic();
    match reader.network_magic() {
        Some(magic) if magic == expected_magic => {}
        Some(magic) => {
            return Err(format!(
                "swiftsync hintsfile {} is for another network (magic {magic:02x?}, expected {expected_magic:02x?})",
                path.display()
            ));
        }
        None => {
            return Err(format!(
                "swiftsync hintsfile {} uses legacy version 0 without a network identifier; regenerate with dumpswiftsynchints",
                path.display()
            ));
        }
    }
    let stop_height = reader.stop_height();
    if stop_height == 0 {
        return Err(format!(
            "swiftsync hintsfile {} has stop height 0; target height must be at least 1",
            path.display()
        ));
    }
    Ok(stop_height)
}

pub(crate) fn check_hintsfile_height(height: usize) -> Result<(), HintsfileError> {
    let height_max = usize::try_from(HINTSFILE_HEIGHT_MAX).expect("u32 fits in usize");
    if height > height_max {
        return Err(HintsfileError::HeightTooLarge(
            u64::try_from(height).expect("usize fits in u64"),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hintsfile {
    network_magic: Option<[u8; 4]>,
    blocks: Vec<EliasFano>,
}

impl Hintsfile {
    pub fn new(blocks: Vec<EliasFano>) -> Result<Hintsfile, HintsfileError> {
        check_hintsfile_height(blocks.len())?;
        Ok(Hintsfile {
            network_magic: None,
            blocks,
        })
    }

    pub fn new_for_network(
        network_magic: [u8; 4],
        blocks: Vec<EliasFano>,
    ) -> Result<Hintsfile, HintsfileError> {
        check_hintsfile_height(blocks.len())?;
        Ok(Hintsfile {
            network_magic: Some(network_magic),
            blocks,
        })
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
        Ok(Hintsfile {
            network_magic: None,
            blocks: records,
        })
    }

    pub fn network_magic(&self) -> Option<[u8; 4]> {
        self.network_magic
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
        match self.network_magic {
            None => {
                HINTSFILE_VERSION.encode(out);
                self.stop_height().encode(out);
                assert_eq!(out.len() - start, HINTSFILE_HEADER_SIZE);
            }
            Some(magic) => {
                HINTSFILE_VERSION_NETWORK.encode(out);
                magic.encode(out);
                self.stop_height().encode(out);
                assert_eq!(out.len() - start, HINTSFILE_NETWORK_HEADER_SIZE);
            }
        }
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
        let network_magic = match version {
            HINTSFILE_VERSION => None,
            HINTSFILE_VERSION_NETWORK => {
                Some(<[u8; 4]>::decode(&mut input).map_err(|_| HintsfileError::UnexpectedEnd)?)
            }
            _ => return Err(HintsfileError::UnsupportedVersion(version)),
        };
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
        Ok(Hintsfile {
            network_magic,
            blocks,
        })
    }
}

#[derive(Debug)]
pub(crate) enum HintsfileWriteError {
    Io(std::io::Error),
    RangeMismatch,
}

impl From<std::io::Error> for HintsfileWriteError {
    fn from(error: std::io::Error) -> HintsfileWriteError {
        HintsfileWriteError::Io(error)
    }
}

#[derive(Debug)]
pub(crate) struct HintsfileWriteSummary<W> {
    pub(crate) writer: W,
    pub(crate) bytes_written: u64,
    pub(crate) sha256: [u8; 32],
    pub(crate) unspent_outputs: u64,
}

#[derive(Debug)]
struct HashedWriter<W: std::io::Write> {
    writer: std::io::BufWriter<W>,
    sha256: bitcoin_hashes::sha256::HashEngine,
    bytes_written: u64,
}

impl<W: std::io::Write> HashedWriter<W> {
    fn new(writer: W) -> HashedWriter<W> {
        HashedWriter {
            writer: std::io::BufWriter::with_capacity(HINTSFILE_WRITE_BUFFER_BYTES, writer),
            sha256: bitcoin_hashes::sha256::Hash::engine(),
            bytes_written: 0,
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        use std::io::Write;
        assert!(!bytes.is_empty());
        self.writer.write_all(bytes)?;
        self.sha256.input(bytes);
        self.bytes_written = self
            .bytes_written
            .checked_add(u64::try_from(bytes.len()).expect("usize fits in u64"))
            .expect("hintsfile byte count fits in u64");
        Ok(())
    }

    fn finish(mut self) -> Result<(W, u64, [u8; 32]), std::io::Error> {
        use std::io::Write;
        assert!(
            self.bytes_written >= u64::try_from(HINTSFILE_HEADER_SIZE).expect("usize fits in u64")
        );
        self.writer.flush()?;
        let writer = self
            .writer
            .into_inner()
            .map_err(|error| error.into_error())?;
        let sha256 = bitcoin_hashes::sha256::Hash::from_engine(self.sha256).to_byte_array();
        Ok((writer, self.bytes_written, sha256))
    }
}

#[derive(Debug)]
pub(crate) struct HintsfileFileWriter<W: std::io::Write> {
    out: HashedWriter<W>,
    stop_height: u32,
    blocks_written: u32,
    expected_first: u64,
    total_unspent: u64,
    unspent_offsets: Vec<u64>,
    record_buf: Vec<u8>,
}

impl<W: std::io::Write> HintsfileFileWriter<W> {
    #[cfg(test)]
    pub(crate) fn new(
        writer: W,
        stop_height: u32,
    ) -> Result<HintsfileFileWriter<W>, std::io::Error> {
        Self::new_with_network(writer, None, stop_height)
    }

    pub(crate) fn new_for_network(
        writer: W,
        network_magic: [u8; 4],
        stop_height: u32,
    ) -> Result<HintsfileFileWriter<W>, std::io::Error> {
        Self::new_with_network(writer, Some(network_magic), stop_height)
    }

    fn new_with_network(
        writer: W,
        network_magic: Option<[u8; 4]>,
        stop_height: u32,
    ) -> Result<HintsfileFileWriter<W>, std::io::Error> {
        assert!(stop_height <= HINTSFILE_HEIGHT_MAX);
        let expected_header_size = if network_magic.is_some() {
            HINTSFILE_NETWORK_HEADER_SIZE
        } else {
            HINTSFILE_HEADER_SIZE
        };
        let mut header = Vec::with_capacity(expected_header_size);
        HINTSFILE_MAGIC.encode(&mut header);
        match network_magic {
            None => {
                HINTSFILE_VERSION.encode(&mut header);
            }
            Some(magic) => {
                HINTSFILE_VERSION_NETWORK.encode(&mut header);
                magic.encode(&mut header);
            }
        }
        stop_height.encode(&mut header);
        assert_eq!(header.len(), expected_header_size);
        let mut out = HashedWriter::new(writer);
        out.write_all(&header)?;
        assert_eq!(
            out.bytes_written,
            u64::try_from(expected_header_size).expect("usize fits in u64")
        );
        Ok(HintsfileFileWriter {
            out,
            stop_height,
            blocks_written: 0,
            expected_first: 0,
            total_unspent: 0,
            unspent_offsets: Vec::new(),
            record_buf: Vec::new(),
        })
    }

    pub(crate) fn push_block(
        &mut self,
        bitset: &SpentBitset,
        block: BlockOutRange,
    ) -> Result<(), HintsfileWriteError> {
        if self.blocks_written >= self.stop_height {
            return Err(HintsfileWriteError::RangeMismatch);
        }
        if block.first_out_num() != self.expected_first {
            return Err(HintsfileWriteError::RangeMismatch);
        }
        let next_first = block.end_out_num();
        if next_first > bitset.len() {
            return Err(HintsfileWriteError::RangeMismatch);
        }
        self.unspent_offsets.clear();
        bitset.unspent_offsets_in_block(block, &mut self.unspent_offsets);
        assert!(self.unspent_offsets.len() <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
        let record = EliasFano::from_sorted(&self.unspent_offsets)
            .expect("block unspent offsets are sorted and bounded");
        self.record_buf.clear();
        record.encode(&mut self.record_buf);
        assert!(!self.record_buf.is_empty());
        assert!(self.record_buf.len() <= HINTSFILE_BLOCK_RECORD_BYTES_MAX);
        self.out.write_all(&self.record_buf)?;
        self.expected_first = next_first;
        self.total_unspent = self
            .total_unspent
            .checked_add(u64::try_from(record.len()).expect("usize fits in u64"))
            .expect("unspent output count fits in u64");
        self.blocks_written += 1;
        assert!(self.total_unspent <= bitset.len());
        assert!(self.blocks_written <= self.stop_height);
        Ok(())
    }

    pub(crate) fn finish(
        self,
        bitset: &SpentBitset,
    ) -> Result<HintsfileWriteSummary<W>, HintsfileWriteError> {
        if self.blocks_written != self.stop_height
            || self.expected_first != bitset.len()
            || self.total_unspent != bitset.unspent_count()
        {
            return Err(HintsfileWriteError::RangeMismatch);
        }
        assert!(self.total_unspent <= bitset.len());
        let (writer, bytes_written, sha256) = self.out.finish()?;
        assert!(bytes_written >= u64::try_from(HINTSFILE_HEADER_SIZE).expect("usize fits in u64"));
        Ok(HintsfileWriteSummary {
            writer,
            bytes_written,
            sha256,
            unspent_outputs: self.total_unspent,
        })
    }
}

#[derive(Debug)]
pub(crate) enum HintsfileIoError {
    Io(std::io::Error),
    Hintsfile(HintsfileError),
}

impl std::fmt::Display for HintsfileIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HintsfileIoError::Io(error) => write!(f, "hintsfile I/O error: {error}"),
            HintsfileIoError::Hintsfile(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for HintsfileIoError {}

impl From<std::io::Error> for HintsfileIoError {
    fn from(error: std::io::Error) -> HintsfileIoError {
        HintsfileIoError::Io(error)
    }
}

impl From<HintsfileError> for HintsfileIoError {
    fn from(error: HintsfileError) -> HintsfileIoError {
        HintsfileIoError::Hintsfile(error)
    }
}

fn read_exact_hints<R: std::io::Read>(
    reader: &mut R,
    out: &mut [u8],
) -> Result<(), HintsfileIoError> {
    match reader.read_exact(out) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(HintsfileError::UnexpectedEnd.into())
        }
        Err(error) => Err(HintsfileIoError::Io(error)),
    }
}

fn read_compact_u64_hints<R: std::io::Read>(
    reader: &mut R,
    height: u32,
) -> Result<u64, HintsfileIoError> {
    let mut prefix = [0u8; 1];
    match reader.read_exact(&mut prefix) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(HintsfileError::BlockRecord {
                height,
                error: EliasFanoError::UnexpectedEnd,
            }
            .into());
        }
        Err(error) => return Err(HintsfileIoError::Io(error)),
    }
    let first = prefix[0];
    let mut buf = [0u8; 9];
    buf[0] = first;
    let total = match first {
        0..=0xfc => 1,
        0xfd => 3,
        0xfe => 5,
        0xff => 9,
    };
    if total > 1 {
        match reader.read_exact(&mut buf[1..total]) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(HintsfileError::BlockRecord {
                    height,
                    error: EliasFanoError::UnexpectedEnd,
                }
                .into());
            }
            Err(error) => return Err(HintsfileIoError::Io(error)),
        }
    }
    let mut slice = &buf[..total];
    let value = read_compact_u64(&mut slice).map_err(|error| HintsfileError::BlockRecord {
        height,
        error: EliasFanoError::from(error),
    })?;
    assert!(slice.is_empty());
    Ok(value)
}

pub(crate) struct HintsfileFileReader<R: std::io::BufRead> {
    reader: R,
    network_magic: Option<[u8; 4]>,
    stop_height: u32,
    blocks_read: u32,
    failed: bool,
}

impl<R: std::io::BufRead> HintsfileFileReader<R> {
    pub(crate) fn open(mut reader: R) -> Result<HintsfileFileReader<R>, HintsfileIoError> {
        let mut prefix = [0u8; 5];
        read_exact_hints(&mut reader, &mut prefix)?;
        let mut slice = prefix.as_slice();
        let magic = <[u8; 4]>::decode(&mut slice).expect("fixed header has magic");
        if magic != HINTSFILE_MAGIC {
            return Err(HintsfileError::InvalidMagic(magic).into());
        }
        let version = u8::decode(&mut slice).expect("fixed header has version");
        assert!(slice.is_empty());
        let network_magic = match version {
            HINTSFILE_VERSION => None,
            HINTSFILE_VERSION_NETWORK => {
                let mut net = [0u8; 4];
                read_exact_hints(&mut reader, &mut net)?;
                Some(net)
            }
            _ => return Err(HintsfileError::UnsupportedVersion(version).into()),
        };
        let mut height_bytes = [0u8; 4];
        read_exact_hints(&mut reader, &mut height_bytes)?;
        let stop_height = u32::from_le_bytes(height_bytes);
        if stop_height > HINTSFILE_HEIGHT_MAX {
            return Err(HintsfileError::HeightTooLarge(u64::from(stop_height)).into());
        }
        Ok(HintsfileFileReader {
            reader,
            network_magic,
            stop_height,
            blocks_read: 0,
            failed: false,
        })
    }

    pub(crate) fn network_magic(&self) -> Option<[u8; 4]> {
        self.network_magic
    }

    pub(crate) fn stop_height(&self) -> u32 {
        self.stop_height
    }

    pub(crate) fn finish_eof(mut self) -> Result<(), HintsfileIoError> {
        assert!(!self.failed);
        assert_eq!(self.blocks_read, self.stop_height);
        let remaining = self.reader.fill_buf().map_err(|error| {
            self.failed = true;
            HintsfileIoError::Io(error)
        })?;
        if !remaining.is_empty() {
            self.failed = true;
            return Err(HintsfileError::TrailingData.into());
        }
        Ok(())
    }

    pub(crate) fn next_block_hints(&mut self) -> Result<Option<EliasFano>, HintsfileIoError> {
        assert!(!self.failed);
        if self.blocks_read == self.stop_height {
            let remaining = self.reader.fill_buf().map_err(|error| {
                self.failed = true;
                HintsfileIoError::Io(error)
            })?;
            if !remaining.is_empty() {
                self.failed = true;
                return Err(HintsfileError::TrailingData.into());
            }
            return Ok(None);
        }
        let height = self.blocks_read + 1;
        let result = self.read_record(height);
        match result {
            Ok(record) => {
                self.blocks_read = height;
                assert!(self.blocks_read <= self.stop_height);
                Ok(Some(record))
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        }
    }

    fn read_record(&mut self, height: u32) -> Result<EliasFano, HintsfileIoError> {
        let count_u64 = read_compact_u64_hints(&mut self.reader, height)?;
        if count_u64 == 0 {
            return Ok(EliasFano::empty());
        }
        if count_u64 > u64::try_from(ELIAS_FANO_COUNT_MAX).expect("usize fits in u64") {
            return Err(HintsfileError::BlockRecord {
                height,
                error: EliasFanoError::CountTooLarge(count_u64),
            }
            .into());
        }
        let count = usize::try_from(count_u64).expect("bounded count fits in usize");
        let count_nz = std::num::NonZeroUsize::new(count).expect("count is nonzero");
        let max_value = read_compact_u64_hints(&mut self.reader, height)?;
        let layout = elias_fano_bit_layouts(count, max_value);
        let low_byte_len = layout.low_bit_count.div_ceil(8);
        let high_byte_len = layout.high_bit_count.div_ceil(8);
        let mut low_bits = vec![0u8; low_byte_len];
        let mut high_bits = vec![0u8; high_byte_len];
        for buf in [&mut low_bits, &mut high_bits] {
            if buf.is_empty() {
                continue;
            }
            match self.reader.read_exact(buf) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(HintsfileError::BlockRecord {
                        height,
                        error: EliasFanoError::UnexpectedEnd,
                    }
                    .into());
                }
                Err(error) => return Err(HintsfileIoError::Io(error)),
            }
        }
        if !trailing_padding_is_zero(&low_bits, layout.low_bit_count)
            || !trailing_padding_is_zero(&high_bits, layout.high_bit_count)
        {
            return Err(HintsfileError::BlockRecord {
                height,
                error: EliasFanoError::NonZeroPadding,
            }
            .into());
        }
        let ones: usize = high_bits
            .iter()
            .map(|byte| usize::try_from(byte.count_ones()).expect("u32 fits in usize"))
            .sum();
        if ones != count {
            return Err(HintsfileError::BlockRecord {
                height,
                error: EliasFanoError::HighBitsCountMismatch {
                    expected: count,
                    actual: ones,
                },
            }
            .into());
        }
        validate_elias_fano_values(count, max_value, layout.low_width, &low_bits, &high_bits)
            .map_err(|error| HintsfileError::BlockRecord { height, error })?;
        assert!(!high_bits.is_empty());
        Ok(EliasFano(Some(NonEmptyEliasFano {
            count: count_nz,
            max_value,
            low_width: layout.low_width,
            low_bits,
            high_bits,
        })))
    }
}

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

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SwiftSyncSalt([u8; 32]);

impl SwiftSyncSalt {
    pub fn random() -> Result<SwiftSyncSalt, std::io::Error> {
        crate::addrman::random_secret_key().map(SwiftSyncSalt)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) const fn from_bytes(bytes: [u8; 32]) -> SwiftSyncSalt {
        SwiftSyncSalt(bytes)
    }

    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for SwiftSyncSalt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SwiftSyncSalt([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NonZeroAccumulatorError;

impl std::fmt::Display for NonZeroAccumulatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "swiftsync accumulator is nonzero at completion")
    }
}

impl std::error::Error for NonZeroAccumulatorError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwiftSyncFinishError {
    NonZeroAccumulator,
    DuplicateHintedOutPoint,
}

impl From<NonZeroAccumulatorError> for SwiftSyncFinishError {
    fn from(_: NonZeroAccumulatorError) -> SwiftSyncFinishError {
        SwiftSyncFinishError::NonZeroAccumulator
    }
}

impl std::fmt::Display for SwiftSyncFinishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SwiftSyncFinishError::NonZeroAccumulator => {
                write!(f, "{NonZeroAccumulatorError}")
            }
            SwiftSyncFinishError::DuplicateHintedOutPoint => {
                write!(f, "swiftsync hinted coin set contains a duplicate outpoint")
            }
        }
    }
}

impl std::error::Error for SwiftSyncFinishError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpentCoinError {
    ZeroHeight,
    HeightTooLarge(u32),
    InvalidAmount(crate::transaction::TransactionError),
    ScriptTooLarge(usize),
    UnspendableScript,
}

impl std::fmt::Display for SpentCoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpentCoinError::ZeroHeight => write!(f, "spent coin height is zero"),
            SpentCoinError::HeightTooLarge(height) => {
                write!(f, "spent coin height {height} exceeds {COIN_HEIGHT_MAX}")
            }
            SpentCoinError::InvalidAmount(error) => {
                write!(f, "spent coin has invalid amount: {error}")
            }
            SpentCoinError::ScriptTooLarge(length) => {
                write!(
                    f,
                    "spent coin script length {length} exceeds {}",
                    crate::script::SCRIPT_SIZE_MAX
                )
            }
            SpentCoinError::UnspendableScript => {
                write!(f, "spent coin script is unspendable")
            }
        }
    }
}

impl std::error::Error for SpentCoinError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpentCoin {
    output: crate::transaction::SpendableOutput,
    height: std::num::NonZeroU32,
    is_coinbase: bool,
}

impl SpentCoin {
    pub(crate) fn new(
        output: crate::transaction::SpendableOutput,
        height: std::num::NonZeroU32,
        is_coinbase: bool,
    ) -> Result<SpentCoin, SpentCoinError> {
        if height.get() > COIN_HEIGHT_MAX {
            return Err(SpentCoinError::HeightTooLarge(height.get()));
        }
        Ok(SpentCoin {
            output,
            height,
            is_coinbase,
        })
    }

    pub(crate) fn from_raw(
        value: i64,
        script_pubkey: Vec<u8>,
        height: u32,
        is_coinbase: bool,
    ) -> Result<SpentCoin, SpentCoinError> {
        let amount = crate::transaction::Amount::from_satoshis(value)
            .map_err(SpentCoinError::InvalidAmount)?;
        if script_pubkey.len() > crate::script::SCRIPT_SIZE_MAX {
            return Err(SpentCoinError::ScriptTooLarge(script_pubkey.len()));
        }
        let script = crate::transaction::SpendableScript::new(script_pubkey)
            .map_err(|_| SpentCoinError::UnspendableScript)?;
        let height = std::num::NonZeroU32::new(height).ok_or(SpentCoinError::ZeroHeight)?;
        SpentCoin::new(
            crate::transaction::SpendableOutput::new(amount, script),
            height,
            is_coinbase,
        )
    }

    pub(crate) fn from_forest_coin(
        coin: &crate::utxo_forest::ForestCoin,
    ) -> Result<SpentCoin, SpentCoinError> {
        SpentCoin::new(coin.output().clone(), coin.height(), coin.is_coinbase())
    }

    pub(crate) fn into_forest_coin(
        self,
        out_num: crate::utxo_forest::OutNum,
    ) -> crate::utxo_forest::ForestCoin {
        crate::utxo_forest::ForestCoin::from_output(
            self.output,
            self.height,
            self.is_coinbase,
            out_num,
        )
    }

    pub(crate) fn output(&self) -> &crate::transaction::SpendableOutput {
        &self.output
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn value(&self) -> crate::transaction::Amount {
        self.output.value()
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn script_pubkey(&self) -> &crate::transaction::SpendableScript {
        self.output.script_pubkey()
    }

    pub(crate) fn height(&self) -> std::num::NonZeroU32 {
        assert!(self.height.get() <= COIN_HEIGHT_MAX);
        self.height
    }

    pub(crate) fn is_coinbase(&self) -> bool {
        self.is_coinbase
    }
}

impl crate::utxo::CoinView for SpentCoin {
    fn output(&self) -> &crate::transaction::SpendableOutput {
        SpentCoin::output(self)
    }

    fn height(&self) -> std::num::NonZeroU32 {
        SpentCoin::height(self)
    }

    fn is_coinbase(&self) -> bool {
        SpentCoin::is_coinbase(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HintedCoin {
    outpoint: crate::transaction::NonNullOutPoint,
    coin: SpentCoin,
    output_index: u32,
}

impl HintedCoin {
    #[cfg(test)]
    pub(crate) fn outpoint(&self) -> crate::transaction::NonNullOutPoint {
        self.outpoint
    }

    #[cfg(test)]
    pub(crate) fn coin(&self) -> &SpentCoin {
        &self.coin
    }

    #[cfg(test)]
    pub(crate) fn output(&self) -> &crate::transaction::SpendableOutput {
        self.coin.output()
    }

    #[cfg(test)]
    pub(crate) fn value(&self) -> crate::transaction::Amount {
        self.coin.value()
    }

    #[cfg(test)]
    pub(crate) fn script_pubkey(&self) -> &crate::transaction::SpendableScript {
        self.coin.script_pubkey()
    }

    #[cfg(test)]
    pub(crate) fn height(&self) -> std::num::NonZeroU32 {
        self.coin.height()
    }

    #[cfg(test)]
    pub(crate) fn is_coinbase(&self) -> bool {
        self.coin.is_coinbase()
    }

    #[cfg(test)]
    pub(crate) fn output_index(&self) -> u32 {
        self.output_index
    }

    pub(crate) fn into_forest_entry(
        self,
        first_out_num: u64,
    ) -> Result<
        (
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        ),
        crate::utxo::ConnectError,
    > {
        let raw_out_num = first_out_num
            .checked_add(u64::from(self.output_index))
            .ok_or(crate::utxo::ConnectError::OutNumOverflow)?;
        let out_num = crate::utxo_forest::OutNum::new(raw_out_num)
            .ok_or(crate::utxo::ConnectError::OutNumOverflow)?;
        Ok((self.outpoint, self.coin.into_forest_coin(out_num)))
    }

    #[cfg(test)]
    pub(crate) fn into_snapshot_coin(self) -> SnapshotCoin {
        let raw = self.outpoint.outpoint();
        let amount = u64::try_from(self.coin.value().satoshis()).expect("Amount is non-negative");
        SnapshotCoin::from_parts(
            raw.txid,
            raw.vout,
            self.coin.height(),
            self.coin.is_coinbase(),
            amount,
            self.coin.output.script_pubkey().clone(),
        )
        .expect("HintedCoin satisfies SnapshotCoin invariants")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckedSwiftSyncBlock {
    position: crate::chain::BlockPosition,
    fees: crate::transaction::Amount,
    hinted_coins: Vec<HintedCoin>,
    external_spend_outpoints: Vec<crate::transaction::NonNullOutPoint>,
}

impl CheckedSwiftSyncBlock {
    #[cfg(any(test, fuzzing))]
    pub(crate) fn position(&self) -> crate::chain::BlockPosition {
        self.position
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn fees(&self) -> crate::transaction::Amount {
        self.fees
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn hinted_coins(&self) -> &[HintedCoin] {
        &self.hinted_coins
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn into_hinted_coins(self) -> Vec<HintedCoin> {
        self.hinted_coins
    }

    pub(crate) fn into_ingest_parts(
        self,
    ) -> (Vec<HintedCoin>, Vec<crate::transaction::NonNullOutPoint>) {
        let _ = (self.position, self.fees);
        (self.hinted_coins, self.external_spend_outpoints)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SwiftSyncBlockError {
    BlockHeightTooLarge(usize),
    DuplicateHintIndex(u64),
    HintIndexOutOfRange {
        index: u64,
        outputs_count: u32,
    },
    HintedUnspendableOutput {
        index: u64,
    },
    HintedOutputSpentInBlock {
        index: u64,
    },
    SameBlockOutOfOrderSpend,
    MissingSpentCoin,
    ExtraSpentCoins {
        expected: usize,
        provided: usize,
    },
    SpentCoinHeightNotBelowBlock {
        coin_height: std::num::NonZeroU32,
        block_height: std::num::NonZeroU32,
    },
    Consensus(crate::utxo::ConnectError),
}

impl std::fmt::Display for SwiftSyncBlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SwiftSyncBlockError::BlockHeightTooLarge(height) => {
                write!(f, "block height {height} exceeds {COIN_HEIGHT_MAX}")
            }
            SwiftSyncBlockError::DuplicateHintIndex(index) => {
                write!(f, "block hints repeat output index {index}")
            }
            SwiftSyncBlockError::HintIndexOutOfRange {
                index,
                outputs_count,
            } => {
                write!(
                    f,
                    "block hint index {index} is out of range for {outputs_count} outputs"
                )
            }
            SwiftSyncBlockError::HintedUnspendableOutput { index } => {
                write!(f, "block hint marks unspendable output {index} as unspent")
            }
            SwiftSyncBlockError::HintedOutputSpentInBlock { index } => {
                write!(
                    f,
                    "block hint marks output {index} as unspent, but the block spends it"
                )
            }
            SwiftSyncBlockError::SameBlockOutOfOrderSpend => {
                write!(
                    f,
                    "transaction spends an output from the same block at or after its own position"
                )
            }
            SwiftSyncBlockError::MissingSpentCoin => {
                write!(
                    f,
                    "spent coins input ended before all block inputs were resolved"
                )
            }
            SwiftSyncBlockError::ExtraSpentCoins { expected, provided } => {
                write!(
                    f,
                    "provided {provided} spent coins, but the block spends {expected}"
                )
            }
            SwiftSyncBlockError::SpentCoinHeightNotBelowBlock {
                coin_height,
                block_height,
            } => {
                write!(
                    f,
                    "spent coin height {} is not below block height {}",
                    coin_height.get(),
                    block_height.get()
                )
            }
            SwiftSyncBlockError::Consensus(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SwiftSyncBlockError {}

enum BlockCoinSlot {
    Unspent(SpentCoin),
    Hinted { index: u64 },
    Spent,
}

enum ResolvedBlockSpend<'a> {
    IntraBlock(crate::transaction::NonNullOutPoint),
    External {
        outpoint: crate::transaction::NonNullOutPoint,
        coin: &'a SpentCoin,
    },
}

struct BlockOutputsBuilder<'a> {
    height: std::num::NonZeroU32,
    output_index: u64,
    hints_iter: std::iter::Peekable<EliasFanoIter<'a>>,
    coins: std::collections::HashMap<crate::transaction::NonNullOutPoint, BlockCoinSlot>,
    hinted_coins: Vec<HintedCoin>,
}

impl<'a> BlockOutputsBuilder<'a> {
    fn new(
        height: std::num::NonZeroU32,
        hints: &'a EliasFano,
        outputs_count: usize,
        inputs_count: usize,
    ) -> BlockOutputsBuilder<'a> {
        assert!(height.get() <= COIN_HEIGHT_MAX);
        assert!(outputs_count >= 1);
        assert!(outputs_count <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
        assert!(inputs_count <= crate::transaction::TX_INPUTS_COUNT_MAX);
        assert!(hints.len() <= outputs_count);
        BlockOutputsBuilder {
            height,
            output_index: 0,
            hints_iter: hints.iter().peekable(),
            coins: std::collections::HashMap::with_capacity(outputs_count + inputs_count),
            hinted_coins: Vec::with_capacity(hints.len()),
        }
    }

    fn add_outputs(
        &mut self,
        txid: bitcoin_hashes::sha256d::Hash,
        outputs: &crate::transaction::CheckedOutputs,
        is_coinbase: bool,
    ) -> Result<(), SwiftSyncBlockError> {
        let start_output_index = self.output_index;
        for (vout, output) in (0u32..).zip(outputs.iter()) {
            let current_index = self.output_index;
            self.output_index += 1;
            let hinted_index = if self.hints_iter.peek() == Some(&current_index) {
                let consumed = self.hints_iter.next();
                assert_eq!(consumed, Some(current_index));
                Some(current_index)
            } else {
                None
            };
            let crate::transaction::CheckedOutput::Spendable(spendable) = output else {
                if let Some(index) = hinted_index {
                    return Err(SwiftSyncBlockError::HintedUnspendableOutput { index });
                }
                continue;
            };
            let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout);
            if self.coins.contains_key(&outpoint) {
                return Err(SwiftSyncBlockError::Consensus(
                    crate::utxo::ConnectError::DuplicateTxId,
                ));
            }
            let coin = SpentCoin::new(spendable.clone(), self.height, is_coinbase)
                .expect("block height fits in COIN_HEIGHT_MAX");
            let slot = match hinted_index {
                Some(index) => {
                    let output_index =
                        u32::try_from(index).expect("validated block output index fits in u32");
                    self.hinted_coins.push(HintedCoin {
                        outpoint,
                        coin,
                        output_index,
                    });
                    BlockCoinSlot::Hinted { index }
                }
                None => BlockCoinSlot::Unspent(coin),
            };
            let previous = self.coins.insert(outpoint, slot);
            assert!(previous.is_none());
        }
        assert_eq!(
            self.output_index - start_output_index,
            u64::try_from(outputs.len().get()).expect("outputs len fits in u64")
        );
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SwiftSyncAccumulator {
    salt: SwiftSyncSalt,
    limbs: [u64; 4],
}

impl std::fmt::Debug for SwiftSyncAccumulator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SwiftSyncAccumulator")
            .field("salt", &self.salt)
            .field("limbs", &self.limbs)
            .finish()
    }
}

impl SwiftSyncAccumulator {
    pub fn new(salt: SwiftSyncSalt) -> SwiftSyncAccumulator {
        SwiftSyncAccumulator {
            salt,
            limbs: [0; 4],
        }
    }

    pub fn random() -> Result<SwiftSyncAccumulator, std::io::Error> {
        Ok(SwiftSyncAccumulator::new(SwiftSyncSalt::random()?))
    }

    pub fn fork_empty(&self) -> SwiftSyncAccumulator {
        SwiftSyncAccumulator::new(self.salt)
    }

    #[cfg(test)]
    pub(crate) fn salt(&self) -> [u8; 32] {
        *self.salt.as_bytes()
    }

    #[cfg(test)]
    pub(crate) fn limbs(&self) -> [u64; 4] {
        self.limbs
    }

    #[cfg(test)]
    pub(crate) fn to_le_bytes(self) -> [u8; 32] {
        limbs_to_le_bytes(self.limbs)
    }

    pub fn is_zero(&self) -> bool {
        self.limbs == [0; 4]
    }

    pub fn finish(self) -> Result<(), NonZeroAccumulatorError> {
        if self.is_zero() {
            Ok(())
        } else {
            Err(NonZeroAccumulatorError)
        }
    }

    fn hash_raw_parts(
        &self,
        txid: bitcoin_hashes::sha256d::Hash,
        vout: u32,
        height: std::num::NonZeroU32,
        is_coinbase: bool,
        amount: u64,
        script_bytes: &[u8],
    ) -> [u64; 4] {
        assert!(!crate::transaction::OutPoint { txid, vout }.is_null());
        assert!(height.get() <= COIN_HEIGHT_MAX);
        assert!(amount <= crate::coin_compression::MONEY_MAX_SATOSHIS);
        assert!(script_bytes.len() <= crate::script::SCRIPT_SIZE_MAX);
        let script_len_u64 = u64::try_from(script_bytes.len()).expect("usize fits in u64");
        let mut engine = bitcoin_hashes::sha256::Hash::engine();
        engine.input(self.salt.as_bytes());
        engine.input(&height.get().to_le_bytes());
        engine.input(&[u8::from(is_coinbase)]);
        engine.input(&script_len_u64.to_le_bytes());
        engine.input(script_bytes);
        engine.input(&amount.to_le_bytes());
        engine.input(txid.as_byte_array());
        engine.input(&vout.to_le_bytes());
        let digest = bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array();
        limbs_from_le_bytes(digest)
    }

    fn add_digest(&mut self, digest: [u64; 4]) {
        let before = self.limbs;
        self.limbs = add_limbs(before, digest);
        assert_eq!(sub_limbs(self.limbs, digest), before);
    }

    fn sub_digest(&mut self, digest: [u64; 4]) {
        let before = self.limbs;
        self.limbs = sub_limbs(before, digest);
        assert_eq!(add_limbs(self.limbs, digest), before);
    }

    fn add_coin_parts(
        &mut self,
        outpoint: crate::transaction::NonNullOutPoint,
        height: std::num::NonZeroU32,
        is_coinbase: bool,
        output: &crate::transaction::SpendableOutput,
    ) {
        let raw = outpoint.outpoint();
        let amount = u64::try_from(output.value().satoshis()).expect("Amount is non-negative");
        let digest = self.hash_raw_parts(
            raw.txid,
            raw.vout,
            height,
            is_coinbase,
            amount,
            output.script_pubkey().as_slice(),
        );
        self.add_digest(digest);
    }

    fn sub_coin_parts(
        &mut self,
        outpoint: crate::transaction::NonNullOutPoint,
        height: std::num::NonZeroU32,
        is_coinbase: bool,
        output: &crate::transaction::SpendableOutput,
    ) {
        let raw = outpoint.outpoint();
        let amount = u64::try_from(output.value().satoshis()).expect("Amount is non-negative");
        let digest = self.hash_raw_parts(
            raw.txid,
            raw.vout,
            height,
            is_coinbase,
            amount,
            output.script_pubkey().as_slice(),
        );
        self.sub_digest(digest);
    }

    #[cfg(test)]
    pub(crate) fn hash_coin(&self, coin: &SnapshotCoin) -> [u64; 4] {
        self.hash_raw_parts(
            coin.txid,
            coin.vout,
            coin.height,
            coin.is_coinbase,
            coin.amount,
            coin.script_pubkey.as_slice(),
        )
    }

    #[cfg(test)]
    pub(crate) fn add_coin(&mut self, coin: &SnapshotCoin) {
        let digest = self.hash_coin(coin);
        self.add_digest(digest);
    }

    #[cfg(test)]
    pub(crate) fn sub_coin(&mut self, coin: &SnapshotCoin) {
        let digest = self.hash_coin(coin);
        self.sub_digest(digest);
    }

    pub fn merge(&mut self, other: &SwiftSyncAccumulator) {
        assert_eq!(self.salt, other.salt);
        let before = self.limbs;
        self.limbs = add_limbs(before, other.limbs);
        assert_eq!(sub_limbs(self.limbs, other.limbs), before);
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn check_block(
        &mut self,
        block: &crate::block::CheckedBlock,
        spent_coins: &[SpentCoin],
        hints: &EliasFano,
        ancestor_median_time_past: impl Fn(usize) -> u32,
        script_pool: &mut crate::script_pool::ScriptPool,
    ) -> Result<CheckedSwiftSyncBlock, SwiftSyncBlockError> {
        let (checked, delta) = self.check_block_delta(
            block,
            spent_coins,
            hints,
            ancestor_median_time_past,
            script_pool,
        )?;
        self.merge(&delta);
        Ok(checked)
    }

    pub(crate) fn check_block_delta(
        &self,
        block: &crate::block::CheckedBlock,
        spent_coins: &[SpentCoin],
        hints: &EliasFano,
        ancestor_median_time_past: impl Fn(usize) -> u32,
        script_pool: &mut crate::script_pool::ScriptPool,
    ) -> Result<(CheckedSwiftSyncBlock, SwiftSyncAccumulator), SwiftSyncBlockError> {
        let position = block.position();
        let height = position.height();
        assert_eq!(
            ancestor_median_time_past(height.get() - 1),
            position.prev_median_time_past()
        );
        let height_u32 = std::num::NonZeroU32::try_from(height)
            .ok()
            .filter(|h| h.get() <= COIN_HEIGHT_MAX)
            .ok_or(SwiftSyncBlockError::BlockHeightTooLarge(height.get()))?;

        let outputs_count = block.outputs_count();
        let outputs_count_u64 = u64::from(outputs_count);
        let mut prev_hint: Option<u64> = None;
        for index in hints.iter() {
            if let Some(prev) = prev_hint {
                assert!(index >= prev);
                if index == prev {
                    return Err(SwiftSyncBlockError::DuplicateHintIndex(index));
                }
            }
            if index >= outputs_count_u64 {
                return Err(SwiftSyncBlockError::HintIndexOutOfRange {
                    index,
                    outputs_count,
                });
            }
            prev_hint = Some(index);
        }

        let coinbase = block.coinbase();
        let rest = block.rest();
        let coinbase_txid = coinbase.txid();
        let mut block_txids = std::collections::HashMap::with_capacity(1 + rest.len());
        let inserted = block_txids.insert(coinbase_txid, 0usize);
        assert!(inserted.is_none());
        for (tx_index, transaction) in rest.iter().enumerate() {
            block_txids
                .entry(transaction.txid())
                .or_insert(tx_index + 1);
        }

        let outputs_count_usize =
            usize::try_from(outputs_count).expect("block output count fits in usize");
        let inputs_count: usize = rest
            .iter()
            .map(|transaction| transaction.inputs_count().get())
            .sum();
        assert!(inputs_count <= crate::transaction::TX_INPUTS_COUNT_MAX);

        let mut builder =
            BlockOutputsBuilder::new(height_u32, hints, outputs_count_usize, inputs_count);
        builder.add_outputs(coinbase_txid, coinbase.outputs(), true)?;

        let mut session = script_pool.begin_session();
        let mut validation = crate::utxo::BlockValidation::new(block, &mut session);
        let mut spent_cursor: usize = 0;
        let mut external_spends: Vec<(crate::transaction::NonNullOutPoint, &SpentCoin)> =
            Vec::with_capacity(spent_coins.len().min(inputs_count));
        let mut tx_spends: Vec<ResolvedBlockSpend<'_>> = Vec::new();

        for (tx_index, transaction) in rest.iter().enumerate() {
            let current_tx_pos = tx_index + 1;
            tx_spends.clear();
            let resolved = transaction.try_resolve_inputs(|previous_output| {
                if let Some(&creator_tx_pos) = block_txids.get(&previous_output.outpoint().txid) {
                    if creator_tx_pos >= current_tx_pos {
                        return Err(SwiftSyncBlockError::SameBlockOutOfOrderSpend);
                    }
                    match builder.coins.get(&previous_output) {
                        Some(BlockCoinSlot::Unspent(coin)) => {
                            tx_spends.push(ResolvedBlockSpend::IntraBlock(previous_output));
                            Ok(coin)
                        }
                        Some(BlockCoinSlot::Hinted { index }) => {
                            Err(SwiftSyncBlockError::HintedOutputSpentInBlock { index: *index })
                        }
                        Some(BlockCoinSlot::Spent) | None => Err(SwiftSyncBlockError::Consensus(
                            crate::utxo::ConnectError::MissingInputs,
                        )),
                    }
                } else {
                    if matches!(
                        builder.coins.get(&previous_output),
                        Some(BlockCoinSlot::Spent)
                    ) {
                        return Err(SwiftSyncBlockError::Consensus(
                            crate::utxo::ConnectError::MissingInputs,
                        ));
                    }
                    let spent_coin = spent_coins
                        .get(spent_cursor)
                        .ok_or(SwiftSyncBlockError::MissingSpentCoin)?;
                    spent_cursor += 1;
                    if spent_coin.height().get() >= height_u32.get() {
                        return Err(SwiftSyncBlockError::SpentCoinHeightNotBelowBlock {
                            coin_height: spent_coin.height(),
                            block_height: height_u32,
                        });
                    }
                    tx_spends.push(ResolvedBlockSpend::External {
                        outpoint: previous_output,
                        coin: spent_coin,
                    });
                    Ok(spent_coin)
                }
            })?;

            validation
                .check_transaction(tx_index, resolved, &ancestor_median_time_past)
                .map_err(SwiftSyncBlockError::Consensus)?;

            assert_eq!(tx_spends.len(), transaction.inputs_count().get());
            for spend in tx_spends.drain(..) {
                match spend {
                    ResolvedBlockSpend::IntraBlock(outpoint) => {
                        let previous = builder.coins.insert(outpoint, BlockCoinSlot::Spent);
                        assert!(matches!(previous, Some(BlockCoinSlot::Unspent(_))));
                    }
                    ResolvedBlockSpend::External { outpoint, coin } => {
                        let previous = builder.coins.insert(outpoint, BlockCoinSlot::Spent);
                        assert!(previous.is_none());
                        external_spends.push((outpoint, coin));
                    }
                }
            }

            builder.add_outputs(transaction.txid(), transaction.outputs(), false)?;
        }

        assert_eq!(builder.output_index, outputs_count_u64);
        assert!(builder.hints_iter.peek().is_none());
        assert_eq!(builder.hinted_coins.len(), hints.len());
        assert_eq!(external_spends.len(), spent_cursor);
        assert!(spent_cursor <= inputs_count);
        assert!(spent_cursor <= spent_coins.len());
        if spent_cursor != spent_coins.len() {
            return Err(SwiftSyncBlockError::ExtraSpentCoins {
                expected: spent_cursor,
                provided: spent_coins.len(),
            });
        }

        let fees = validation
            .finish()
            .map_err(SwiftSyncBlockError::Consensus)?;
        if session.has_failure_before(1) {
            let failure = session
                .finish()
                .expect_err("has_failure_before(1) guarantees script session failure");
            assert_eq!(failure.block_index, 0);
            return Err(SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::Script(failure.error),
            ));
        }

        let mut block_acc = self.fork_empty();
        let coins_len = builder.coins.len();
        let mut unspent_slots_count: usize = 0;
        let mut hinted_slots_count: usize = 0;
        let mut spent_slots_count: usize = 0;
        for (outpoint, slot) in builder.coins {
            match slot {
                BlockCoinSlot::Unspent(coin) => {
                    unspent_slots_count += 1;
                    block_acc.add_coin_parts(
                        outpoint,
                        coin.height(),
                        coin.is_coinbase(),
                        coin.output(),
                    );
                }
                BlockCoinSlot::Hinted { .. } => {
                    hinted_slots_count += 1;
                }
                BlockCoinSlot::Spent => {
                    spent_slots_count += 1;
                }
            }
        }
        assert_eq!(
            unspent_slots_count + hinted_slots_count + spent_slots_count,
            coins_len
        );
        assert_eq!(hinted_slots_count, hints.len());
        assert_eq!(spent_slots_count, inputs_count);
        assert!(coins_len <= outputs_count_usize + spent_cursor);
        let mut external_spend_outpoints = Vec::with_capacity(external_spends.len());
        for (outpoint, coin) in external_spends {
            external_spend_outpoints.push(outpoint);
            block_acc.sub_coin_parts(outpoint, coin.height(), coin.is_coinbase(), coin.output());
        }
        if let Some(prior_height) = crate::chainparams::bip30_repeat_prior_height(position) {
            for (vout, output) in (0u32..).zip(coinbase.outputs().iter()) {
                if let crate::transaction::CheckedOutput::Spendable(spendable) = output {
                    let outpoint =
                        crate::transaction::NonNullOutPoint::from_txid_vout(coinbase_txid, vout);
                    block_acc.sub_coin_parts(outpoint, prior_height, true, spendable);
                }
            }
        }
        assert_eq!(external_spend_outpoints.len(), spent_coins.len());

        session.finish().map_err(|failure| {
            assert_eq!(failure.block_index, 0);
            SwiftSyncBlockError::Consensus(crate::utxo::ConnectError::Script(failure.error))
        })?;

        Ok((
            CheckedSwiftSyncBlock {
                position,
                fees,
                hinted_coins: builder.hinted_coins,
                external_spend_outpoints,
            },
            block_acc,
        ))
    }
}

#[cfg(any(test, fuzzing))]
pub(crate) fn finalize_hinted_coins(
    accumulator: SwiftSyncAccumulator,
    hinted_coins: impl IntoIterator<Item = HintedCoin>,
) -> Result<
    std::collections::BTreeMap<crate::transaction::NonNullOutPoint, SpentCoin>,
    SwiftSyncFinishError,
> {
    accumulator.finish()?;
    let mut coins = std::collections::BTreeMap::new();
    let mut inserted_count: usize = 0;
    for hinted in hinted_coins {
        if coins.insert(hinted.outpoint, hinted.coin).is_some() {
            return Err(SwiftSyncFinishError::DuplicateHintedOutPoint);
        }
        inserted_count += 1;
        assert_eq!(coins.len(), inserted_count);
    }
    assert_eq!(coins.len(), inserted_count);
    Ok(coins)
}

const ALL_NETWORKS: [crate::chainparams::Network; 4] = [
    crate::chainparams::Network::Mainnet,
    crate::chainparams::Network::Testnet4,
    crate::chainparams::Network::Signet,
    crate::chainparams::Network::Regtest,
];

const _: () = match ALL_NETWORKS[0] {
    crate::chainparams::Network::Mainnet
    | crate::chainparams::Network::Testnet4
    | crate::chainparams::Network::Signet
    | crate::chainparams::Network::Regtest
    | crate::chainparams::Network::CustomSignet(_) => {}
};

fn network_from_magic(
    magic: [u8; crate::chainparams::MAGIC_SIZE],
) -> Option<crate::chainparams::Network> {
    ALL_NETWORKS
        .into_iter()
        .find(|&network| network.magic() == magic)
}

const VARINT_U32_BYTES_MAX: usize = 5;

pub(crate) fn vout_varint_order(lhs: u32, rhs: u32) -> std::cmp::Ordering {
    let (lhs_bytes, lhs_len) = crate::coin_compression::encode_varint_array(u64::from(lhs));
    let (rhs_bytes, rhs_len) = crate::coin_compression::encode_varint_array(u64::from(rhs));
    assert!(lhs_len <= VARINT_U32_BYTES_MAX);
    assert!(rhs_len <= VARINT_U32_BYTES_MAX);
    lhs_bytes[..lhs_len].cmp(&rhs_bytes[..rhs_len])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotHeader {
    network: crate::chainparams::Network,
    base_blockhash: bitcoin_hashes::sha256d::Hash,
    coins_count: u64,
}

impl SnapshotHeader {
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

    pub(crate) fn network(&self) -> crate::chainparams::Network {
        self.network
    }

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SnapshotCoin {
    txid: bitcoin_hashes::sha256d::Hash,
    vout: u32,
    height: std::num::NonZeroU32,
    is_coinbase: bool,
    amount: u64,
    script_pubkey: crate::transaction::SpendableScript,
}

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
        if amount > crate::coin_compression::MONEY_MAX_SATOSHIS {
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

    pub(crate) fn from_parts(
        txid: bitcoin_hashes::sha256d::Hash,
        vout: u32,
        height: std::num::NonZeroU32,
        is_coinbase: bool,
        amount: u64,
        script_pubkey: crate::transaction::SpendableScript,
    ) -> Result<SnapshotCoin, SnapshotError> {
        let outpoint = crate::transaction::OutPoint { txid, vout };
        if outpoint.is_null() {
            return Err(SnapshotError::NullOutPoint);
        }
        if height.get() > COIN_HEIGHT_MAX {
            return Err(SnapshotError::CoinHeightTooLarge(height.get()));
        }
        if amount > crate::coin_compression::MONEY_MAX_SATOSHIS {
            return Err(SnapshotError::AmountOutOfRange(amount));
        }
        Ok(SnapshotCoin {
            txid,
            vout,
            height,
            is_coinbase,
            amount,
            script_pubkey,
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

    pub(crate) fn is_coinbase(&self) -> bool {
        self.is_coinbase
    }

    pub(crate) fn amount(&self) -> u64 {
        self.amount
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn script_pubkey(&self) -> &[u8] {
        self.script_pubkey.as_slice()
    }

    pub(crate) fn into_spendable_script(self) -> crate::transaction::SpendableScript {
        self.script_pubkey
    }
}

fn encode_snapshot_group(
    txid: bitcoin_hashes::sha256d::Hash,
    group: &[SnapshotCoin],
    out: &mut Vec<u8>,
) -> Result<(), SnapshotError> {
    assert!(!group.is_empty());
    txid.encode(out);
    write_compact_u64(out, u64::try_from(group.len()).expect("usize fits in u64"));
    for coin in group {
        assert_eq!(coin.txid, txid);
        assert!(coin.height.get() <= COIN_HEIGHT_MAX);
        write_compact_u64(out, u64::from(coin.vout));
        let code = (coin.height.get() << 1) + u32::from(coin.is_coinbase);
        crate::coin_compression::encode_varint(out, u64::from(code));
        let compressed_amount = crate::coin_compression::compress_amount(coin.amount)?;
        crate::coin_compression::encode_varint(out, compressed_amount);
        crate::coin_compression::compress_script(coin.script_pubkey.as_slice(), out)?;
    }
    Ok(())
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
        encode_snapshot_group(group[0].txid, group, out)?;
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) enum SnapshotIoError {
    Snapshot(SnapshotError),
    Io(std::io::Error),
}

impl std::fmt::Display for SnapshotIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnapshotIoError::Snapshot(error) => write!(f, "{error}"),
            SnapshotIoError::Io(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SnapshotIoError {}

impl From<SnapshotError> for SnapshotIoError {
    fn from(error: SnapshotError) -> SnapshotIoError {
        SnapshotIoError::Snapshot(error)
    }
}

impl From<std::io::Error> for SnapshotIoError {
    fn from(error: std::io::Error) -> SnapshotIoError {
        SnapshotIoError::Io(error)
    }
}

pub(crate) struct SnapshotFileWriter<W: std::io::Write> {
    writer: W,
    expected_coins: u64,
    written_coins: u64,
    prev_txid: Option<bitcoin_hashes::sha256d::Hash>,
    current_txid: Option<bitcoin_hashes::sha256d::Hash>,
    group: Vec<SnapshotCoin>,
    buf: Vec<u8>,
}

impl<W: std::io::Write> SnapshotFileWriter<W> {
    pub(crate) fn new(
        mut writer: W,
        header: SnapshotHeader,
    ) -> Result<SnapshotFileWriter<W>, SnapshotIoError> {
        let mut header_bytes = Vec::with_capacity(SNAPSHOT_HEADER_SIZE);
        header.encode(&mut header_bytes);
        writer.write_all(&header_bytes)?;
        Ok(SnapshotFileWriter {
            writer,
            expected_coins: header.coins_count(),
            written_coins: 0,
            prev_txid: None,
            current_txid: None,
            group: Vec::new(),
            buf: Vec::with_capacity(4096),
        })
    }

    pub(crate) fn push_coin(&mut self, coin: SnapshotCoin) -> Result<(), SnapshotIoError> {
        let txid = coin.txid();
        if let Some(current) = self.current_txid
            && current != txid
        {
            self.flush_group()?;
        }
        self.current_txid = Some(txid);
        self.group.push(coin);
        Ok(())
    }

    fn flush_group(&mut self) -> Result<(), SnapshotIoError> {
        let Some(txid) = self.current_txid.take() else {
            return Ok(());
        };
        if let Some(previous) = self.prev_txid
            && txid.as_byte_array() <= previous.as_byte_array()
        {
            return Err(SnapshotError::UnsortedOrDuplicateTxid.into());
        }
        if self.group.len() > 1 {
            self.group
                .sort_by(|lhs, rhs| vout_varint_order(lhs.vout(), rhs.vout()));
            for [lhs, rhs] in self.group.array_windows() {
                if vout_varint_order(lhs.vout(), rhs.vout()) != std::cmp::Ordering::Less {
                    return Err(SnapshotError::UnsortedOrDuplicateVout.into());
                }
            }
        }
        let group_len = u64::try_from(self.group.len()).expect("usize fits in u64");
        assert!(group_len >= 1);
        let next_written = self
            .written_coins
            .checked_add(group_len)
            .ok_or(SnapshotError::CoinCountMismatch)?;
        if next_written > self.expected_coins {
            return Err(SnapshotError::CoinCountMismatch.into());
        }
        self.buf.clear();
        encode_snapshot_group(txid, &self.group, &mut self.buf)?;
        self.writer.write_all(&self.buf)?;
        self.written_coins = next_written;
        self.prev_txid = Some(txid);
        self.group.clear();
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<W, SnapshotIoError> {
        self.flush_group()?;
        if self.written_coins != self.expected_coins {
            return Err(SnapshotError::CoinCountMismatch.into());
        }
        assert!(self.group.is_empty());
        assert!(self.current_txid.is_none());
        self.writer.flush()?;
        Ok(self.writer)
    }
}

fn read_exact_or_unexpected_end<R: std::io::Read>(
    reader: &mut R,
    out: &mut [u8],
) -> Result<(), SnapshotIoError> {
    match reader.read_exact(out) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(SnapshotError::UnexpectedEnd.into())
        }
        Err(error) => Err(SnapshotIoError::Io(error)),
    }
}

fn ensure_eof<R: std::io::Read>(reader: &mut R) -> Result<(), SnapshotIoError> {
    let mut trailing = [0u8; 1];
    match reader.read_exact(&mut trailing) {
        Ok(()) => Err(SnapshotError::TrailingData.into()),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(()),
        Err(error) => Err(SnapshotIoError::Io(error)),
    }
}

const COMPACT_U64_BYTES_MAX: usize = 9;

const FILL_BUF_EINTR_RETRIES_MAX: usize = 64;

const _: () = assert!(COMPACT_U64_BYTES_MAX == crate::serialize::compact_u64_length(u64::MAX));
const _: () = assert!(FILL_BUF_EINTR_RETRIES_MAX >= 1);

fn with_fill_buf_retry<R: std::io::BufRead, T>(
    reader: &mut R,
    f: impl FnOnce(&[u8]) -> Result<T, SnapshotIoError>,
) -> Result<T, SnapshotIoError> {
    for _ in 0..FILL_BUF_EINTR_RETRIES_MAX {
        match reader.fill_buf() {
            Ok(buf) => return f(buf),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(SnapshotIoError::Io(error)),
        }
    }
    let buf = reader.fill_buf()?;
    f(buf)
}

enum CompactU64Read {
    Complete {
        value: u64,
        consumed: std::num::NonZeroUsize,
    },
    Partial {
        buffered: std::num::NonZeroUsize,
        total: usize,
    },
}

fn read_compact_u64_from_reader<R: std::io::BufRead>(
    reader: &mut R,
) -> Result<u64, SnapshotIoError> {
    let mut bytes = [0u8; COMPACT_U64_BYTES_MAX];
    let outcome = with_fill_buf_retry(reader, |buf| {
        let Some(&first) = buf.first() else {
            return Err(SnapshotError::UnexpectedEnd.into());
        };
        let total = match first {
            0..=0xfc => 1,
            0xfd => 3,
            0xfe => 5,
            0xff => COMPACT_U64_BYTES_MAX,
        };
        assert!(total <= COMPACT_U64_BYTES_MAX);
        if buf.len() >= total {
            let mut slice = &buf[..total];
            let value = read_compact_u64(&mut slice).map_err(SnapshotError::from)?;
            assert!(slice.is_empty());
            let consumed =
                std::num::NonZeroUsize::new(total).expect("compact size length is non-zero");
            return Ok(CompactU64Read::Complete { value, consumed });
        }
        let buffered = std::num::NonZeroUsize::new(buf.len()).expect("buffer contains prefix byte");
        assert!(buffered.get() < total);
        bytes[..buffered.get()].copy_from_slice(buf);
        Ok(CompactU64Read::Partial { buffered, total })
    })?;
    match outcome {
        CompactU64Read::Complete { value, consumed } => {
            reader.consume(consumed.get());
            Ok(value)
        }
        CompactU64Read::Partial { buffered, total } => {
            assert!(buffered.get() < total);
            assert!(total <= COMPACT_U64_BYTES_MAX);
            reader.consume(buffered.get());
            read_exact_or_unexpected_end(reader, &mut bytes[buffered.get()..total])?;
            let mut slice = &bytes[..total];
            let value = read_compact_u64(&mut slice).map_err(SnapshotError::from)?;
            assert!(slice.is_empty());
            Ok(value)
        }
    }
}

enum VarIntRead {
    Complete {
        value: u64,
        consumed: std::num::NonZeroUsize,
    },
    Partial {
        buffered: std::num::NonZeroUsize,
    },
}

enum VarIntChunk {
    Complete { consumed: std::num::NonZeroUsize },
    More { consumed: std::num::NonZeroUsize },
}

fn read_varint_from_reader<R: std::io::BufRead>(reader: &mut R) -> Result<u64, SnapshotIoError> {
    let mut bytes = [0u8; crate::coin_compression::VARINT_BYTES_MAX];
    let outcome = with_fill_buf_retry(reader, |buf| {
        let Some(buffered) = std::num::NonZeroUsize::new(buf.len()) else {
            return Err(SnapshotError::UnexpectedEnd.into());
        };
        let mut slice = buf;
        match crate::coin_compression::decode_varint(&mut slice) {
            Ok(value) => {
                let consumed = std::num::NonZeroUsize::new(buf.len() - slice.len())
                    .expect("varint consumes at least one byte");
                assert!(consumed.get() <= crate::coin_compression::VARINT_BYTES_MAX);
                return Ok(VarIntRead::Complete { value, consumed });
            }
            Err(crate::coin_compression::CompressionError::UnexpectedEnd) => {}
            Err(error) => return Err(SnapshotError::from(error).into()),
        }
        assert!(buffered.get() < crate::coin_compression::VARINT_BYTES_MAX);
        bytes[..buffered.get()].copy_from_slice(buf);
        Ok(VarIntRead::Partial { buffered })
    })?;
    let mut len = match outcome {
        VarIntRead::Complete { value, consumed } => {
            reader.consume(consumed.get());
            return Ok(value);
        }
        VarIntRead::Partial { buffered } => {
            reader.consume(buffered.get());
            buffered.get()
        }
    };
    for _ in 1..crate::coin_compression::VARINT_BYTES_MAX {
        if len == crate::coin_compression::VARINT_BYTES_MAX {
            break;
        }
        assert!(len >= 1);
        assert!(len < crate::coin_compression::VARINT_BYTES_MAX);
        let chunk_outcome = with_fill_buf_retry(reader, |chunk| {
            if chunk.is_empty() {
                return Err(SnapshotError::UnexpectedEnd.into());
            }
            let remaining = crate::coin_compression::VARINT_BYTES_MAX - len;
            let take = chunk.len().min(remaining);
            for (offset, &byte) in chunk[..take].iter().enumerate() {
                bytes[len + offset] = byte;
                if (byte & 0x80) == 0 {
                    let consumed =
                        std::num::NonZeroUsize::new(offset + 1).expect("offset + 1 is non-zero");
                    return Ok(VarIntChunk::Complete { consumed });
                }
            }
            let consumed =
                std::num::NonZeroUsize::new(take).expect("non-empty chunk and remaining");
            Ok(VarIntChunk::More { consumed })
        })?;
        match chunk_outcome {
            VarIntChunk::Complete { consumed } => {
                reader.consume(consumed.get());
                len += consumed.get();
                assert!(len <= crate::coin_compression::VARINT_BYTES_MAX);
                let mut slice = &bytes[..len];
                let value = crate::coin_compression::decode_varint(&mut slice)
                    .map_err(SnapshotError::from)?;
                assert!(slice.is_empty());
                return Ok(value);
            }
            VarIntChunk::More { consumed } => {
                reader.consume(consumed.get());
                len += consumed.get();
                assert!(len <= crate::coin_compression::VARINT_BYTES_MAX);
            }
        }
    }
    assert_eq!(len, crate::coin_compression::VARINT_BYTES_MAX);
    Err(SnapshotError::VarIntOverflow.into())
}

enum ScriptPayloadRead {
    Complete {
        script: Vec<u8>,
        consumed: std::num::NonZeroUsize,
    },
    PartialStack {
        buffered: std::num::NonZeroUsize,
    },
    PartialScratch {
        buffered: std::num::NonZeroUsize,
    },
}

fn read_compressed_script_from_reader<R: std::io::BufRead>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
) -> Result<Vec<u8>, SnapshotIoError> {
    let tag = read_varint_from_reader(reader)?;
    let kind = crate::coin_compression::CompressedScriptKind::from_code(tag)
        .map_err(SnapshotError::from)?;
    let payload_len = kind.payload_len();
    assert!(payload_len <= crate::script::SCRIPT_SIZE_MAX);
    let Some(payload_len_nz) = std::num::NonZeroUsize::new(payload_len) else {
        let script = crate::coin_compression::decompress_script_payload(kind, &[])
            .map_err(SnapshotError::from)?;
        assert!(script.is_empty());
        return Ok(script);
    };
    let mut stack_buf = [0u8; crate::coin_compression::SPECIAL_SCRIPT_PAYLOAD_SIZE_MAX];
    let outcome = with_fill_buf_retry(reader, |buf| {
        let Some(buffered) = std::num::NonZeroUsize::new(buf.len()) else {
            return Err(SnapshotError::UnexpectedEnd.into());
        };
        if buffered.get() >= payload_len_nz.get() {
            let script = crate::coin_compression::decompress_script_payload(
                kind,
                &buf[..payload_len_nz.get()],
            )
            .map_err(SnapshotError::from)?;
            return Ok(ScriptPayloadRead::Complete {
                script,
                consumed: payload_len_nz,
            });
        }
        assert!(buffered.get() < payload_len_nz.get());
        if payload_len_nz.get() <= stack_buf.len() {
            stack_buf[..buffered.get()].copy_from_slice(buf);
            Ok(ScriptPayloadRead::PartialStack { buffered })
        } else {
            scratch.clear();
            scratch.resize(payload_len_nz.get(), 0);
            scratch[..buffered.get()].copy_from_slice(buf);
            Ok(ScriptPayloadRead::PartialScratch { buffered })
        }
    })?;
    let script = match outcome {
        ScriptPayloadRead::Complete { script, consumed } => {
            reader.consume(consumed.get());
            script
        }
        ScriptPayloadRead::PartialStack { buffered } => {
            assert!(buffered.get() < payload_len_nz.get());
            assert!(payload_len_nz.get() <= stack_buf.len());
            reader.consume(buffered.get());
            read_exact_or_unexpected_end(
                reader,
                &mut stack_buf[buffered.get()..payload_len_nz.get()],
            )?;
            crate::coin_compression::decompress_script_payload(
                kind,
                &stack_buf[..payload_len_nz.get()],
            )
            .map_err(SnapshotError::from)?
        }
        ScriptPayloadRead::PartialScratch { buffered } => {
            assert!(buffered.get() < payload_len_nz.get());
            assert_eq!(scratch.len(), payload_len_nz.get());
            reader.consume(buffered.get());
            read_exact_or_unexpected_end(
                reader,
                &mut scratch[buffered.get()..payload_len_nz.get()],
            )?;
            crate::coin_compression::decompress_script_payload(kind, scratch.as_slice())
                .map_err(SnapshotError::from)?
        }
    };
    assert!(script.len() <= crate::script::SCRIPT_SIZE_MAX);
    Ok(script)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SnapshotFailure {
    Snapshot(SnapshotError),
    Io(std::io::ErrorKind),
}

impl SnapshotFailure {
    fn from_io_error(error: &SnapshotIoError) -> SnapshotFailure {
        match error {
            SnapshotIoError::Snapshot(snapshot_error) => SnapshotFailure::Snapshot(*snapshot_error),
            SnapshotIoError::Io(io_error) => SnapshotFailure::Io(io_error.kind()),
        }
    }

    fn into_io_error(self) -> SnapshotIoError {
        match self {
            SnapshotFailure::Snapshot(error) => SnapshotIoError::Snapshot(error),
            SnapshotFailure::Io(kind) => SnapshotIoError::Io(std::io::Error::from(kind)),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum SnapshotFileReaderState {
    Reading {
        prev_txid: Option<bitcoin_hashes::sha256d::Hash>,
        coins_remaining: std::num::NonZeroU64,
    },
    Done,
    Failed {
        failure: SnapshotFailure,
        coins_remaining: std::num::NonZeroU64,
    },
}

impl SnapshotFileReaderState {
    const fn coins_remaining(self) -> u64 {
        match self {
            SnapshotFileReaderState::Reading {
                coins_remaining, ..
            }
            | SnapshotFileReaderState::Failed {
                coins_remaining, ..
            } => coins_remaining.get(),
            SnapshotFileReaderState::Done => 0,
        }
    }
}

pub(crate) struct SnapshotFileReader<R: std::io::BufRead> {
    header: SnapshotHeader,
    reader: R,
    state: SnapshotFileReaderState,
    scratch: Vec<u8>,
}

impl<R: std::io::BufRead> SnapshotFileReader<R> {
    pub(crate) fn open(mut reader: R) -> Result<SnapshotFileReader<R>, SnapshotIoError> {
        let mut header_bytes = [0u8; SNAPSHOT_HEADER_SIZE];
        read_exact_or_unexpected_end(&mut reader, &mut header_bytes)?;
        let mut slice = header_bytes.as_slice();
        let header = SnapshotHeader::decode(&mut slice)?;
        assert!(slice.is_empty());
        assert!(header.coins_count <= SNAPSHOT_COINS_COUNT_MAX);
        let state = match std::num::NonZeroU64::new(header.coins_count) {
            None => {
                ensure_eof(&mut reader)?;
                SnapshotFileReaderState::Done
            }
            Some(coins_remaining) => SnapshotFileReaderState::Reading {
                prev_txid: None,
                coins_remaining,
            },
        };
        Ok(SnapshotFileReader {
            header,
            reader,
            state,
            scratch: Vec::with_capacity(64),
        })
    }

    pub(crate) fn header(&self) -> SnapshotHeader {
        self.header
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn coins_remaining(&self) -> u64 {
        self.state.coins_remaining()
    }

    pub(crate) fn next_txid_group(&mut self) -> Result<Option<Vec<SnapshotCoin>>, SnapshotIoError> {
        match self.state {
            SnapshotFileReaderState::Done => Ok(None),
            SnapshotFileReaderState::Failed {
                failure,
                coins_remaining,
            } => {
                assert!(coins_remaining.get() <= self.header.coins_count);
                Err(failure.into_io_error())
            }
            SnapshotFileReaderState::Reading {
                prev_txid,
                coins_remaining,
            } => {
                assert!(coins_remaining.get() <= self.header.coins_count);
                match self.read_next_txid_group(prev_txid, coins_remaining) {
                    Ok((group, next_state)) => {
                        let group_len_u64 = u64::try_from(group.len()).expect("usize fits in u64");
                        assert!(group_len_u64 >= 1);
                        assert!(group_len_u64 <= coins_remaining.get());
                        self.state = next_state;
                        assert_eq!(
                            self.state.coins_remaining(),
                            coins_remaining.get() - group_len_u64
                        );
                        Ok(Some(group))
                    }
                    Err(error) => {
                        self.state = SnapshotFileReaderState::Failed {
                            failure: SnapshotFailure::from_io_error(&error),
                            coins_remaining,
                        };
                        Err(error)
                    }
                }
            }
        }
    }

    fn read_next_txid_group(
        &mut self,
        prev_txid: Option<bitcoin_hashes::sha256d::Hash>,
        coins_remaining: std::num::NonZeroU64,
    ) -> Result<(Vec<SnapshotCoin>, SnapshotFileReaderState), SnapshotIoError> {
        assert!(coins_remaining.get() <= SNAPSHOT_COINS_COUNT_MAX);
        let mut txid_bytes = [0u8; 32];
        read_exact_or_unexpected_end(&mut self.reader, &mut txid_bytes)?;
        let txid = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
        if let Some(previous) = prev_txid
            && txid.as_byte_array() <= previous.as_byte_array()
        {
            return Err(SnapshotError::UnsortedOrDuplicateTxid.into());
        }
        let group_count_raw = read_compact_u64_from_reader(&mut self.reader)?;
        let group_count =
            std::num::NonZeroU64::new(group_count_raw).ok_or(SnapshotError::EmptyTxidGroup)?;
        if group_count > coins_remaining {
            return Err(SnapshotError::CoinCountMismatch.into());
        }
        let count_usize =
            usize::try_from(group_count.get()).expect("bounded group count fits in usize");
        let mut group = Vec::with_capacity(count_usize.min(SNAPSHOT_GROUP_INITIAL_CAPACITY_MAX));
        let mut last_vout: Option<u32> = None;
        for _ in 0..group_count.get() {
            let vout_u64 = read_compact_u64_from_reader(&mut self.reader)?;
            let vout =
                u32::try_from(vout_u64).map_err(|_| SnapshotError::VoutOutOfRange(vout_u64))?;
            if let Some(prev_vout) = last_vout
                && vout_varint_order(vout, prev_vout) != std::cmp::Ordering::Greater
            {
                return Err(SnapshotError::UnsortedOrDuplicateVout.into());
            }
            last_vout = Some(vout);
            let code_u64 = read_varint_from_reader(&mut self.reader)?;
            let code =
                u32::try_from(code_u64).map_err(|_| SnapshotError::CoinCodeOverflow(code_u64))?;
            let is_coinbase = (code & 1) != 0;
            let height =
                std::num::NonZeroU32::new(code >> 1).ok_or(SnapshotError::ZeroCoinHeight)?;
            let compressed_amount = read_varint_from_reader(&mut self.reader)?;
            let amount = crate::coin_compression::decompress_amount(compressed_amount)
                .map_err(SnapshotError::from)?;
            let script_pubkey =
                read_compressed_script_from_reader(&mut self.reader, &mut self.scratch)?;
            let coin = SnapshotCoin::new(txid, vout, height, is_coinbase, amount, script_pubkey)?;
            group.push(coin);
        }
        assert_eq!(group.len(), count_usize);
        let next_state = match std::num::NonZeroU64::new(coins_remaining.get() - group_count.get())
        {
            None => {
                ensure_eof(&mut self.reader)?;
                SnapshotFileReaderState::Done
            }
            Some(next_coins_remaining) => SnapshotFileReaderState::Reading {
                prev_txid: Some(txid),
                coins_remaining: next_coins_remaining,
            },
        };
        Ok((group, next_state))
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const _: () = assert!(usize::BITS >= u32::BITS);
    const _: () = assert!(usize::BITS <= u64::BITS);

    pub(crate) fn first_u64(data: &[u8]) -> u64 {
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
            assert!(values.is_sorted());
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

        let Ok(mut reader) = super::SnapshotFileReader::open(data) else {
            return;
        };
        let header = reader.header();
        let mut coins = Vec::new();
        let mut expected_remaining = header.coins_count();
        let mut prev_txid: Option<bitcoin_hashes::sha256d::Hash> = None;
        let mut slice_result: Option<Result<Vec<super::SnapshotCoin>, super::SnapshotError>> = None;
        for _ in 0..=data.len() {
            assert_eq!(reader.coins_remaining(), expected_remaining);
            match reader.next_txid_group() {
                Ok(Some(group)) => {
                    assert!(!group.is_empty());
                    let group_txid = group[0].txid();
                    if let Some(previous) = prev_txid {
                        assert!(group_txid.as_byte_array() > previous.as_byte_array());
                    }
                    prev_txid = Some(group_txid);
                    let group_len_u64 = u64::try_from(group.len()).expect("usize fits in u64");
                    assert!(group_len_u64 <= expected_remaining);
                    expected_remaining -= group_len_u64;
                    for coin in group {
                        assert_eq!(coin.txid(), group_txid);
                        assert!(coin.height().get() <= super::COIN_HEIGHT_MAX);
                        assert!(coin.amount() <= crate::coin_compression::MONEY_MAX_SATOSHIS);
                        assert!(coin.script_pubkey().len() <= crate::script::SCRIPT_SIZE_MAX);
                        let outpoint = crate::transaction::OutPoint {
                            txid: coin.txid(),
                            vout: coin.vout(),
                        };
                        assert!(!outpoint.is_null());
                        coins.push(coin);
                    }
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
                    let Ok(mut reparsed_reader) =
                        super::SnapshotFileReader::open(reencoded.as_slice())
                    else {
                        panic!("reencoded snapshot must open");
                    };
                    assert_eq!(reparsed_reader.header(), header);
                    let mut reparsed_coins = Vec::with_capacity(coins.len());
                    for _ in 0..=coins.len() {
                        match reparsed_reader.next_txid_group() {
                            Ok(Some(group)) => reparsed_coins.extend(group),
                            Ok(None) => break,
                            Err(error) => panic!("reencoded snapshot failed: {error}"),
                        }
                    }
                    assert!(matches!(reparsed_reader.next_txid_group(), Ok(None)));
                    assert_eq!(reparsed_coins, coins);
                    let mut reencoded_second = Vec::new();
                    assert_eq!(
                        super::encode_snapshot(header, &reparsed_coins, &mut reencoded_second),
                        Ok(())
                    );
                    assert_eq!(reencoded_second, reencoded);
                    slice_result = Some(Ok(coins));
                    break;
                }
                Err(super::SnapshotIoError::Snapshot(error)) => {
                    assert_eq!(reader.coins_remaining(), expected_remaining);
                    assert!(matches!(
                        reader.next_txid_group(),
                        Err(super::SnapshotIoError::Snapshot(replayed)) if replayed == error
                    ));
                    slice_result = Some(Err(error));
                    break;
                }
                Err(super::SnapshotIoError::Io(error)) => {
                    panic!("in-memory slice reader must not fail with I/O error: {error}");
                }
            }
        }
        let expected_result = slice_result.expect("snapshot slice drain must terminate");

        let small_capacity = usize::from(data.last().copied().unwrap_or(0) % 37) + 1;
        let Ok(mut buffered_reader) = super::SnapshotFileReader::open(
            std::io::BufReader::with_capacity(small_capacity, data),
        ) else {
            panic!("small-capacity BufReader must open when slice opened");
        };
        assert_eq!(buffered_reader.header(), header);
        let mut buffered_coins = Vec::new();
        let mut buffered_result: Option<Result<Vec<super::SnapshotCoin>, super::SnapshotError>> =
            None;
        for _ in 0..=data.len() {
            match buffered_reader.next_txid_group() {
                Ok(Some(group)) => buffered_coins.extend(group),
                Ok(None) => {
                    buffered_result = Some(Ok(buffered_coins));
                    break;
                }
                Err(super::SnapshotIoError::Snapshot(error)) => {
                    buffered_result = Some(Err(error));
                    break;
                }
                Err(super::SnapshotIoError::Io(error)) => {
                    panic!("in-memory BufReader must not fail with I/O error: {error}");
                }
            }
        }
        assert_eq!(
            buffered_result.expect("small-capacity BufReader drain must terminate"),
            expected_result
        );
    }

    fn check_bspent_messages(data: &[u8]) {
        if let Ok(req) = crate::protocol::GetBlockSpent::from_bytes(data) {
            assert_eq!(req.to_bytes(), data);
        }
        if let Ok(reply) = crate::protocol::BlockSpent::from_bytes(data) {
            let mut reencoded = Vec::new();
            reply.encode(&mut reencoded);
            assert_eq!(reencoded, data);
        }
        if let Ok(not_found) = crate::protocol::NotFound::from_bytes(data) {
            let mut reencoded = Vec::new();
            crate::serialize::Encode::encode(&not_found, &mut reencoded);
            assert_eq!(reencoded, data);
        }
    }

    pub fn swiftsync(data: &[u8]) {
        check_compact_size(data);
        crate::coin_compression::fuzz::check_varint(data);
        crate::coin_compression::fuzz::check_amount(data);
        crate::coin_compression::fuzz::check_script(data);
        check_elias_fano(data);
        check_hintsfile(data);
        check_snapshot(data);
        check_bspent_messages(data);
    }

    const CHECK_EXTRA_BLOCKS_MAX: usize = 16;
    const CHECK_TXS_PER_BLOCK_MAX: usize = 4;
    const CHECK_INPUTS_PER_TX_MAX: usize = 2;
    const CHECK_LEGACY_SIGOPS_MAX: usize =
        crate::block::SIGOPS_COST_MAX / crate::transaction::WITNESS_SCALE_FACTOR;

    #[derive(Clone, Copy)]
    struct FuzzCoinInfo {
        value: crate::transaction::Amount,
        height: usize,
        is_coinbase: bool,
        script_kind: crate::utxo::fuzz::ScriptKind,
    }

    fn next_fuzz_byte(cursor: &mut &[u8]) -> u8 {
        match cursor.split_first() {
            Some((&byte, rest)) => {
                *cursor = rest;
                byte
            }
            None => 0,
        }
    }

    fn utxo_live_spent_coins(
        utxo: &crate::utxo::UtxoSet,
    ) -> std::collections::BTreeMap<crate::transaction::NonNullOutPoint, super::SpentCoin> {
        utxo.nursery_live_coins()
            .into_iter()
            .map(|(outpoint, coin)| {
                (
                    outpoint,
                    super::SpentCoin::from_forest_coin(&coin)
                        .expect("utxo live coin converts to SpentCoin"),
                )
            })
            .collect()
    }

    fn build_coinbase_only_block(
        network: crate::chainparams::Network,
        height: std::num::NonZeroUsize,
        prev_hash: bitcoin_hashes::sha256d::Hash,
        prev_mtp: u32,
        block_time: u32,
        nonce: u32,
        script_kind: crate::utxo::fuzz::ScriptKind,
    ) -> crate::block::CheckedBlock {
        let subsidy = crate::utxo::block_subsidy(network, height);
        let mut script_sig = crate::block::encode_bip34_height(height)
            .as_slice()
            .to_vec();
        script_sig.push(4);
        script_sig.extend_from_slice(&nonce.to_le_bytes());
        let mut coinbase_outputs = vec![crate::transaction::TxOut {
            value: subsidy.satoshis(),
            script_pubkey: script_kind.script_pubkey(),
        }];
        let allow_witness = height.get() >= network.segwit_height();
        let witness = if network.signet_challenge().is_some() && allow_witness {
            let reserved = [0u8; 32];
            let witness_root = crate::merkle::root(vec![[0u8; 32]]).hash;
            let commitment =
                bitcoin_hashes::sha256d::Hash::hash([witness_root, reserved].as_flattened());
            let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
            script.extend_from_slice(commitment.as_byte_array());
            coinbase_outputs.push(crate::transaction::TxOut {
                value: 0,
                script_pubkey: script,
            });
            crate::utxo::fuzz::encode_witness(&[&reserved])
        } else {
            crate::transaction::Witness::default()
        };
        let coinbase = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint::NULL,
                script_sig,
                sequence: u32::MAX,
                witness,
            }],
            coinbase_outputs,
            0,
        )
        .expect("valid coinbase");
        let merkle_root = crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash;
        let header = crate::block::BlockHeader {
            version: 4,
            prev: prev_hash,
            merkle_root,
            time: block_time,
            bits: network.genesis().bits,
            nonce,
        };
        let block = crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: Vec::new(),
            }),
        };
        let position = crate::chain::BlockPosition::new(network, height, header.hash(), prev_mtp);
        let checked = crate::block::PositionedBlock::new(block, position.position())
            .expect("matching header and time")
            .check()
            .expect("coinbase-only block passes checks");
        crate::block::CheckedBlock::from_checked(position, checked).expect("matching position")
    }

    fn verify_chain_with_swiftsync(
        blocks: &[(crate::block::CheckedBlock, Vec<super::SpentCoin>)],
        hints_per_block: &[super::EliasFano],
        median_times_past: &[u32],
        order: &[usize],
        worker_count: usize,
        salt: super::SwiftSyncSalt,
    ) -> Result<
        std::collections::BTreeMap<crate::transaction::NonNullOutPoint, super::SpentCoin>,
        Result<super::SwiftSyncBlockError, super::SwiftSyncFinishError>,
    > {
        assert_eq!(blocks.len(), hints_per_block.len());
        assert_eq!(order.len(), blocks.len());
        assert!(worker_count >= 1);
        let mut total = super::SwiftSyncAccumulator::new(salt);
        let mut all_hinted = Vec::new();
        let chunk_size = order.len().div_ceil(worker_count).max(1);
        for chunk in order.chunks(chunk_size) {
            let mut worker_acc = total.fork_empty();
            let mut pool = crate::script_pool::ScriptPool::single_thread();
            for &index in chunk {
                let (block, spent_coins) = &blocks[index];
                let checked = worker_acc
                    .check_block(
                        block,
                        spent_coins,
                        &hints_per_block[index],
                        |h| median_times_past[h],
                        &mut pool,
                    )
                    .map_err(Ok)?;
                assert_eq!(checked.position(), block.position());
                assert_eq!(checked.hinted_coins().len(), hints_per_block[index].len());
                assert!(checked.fees().satoshis() >= 0);
                all_hinted.extend(checked.into_hinted_coins());
            }
            total.merge(&worker_acc);
        }
        super::finalize_hinted_coins(total, all_hinted).map_err(Err)
    }

    #[derive(Default)]
    pub(crate) struct CheckFuzzStats {
        pub(crate) valid_chains: usize,
        pub(crate) valid_spends: usize,
        pub(crate) rejected_blocks_matched: usize,
        pub(crate) mutations_rejected: usize,
    }

    pub(crate) fn run_swiftsync_check(data: &[u8]) -> CheckFuzzStats {
        let mut stats = CheckFuzzStats::default();
        let mut cursor = data;
        let mode = next_fuzz_byte(&mut cursor);
        let network = match mode & 0x03 {
            0 => crate::chainparams::Network::Regtest,
            1 => crate::chainparams::Network::Testnet4,
            2 => crate::block::fuzz::op_true_signet(),
            _ => crate::chainparams::Network::Mainnet,
        };
        let bootstrap_blocks = if (mode & 0x04) != 0 {
            crate::utxo::COINBASE_MATURITY_BLOCKS + crate::utxo::fuzz::ScriptKind::COUNT
        } else {
            usize::from(next_fuzz_byte(&mut cursor) % 4) + 1
        };
        let extra_blocks =
            usize::from(next_fuzz_byte(&mut cursor) % (CHECK_EXTRA_BLOCKS_MAX as u8 + 1));

        let genesis = network.genesis();
        let mut headers = vec![genesis];
        let mut median_times_past = vec![genesis.time];
        let mut utxo = crate::utxo::UtxoSet::new_with_nursery_bytes_and_tracking(
            network,
            crate::utxo_forest::DEFAULT_NURSERY_BYTES_BUDGET,
            true,
        );
        let mut coin_kinds: std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            FuzzCoinInfo,
        > = std::collections::BTreeMap::new();
        let mut chain_blocks: Vec<(crate::block::CheckedBlock, Vec<super::SpentCoin>)> =
            Vec::with_capacity(bootstrap_blocks + extra_blocks);
        let mut tag: u32 = 1;

        for step in 0..bootstrap_blocks {
            let prev = *headers.last().expect("prev header exists");
            let prev_mtp = *median_times_past.last().expect("prev mtp exists");
            let height = std::num::NonZeroUsize::new(headers.len()).expect("height >= 1");
            let kind =
                crate::utxo::fuzz::ScriptKind::ALL[step % crate::utxo::fuzz::ScriptKind::COUNT];
            let block_time = prev.time.saturating_add(600).max(prev_mtp + 1);
            tag = tag.wrapping_add(1);
            let checked_block = build_coinbase_only_block(
                network,
                height,
                prev.hash(),
                prev_mtp,
                block_time,
                tag,
                kind,
            );
            utxo.connect_block(&checked_block, |h| median_times_past[h])
                .expect("bootstrap coinbase block connects");
            let cb_outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(
                checked_block.coinbase().txid(),
                0,
            );
            coin_kinds.insert(
                cb_outpoint,
                FuzzCoinInfo {
                    value: crate::utxo::block_subsidy(network, height),
                    height: height.get(),
                    is_coinbase: true,
                    script_kind: kind,
                },
            );
            headers.push(checked_block.header());
            median_times_past.push(crate::utxo::fuzz::median_time_past(&headers));
            chain_blocks.push((checked_block, Vec::new()));
        }

        for _ in 0..extra_blocks {
            let prev = *headers.last().expect("prev header exists");
            let prev_mtp = *median_times_past.last().expect("prev mtp exists");
            let height_usize = headers.len();
            let height = std::num::NonZeroUsize::new(height_usize).expect("height >= 1");
            let allow_witness = height_usize >= network.segwit_height();
            let time_delta = u32::from(next_fuzz_byte(&mut cursor)) * 16 + 1;
            let block_time = prev_mtp.saturating_add(time_delta);

            let tx_count =
                usize::from(next_fuzz_byte(&mut cursor) % (CHECK_TXS_PER_BLOCK_MAX as u8 + 1));
            let existing: Vec<(crate::transaction::NonNullOutPoint, FuzzCoinInfo)> =
                coin_kinds.iter().map(|(&k, &v)| (k, v)).collect();
            let mature: Vec<(crate::transaction::NonNullOutPoint, FuzzCoinInfo)> = existing
                .iter()
                .copied()
                .filter(|(_, info)| {
                    !info.is_coinbase
                        || height_usize - info.height >= crate::utxo::COINBASE_MATURITY_BLOCKS
                })
                .collect();
            let mut intra_block: Vec<(crate::transaction::NonNullOutPoint, FuzzCoinInfo)> =
                Vec::new();
            let mut spent_in_block = std::collections::BTreeSet::new();
            let mut rest = Vec::with_capacity(tx_count);
            let mut expected_fees: i64 = 0;

            for _ in 0..tx_count {
                let version = match next_fuzz_byte(&mut cursor) % 3 {
                    0 => 1,
                    1 => 2,
                    _ => u32::MAX,
                };
                let inputs_target = if next_fuzz_byte(&mut cursor).is_multiple_of(3) {
                    CHECK_INPUTS_PER_TX_MAX
                } else {
                    1
                };
                let mut tx_inputs = Vec::with_capacity(inputs_target);
                let mut total_in: i64 = 0;
                for _ in 0..inputs_target {
                    let source_byte = next_fuzz_byte(&mut cursor);
                    let allow_double = (source_byte & 0xf0) == 0xf0;
                    let chosen = match source_byte % 8 {
                        0 | 1 if !intra_block.is_empty() => {
                            let idx = usize::from(next_fuzz_byte(&mut cursor)) % intra_block.len();
                            Some(intra_block[idx])
                        }
                        7 => {
                            let b = next_fuzz_byte(&mut cursor);
                            let mut txid_bytes = [b; 32];
                            txid_bytes[0] = 0xfe;
                            txid_bytes[1] = 0xed;
                            let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(
                                bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes),
                                0,
                            );
                            if coin_kinds.contains_key(&outpoint) {
                                None
                            } else {
                                Some((
                                    outpoint,
                                    FuzzCoinInfo {
                                        value: crate::transaction::Amount::from_satoshis(
                                            crate::transaction::COIN,
                                        )
                                        .expect("1 BTC"),
                                        height: 1,
                                        is_coinbase: false,
                                        script_kind: crate::utxo::fuzz::ScriptKind::OpTrue,
                                    },
                                ))
                            }
                        }
                        6 if !existing.is_empty() => {
                            let idx = usize::from(next_fuzz_byte(&mut cursor)) % existing.len();
                            Some(existing[idx])
                        }
                        _ if !mature.is_empty() => {
                            let idx = usize::from(next_fuzz_byte(&mut cursor)) % mature.len();
                            Some(mature[idx])
                        }
                        _ if !existing.is_empty() => {
                            let idx = usize::from(next_fuzz_byte(&mut cursor)) % existing.len();
                            Some(existing[idx])
                        }
                        _ => None,
                    };
                    let Some((outpoint, info)) = chosen else {
                        continue;
                    };
                    if tx_inputs
                        .iter()
                        .any(|input: &crate::utxo::fuzz::InputPlan| input.outpoint == outpoint)
                    {
                        continue;
                    }
                    if !allow_double && spent_in_block.contains(&outpoint) {
                        continue;
                    }
                    let seq_byte = next_fuzz_byte(&mut cursor);
                    let sequence = match seq_byte % 8 {
                        0..=2 => u32::MAX,
                        3 => crate::transaction::SEQUENCE_LOCK_TIME_DISABLE_FLAG | 0xffff,
                        4 => u32::from(next_fuzz_byte(&mut cursor) % 4),
                        5 => {
                            crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG
                                | u32::from(next_fuzz_byte(&mut cursor) % 4)
                        }
                        6 => 200,
                        _ => 0,
                    };
                    let bad_script = next_fuzz_byte(&mut cursor).is_multiple_of(7);
                    total_in = total_in.saturating_add(info.value.satoshis());
                    tx_inputs.push(crate::utxo::fuzz::InputPlan {
                        outpoint,
                        coin_value: info.value,
                        script_kind: info.script_kind,
                        sequence,
                        bad_script,
                    });
                }
                if tx_inputs.is_empty() {
                    continue;
                }
                let val_byte = next_fuzz_byte(&mut cursor);
                let (out_sats, fee) = match val_byte % 8 {
                    0..=2 => (total_in, 0),
                    3..=5 => {
                        let fee = total_in.min(i64::from(next_fuzz_byte(&mut cursor)) * 500 + 1);
                        (total_in - fee, fee)
                    }
                    6 => (0, total_in),
                    _ => ((total_in + 1).min(crate::transaction::MONEY_MAX), 0),
                };
                let out_kind =
                    crate::utxo::fuzz::ScriptKind::ALL[usize::from(next_fuzz_byte(&mut cursor))
                        % crate::utxo::fuzz::ScriptKind::COUNT];
                let mut outputs = vec![crate::transaction::TxOut {
                    value: out_sats,
                    script_pubkey: out_kind.script_pubkey(),
                }];
                if next_fuzz_byte(&mut cursor).is_multiple_of(3) {
                    outputs.push(crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![crate::script::OP_RETURN, 0x02, 0xca, 0xfe],
                    });
                }
                let mut signed_inputs: Vec<crate::transaction::TxIn> = tx_inputs
                    .iter()
                    .enumerate()
                    .map(|(index, input)| {
                        let (script_sig, witness) = crate::utxo::fuzz::sign_input(
                            version,
                            &tx_inputs,
                            &outputs,
                            index,
                            allow_witness,
                        );
                        crate::transaction::TxIn {
                            previous_output: input.outpoint.outpoint(),
                            script_sig,
                            sequence: input.sequence,
                            witness,
                        }
                    })
                    .collect();
                let mut tx = crate::transaction::Transaction::new(
                    version,
                    signed_inputs.clone(),
                    outputs.clone(),
                    0,
                )
                .expect("valid tx");
                if tx.size_without_witness() == 64 {
                    outputs.push(crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0x00],
                    });
                    signed_inputs = tx_inputs
                        .iter()
                        .enumerate()
                        .map(|(index, input)| {
                            let (script_sig, witness) = crate::utxo::fuzz::sign_input(
                                version,
                                &tx_inputs,
                                &outputs,
                                index,
                                allow_witness,
                            );
                            crate::transaction::TxIn {
                                previous_output: input.outpoint.outpoint(),
                                script_sig,
                                sequence: input.sequence,
                                witness,
                            }
                        })
                        .collect();
                    tx = crate::transaction::Transaction::new(version, signed_inputs, outputs, 0)
                        .expect("valid padded tx");
                }
                assert_ne!(tx.size_without_witness(), 64);
                let txid = tx.txid();
                if tx_inputs
                    .iter()
                    .all(|input| !spent_in_block.contains(&input.outpoint))
                {
                    for input in &tx_inputs {
                        spent_in_block.insert(input.outpoint);
                    }
                    expected_fees = expected_fees.saturating_add(fee);
                    let out_value =
                        crate::transaction::Amount::from_satoshis(out_sats).expect("out_sats fits");
                    intra_block.push((
                        crate::transaction::NonNullOutPoint::from_txid_vout(txid, 0),
                        FuzzCoinInfo {
                            value: out_value,
                            height: height_usize,
                            is_coinbase: false,
                            script_kind: out_kind,
                        },
                    ));
                }
                rest.push(tx);
            }

            let subsidy = crate::utxo::block_subsidy(network, height).satoshis();
            let reward_limit = subsidy
                .saturating_add(expected_fees)
                .min(crate::transaction::MONEY_MAX);
            let cb_mode = next_fuzz_byte(&mut cursor);
            let cb_sats = match cb_mode % 6 {
                0..=3 => reward_limit,
                4 => reward_limit / 2,
                _ => (reward_limit + 1).min(crate::transaction::MONEY_MAX),
            };
            tag = tag.wrapping_add(1);
            let mut cb_script_sig = crate::block::encode_bip34_height(height)
                .as_slice()
                .to_vec();
            cb_script_sig.push(4);
            cb_script_sig.extend_from_slice(&tag.to_le_bytes());
            let cb_kind = crate::utxo::fuzz::ScriptKind::ALL
                [usize::from(next_fuzz_byte(&mut cursor)) % crate::utxo::fuzz::ScriptKind::COUNT];
            let mut cb_outputs = vec![crate::transaction::TxOut {
                value: cb_sats,
                script_pubkey: cb_kind.script_pubkey(),
            }];
            if next_fuzz_byte(&mut cursor).is_multiple_of(8) {
                let mut pad = vec![crate::script::OP_RETURN];
                pad.resize(
                    1 + (CHECK_LEGACY_SIGOPS_MAX / crate::script::MULTISIG_PUBKEYS_COUNT_MAX),
                    crate::script::OP_CHECKMULTISIG,
                );
                cb_outputs.push(crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: pad,
                });
            }
            let has_witness = rest
                .iter()
                .any(crate::transaction::Transaction::has_witness);
            let cb_witness = if (has_witness || network.signet_challenge().is_some())
                && allow_witness
            {
                let reserved = [0u8; 32];
                let wtxids = std::iter::once([0u8; 32])
                    .chain(rest.iter().map(|tx| tx.wtxid().to_byte_array()))
                    .collect();
                let witness_root = crate::merkle::root(wtxids).hash;
                let commitment =
                    bitcoin_hashes::sha256d::Hash::hash([witness_root, reserved].as_flattened());
                let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
                script.extend_from_slice(commitment.as_byte_array());
                cb_outputs.push(crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: script,
                });
                crate::utxo::fuzz::encode_witness(&[&reserved])
            } else {
                crate::transaction::Witness::default()
            };
            let coinbase = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint::NULL,
                    script_sig: cb_script_sig,
                    sequence: u32::MAX,
                    witness: cb_witness,
                }],
                cb_outputs,
                0,
            )
            .expect("valid coinbase");
            let txids = std::iter::once(coinbase.txid().to_byte_array())
                .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
                .collect();
            let merkle_root = crate::merkle::root(txids).hash;
            let header = crate::block::BlockHeader {
                version: 4,
                prev: prev.hash(),
                merkle_root,
                time: block_time,
                bits: network.genesis().bits,
                nonce: tag,
            };
            let block = crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest,
                }),
            };
            let position =
                crate::chain::BlockPosition::new(network, height, header.hash(), prev_mtp);
            let checked = match crate::block::PositionedBlock::new(block, position.position())
                .expect("matching header and time")
                .check()
            {
                Ok(checked) => checked,
                Err(_) => continue,
            };
            let checked_block = crate::block::CheckedBlock::from_checked(position, checked)
                .expect("matching position");

            let before_live = utxo_live_spent_coins(&utxo);
            match utxo.connect_block(&checked_block, |h| median_times_past[h]) {
                Ok(_) => {
                    let encoded_undo = utxo.encode_tip_undo();
                    let decoded =
                        crate::utxo::decode_block_disconnect(&checked_block, &encoded_undo)
                            .expect("connected tip undo decodes");
                    let spent_coins: Vec<super::SpentCoin> = decoded
                        .spent
                        .iter()
                        .map(|(_, coin)| {
                            super::SpentCoin::from_forest_coin(coin)
                                .expect("undo coin converts to SpentCoin")
                        })
                        .collect();
                    for (outpoint, _) in &decoded.spent {
                        let removed = coin_kinds.remove(outpoint);
                        assert!(removed.is_some());
                    }
                    let cb_outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(
                        checked_block.coinbase().txid(),
                        0,
                    );
                    coin_kinds.insert(
                        cb_outpoint,
                        FuzzCoinInfo {
                            value: checked_block
                                .coinbase()
                                .outputs()
                                .iter()
                                .next()
                                .unwrap()
                                .value(),
                            height: height_usize,
                            is_coinbase: true,
                            script_kind: cb_kind,
                        },
                    );
                    for &(outpoint, info) in &intra_block {
                        if utxo.nursery_coin(outpoint).is_some() {
                            coin_kinds.insert(outpoint, info);
                        }
                    }
                    stats.valid_spends += checked_block.rest().len();
                    headers.push(checked_block.header());
                    median_times_past.push(crate::utxo::fuzz::median_time_past(&headers));
                    chain_blocks.push((checked_block, spent_coins));
                }
                Err(normal_err) => {
                    let mut honest_spent = Vec::new();
                    let mut all_external_found = true;
                    let mut created_in_block = std::collections::BTreeSet::new();
                    let cb_txid = checked_block.coinbase().txid();
                    for (vout, out) in (0u32..).zip(checked_block.coinbase().outputs().iter()) {
                        if matches!(out, crate::transaction::CheckedOutput::Spendable(_)) {
                            created_in_block.insert(
                                crate::transaction::NonNullOutPoint::from_txid_vout(cb_txid, vout),
                            );
                        }
                    }
                    let mut seen_external = std::collections::BTreeSet::new();
                    for tx in checked_block.rest() {
                        for input in tx.inputs() {
                            let prev_out = input.previous_output();
                            if created_in_block.remove(&prev_out) {
                                continue;
                            }
                            if !seen_external.insert(prev_out) {
                                continue;
                            }
                            if let Some(coin) = before_live.get(&prev_out) {
                                honest_spent.push(coin.clone());
                            } else {
                                all_external_found = false;
                            }
                        }
                        let txid = tx.txid();
                        for (vout, out) in (0u32..).zip(tx.outputs().iter()) {
                            if matches!(out, crate::transaction::CheckedOutput::Spendable(_)) {
                                created_in_block.insert(
                                    crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout),
                                );
                            }
                        }
                    }
                    let mut test_acc = super::SwiftSyncAccumulator::new(
                        super::SwiftSyncSalt::from_bytes([0xa5; 32]),
                    );
                    let mut pool = crate::script_pool::ScriptPool::single_thread();
                    let swift_err = test_acc
                        .check_block(
                            &checked_block,
                            &honest_spent,
                            &super::EliasFano::empty(),
                            |h| median_times_past[h],
                            &mut pool,
                        )
                        .expect_err("swiftsync must reject block that normal path rejected");
                    assert!(test_acc.is_zero());
                    if all_external_found && normal_err != crate::utxo::ConnectError::DuplicateTxId
                    {
                        assert_eq!(swift_err, super::SwiftSyncBlockError::Consensus(normal_err));
                    }
                    stats.rejected_blocks_matched += 1;
                }
            }
        }

        if chain_blocks.is_empty() {
            return stats;
        }
        let bitset = utxo.spent_bitset().expect("fuzz utxo tracks spent bitset");
        let ranges = utxo
            .nursery_out_ranges()
            .expect("fuzz utxo uses NurseryOnly");
        let hintsfile =
            super::Hintsfile::from_spent_bitset(bitset, &ranges).expect("valid hintsfile");
        let mut hints_bytes = Vec::new();
        hintsfile.encode(&mut hints_bytes);
        let decoded_hints = super::Hintsfile::decode(&hints_bytes).expect("hintsfile decodes");
        let hints_per_block: Vec<super::EliasFano> = (1..=chain_blocks.len())
            .map(|h| {
                decoded_hints
                    .block_hints(std::num::NonZeroU32::new(h as u32).expect("nonzero"))
                    .expect("block hints present")
                    .clone()
            })
            .collect();

        let mut salt_bytes = [0x3cu8; 32];
        for slot in &mut salt_bytes {
            *slot ^= next_fuzz_byte(&mut cursor);
        }
        let salt = super::SwiftSyncSalt::from_bytes(salt_bytes);

        let mut order: Vec<usize> = (0..chain_blocks.len()).collect();
        for index in (1..order.len()).rev() {
            let swap_with = usize::from(next_fuzz_byte(&mut cursor)) % (index + 1);
            order.swap(index, swap_with);
        }
        let worker_count = usize::from(next_fuzz_byte(&mut cursor) % 4) + 1;

        let swift_coins = verify_chain_with_swiftsync(
            &chain_blocks,
            &hints_per_block,
            &median_times_past,
            &order,
            worker_count,
            salt,
        )
        .expect("valid chain passes swiftsync verification");
        let normal_coins = utxo_live_spent_coins(&utxo);
        assert_eq!(swift_coins, normal_coins);
        stats.valid_chains += 1;

        let mutation_kind = next_fuzz_byte(&mut cursor) % 7;
        let target_block = usize::from(next_fuzz_byte(&mut cursor)) % chain_blocks.len();
        let mut mutated_blocks = chain_blocks;
        let mut mutated_hints = hints_per_block;
        let mut mutated = false;
        match mutation_kind {
            0 => {
                let mut indices: Vec<u64> = mutated_hints[target_block].iter().collect();
                if let Some(pos) = indices.iter().position(|&idx| idx == 0) {
                    indices.remove(pos);
                } else {
                    indices.insert(0, 0);
                }
                mutated_hints[target_block] =
                    super::EliasFano::from_sorted(&indices).expect("sorted mutated hints");
                mutated = true;
            }
            1 => {
                let out_of_range = u64::from(mutated_blocks[target_block].0.outputs_count());
                let mut indices: Vec<u64> = mutated_hints[target_block].iter().collect();
                indices.push(out_of_range);
                mutated_hints[target_block] =
                    super::EliasFano::from_sorted(&indices).expect("sorted oob hints");
                mutated = true;
            }
            2 => {
                let extra = super::SpentCoin::from_raw(1, vec![0x51], 1, false).expect("valid");
                mutated_blocks[target_block].1.push(extra);
                mutated = true;
            }
            3 => {
                if let Some((_, spent)) = mutated_blocks
                    .iter_mut()
                    .find(|(_, spent)| !spent.is_empty())
                {
                    spent.pop();
                    mutated = true;
                }
            }
            4 => {
                if let Some((_, spent)) = mutated_blocks
                    .iter_mut()
                    .find(|(_, spent)| !spent.is_empty())
                {
                    let original = &spent[0];
                    let new_val = if original.value().satoshis() > 0 {
                        original.value().satoshis() - 1
                    } else {
                        1
                    };
                    spent[0] = super::SpentCoin::from_raw(
                        new_val,
                        original.script_pubkey().as_slice().to_vec(),
                        original.height().get(),
                        original.is_coinbase(),
                    )
                    .expect("mutated value coin");
                    mutated = true;
                }
            }
            5 => {
                if let Some((block, spent)) = mutated_blocks
                    .iter_mut()
                    .find(|(_, spent)| !spent.is_empty())
                {
                    let original = &spent[0];
                    let block_height = u32::try_from(block.height().get()).expect("fits in u32");
                    spent[0] = super::SpentCoin::from_raw(
                        original.value().satoshis(),
                        original.script_pubkey().as_slice().to_vec(),
                        block_height,
                        original.is_coinbase(),
                    )
                    .expect("same-height coin");
                    mutated = true;
                }
            }
            _ => {
                if let Some((_, spent)) = mutated_blocks
                    .iter_mut()
                    .find(|(_, spent)| !spent.is_empty())
                {
                    let original = &spent[0];
                    spent[0] = super::SpentCoin::from_raw(
                        original.value().satoshis(),
                        original.script_pubkey().as_slice().to_vec(),
                        original.height().get(),
                        !original.is_coinbase(),
                    )
                    .expect("flipped coinbase flag coin");
                    mutated = true;
                }
            }
        }
        if mutated {
            let result = verify_chain_with_swiftsync(
                &mutated_blocks,
                &mutated_hints,
                &median_times_past,
                &order,
                worker_count,
                salt,
            );
            assert!(result.is_err());
            stats.mutations_rejected += 1;
        }
        stats
    }

    pub fn swiftsync_check(data: &[u8]) {
        let _ = run_swiftsync_check(data);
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
        bad_version[4] = 2;
        assert_eq!(
            super::Hintsfile::decode(&bad_version),
            Err(super::HintsfileError::UnsupportedVersion(2))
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
        let acc_a = super::SwiftSyncAccumulator::new(super::SwiftSyncSalt::from_bytes(salt_a));
        let acc_b = super::SwiftSyncAccumulator::new(super::SwiftSyncSalt::from_bytes(salt_b));
        assert_eq!(acc_a.salt(), salt_a);
        assert_eq!(acc_a.limbs(), [0; 4]);
        assert_eq!(acc_a.to_le_bytes(), [0; 32]);
        assert!(acc_a.is_zero());

        let base = make_coin(
            0xaa,
            0,
            100,
            true,
            5_000_000_000,
            crate::coin_compression::tests::p2pkh_script([0x33; 20]),
        );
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
                crate::coin_compression::tests::p2pkh_script([0x33; 20])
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
                crate::coin_compression::tests::p2pkh_script([0x33; 20])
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
                crate::coin_compression::tests::p2pkh_script([0x33; 20])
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
                crate::coin_compression::tests::p2pkh_script([0x33; 20])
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
                crate::coin_compression::tests::p2pkh_script([0x33; 20])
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
                crate::coin_compression::tests::p2pkh_script([0x34; 20])
            ))
        );
        assert_ne!(
            base_hash,
            acc_a.hash_coin(&make_coin(0xaa, 0, 100, true, 5_000_000_000, vec![0x51]))
        );
    }

    #[test]
    fn accumulator_is_commutative_cancels_to_zero_and_merges_shards() {
        let salt = super::SwiftSyncSalt::from_bytes([0x5au8; 32]);
        let coins: Vec<super::SnapshotCoin> = (0..16u8)
            .map(|i| {
                make_coin(
                    i + 1,
                    u32::from(i % 4),
                    u32::from(i) + 1,
                    i % 3 == 0,
                    u64::from(i + 1) * 100_000,
                    crate::coin_compression::tests::p2pkh_script([i; 20]),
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
        let mut lhs =
            super::SwiftSyncAccumulator::new(super::SwiftSyncSalt::from_bytes([0x01; 32]));
        let rhs = super::SwiftSyncAccumulator::new(super::SwiftSyncSalt::from_bytes([0x02; 32]));
        lhs.merge(&rhs);
    }

    #[test]
    fn accumulator_matches_live_utxo_set_and_swiftsync_hints_out_of_order() {
        let salt = super::SwiftSyncSalt::from_bytes([0x99u8; 32]);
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
                crate::coin_compression::tests::p2pkh_script([(height * 3) as u8; 20]),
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
                        crate::coin_compression::tests::p2sh_script(
                            [(height as u8) ^ (vout as u8); 20],
                        ),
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

    fn snapshot_err<T>(result: Result<T, super::SnapshotIoError>) -> Option<super::SnapshotError> {
        match result {
            Err(super::SnapshotIoError::Snapshot(error)) => Some(error),
            Ok(_) => None,
            Err(super::SnapshotIoError::Io(error)) => {
                panic!("unexpected I/O error on in-memory slice: {error}")
            }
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
        let mut reader = super::SnapshotFileReader::open(raw.as_slice()).unwrap();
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

        let mut coins = Vec::new();
        let mut finished = false;
        for _ in 0..=3 {
            match reader.next_txid_group().unwrap() {
                Some(group) => coins.extend(group),
                None => {
                    finished = true;
                    break;
                }
            }
        }
        assert!(finished);
        assert_eq!(reader.coins_remaining(), 0);
        assert!(matches!(reader.next_txid_group(), Ok(None)));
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
            let mut reader = super::SnapshotFileReader::open(bytes.as_slice()).unwrap();
            assert_eq!(reader.header(), header);
            assert!(matches!(reader.next_txid_group(), Ok(None)));
        }

        let (uncompressed_script, _) = crate::coin_compression::tests::p2pk_uncompressed_script(5);
        let coins = vec![
            make_coin(
                0x01,
                0,
                1,
                true,
                5_000_000_000,
                crate::coin_compression::tests::p2pkh_script([0x10; 20]),
            ),
            make_coin(
                0x01,
                255,
                1,
                false,
                123_456,
                crate::coin_compression::tests::p2sh_script([0x20; 20]),
            ),
            make_coin(
                0x01,
                16_512,
                1,
                false,
                546,
                crate::coin_compression::tests::p2pk_compressed_script(0x03, [0x31; 32]),
            ),
            make_coin(
                0x01,
                256,
                1,
                false,
                0,
                crate::coin_compression::tests::p2pk_compressed_script(0x02, [0x30; 32]),
            ),
            make_coin(
                0x02,
                0,
                500_000,
                false,
                crate::coin_compression::MONEY_MAX_SATOSHIS,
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

        let salt = super::SwiftSyncSalt::from_bytes([0x77u8; 32]);
        let mut streamed_acc = super::SwiftSyncAccumulator::new(salt);
        let mut reader = super::SnapshotFileReader::open(bytes.as_slice()).unwrap();
        let mut decoded = Vec::new();
        let mut finished = false;
        for _ in 0..=coins.len() {
            match reader.next_txid_group().unwrap() {
                Some(group) => {
                    for coin in group {
                        streamed_acc.add_coin(&coin);
                        decoded.push(coin);
                    }
                }
                None => {
                    finished = true;
                    break;
                }
            }
        }
        assert!(finished);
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
                snapshot_err(super::SnapshotFileReader::open(
                    &empty_bytes[..truncate_len]
                )),
                Some(super::SnapshotError::UnexpectedEnd)
            );
        }

        let mut bad_magic = empty_bytes.clone();
        bad_magic[4] = 0x00;
        assert_eq!(
            snapshot_err(super::SnapshotFileReader::open(bad_magic.as_slice())),
            Some(super::SnapshotError::InvalidMagic(*b"utxo\x00"))
        );

        let mut bad_version = empty_bytes.clone();
        bad_version[5] = 1;
        assert_eq!(
            snapshot_err(super::SnapshotFileReader::open(bad_version.as_slice())),
            Some(super::SnapshotError::UnsupportedVersion(1))
        );

        let mut bad_network = empty_bytes.clone();
        bad_network[7..11].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            snapshot_err(super::SnapshotFileReader::open(bad_network.as_slice())),
            Some(super::SnapshotError::UnknownNetworkMagic([
                0xde, 0xad, 0xbe, 0xef
            ]))
        );

        let mut bad_count = empty_bytes.clone();
        bad_count[43..51].copy_from_slice(&(super::SNAPSHOT_COINS_COUNT_MAX + 1).to_le_bytes());
        assert_eq!(
            snapshot_err(super::SnapshotFileReader::open(bad_count.as_slice())),
            Some(super::SnapshotError::CoinsCountTooLarge(
                super::SNAPSHOT_COINS_COUNT_MAX + 1
            ))
        );
        let mut bad_count_two = empty_bytes.clone();
        bad_count_two[43..51].copy_from_slice(&(super::SNAPSHOT_COINS_COUNT_MAX + 2).to_le_bytes());
        assert_eq!(
            snapshot_err(super::SnapshotFileReader::open(bad_count_two.as_slice())),
            Some(super::SnapshotError::CoinsCountTooLarge(
                super::SNAPSHOT_COINS_COUNT_MAX + 2
            ))
        );

        let mut empty_trailing = empty_bytes.clone();
        empty_trailing.push(0x00);
        assert_eq!(
            snapshot_err(super::SnapshotFileReader::open(empty_trailing.as_slice())),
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
            crate::coin_compression::MONEY_MAX_SATOSHIS,
            vec![0x51; crate::script::SCRIPT_SIZE_MAX],
        )
        .unwrap();
        assert_eq!(max_coin.height().get(), super::COIN_HEIGHT_MAX);
        assert!(!max_coin.is_coinbase());
        assert_eq!(
            max_coin.amount(),
            crate::coin_compression::MONEY_MAX_SATOSHIS
        );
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
                crate::coin_compression::MONEY_MAX_SATOSHIS + 1,
                vec![0x51]
            ),
            Err(super::SnapshotError::AmountOutOfRange(
                crate::coin_compression::MONEY_MAX_SATOSHIS + 1
            ))
        );
        assert_eq!(
            super::SnapshotCoin::new(
                test_hash(1),
                0,
                std::num::NonZeroU32::new(1).unwrap(),
                false,
                crate::coin_compression::MONEY_MAX_SATOSHIS + 2,
                vec![0x51]
            ),
            Err(super::SnapshotError::AmountOutOfRange(
                crate::coin_compression::MONEY_MAX_SATOSHIS + 2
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
        let mut varint_reader =
            super::SnapshotFileReader::open(varint_ordered_vouts.as_slice()).unwrap();
        let group = varint_reader.next_txid_group().unwrap().unwrap();
        assert_eq!(group.len(), 2);
        assert_eq!(group[0].vout(), 16_512);
        assert_eq!(group[1].vout(), 256);
        assert!(matches!(varint_reader.next_txid_group(), Ok(None)));

        let h1 = super::SnapshotHeader::new(crate::chainparams::Network::Regtest, test_hash(2), 1)
            .unwrap();
        let mut valid_one = Vec::new();
        super::encode_snapshot(h1, std::slice::from_ref(&c1), &mut valid_one).unwrap();
        let mut with_trailing = valid_one.clone();
        with_trailing.push(0xff);
        let mut reader = super::SnapshotFileReader::open(with_trailing.as_slice()).unwrap();
        assert_eq!(
            snapshot_err(reader.next_txid_group()),
            Some(super::SnapshotError::TrailingData)
        );
        assert_eq!(reader.coins_remaining(), 1);
        assert_eq!(
            snapshot_err(reader.next_txid_group()),
            Some(super::SnapshotError::TrailingData)
        );

        let mut empty_group = Vec::new();
        h1.encode(&mut empty_group);
        [0x01u8; 32].encode(&mut empty_group);
        empty_group.push(0x00);
        assert_eq!(
            snapshot_err(
                super::SnapshotFileReader::open(empty_group.as_slice())
                    .unwrap()
                    .next_txid_group()
            ),
            Some(super::SnapshotError::EmptyTxidGroup)
        );

        for group_count in [2u8, 3u8] {
            let mut group_overflow = Vec::new();
            h1.encode(&mut group_overflow);
            [0x01u8; 32].encode(&mut group_overflow);
            group_overflow.push(group_count);
            assert_eq!(
                snapshot_err(
                    super::SnapshotFileReader::open(group_overflow.as_slice())
                        .unwrap()
                        .next_txid_group()
                ),
                Some(super::SnapshotError::CoinCountMismatch)
            );
        }

        let mut non_canonical_group = Vec::new();
        h1.encode(&mut non_canonical_group);
        [0x01u8; 32].encode(&mut non_canonical_group);
        non_canonical_group.extend_from_slice(&[0xfd, 0x01, 0x00]);
        assert_eq!(
            snapshot_err(
                super::SnapshotFileReader::open(non_canonical_group.as_slice())
                    .unwrap()
                    .next_txid_group()
            ),
            Some(super::SnapshotError::NonCanonicalCompactSize)
        );

        for second_txid in [[0x05u8; 32], [0x04u8; 32]] {
            let mut bad_txid_order = Vec::new();
            h2.encode(&mut bad_txid_order);
            for txid_bytes in [[0x05u8; 32], second_txid] {
                txid_bytes.encode(&mut bad_txid_order);
                bad_txid_order.push(0x01);
                bad_txid_order.push(0x00);
                crate::coin_compression::encode_varint(&mut bad_txid_order, 2);
                crate::coin_compression::encode_varint(&mut bad_txid_order, 1);
                crate::coin_compression::encode_varint(&mut bad_txid_order, 7);
                bad_txid_order.push(0x51);
            }
            let mut reader = super::SnapshotFileReader::open(bad_txid_order.as_slice()).unwrap();
            assert!(reader.next_txid_group().unwrap().is_some());
            assert_eq!(
                snapshot_err(reader.next_txid_group()),
                Some(super::SnapshotError::UnsortedOrDuplicateTxid)
            );
        }

        for (first_vout, second_vout) in [(3u32, 3u32), (3, 2), (256, 16_512), (16_512, 16_512)] {
            let mut bad_vout_order = Vec::new();
            h2.encode(&mut bad_vout_order);
            [0x05u8; 32].encode(&mut bad_vout_order);
            bad_vout_order.push(0x02);
            for vout in [first_vout, second_vout] {
                crate::serialize::write_compact_u64(&mut bad_vout_order, u64::from(vout));
                crate::coin_compression::encode_varint(&mut bad_vout_order, 2);
                crate::coin_compression::encode_varint(&mut bad_vout_order, 1);
                crate::coin_compression::encode_varint(&mut bad_vout_order, 7);
                bad_vout_order.push(0x51);
            }
            let mut reader = super::SnapshotFileReader::open(bad_vout_order.as_slice()).unwrap();
            assert_eq!(reader.coins_remaining(), 2);
            assert_eq!(
                snapshot_err(reader.next_txid_group()),
                Some(super::SnapshotError::UnsortedOrDuplicateVout)
            );
            assert_eq!(reader.coins_remaining(), 2);
            assert_eq!(
                snapshot_err(reader.next_txid_group()),
                Some(super::SnapshotError::UnsortedOrDuplicateVout)
            );
        }

        let mut op_return_coin = Vec::new();
        h1.encode(&mut op_return_coin);
        [0x05u8; 32].encode(&mut op_return_coin);
        op_return_coin.push(0x01);
        op_return_coin.push(0x00);
        crate::coin_compression::encode_varint(&mut op_return_coin, 2);
        crate::coin_compression::encode_varint(&mut op_return_coin, 1);
        crate::coin_compression::encode_varint(&mut op_return_coin, 7);
        op_return_coin.push(crate::script::OP_RETURN);
        assert_eq!(
            snapshot_err(
                super::SnapshotFileReader::open(op_return_coin.as_slice())
                    .unwrap()
                    .next_txid_group()
            ),
            Some(super::SnapshotError::UnspendableScript)
        );

        let mut vout_overflow = Vec::new();
        h1.encode(&mut vout_overflow);
        [0x05u8; 32].encode(&mut vout_overflow);
        vout_overflow.push(0x01);
        crate::serialize::write_compact_u64(&mut vout_overflow, u64::from(u32::MAX) + 1);
        assert_eq!(
            snapshot_err(
                super::SnapshotFileReader::open(vout_overflow.as_slice())
                    .unwrap()
                    .next_txid_group()
            ),
            Some(super::SnapshotError::VoutOutOfRange(
                u64::from(u32::MAX) + 1
            ))
        );

        let mut code_overflow = Vec::new();
        h1.encode(&mut code_overflow);
        [0x05u8; 32].encode(&mut code_overflow);
        code_overflow.push(0x01);
        code_overflow.push(0x00);
        crate::coin_compression::encode_varint(&mut code_overflow, u64::from(u32::MAX) + 1);
        assert_eq!(
            snapshot_err(
                super::SnapshotFileReader::open(code_overflow.as_slice())
                    .unwrap()
                    .next_txid_group()
            ),
            Some(super::SnapshotError::CoinCodeOverflow(
                u64::from(u32::MAX) + 1
            ))
        );

        for zero_code in [0u64, 1u64] {
            let mut zero_height = Vec::new();
            h1.encode(&mut zero_height);
            [0x05u8; 32].encode(&mut zero_height);
            zero_height.push(0x01);
            zero_height.push(0x00);
            crate::coin_compression::encode_varint(&mut zero_height, zero_code);
            assert_eq!(
                snapshot_err(
                    super::SnapshotFileReader::open(zero_height.as_slice())
                        .unwrap()
                        .next_txid_group()
                ),
                Some(super::SnapshotError::ZeroCoinHeight)
            );
        }

        let mut null_outpoint = Vec::new();
        h1.encode(&mut null_outpoint);
        [0x00u8; 32].encode(&mut null_outpoint);
        null_outpoint.push(0x01);
        crate::serialize::write_compact_u64(&mut null_outpoint, u64::from(u32::MAX));
        crate::coin_compression::encode_varint(&mut null_outpoint, 2);
        crate::coin_compression::encode_varint(&mut null_outpoint, 1);
        crate::coin_compression::encode_varint(&mut null_outpoint, 7);
        null_outpoint.push(0x51);
        assert_eq!(
            snapshot_err(
                super::SnapshotFileReader::open(null_outpoint.as_slice())
                    .unwrap()
                    .next_txid_group()
            ),
            Some(super::SnapshotError::NullOutPoint)
        );

        let mut truncated_txid = Vec::new();
        h1.encode(&mut truncated_txid);
        truncated_txid.extend_from_slice(&[0x01; 10]);
        let mut truncated_reader =
            super::SnapshotFileReader::open(truncated_txid.as_slice()).unwrap();
        assert_eq!(
            snapshot_err(truncated_reader.next_txid_group()),
            Some(super::SnapshotError::UnexpectedEnd)
        );
        assert_eq!(truncated_reader.coins_remaining(), 1);
        assert_eq!(
            snapshot_err(truncated_reader.next_txid_group()),
            Some(super::SnapshotError::UnexpectedEnd)
        );

        let mut truncated_group_count = Vec::new();
        h1.encode(&mut truncated_group_count);
        [0x01u8; 32].encode(&mut truncated_group_count);
        truncated_group_count.push(0xfd);
        assert_eq!(
            snapshot_err(
                super::SnapshotFileReader::open(truncated_group_count.as_slice())
                    .unwrap()
                    .next_txid_group()
            ),
            Some(super::SnapshotError::UnexpectedEnd)
        );

        let mut overflowing_varint = Vec::new();
        h1.encode(&mut overflowing_varint);
        [0x01u8; 32].encode(&mut overflowing_varint);
        overflowing_varint.push(0x01);
        overflowing_varint.push(0x00);
        overflowing_varint.extend_from_slice(&[0x80; crate::coin_compression::VARINT_BYTES_MAX]);
        assert_eq!(
            snapshot_err(
                super::SnapshotFileReader::open(overflowing_varint.as_slice())
                    .unwrap()
                    .next_txid_group()
            ),
            Some(super::SnapshotError::VarIntOverflow)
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
        assert_eq!(
            super::HintsfileError::InvalidMagic(*b"NOPE").to_string(),
            "hintsfile invalid magic [4e, 4f, 50, 45], expected UTXO ([55, 54, 58, 4f])"
        );
        assert_eq!(
            super::HintsfileError::InvalidMagic([0x00, 0x0a, 0x7f, 0xff]).to_string(),
            "hintsfile invalid magic [00, 0a, 7f, ff], expected UTXO ([55, 54, 58, 4f])"
        );
        assert_eq!(
            super::HintsfileError::UnsupportedVersion(9).to_string(),
            "hintsfile unsupported version 9, expected 0 or 1"
        );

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
            super::SnapshotError::NonCanonicalScript,
            super::SnapshotError::UnspendableScript,
            super::SnapshotError::InvalidCompressedPubKey,
            super::SnapshotError::TrailingData,
        ];
        let snap_strings: std::collections::BTreeSet<String> =
            snap_errors.iter().map(|error| error.to_string()).collect();
        assert_eq!(snap_strings.len(), snap_errors.len());
        assert!(snap_strings.iter().all(|s| !s.is_empty()));
        assert_eq!(
            super::SnapshotError::InvalidMagic(*b"bad!!").to_string(),
            "snapshot invalid magic [62, 61, 64, 21, 21], expected utxo\\xff ([75, 74, 78, 6f, ff])"
        );
        assert_eq!(
            super::SnapshotError::InvalidMagic([0x00, 0x1b, 0x7f, 0x80, 0xfe]).to_string(),
            "snapshot invalid magic [00, 1b, 7f, 80, fe], expected utxo\\xff ([75, 74, 78, 6f, ff])"
        );
        assert_eq!(
            super::SnapshotError::UnsupportedVersion(3).to_string(),
            "snapshot unsupported version 3, expected 2"
        );
        assert_eq!(
            super::SnapshotError::UnknownNetworkMagic([0x01, 0x02, 0xab, 0xff]).to_string(),
            "snapshot unknown network magic [01, 02, ab, ff]"
        );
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

    #[test]
    fn snapshot_file_writer_and_reader_roundtrip_and_reject_malformed_inputs() {
        let hash_a = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
        let hash_b = bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]);
        let base_block = bitcoin_hashes::sha256d::Hash::from_byte_array([0xaa; 32]);

        let coin_a0 = super::SnapshotCoin::new(
            hash_a,
            0,
            std::num::NonZeroU32::new(1).unwrap(),
            true,
            5_000_000_000,
            vec![0x51],
        )
        .unwrap();
        let coin_a128 = super::SnapshotCoin::new(
            hash_a,
            128,
            std::num::NonZeroU32::new(2).unwrap(),
            false,
            100_000,
            vec![0x00, 0x14, 0xaa],
        )
        .unwrap();
        let coin_a16512 = super::SnapshotCoin::new(
            hash_a,
            16512,
            std::num::NonZeroU32::new(3).unwrap(),
            false,
            200_000,
            vec![0x51, 0x20, 0xbb],
        )
        .unwrap();
        let coin_b0 = super::SnapshotCoin::new(
            hash_b,
            0,
            std::num::NonZeroU32::new(4).unwrap(),
            false,
            50_000,
            vec![0x51],
        )
        .unwrap();

        let header =
            super::SnapshotHeader::new(crate::chainparams::Network::Regtest, base_block, 4)
                .unwrap();
        let mut bytes = Vec::new();
        {
            let mut writer = super::SnapshotFileWriter::new(&mut bytes, header).unwrap();
            writer.push_coin(coin_a0.clone()).unwrap();
            writer.push_coin(coin_a128.clone()).unwrap();
            writer.push_coin(coin_a16512.clone()).unwrap();
            writer.push_coin(coin_b0.clone()).unwrap();
            writer.finish().unwrap();
        }

        let mut reader = super::SnapshotFileReader::open(std::io::Cursor::new(&bytes)).unwrap();
        assert_eq!(reader.header(), header);
        let group_a = reader.next_txid_group().unwrap().unwrap();
        assert_eq!(group_a.len(), 3);
        assert_eq!(group_a[0].vout(), 0);
        assert_eq!(
            super::vout_varint_order(group_a[1].vout(), group_a[2].vout()),
            std::cmp::Ordering::Less
        );
        let group_b = reader.next_txid_group().unwrap().unwrap();
        assert_eq!(group_b, vec![coin_b0]);
        assert_eq!(reader.next_txid_group().unwrap(), None);

        let mut bad_magic = bytes.clone();
        bad_magic[0] ^= 0xff;
        assert!(matches!(
            super::SnapshotFileReader::open(std::io::Cursor::new(&bad_magic)),
            Err(super::SnapshotIoError::Snapshot(
                super::SnapshotError::InvalidMagic(_)
            ))
        ));

        let mut trailing = bytes.clone();
        trailing.push(0x00);
        let mut reader = super::SnapshotFileReader::open(std::io::Cursor::new(&trailing)).unwrap();
        assert!(reader.next_txid_group().unwrap().is_some());
        assert!(matches!(
            reader.next_txid_group(),
            Err(super::SnapshotIoError::Snapshot(
                super::SnapshotError::TrailingData
            ))
        ));

        let truncated = &bytes[..bytes.len() - 3];
        let mut reader = super::SnapshotFileReader::open(std::io::Cursor::new(truncated)).unwrap();
        assert!(reader.next_txid_group().unwrap().is_some());
        assert!(matches!(
            reader.next_txid_group(),
            Err(super::SnapshotIoError::Snapshot(
                super::SnapshotError::UnexpectedEnd
            ))
        ));

        struct FailAfterBytes {
            prefix: std::io::Cursor<Vec<u8>>,
            kind: std::io::ErrorKind,
            fail_once: bool,
        }

        impl std::io::Read for FailAfterBytes {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.prefix.read(buf)?;
                if n > 0 {
                    Ok(n)
                } else if self.fail_once {
                    self.fail_once = false;
                    Err(std::io::Error::from(self.kind))
                } else if self.kind == std::io::ErrorKind::Interrupted {
                    Ok(0)
                } else {
                    Err(std::io::Error::from(self.kind))
                }
            }
        }

        impl std::io::BufRead for FailAfterBytes {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                let remaining = self.prefix.fill_buf()?;
                if !remaining.is_empty() {
                    Ok(remaining)
                } else if self.fail_once {
                    self.fail_once = false;
                    Err(std::io::Error::from(self.kind))
                } else if self.kind == std::io::ErrorKind::Interrupted {
                    Ok(&[])
                } else {
                    Err(std::io::Error::from(self.kind))
                }
            }

            fn consume(&mut self, amt: usize) {
                self.prefix.consume(amt);
            }
        }

        let mut io_reader = super::SnapshotFileReader::open(FailAfterBytes {
            prefix: std::io::Cursor::new(bytes[..super::SNAPSHOT_HEADER_SIZE].to_vec()),
            kind: std::io::ErrorKind::BrokenPipe,
            fail_once: false,
        })
        .unwrap();
        assert!(matches!(
            io_reader.next_txid_group(),
            Err(super::SnapshotIoError::Io(error)) if error.kind() == std::io::ErrorKind::BrokenPipe
        ));
        assert_eq!(io_reader.coins_remaining(), 4);
        assert!(matches!(
            io_reader.next_txid_group(),
            Err(super::SnapshotIoError::Io(error)) if error.kind() == std::io::ErrorKind::BrokenPipe
        ));

        let mut eof_io_reader = super::SnapshotFileReader::open(FailAfterBytes {
            prefix: std::io::Cursor::new(bytes.clone()),
            kind: std::io::ErrorKind::BrokenPipe,
            fail_once: false,
        })
        .unwrap();
        assert!(eof_io_reader.next_txid_group().unwrap().is_some());
        assert_eq!(eof_io_reader.coins_remaining(), 1);
        assert!(matches!(
            eof_io_reader.next_txid_group(),
            Err(super::SnapshotIoError::Io(error)) if error.kind() == std::io::ErrorKind::BrokenPipe
        ));
        assert_eq!(eof_io_reader.coins_remaining(), 1);
        assert!(matches!(
            eof_io_reader.next_txid_group(),
            Err(super::SnapshotIoError::Io(error)) if error.kind() == std::io::ErrorKind::BrokenPipe
        ));

        let mut eintr_reader = super::SnapshotFileReader::open(FailAfterBytes {
            prefix: std::io::Cursor::new(bytes.clone()),
            kind: std::io::ErrorKind::Interrupted,
            fail_once: true,
        })
        .unwrap();
        assert!(eintr_reader.next_txid_group().unwrap().is_some());
        assert!(eintr_reader.next_txid_group().unwrap().is_some());
        assert_eq!(eintr_reader.coins_remaining(), 0);
        assert_eq!(eintr_reader.next_txid_group().unwrap(), None);

        let empty_header =
            super::SnapshotHeader::new(crate::chainparams::Network::Regtest, base_block, 0)
                .unwrap();
        let mut empty_bytes = Vec::new();
        empty_header.encode(&mut empty_bytes);
        let mut empty_eintr_reader = super::SnapshotFileReader::open(FailAfterBytes {
            prefix: std::io::Cursor::new(empty_bytes),
            kind: std::io::ErrorKind::Interrupted,
            fail_once: true,
        })
        .unwrap();
        assert_eq!(empty_eintr_reader.coins_remaining(), 0);
        assert_eq!(empty_eintr_reader.next_txid_group().unwrap(), None);

        let mut short_buf = Vec::new();
        let mut writer = super::SnapshotFileWriter::new(&mut short_buf, header).unwrap();
        writer.push_coin(coin_a0).unwrap();
        assert!(matches!(
            writer.finish(),
            Err(super::SnapshotIoError::Snapshot(
                super::SnapshotError::CoinCountMismatch
            ))
        ));
    }

    #[test]
    fn snapshot_file_reader_matches_across_bufread_capacities_and_straddles() {
        let nz = |value: u32| std::num::NonZeroU32::new(value).unwrap();
        let base_block = bitcoin_hashes::sha256d::Hash::from_byte_array([0x31; 32]);
        let txid_special = bitcoin_hashes::sha256d::Hash::from_byte_array([0x10; 32]);
        let txid_raw = bitcoin_hashes::sha256d::Hash::from_byte_array([0x20; 32]);

        let p2pkh = crate::coin_compression::tests::p2pkh_script([0xaa; 20]);
        let p2sh = crate::coin_compression::tests::p2sh_script([0xbb; 20]);
        let p2pk_even = crate::coin_compression::tests::p2pk_compressed_script(0x02, [0xcc; 32]);
        let p2pk_odd = crate::coin_compression::tests::p2pk_compressed_script(0x03, [0xdd; 32]);
        let mut uncompressed_even = None;
        let mut uncompressed_odd = None;
        for seed in 1..=20u8 {
            let (script, is_odd) = crate::coin_compression::tests::p2pk_uncompressed_script(seed);
            if is_odd {
                uncompressed_odd.get_or_insert(script);
            } else {
                uncompressed_even.get_or_insert(script);
            }
            if uncompressed_even.is_some() && uncompressed_odd.is_some() {
                break;
            }
        }
        let uncompressed_even = uncompressed_even.unwrap();
        let uncompressed_odd = uncompressed_odd.unwrap();

        let special_coins = [
            super::SnapshotCoin::new(txid_special, 0, nz(1), true, 0, p2pkh).unwrap(),
            super::SnapshotCoin::new(txid_special, 253, nz(128), false, 4_749_997_810, p2sh)
                .unwrap(),
            super::SnapshotCoin::new(
                txid_special,
                65_536,
                nz(840_000),
                true,
                crate::coin_compression::MONEY_MAX_SATOSHIS,
                p2pk_even,
            )
            .unwrap(),
            super::SnapshotCoin::new(txid_special, 100_000, nz(16_512), false, 123_456, p2pk_odd)
                .unwrap(),
            super::SnapshotCoin::new(
                txid_special,
                200_000,
                nz(super::COIN_HEIGHT_MAX),
                false,
                50_000_000_000,
                uncompressed_even,
            )
            .unwrap(),
            super::SnapshotCoin::new(txid_special, 300_000, nz(2), true, 1, uncompressed_odd)
                .unwrap(),
        ];

        let mut special_bytes = Vec::new();
        let special_header = super::SnapshotHeader::new(
            crate::chainparams::Network::Regtest,
            base_block,
            special_coins.len() as u64,
        )
        .unwrap();
        {
            let mut writer =
                super::SnapshotFileWriter::new(&mut special_bytes, special_header).unwrap();
            for coin in &special_coins {
                writer.push_coin(coin.clone()).unwrap();
            }
            writer.finish().unwrap();
        }

        let reference_special = special_coins.to_vec();

        for capacity in [1usize, 3, 17, 20, 32, 65_536] {
            let buffered = std::io::BufReader::with_capacity(capacity, special_bytes.as_slice());
            let mut reader = super::SnapshotFileReader::open(buffered).unwrap();
            let group = reader.next_txid_group().unwrap().unwrap();
            assert_eq!(group, reference_special, "capacity {capacity}");
            assert_eq!(reader.next_txid_group().unwrap(), None);
            assert!(reader.scratch.is_empty(), "capacity {capacity}");
        }

        let raw_coins = [
            super::SnapshotCoin::new(txid_raw, 0, nz(10), false, 1000, Vec::new()).unwrap(),
            super::SnapshotCoin::new(txid_raw, 1, nz(20), true, 2000, vec![0x00, 0x14, 1, 2, 3])
                .unwrap(),
            super::SnapshotCoin::new(txid_raw, 2, nz(30), false, 3000, vec![0x51; 32]).unwrap(),
            super::SnapshotCoin::new(txid_raw, 3, nz(40), false, 4000, vec![0x52; 33]).unwrap(),
            super::SnapshotCoin::new(
                txid_raw,
                4,
                nz(50),
                false,
                5000,
                vec![0x53; crate::script::SCRIPT_SIZE_MAX],
            )
            .unwrap(),
        ];

        let mut all_bytes = Vec::new();
        let all_header = super::SnapshotHeader::new(
            crate::chainparams::Network::Regtest,
            base_block,
            (special_coins.len() + raw_coins.len()) as u64,
        )
        .unwrap();
        {
            let mut writer = super::SnapshotFileWriter::new(&mut all_bytes, all_header).unwrap();
            for coin in special_coins.iter().chain(raw_coins.iter()) {
                writer.push_coin(coin.clone()).unwrap();
            }
            writer.finish().unwrap();
        }

        let reference_all: Vec<super::SnapshotCoin> = special_coins
            .iter()
            .chain(raw_coins.iter())
            .cloned()
            .collect();

        for capacity in [1usize, 3, 17, 32, 65_536] {
            let buffered = std::io::BufReader::with_capacity(capacity, all_bytes.as_slice());
            let mut reader = super::SnapshotFileReader::open(buffered).unwrap();
            let mut decoded = Vec::new();
            for _ in 0..=2 {
                let Some(group) = reader.next_txid_group().unwrap() else {
                    break;
                };
                decoded.extend(group);
            }
            assert_eq!(decoded, reference_all, "capacity {capacity}");
            if capacity == 65_536 {
                assert!(reader.scratch.is_empty());
            } else {
                assert!(!reader.scratch.is_empty());
            }
        }

        struct InterruptingBufRead<'a> {
            inner: std::io::BufReader<&'a [u8]>,
            interrupt_next: bool,
        }

        impl std::io::Read for InterruptingBufRead<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.interrupt_next {
                    self.interrupt_next = false;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                self.interrupt_next = true;
                self.inner.read(buf)
            }
        }

        impl std::io::BufRead for InterruptingBufRead<'_> {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                if self.interrupt_next {
                    self.interrupt_next = false;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                self.interrupt_next = true;
                self.inner.fill_buf()
            }

            fn consume(&mut self, amt: usize) {
                self.inner.consume(amt);
            }
        }

        for capacity in [1usize, 3, 65_536] {
            let interrupting = InterruptingBufRead {
                inner: std::io::BufReader::with_capacity(capacity, all_bytes.as_slice()),
                interrupt_next: true,
            };
            let mut reader = super::SnapshotFileReader::open(interrupting).unwrap();
            let mut decoded = Vec::new();
            for _ in 0..=2 {
                let Some(group) = reader.next_txid_group().unwrap() else {
                    break;
                };
                decoded.extend(group);
            }
            assert_eq!(decoded, reference_all, "interrupting capacity {capacity}");
        }
    }

    #[test]
    fn snapshot_file_reader_preserves_errors_across_small_bufread_capacities() {
        let base_block = bitcoin_hashes::sha256d::Hash::from_byte_array([0x41; 32]);
        let txid = [0x12u8; 32];
        let header =
            super::SnapshotHeader::new(crate::chainparams::Network::Regtest, base_block, 1)
                .unwrap();
        let mut header_bytes = Vec::new();
        header.encode(&mut header_bytes);

        let drain = |bytes: &[u8], capacity: usize| -> super::SnapshotError {
            let buffered = std::io::BufReader::with_capacity(capacity, bytes);
            let mut reader = super::SnapshotFileReader::open(buffered).unwrap();
            match reader.next_txid_group() {
                Err(super::SnapshotIoError::Snapshot(err)) => err,
                other => panic!("expected SnapshotError for capacity {capacity}, got {other:?}"),
            }
        };

        let mut non_canonical_group = header_bytes.clone();
        non_canonical_group.extend_from_slice(&txid);
        non_canonical_group.extend_from_slice(&[0xfd, 0x01, 0x00]);
        for capacity in [1usize, 2, 3, 17, 65_536] {
            assert_eq!(
                drain(&non_canonical_group, capacity),
                super::SnapshotError::NonCanonicalCompactSize
            );
        }

        let mut truncated_compact = header_bytes.clone();
        truncated_compact.extend_from_slice(&txid);
        truncated_compact.extend_from_slice(&[0xfd, 0x01]);
        for capacity in [1usize, 2, 3, 17, 65_536] {
            assert_eq!(
                drain(&truncated_compact, capacity),
                super::SnapshotError::UnexpectedEnd
            );
        }

        let mut truncated_varint = header_bytes.clone();
        truncated_varint.extend_from_slice(&txid);
        truncated_varint.extend_from_slice(&[1, 0, 0x80]);
        for capacity in [1usize, 3, 17, 65_536] {
            assert_eq!(
                drain(&truncated_varint, capacity),
                super::SnapshotError::UnexpectedEnd
            );
        }

        let mut overflow_varint_exact_ten = header_bytes.clone();
        overflow_varint_exact_ten.extend_from_slice(&txid);
        overflow_varint_exact_ten.extend_from_slice(&[1, 0]);
        overflow_varint_exact_ten.extend_from_slice(&[0x80; 10]);
        for capacity in [1usize, 3, 9, 10, 17, 65_536] {
            assert_eq!(
                drain(&overflow_varint_exact_ten, capacity),
                super::SnapshotError::VarIntOverflow
            );
        }

        let mut overflow_varint_continuations = header_bytes.clone();
        overflow_varint_continuations.extend_from_slice(&txid);
        overflow_varint_continuations.extend_from_slice(&[1, 0]);
        overflow_varint_continuations.extend_from_slice(&[0x80; 11]);
        for capacity in [1usize, 3, 9, 17, 65_536] {
            assert_eq!(
                drain(&overflow_varint_continuations, capacity),
                super::SnapshotError::VarIntOverflow
            );
        }

        let mut overflow_varint_value = header_bytes.clone();
        overflow_varint_value.extend_from_slice(&txid);
        overflow_varint_value.extend_from_slice(&[1, 0]);
        overflow_varint_value
            .extend_from_slice(&[0x82, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]);
        for capacity in [1usize, 3, 9, 17, 65_536] {
            assert_eq!(
                drain(&overflow_varint_value, capacity),
                super::SnapshotError::VarIntOverflow
            );
        }

        let mut truncated_overflow_prefix = header_bytes.clone();
        truncated_overflow_prefix.extend_from_slice(&txid);
        truncated_overflow_prefix.extend_from_slice(&[1, 0]);
        truncated_overflow_prefix
            .extend_from_slice(&[0x82, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        for capacity in [1usize, 3, 9, 17, 65_536] {
            assert_eq!(
                drain(&truncated_overflow_prefix, capacity),
                super::SnapshotError::UnexpectedEnd
            );
        }

        let mut truncated_special_script = header_bytes.clone();
        truncated_special_script.extend_from_slice(&txid);
        truncated_special_script.extend_from_slice(&[1, 0, 2, 0, 0]);
        truncated_special_script.extend_from_slice(&[0xab; 10]);
        for capacity in [1usize, 3, 17, 65_536] {
            assert_eq!(
                drain(&truncated_special_script, capacity),
                super::SnapshotError::UnexpectedEnd
            );
        }

        let mut truncated_raw_script = header_bytes.clone();
        truncated_raw_script.extend_from_slice(&txid);
        truncated_raw_script.extend_from_slice(&[1, 0, 2, 0]);
        crate::coin_compression::encode_varint(&mut truncated_raw_script, 6 + 40);
        truncated_raw_script.extend_from_slice(&[0x51; 20]);
        for capacity in [1usize, 3, 17, 65_536] {
            assert_eq!(
                drain(&truncated_raw_script, capacity),
                super::SnapshotError::UnexpectedEnd
            );
        }

        let mut oversized_script = header_bytes.clone();
        oversized_script.extend_from_slice(&txid);
        oversized_script.extend_from_slice(&[1, 0, 2, 0]);
        crate::coin_compression::encode_varint(
            &mut oversized_script,
            6 + crate::script::SCRIPT_SIZE_MAX as u64 + 1,
        );
        for capacity in [1usize, 3, 17, 65_536] {
            assert_eq!(
                drain(&oversized_script, capacity),
                super::SnapshotError::ScriptTooLarge(crate::script::SCRIPT_SIZE_MAX as u64 + 1)
            );
        }

        let mut non_canonical_script = header_bytes.clone();
        non_canonical_script.extend_from_slice(&txid);
        non_canonical_script.extend_from_slice(&[1, 0, 2, 0]);
        let p2pkh = crate::coin_compression::tests::p2pkh_script([0x22; 20]);
        crate::coin_compression::encode_varint(&mut non_canonical_script, 6 + p2pkh.len() as u64);
        non_canonical_script.extend_from_slice(&p2pkh);
        for capacity in [1usize, 3, 17, 65_536] {
            assert_eq!(
                drain(&non_canonical_script, capacity),
                super::SnapshotError::NonCanonicalScript
            );
        }

        let mut bad_pubkey_script = header_bytes.clone();
        bad_pubkey_script.extend_from_slice(&txid);
        bad_pubkey_script.extend_from_slice(&[1, 0, 2, 0, 4]);
        bad_pubkey_script.extend_from_slice(&[0xff; 32]);
        for capacity in [1usize, 3, 17, 65_536] {
            assert_eq!(
                drain(&bad_pubkey_script, capacity),
                super::SnapshotError::InvalidCompressedPubKey
            );
        }

        for value in [0u64, 252, 253, 65_535, 65_536, u32::MAX as u64, u64::MAX] {
            let mut encoded = Vec::new();
            crate::serialize::write_compact_u64(&mut encoded, value);
            for capacity in [1usize, 2, 3, 5, 9, 64] {
                let mut reader = std::io::BufReader::with_capacity(capacity, encoded.as_slice());
                assert_eq!(
                    super::read_compact_u64_from_reader(&mut reader).unwrap(),
                    value
                );
            }
        }
        assert!(matches!(
            super::read_compact_u64_from_reader(&mut std::io::BufReader::with_capacity(1, &[][..])),
            Err(super::SnapshotIoError::Snapshot(
                super::SnapshotError::UnexpectedEnd
            ))
        ));

        for value in [
            0u64,
            127,
            128,
            16_511,
            16_512,
            4_274_998_022,
            u64::MAX - 1,
            u64::MAX,
        ] {
            let mut encoded = Vec::new();
            crate::coin_compression::encode_varint(&mut encoded, value);
            for capacity in [1usize, 2, 3, 5, 9, 10, 64] {
                let mut reader = std::io::BufReader::with_capacity(capacity, encoded.as_slice());
                assert_eq!(super::read_varint_from_reader(&mut reader).unwrap(), value);
            }
        }
        assert!(matches!(
            super::read_varint_from_reader(&mut std::io::BufReader::with_capacity(1, &[][..])),
            Err(super::SnapshotIoError::Snapshot(
                super::SnapshotError::UnexpectedEnd
            ))
        ));
    }

    #[test]
    fn bufread_decoders_bound_interrupted_retries_and_handle_empty_script_and_eof() {
        struct CountingEofReader<'a> {
            data: &'a [u8],
            fail_on_eof: bool,
            eof_reads: usize,
        }

        impl std::io::Read for CountingEofReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.data.is_empty() {
                    self.eof_reads += 1;
                    if self.fail_on_eof {
                        return Err(std::io::Error::other("unexpected read past end"));
                    }
                    return Ok(0);
                }
                let take = buf.len().min(self.data.len());
                buf[..take].copy_from_slice(&self.data[..take]);
                self.data = &self.data[take..];
                Ok(take)
            }
        }

        let mut empty_script_tag = Vec::new();
        crate::coin_compression::encode_varint(&mut empty_script_tag, 6);
        let counting_empty = CountingEofReader {
            data: &empty_script_tag,
            fail_on_eof: true,
            eof_reads: 0,
        };
        let mut empty_reader = std::io::BufReader::with_capacity(1, counting_empty);
        let mut scratch = Vec::new();
        assert_eq!(
            super::read_compressed_script_from_reader(&mut empty_reader, &mut scratch).unwrap(),
            Vec::new()
        );
        assert_eq!(empty_reader.into_inner().eof_reads, 0);

        let mut truncated_large_tag = Vec::new();
        crate::coin_compression::encode_varint(&mut truncated_large_tag, 6 + 40);
        let counting_eof = CountingEofReader {
            data: &truncated_large_tag,
            fail_on_eof: false,
            eof_reads: 0,
        };
        let mut eof_reader = std::io::BufReader::with_capacity(1, counting_eof);
        let mut eof_scratch = Vec::new();
        assert!(matches!(
            super::read_compressed_script_from_reader(&mut eof_reader, &mut eof_scratch),
            Err(super::SnapshotIoError::Snapshot(
                super::SnapshotError::UnexpectedEnd
            ))
        ));
        assert!(eof_scratch.is_empty());
        assert_eq!(eof_reader.into_inner().eof_reads, 1);

        struct BoundedInterrupted {
            reads: usize,
            succeed_after: Option<usize>,
        }
        impl std::io::Read for BoundedInterrupted {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                if self.succeed_after == Some(self.reads) {
                    buf[0] = 0x2a;
                    return Ok(1);
                }
                Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
            }
        }
        let mut succeeds_at_bound = std::io::BufReader::with_capacity(
            8,
            BoundedInterrupted {
                reads: 0,
                succeed_after: Some(super::FILL_BUF_EINTR_RETRIES_MAX + 1),
            },
        );
        assert_eq!(
            super::read_varint_from_reader(&mut succeeds_at_bound).unwrap(),
            0x2a
        );
        assert_eq!(
            succeeds_at_bound.into_inner().reads,
            super::FILL_BUF_EINTR_RETRIES_MAX + 1
        );

        let mut stuck = std::io::BufReader::with_capacity(
            8,
            BoundedInterrupted {
                reads: 0,
                succeed_after: None,
            },
        );
        assert!(matches!(
            super::read_varint_from_reader(&mut stuck),
            Err(super::SnapshotIoError::Io(ref error))
                if error.kind() == std::io::ErrorKind::Interrupted
        ));
        assert_eq!(
            stuck.into_inner().reads,
            super::FILL_BUF_EINTR_RETRIES_MAX + 1
        );

        struct OtherError {
            reads: usize,
        }
        impl std::io::Read for OtherError {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                Err(std::io::Error::other("boom"))
            }
        }
        let mut broken = std::io::BufReader::with_capacity(8, OtherError { reads: 0 });
        assert!(matches!(
            super::read_varint_from_reader(&mut broken),
            Err(super::SnapshotIoError::Io(ref error))
                if error.kind() == std::io::ErrorKind::Other
        ));
        assert_eq!(broken.into_inner().reads, 1);

        let mut straddled_overflow = vec![0u8; 15];
        straddled_overflow.extend_from_slice(&[0x80; 11]);
        let mut straddled_reader =
            std::io::BufReader::with_capacity(16, straddled_overflow.as_slice());
        for _ in 0..15 {
            assert_eq!(
                super::read_varint_from_reader(&mut straddled_reader).unwrap(),
                0
            );
        }
        assert!(matches!(
            super::read_varint_from_reader(&mut straddled_reader),
            Err(super::SnapshotIoError::Snapshot(
                super::SnapshotError::VarIntOverflow
            ))
        ));
    }

    #[test]
    fn hintsfile_file_writer_streams_identical_bytes_and_rejects_mismatched_ranges() {
        let nz = |value: u32| std::num::NonZeroU32::new(value).unwrap();
        let range = |first: u64, count: u32| super::BlockOutRange::new(first, nz(count)).unwrap();
        let out_num = |value: u64| crate::utxo_forest::OutNum::new(value).unwrap();

        let empty_bitset = super::SpentBitset::all_spent(0);
        let empty_writer = super::HintsfileFileWriter::new(Vec::new(), 0).unwrap();
        let empty_summary = empty_writer.finish(&empty_bitset).unwrap();
        assert_eq!(empty_summary.bytes_written, 9);
        assert_eq!(empty_summary.unspent_outputs, 0);
        assert_eq!(empty_summary.writer.len(), 9);
        assert_eq!(
            empty_summary.sha256,
            bitcoin_hashes::sha256::Hash::hash(&empty_summary.writer).to_byte_array()
        );
        let decoded_empty = super::Hintsfile::decode(&empty_summary.writer).unwrap();
        assert_eq!(decoded_empty.stop_height(), 0);

        let ranges = [
            range(0, 3),
            range(3, 1),
            range(4, 5),
            range(9, 2),
            range(11, 100),
        ];
        let total_outputs = ranges.last().unwrap().end_out_num();
        let mut bitset = super::SpentBitset::all_spent(total_outputs);
        for index in [0u64, 2, 4, 7, 8, 11, 50, 99, 110] {
            bitset.mark_unspent(out_num(index));
        }

        let expected_hints = super::Hintsfile::from_spent_bitset(&bitset, &ranges).unwrap();
        let mut expected_bytes = Vec::new();
        expected_hints.encode(&mut expected_bytes);

        let mut writer = super::HintsfileFileWriter::new(Vec::new(), ranges.len() as u32).unwrap();
        for &block in &ranges {
            writer.push_block(&bitset, block).unwrap();
        }
        let summary = writer.finish(&bitset).unwrap();
        assert_eq!(summary.writer, expected_bytes);
        assert_eq!(summary.bytes_written, expected_bytes.len() as u64);
        assert_eq!(summary.unspent_outputs, bitset.unspent_count());
        assert_eq!(
            summary.sha256,
            bitcoin_hashes::sha256::Hash::hash(&expected_bytes).to_byte_array()
        );
        assert_eq!(
            super::Hintsfile::decode(&summary.writer),
            Ok(expected_hints)
        );

        let mut gap_writer = super::HintsfileFileWriter::new(Vec::new(), 1).unwrap();
        assert!(matches!(
            gap_writer.push_block(&bitset, range(1, 2)),
            Err(super::HintsfileWriteError::RangeMismatch)
        ));

        let mut short_writer = super::HintsfileFileWriter::new(Vec::new(), 2).unwrap();
        short_writer.push_block(&bitset, ranges[0]).unwrap();
        assert!(matches!(
            short_writer.finish(&bitset),
            Err(super::HintsfileWriteError::RangeMismatch)
        ));

        let mut extra_writer = super::HintsfileFileWriter::new(Vec::new(), 1).unwrap();
        extra_writer.push_block(&bitset, ranges[0]).unwrap();
        assert!(matches!(
            extra_writer.push_block(&bitset, ranges[1]),
            Err(super::HintsfileWriteError::RangeMismatch)
        ));
    }

    fn build_signed_tx(
        version: u32,
        inputs: &[crate::utxo::fuzz::InputPlan],
        outputs: Vec<crate::transaction::TxOut>,
        allow_witness: bool,
    ) -> crate::transaction::Transaction {
        let mut outputs = outputs;
        let sign = |outs: &[crate::transaction::TxOut]| {
            inputs
                .iter()
                .enumerate()
                .map(|(index, input)| {
                    let (script_sig, witness) =
                        crate::utxo::fuzz::sign_input(version, inputs, outs, index, allow_witness);
                    crate::transaction::TxIn {
                        previous_output: input.outpoint.outpoint(),
                        script_sig,
                        sequence: input.sequence,
                        witness,
                    }
                })
                .collect::<Vec<_>>()
        };
        let tx = crate::transaction::Transaction::new(version, sign(&outputs), outputs.clone(), 0)
            .unwrap();
        if tx.size_without_witness() == 64 {
            outputs.push(crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0x00],
            });
            return crate::transaction::Transaction::new(version, sign(&outputs), outputs, 0)
                .unwrap();
        }
        tx
    }

    struct TestBlockSpec {
        network: crate::chainparams::Network,
        height: std::num::NonZeroUsize,
        prev_hash: bitcoin_hashes::sha256d::Hash,
        prev_mtp: u32,
        block_time: u32,
        nonce: u32,
        coinbase_value: i64,
        coinbase_script_pubkey: Vec<u8>,
        extra_coinbase_outputs: Vec<crate::transaction::TxOut>,
        rest: Vec<crate::transaction::Transaction>,
    }

    fn build_block_with_txs(spec: TestBlockSpec) -> crate::block::CheckedBlock {
        let TestBlockSpec {
            network,
            height,
            prev_hash,
            prev_mtp,
            block_time,
            nonce,
            coinbase_value,
            coinbase_script_pubkey,
            extra_coinbase_outputs,
            rest,
        } = spec;
        let mut cb_script_sig = crate::block::encode_bip34_height(height)
            .as_slice()
            .to_vec();
        cb_script_sig.push(4);
        cb_script_sig.extend_from_slice(&nonce.to_le_bytes());
        let mut cb_outputs = vec![crate::transaction::TxOut {
            value: coinbase_value,
            script_pubkey: coinbase_script_pubkey,
        }];
        cb_outputs.extend(extra_coinbase_outputs);
        let allow_witness = height.get() >= network.segwit_height();
        let has_witness = rest
            .iter()
            .any(crate::transaction::Transaction::has_witness);
        let cb_witness = if (has_witness || network.signet_challenge().is_some()) && allow_witness {
            let reserved = [0u8; 32];
            let wtxids = std::iter::once([0u8; 32])
                .chain(rest.iter().map(|tx| tx.wtxid().to_byte_array()))
                .collect();
            let witness_root = crate::merkle::root(wtxids).hash;
            let commitment =
                bitcoin_hashes::sha256d::Hash::hash([witness_root, reserved].as_flattened());
            let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
            script.extend_from_slice(commitment.as_byte_array());
            cb_outputs.push(crate::transaction::TxOut {
                value: 0,
                script_pubkey: script,
            });
            crate::utxo::fuzz::encode_witness(&[&reserved])
        } else {
            crate::transaction::Witness::default()
        };
        let coinbase = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint::NULL,
                script_sig: cb_script_sig,
                sequence: u32::MAX,
                witness: cb_witness,
            }],
            cb_outputs,
            0,
        )
        .unwrap();
        let txids = std::iter::once(coinbase.txid().to_byte_array())
            .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
            .collect();
        let merkle_root = crate::merkle::root(txids).hash;
        let header = crate::block::BlockHeader {
            version: 4,
            prev: prev_hash,
            merkle_root,
            time: block_time,
            bits: network.genesis().bits,
            nonce,
        };
        let block = crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest,
            }),
        };
        let position = crate::chain::BlockPosition::new(network, height, header.hash(), prev_mtp);
        let checked = crate::block::PositionedBlock::new(block, position.position())
            .unwrap()
            .check()
            .unwrap();
        crate::block::CheckedBlock::from_checked(position, checked).unwrap()
    }

    struct BuiltChain {
        blocks: Vec<(crate::block::CheckedBlock, Vec<super::SpentCoin>)>,
        hints_per_block: Vec<super::EliasFano>,
        median_times_past: Vec<u32>,
        expected_coins:
            std::collections::BTreeMap<crate::transaction::NonNullOutPoint, super::SpentCoin>,
    }

    fn generate_random_valid_chain(
        network: crate::chainparams::Network,
        seed: u64,
        extra_blocks: usize,
    ) -> BuiltChain {
        let mut rng = seed;
        let genesis = network.genesis();
        let mut headers = vec![genesis];
        let mut median_times_past = vec![genesis.time];
        let mut utxo = crate::utxo::UtxoSet::new_with_nursery_bytes_and_tracking(
            network,
            crate::utxo_forest::DEFAULT_NURSERY_BYTES_BUDGET,
            true,
        );
        let mut live_meta: std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            (
                crate::transaction::Amount,
                usize,
                bool,
                crate::utxo::fuzz::ScriptKind,
            ),
        > = std::collections::BTreeMap::new();
        let mut blocks = Vec::new();
        let mut nonce: u32 = 1;

        for step in 0..(crate::utxo::COINBASE_MATURITY_BLOCKS + 1) {
            let prev = *headers.last().unwrap();
            let prev_mtp = *median_times_past.last().unwrap();
            let height = std::num::NonZeroUsize::new(headers.len()).unwrap();
            let kind =
                crate::utxo::fuzz::ScriptKind::ALL[step % crate::utxo::fuzz::ScriptKind::COUNT];
            let block_time = prev.time + 600;
            nonce += 1;
            let subsidy = crate::utxo::block_subsidy(network, height).satoshis();
            let extra_cb = if step.is_multiple_of(5) {
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x02, 0x01, 0x02],
                }]
            } else {
                Vec::new()
            };
            let checked = build_block_with_txs(TestBlockSpec {
                network,
                height,
                prev_hash: prev.hash(),
                prev_mtp,
                block_time,
                nonce,
                coinbase_value: subsidy,
                coinbase_script_pubkey: kind.script_pubkey(),
                extra_coinbase_outputs: extra_cb,
                rest: Vec::new(),
            });
            utxo.connect_block(&checked, |h| median_times_past[h])
                .unwrap();
            let cb_outpoint =
                crate::transaction::NonNullOutPoint::from_txid_vout(checked.coinbase().txid(), 0);
            live_meta.insert(
                cb_outpoint,
                (
                    crate::transaction::Amount::from_satoshis(subsidy).unwrap(),
                    height.get(),
                    true,
                    kind,
                ),
            );
            headers.push(checked.header());
            median_times_past.push(crate::utxo::fuzz::median_time_past(&headers));
            blocks.push((checked, Vec::new()));
        }

        for _ in 0..extra_blocks {
            let prev = *headers.last().unwrap();
            let prev_mtp = *median_times_past.last().unwrap();
            let height = std::num::NonZeroUsize::new(headers.len()).unwrap();
            let block_time = prev.time + 600 + ((next_u64(&mut rng) % 600) as u32);
            let tx_count = ((next_u64(&mut rng) % 4) + 1) as usize;
            let mut rest = Vec::new();
            let mut spent_here = std::collections::BTreeSet::new();
            let mut intra_coins: Vec<(
                crate::transaction::NonNullOutPoint,
                crate::transaction::Amount,
                crate::utxo::fuzz::ScriptKind,
            )> = Vec::new();
            let mut total_fees: i64 = 0;

            for tx_i in 0..tx_count {
                let mut candidates: Vec<(
                    crate::transaction::NonNullOutPoint,
                    crate::transaction::Amount,
                    usize,
                    crate::utxo::fuzz::ScriptKind,
                    bool,
                )> = live_meta
                    .iter()
                    .filter(|(outpoint, (_, h, is_cb, _))| {
                        !spent_here.contains(*outpoint)
                            && (!*is_cb
                                || height.get() - *h >= crate::utxo::COINBASE_MATURITY_BLOCKS)
                    })
                    .map(|(&op, &(val, h, _, kind))| (op, val, h, kind, false))
                    .collect();
                for &(op, val, kind) in &intra_coins {
                    if !spent_here.contains(&op) {
                        candidates.push((op, val, height.get(), kind, true));
                    }
                }
                if candidates.is_empty() {
                    break;
                }
                let want_inputs = if candidates.len() >= 2 && next_u64(&mut rng).is_multiple_of(3) {
                    2
                } else {
                    1
                };
                let mut input_plans = Vec::new();
                let mut total_in: i64 = 0;
                for _ in 0..want_inputs {
                    let pick_intra = tx_i > 0
                        && next_u64(&mut rng).is_multiple_of(2)
                        && candidates.iter().any(|c| c.4);
                    let idx = if pick_intra {
                        candidates.iter().position(|c| c.4).unwrap()
                    } else {
                        (next_u64(&mut rng) as usize) % candidates.len()
                    };
                    let (op, val, coin_h, kind, _) = candidates.remove(idx);
                    spent_here.insert(op);
                    let age_blocks = height.get() - coin_h;
                    let sequence = match next_u64(&mut rng) % 4 {
                        0 => u32::MAX,
                        1 => age_blocks.min(3) as u32,
                        2 => {
                            let coin_mtp = median_times_past[coin_h - 1];
                            let elapsed = prev_mtp.saturating_sub(coin_mtp);
                            let units = (elapsed / 512).min(3);
                            crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG | units
                        }
                        _ => crate::transaction::SEQUENCE_LOCK_TIME_DISABLE_FLAG | 0x1234,
                    };
                    total_in += val.satoshis();
                    input_plans.push(crate::utxo::fuzz::InputPlan {
                        outpoint: op,
                        coin_value: val,
                        script_kind: kind,
                        sequence,
                        bad_script: false,
                    });
                }
                let fee = total_in.min(1_000 + ((next_u64(&mut rng) % 5_000) as i64));
                let spendable_out = total_in - fee;
                total_fees += fee;
                let out_count = if spendable_out >= 2 && next_u64(&mut rng).is_multiple_of(2) {
                    2
                } else {
                    1
                };
                let mut tx_outs = Vec::new();
                let mut tx_out_kinds = Vec::new();
                if out_count == 2 {
                    let first_val = spendable_out / 2;
                    let second_val = spendable_out - first_val;
                    let k0 = crate::utxo::fuzz::ScriptKind::ALL
                        [(next_u64(&mut rng) as usize) % crate::utxo::fuzz::ScriptKind::COUNT];
                    let k1 = crate::utxo::fuzz::ScriptKind::ALL
                        [(next_u64(&mut rng) as usize) % crate::utxo::fuzz::ScriptKind::COUNT];
                    tx_outs.push(crate::transaction::TxOut {
                        value: first_val,
                        script_pubkey: k0.script_pubkey(),
                    });
                    tx_outs.push(crate::transaction::TxOut {
                        value: second_val,
                        script_pubkey: k1.script_pubkey(),
                    });
                    tx_out_kinds.push((0u32, first_val, k0));
                    tx_out_kinds.push((1u32, second_val, k1));
                } else {
                    let k0 = crate::utxo::fuzz::ScriptKind::ALL
                        [(next_u64(&mut rng) as usize) % crate::utxo::fuzz::ScriptKind::COUNT];
                    tx_outs.push(crate::transaction::TxOut {
                        value: spendable_out,
                        script_pubkey: k0.script_pubkey(),
                    });
                    tx_out_kinds.push((0u32, spendable_out, k0));
                }
                if next_u64(&mut rng).is_multiple_of(3) {
                    tx_outs.push(crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![crate::script::OP_RETURN, 0x03, 0xaa, 0xbb, 0xcc],
                    });
                }
                let tx = build_signed_tx(2, &input_plans, tx_outs, true);
                let txid = tx.txid();
                for (vout, val, kind) in tx_out_kinds {
                    intra_coins.push((
                        crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout),
                        crate::transaction::Amount::from_satoshis(val).unwrap(),
                        kind,
                    ));
                }
                rest.push(tx);
            }

            nonce += 1;
            let subsidy = crate::utxo::block_subsidy(network, height).satoshis();
            let cb_kind = crate::utxo::fuzz::ScriptKind::ALL
                [(next_u64(&mut rng) as usize) % crate::utxo::fuzz::ScriptKind::COUNT];
            let checked = build_block_with_txs(TestBlockSpec {
                network,
                height,
                prev_hash: prev.hash(),
                prev_mtp,
                block_time,
                nonce,
                coinbase_value: subsidy + total_fees,
                coinbase_script_pubkey: cb_kind.script_pubkey(),
                extra_coinbase_outputs: Vec::new(),
                rest,
            });
            utxo.connect_block(&checked, |h| median_times_past[h])
                .unwrap();
            let encoded_undo = utxo.encode_tip_undo();
            let decoded = crate::utxo::decode_block_disconnect(&checked, &encoded_undo).unwrap();
            let spent_coins: Vec<super::SpentCoin> = decoded
                .spent
                .iter()
                .map(|(_, coin)| super::SpentCoin::from_forest_coin(coin).unwrap())
                .collect();
            for (op, _) in &decoded.spent {
                live_meta.remove(op);
            }
            let cb_op =
                crate::transaction::NonNullOutPoint::from_txid_vout(checked.coinbase().txid(), 0);
            live_meta.insert(
                cb_op,
                (
                    crate::transaction::Amount::from_satoshis(subsidy + total_fees).unwrap(),
                    height.get(),
                    true,
                    cb_kind,
                ),
            );
            for (op, val, kind) in intra_coins {
                if utxo.nursery_coin(op).is_some() {
                    live_meta.insert(op, (val, height.get(), false, kind));
                }
            }
            headers.push(checked.header());
            median_times_past.push(crate::utxo::fuzz::median_time_past(&headers));
            blocks.push((checked, spent_coins));
        }

        let bitset = utxo.spent_bitset().unwrap();
        let ranges = utxo.nursery_out_ranges().unwrap();
        let hintsfile = super::Hintsfile::from_spent_bitset(bitset, &ranges).unwrap();
        let mut hints_bytes = Vec::new();
        hintsfile.encode(&mut hints_bytes);
        let decoded_hints = super::Hintsfile::decode(&hints_bytes).unwrap();
        let hints_per_block: Vec<super::EliasFano> = (1..=blocks.len())
            .map(|h| {
                decoded_hints
                    .block_hints(std::num::NonZeroU32::new(h as u32).unwrap())
                    .unwrap()
                    .clone()
            })
            .collect();
        let expected_coins: std::collections::BTreeMap<_, _> = utxo
            .nursery_live_coins()
            .into_iter()
            .map(|(op, coin)| (op, super::SpentCoin::from_forest_coin(&coin).unwrap()))
            .collect();

        BuiltChain {
            blocks,
            hints_per_block,
            median_times_past,
            expected_coins,
        }
    }

    fn run_swiftsync_chain(
        blocks: &[(crate::block::CheckedBlock, Vec<super::SpentCoin>)],
        hints_per_block: &[super::EliasFano],
        median_times_past: &[u32],
        order: &[usize],
        worker_count: usize,
        salt: super::SwiftSyncSalt,
    ) -> Result<
        std::collections::BTreeMap<crate::transaction::NonNullOutPoint, super::SpentCoin>,
        Result<super::SwiftSyncBlockError, super::SwiftSyncFinishError>,
    > {
        let mut total = super::SwiftSyncAccumulator::new(salt);
        let mut all_hinted = Vec::new();
        let chunk_size = order.len().div_ceil(worker_count).max(1);
        for chunk in order.chunks(chunk_size) {
            let mut worker_acc = total.fork_empty();
            let mut pool = crate::script_pool::ScriptPool::single_thread();
            for &index in chunk {
                let (block, spent_coins) = &blocks[index];
                let checked = worker_acc
                    .check_block(
                        block,
                        spent_coins,
                        &hints_per_block[index],
                        |h| median_times_past[h],
                        &mut pool,
                    )
                    .map_err(Ok)?;
                assert_eq!(checked.position(), block.position());
                assert!(checked.fees().satoshis() >= 0);
                all_hinted.extend(checked.into_hinted_coins());
            }
            total.merge(&worker_acc);
        }
        super::finalize_hinted_coins(total, all_hinted).map_err(Err)
    }

    #[test]
    fn swiftsync_salt_random_is_distinct_and_redacted_in_debug() {
        let salt_a = super::SwiftSyncSalt::random().unwrap();
        let salt_b = super::SwiftSyncSalt::random().unwrap();
        assert_ne!(salt_a, salt_b);

        let fixed = super::SwiftSyncSalt::from_bytes([0xab; 32]);
        let salt_debug = format!("{fixed:?}");
        assert!(salt_debug.contains("REDACTED"));
        assert!(!salt_debug.contains("171"));
        assert!(!salt_debug.contains("ab"));

        let acc = super::SwiftSyncAccumulator::new(fixed);
        let acc_debug = format!("{acc:?}");
        assert!(acc_debug.contains("REDACTED"));
        assert!(!acc_debug.contains("171"));

        let random_acc = super::SwiftSyncAccumulator::random().unwrap();
        assert!(random_acc.is_zero());
        assert_eq!(random_acc.finish(), Ok(()));
    }

    #[test]
    fn spent_coin_hinted_coin_and_new_error_displays_enforce_bounds() {
        let nz = |v: u32| std::num::NonZeroU32::new(v).unwrap();
        let coin = super::SpentCoin::from_raw(50_000, vec![0x51], 10, true).unwrap();
        assert_eq!(coin.value().satoshis(), 50_000);
        assert_eq!(coin.script_pubkey().as_slice(), &[0x51]);
        assert_eq!(coin.height(), nz(10));
        assert!(coin.is_coinbase());

        assert_eq!(
            super::SpentCoin::from_raw(-1, vec![0x51], 1, false),
            Err(super::SpentCoinError::InvalidAmount(
                crate::transaction::TransactionError::OutputNegative
            ))
        );
        assert_eq!(
            super::SpentCoin::from_raw(crate::transaction::MONEY_MAX + 1, vec![0x51], 1, false),
            Err(super::SpentCoinError::InvalidAmount(
                crate::transaction::TransactionError::OutputTooLarge
            ))
        );
        assert_eq!(
            super::SpentCoin::from_raw(1, vec![0x51], 0, false),
            Err(super::SpentCoinError::ZeroHeight)
        );
        assert_eq!(
            super::SpentCoin::from_raw(1, vec![0x51], super::COIN_HEIGHT_MAX + 1, false),
            Err(super::SpentCoinError::HeightTooLarge(
                super::COIN_HEIGHT_MAX + 1
            ))
        );
        assert_eq!(
            super::SpentCoin::from_raw(1, vec![crate::script::OP_RETURN, 0x01], 1, false),
            Err(super::SpentCoinError::UnspendableScript)
        );
        assert_eq!(
            super::SpentCoin::from_raw(1, vec![0x51; crate::script::SCRIPT_SIZE_MAX + 1], 1, false),
            Err(super::SpentCoinError::ScriptTooLarge(
                crate::script::SCRIPT_SIZE_MAX + 1
            ))
        );

        let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(test_hash(9), 2);
        let hinted = super::HintedCoin {
            outpoint,
            coin: coin.clone(),
            output_index: 7,
        };
        assert_eq!(hinted.outpoint(), outpoint);
        assert_eq!(hinted.coin(), &coin);
        assert_eq!(hinted.output(), coin.output());
        assert_eq!(hinted.value(), coin.value());
        assert_eq!(hinted.script_pubkey(), coin.script_pubkey());
        assert_eq!(hinted.height(), coin.height());
        assert_eq!(hinted.is_coinbase(), coin.is_coinbase());
        assert_eq!(hinted.output_index(), 7);
        let snapshot_coin = hinted.into_snapshot_coin();
        assert_eq!(snapshot_coin.txid(), test_hash(9));
        assert_eq!(snapshot_coin.vout(), 2);
        assert_eq!(snapshot_coin.amount(), 50_000);
        assert_eq!(snapshot_coin.height(), nz(10));
        assert!(snapshot_coin.is_coinbase());
        assert_eq!(snapshot_coin.script_pubkey(), &[0x51]);

        let spent_errors = [
            super::SpentCoinError::ZeroHeight,
            super::SpentCoinError::HeightTooLarge(super::COIN_HEIGHT_MAX + 1),
            super::SpentCoinError::InvalidAmount(
                crate::transaction::TransactionError::OutputNegative,
            ),
            super::SpentCoinError::ScriptTooLarge(crate::script::SCRIPT_SIZE_MAX + 1),
            super::SpentCoinError::UnspendableScript,
        ];
        let spent_strings: std::collections::BTreeSet<String> =
            spent_errors.iter().map(ToString::to_string).collect();
        assert_eq!(spent_strings.len(), spent_errors.len());
        assert!(spent_strings.iter().all(|s| !s.is_empty()));

        let block_errors = [
            super::SwiftSyncBlockError::BlockHeightTooLarge(1),
            super::SwiftSyncBlockError::DuplicateHintIndex(2),
            super::SwiftSyncBlockError::HintIndexOutOfRange {
                index: 3,
                outputs_count: 2,
            },
            super::SwiftSyncBlockError::HintedUnspendableOutput { index: 1 },
            super::SwiftSyncBlockError::HintedOutputSpentInBlock { index: 0 },
            super::SwiftSyncBlockError::SameBlockOutOfOrderSpend,
            super::SwiftSyncBlockError::MissingSpentCoin,
            super::SwiftSyncBlockError::ExtraSpentCoins {
                expected: 1,
                provided: 2,
            },
            super::SwiftSyncBlockError::SpentCoinHeightNotBelowBlock {
                coin_height: nz(5),
                block_height: nz(5),
            },
            super::SwiftSyncBlockError::Consensus(crate::utxo::ConnectError::MissingInputs),
        ];
        let block_strings: std::collections::BTreeSet<String> =
            block_errors.iter().map(ToString::to_string).collect();
        assert_eq!(block_strings.len(), block_errors.len());
        assert!(block_strings.iter().all(|s| !s.is_empty()));

        assert_eq!(
            super::NonZeroAccumulatorError.to_string(),
            super::SwiftSyncFinishError::NonZeroAccumulator.to_string()
        );
        let finish_errors = [
            super::SwiftSyncFinishError::NonZeroAccumulator,
            super::SwiftSyncFinishError::DuplicateHintedOutPoint,
        ];
        let finish_strings: std::collections::BTreeSet<String> =
            finish_errors.iter().map(ToString::to_string).collect();
        assert_eq!(finish_strings.len(), finish_errors.len());
        assert!(finish_strings.iter().all(|s| !s.is_empty()));
    }

    #[test]
    fn swiftsync_property_random_valid_chains_match_normal_connect_any_order_and_workers() {
        for (trial, network) in [
            (1u64, crate::chainparams::Network::Regtest),
            (2, crate::chainparams::Network::Regtest),
            (3, crate::chainparams::Network::Testnet4),
            (4, crate::block::fuzz::op_true_signet()),
            (5, crate::chainparams::Network::Regtest),
            (6, crate::block::fuzz::op_true_signet()),
        ] {
            let chain = generate_random_valid_chain(network, 0x7620_0000_0000_0000 + trial, 12);
            let n = chain.blocks.len();
            assert!(n >= crate::utxo::COINBASE_MATURITY_BLOCKS + 13);

            let forward: Vec<usize> = (0..n).collect();
            let reverse: Vec<usize> = (0..n).rev().collect();
            let mut rng = 0x55aa_1234_5678_9ab0 + trial;
            let mut shuffled = forward.clone();
            for index in (1..shuffled.len()).rev() {
                let swap_with = (next_u64(&mut rng) as usize) % (index + 1);
                shuffled.swap(index, swap_with);
            }

            let salt = super::SwiftSyncSalt::from_bytes([trial as u8; 32]);
            for (order, workers) in [
                (&forward, 1usize),
                (&reverse, 1usize),
                (&shuffled, 2usize),
                (&shuffled, 4usize),
                (&reverse, n),
            ] {
                let actual = run_swiftsync_chain(
                    &chain.blocks,
                    &chain.hints_per_block,
                    &chain.median_times_past,
                    order,
                    workers,
                    salt,
                )
                .unwrap();
                assert_eq!(actual, chain.expected_coins);
            }

            let worker_count = 4usize;
            let chunk_size = shuffled.len().div_ceil(worker_count);
            let (merged_acc, collected_hinted) = std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for chunk in shuffled.chunks(chunk_size) {
                    let blocks_ref = &chain.blocks;
                    let hints_ref = &chain.hints_per_block;
                    let mtp_ref = &chain.median_times_past;
                    handles.push(scope.spawn(move || {
                        let mut acc = super::SwiftSyncAccumulator::new(salt);
                        let mut pool = crate::script_pool::ScriptPool::new(
                            crate::script_pool::ScriptThreads::new(2).unwrap(),
                        )
                        .unwrap();
                        let mut hinted = Vec::new();
                        for &index in chunk {
                            let (block, spent) = &blocks_ref[index];
                            let checked = acc
                                .check_block(
                                    block,
                                    spent,
                                    &hints_ref[index],
                                    |h| mtp_ref[h],
                                    &mut pool,
                                )
                                .unwrap();
                            assert_eq!(checked.hinted_coins().len(), hints_ref[index].len());
                            hinted.extend(checked.into_hinted_coins());
                        }
                        (acc, hinted)
                    }));
                }
                let mut total = super::SwiftSyncAccumulator::new(salt);
                let mut all_hinted = Vec::new();
                for handle in handles {
                    let (worker_acc, worker_hinted) = handle.join().unwrap();
                    total.merge(&worker_acc);
                    all_hinted.extend(worker_hinted);
                }
                (total, all_hinted)
            });
            assert!(merged_acc.is_zero());
            let parallel_coins =
                super::finalize_hinted_coins(merged_acc, collected_hinted).unwrap();
            assert_eq!(parallel_coins, chain.expected_coins);
        }
    }

    #[test]
    fn swiftsync_rejects_every_mutation_without_panicking() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let mut headers = vec![genesis];
        let mut mtps = vec![genesis.time];
        let mut utxo = crate::utxo::UtxoSet::new_with_nursery_bytes_and_tracking(
            network,
            crate::utxo_forest::DEFAULT_NURSERY_BYTES_BUDGET,
            true,
        );
        let mut blocks: Vec<(crate::block::CheckedBlock, Vec<super::SpentCoin>)> = Vec::new();
        let mut nonce: u32 = 10;

        for height_raw in 1..=(crate::utxo::COINBASE_MATURITY_BLOCKS + 1) {
            let prev = *headers.last().unwrap();
            let prev_mtp = *mtps.last().unwrap();
            let height = std::num::NonZeroUsize::new(height_raw).unwrap();
            nonce += 1;
            let script_kind = if height_raw == 1 {
                crate::utxo::fuzz::ScriptKind::P2wpkh
            } else {
                crate::utxo::fuzz::ScriptKind::OpTrue
            };
            let extra_cb = if height_raw == 1 {
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0xaa],
                }]
            } else {
                Vec::new()
            };
            let subsidy = crate::utxo::block_subsidy(network, height).satoshis();
            let checked = build_block_with_txs(TestBlockSpec {
                network,
                height,
                prev_hash: prev.hash(),
                prev_mtp,
                block_time: prev.time + 600,
                nonce,
                coinbase_value: subsidy,
                coinbase_script_pubkey: script_kind.script_pubkey(),
                extra_coinbase_outputs: extra_cb,
                rest: Vec::new(),
            });
            utxo.connect_block(&checked, |h| mtps[h]).unwrap();
            headers.push(checked.header());
            mtps.push(crate::utxo::fuzz::median_time_past(&headers));
            blocks.push((checked, Vec::new()));
        }

        let cb1_outpoint =
            crate::transaction::NonNullOutPoint::from_txid_vout(blocks[0].0.coinbase().txid(), 0);
        let cb1_value = crate::utxo::block_subsidy(network, std::num::NonZeroUsize::MIN);
        let cb2_outpoint =
            crate::transaction::NonNullOutPoint::from_txid_vout(blocks[1].0.coinbase().txid(), 0);
        let cb2_value =
            crate::utxo::block_subsidy(network, std::num::NonZeroUsize::new(2).unwrap());

        let tx1 = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: cb1_outpoint,
                coin_value: cb1_value,
                script_kind: crate::utxo::fuzz::ScriptKind::P2wpkh,
                sequence: 10,
                bad_script: false,
            }],
            vec![
                crate::transaction::TxOut {
                    value: 2_000_000_000,
                    script_pubkey: crate::utxo::fuzz::ScriptKind::P2tr.script_pubkey(),
                },
                crate::transaction::TxOut {
                    value: 2_999_000_000,
                    script_pubkey: crate::utxo::fuzz::ScriptKind::P2pkh.script_pubkey(),
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x02, 0xde, 0xad],
                },
            ],
            true,
        );
        let tx1_out0 = crate::transaction::NonNullOutPoint::from_txid_vout(tx1.txid(), 0);
        let tx2 = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: tx1_out0,
                coin_value: crate::transaction::Amount::from_satoshis(2_000_000_000).unwrap(),
                script_kind: crate::utxo::fuzz::ScriptKind::P2tr,
                sequence: u32::MAX,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: 1_999_000_000,
                script_pubkey: crate::utxo::fuzz::ScriptKind::P2wpkh.script_pubkey(),
            }],
            true,
        );
        let tx3 = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: cb2_outpoint,
                coin_value: cb2_value,
                script_kind: crate::utxo::fuzz::ScriptKind::OpTrue,
                sequence: u32::MAX,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: cb2_value.satoshis(),
                script_pubkey: vec![0x51],
            }],
            true,
        );

        let spend_height = std::num::NonZeroUsize::new(headers.len()).unwrap();
        let spend_prev = *headers.last().unwrap();
        let spend_prev_mtp = *mtps.last().unwrap();
        let spend_subsidy = crate::utxo::block_subsidy(network, spend_height).satoshis();
        nonce += 1;
        let spend_block = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce,
            coinbase_value: spend_subsidy + 2_000_000,
            coinbase_script_pubkey: crate::utxo::fuzz::ScriptKind::OpTrue.script_pubkey(),
            extra_coinbase_outputs: Vec::new(),
            rest: vec![tx1.clone(), tx2.clone(), tx3],
        });
        utxo.connect_block(&spend_block, |h| mtps[h]).unwrap();
        let spend_undo =
            crate::utxo::decode_block_disconnect(&spend_block, &utxo.encode_tip_undo()).unwrap();
        let spend_coins: Vec<super::SpentCoin> = spend_undo
            .spent
            .iter()
            .map(|(_, coin)| super::SpentCoin::from_forest_coin(coin).unwrap())
            .collect();
        assert_eq!(spend_coins.len(), 2);
        let single_cb1_spent = vec![spend_coins[0].clone()];
        headers.push(spend_block.header());
        mtps.push(crate::utxo::fuzz::median_time_past(&headers));
        blocks.push((spend_block.clone(), spend_coins.clone()));

        let spend_idx = blocks.len() - 1;
        let bitset = utxo.spent_bitset().unwrap();
        let ranges = utxo.nursery_out_ranges().unwrap();
        let hintsfile = super::Hintsfile::from_spent_bitset(bitset, &ranges).unwrap();
        let hints_per_block: Vec<super::EliasFano> = (1..=blocks.len())
            .map(|h| {
                hintsfile
                    .block_hints(std::num::NonZeroU32::new(h as u32).unwrap())
                    .unwrap()
                    .clone()
            })
            .collect();
        let expected_coins: std::collections::BTreeMap<_, _> = utxo
            .nursery_live_coins()
            .into_iter()
            .map(|(op, coin)| (op, super::SpentCoin::from_forest_coin(&coin).unwrap()))
            .collect();

        let order: Vec<usize> = (0..blocks.len()).collect();
        let salt = super::SwiftSyncSalt::from_bytes([0x66; 32]);
        assert_eq!(
            run_swiftsync_chain(&blocks, &hints_per_block, &mtps, &order, 2, salt).unwrap(),
            expected_coins
        );

        let mut flipped_unspent = hints_per_block.clone();
        flipped_unspent[2] = super::EliasFano::empty();
        assert_eq!(
            run_swiftsync_chain(&blocks, &flipped_unspent, &mtps, &order, 1, salt),
            Err(Err(super::SwiftSyncFinishError::NonZeroAccumulator))
        );

        let mut flipped_cross_spent = hints_per_block.clone();
        flipped_cross_spent[0] = super::EliasFano::from_sorted(&[0]).unwrap();
        assert_eq!(
            run_swiftsync_chain(&blocks, &flipped_cross_spent, &mtps, &order, 1, salt),
            Err(Err(super::SwiftSyncFinishError::NonZeroAccumulator))
        );

        let mut flipped_intra_spent = hints_per_block.clone();
        let mut indices: Vec<u64> = flipped_intra_spent[spend_idx].iter().collect();
        let tx1_out0_block_index =
            u64::try_from(spend_block.coinbase().outputs().len().get()).unwrap();
        indices.push(tx1_out0_block_index);
        indices.sort_unstable();
        flipped_intra_spent[spend_idx] = super::EliasFano::from_sorted(&indices).unwrap();
        assert_eq!(
            run_swiftsync_chain(&blocks, &flipped_intra_spent, &mtps, &order, 1, salt),
            Err(Ok(super::SwiftSyncBlockError::HintedOutputSpentInBlock {
                index: tx1_out0_block_index
            }))
        );

        let mut hinted_op_return = hints_per_block.clone();
        hinted_op_return[0] = super::EliasFano::from_sorted(&[1]).unwrap();
        assert_eq!(
            run_swiftsync_chain(&blocks, &hinted_op_return, &mtps, &order, 1, salt),
            Err(Ok(super::SwiftSyncBlockError::HintedUnspendableOutput {
                index: 1
            }))
        );

        let mut oob_hint = hints_per_block.clone();
        let oob = u64::from(blocks[0].0.outputs_count());
        oob_hint[0] = super::EliasFano::from_sorted(&[oob]).unwrap();
        assert_eq!(
            run_swiftsync_chain(&blocks, &oob_hint, &mtps, &order, 1, salt),
            Err(Ok(super::SwiftSyncBlockError::HintIndexOutOfRange {
                index: oob,
                outputs_count: blocks[0].0.outputs_count(),
            }))
        );

        let mut dup_hint = hints_per_block.clone();
        dup_hint[1] = super::EliasFano::from_sorted(&[0, 0]).unwrap();
        assert_eq!(
            run_swiftsync_chain(&blocks, &dup_hint, &mtps, &order, 1, salt),
            Err(Ok(super::SwiftSyncBlockError::DuplicateHintIndex(0)))
        );

        let mut missing_spent = blocks.clone();
        missing_spent[spend_idx].1.clear();
        assert_eq!(
            run_swiftsync_chain(&missing_spent, &hints_per_block, &mtps, &order, 1, salt),
            Err(Ok(super::SwiftSyncBlockError::MissingSpentCoin))
        );

        let mut extra_spent = blocks.clone();
        extra_spent[spend_idx].1.push(spend_coins[0].clone());
        assert_eq!(
            run_swiftsync_chain(&extra_spent, &hints_per_block, &mtps, &order, 1, salt),
            Err(Ok(super::SwiftSyncBlockError::ExtraSpentCoins {
                expected: 2,
                provided: 3
            }))
        );

        let mut lower_value = blocks.clone();
        lower_value[spend_idx].1[0] = super::SpentCoin::from_raw(
            cb1_value.satoshis() - 10_000_000,
            spend_coins[0].script_pubkey().as_slice().to_vec(),
            1,
            true,
        )
        .unwrap();
        assert!(matches!(
            run_swiftsync_chain(&lower_value, &hints_per_block, &mtps, &order, 1, salt),
            Err(Ok(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::InputsBelowOutputs
                    | crate::utxo::ConnectError::Script(_)
            )))
        ));

        let mut higher_value_op_true = blocks.clone();
        higher_value_op_true[spend_idx].1[1] =
            super::SpentCoin::from_raw(cb2_value.satoshis() + 1, vec![0x51], 2, true).unwrap();
        assert_eq!(
            run_swiftsync_chain(
                &higher_value_op_true,
                &hints_per_block,
                &mtps,
                &order,
                1,
                salt
            ),
            Err(Err(super::SwiftSyncFinishError::NonZeroAccumulator))
        );

        let mut lied_script_witness_mismatch = blocks.clone();
        lied_script_witness_mismatch[spend_idx].1[0] =
            super::SpentCoin::from_raw(cb1_value.satoshis(), vec![0x51], 1, true).unwrap();
        assert_eq!(
            run_swiftsync_chain(
                &lied_script_witness_mismatch,
                &hints_per_block,
                &mtps,
                &order,
                1,
                salt
            ),
            Err(Ok(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::Script(crate::script::ScriptError::WitnessUnexpected)
            )))
        );

        let mut lied_script_same_eval = blocks.clone();
        lied_script_same_eval[spend_idx].1[1] =
            super::SpentCoin::from_raw(cb2_value.satoshis(), vec![0x52], 2, true).unwrap();
        assert_eq!(
            run_swiftsync_chain(
                &lied_script_same_eval,
                &hints_per_block,
                &mtps,
                &order,
                1,
                salt
            ),
            Err(Err(super::SwiftSyncFinishError::NonZeroAccumulator))
        );

        let mut wrong_script = blocks.clone();
        wrong_script[spend_idx].1[0] = super::SpentCoin::from_raw(
            cb1_value.satoshis(),
            crate::utxo::fuzz::ScriptKind::P2pkh.script_pubkey(),
            1,
            true,
        )
        .unwrap();
        assert!(matches!(
            run_swiftsync_chain(&wrong_script, &hints_per_block, &mtps, &order, 1, salt),
            Err(Ok(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::Script(_)
            )))
        ));

        let mut wrong_height = blocks.clone();
        wrong_height[spend_idx].1[0] = super::SpentCoin::from_raw(
            cb1_value.satoshis(),
            spend_coins[0].script_pubkey().as_slice().to_vec(),
            2,
            true,
        )
        .unwrap();
        assert_eq!(
            run_swiftsync_chain(&wrong_height, &hints_per_block, &mtps, &order, 1, salt),
            Err(Err(super::SwiftSyncFinishError::NonZeroAccumulator))
        );

        let spend_h_u32 = u32::try_from(spend_height.get()).unwrap();
        let nz = |v: u32| std::num::NonZeroU32::new(v).unwrap();
        for bad_h in [spend_h_u32, spend_h_u32 + 1, spend_h_u32 + 50] {
            let mut future_height = blocks.clone();
            future_height[spend_idx].1[0] = super::SpentCoin::from_raw(
                cb1_value.satoshis(),
                spend_coins[0].script_pubkey().as_slice().to_vec(),
                bad_h,
                true,
            )
            .unwrap();
            assert_eq!(
                run_swiftsync_chain(&future_height, &hints_per_block, &mtps, &order, 1, salt),
                Err(Ok(
                    super::SwiftSyncBlockError::SpentCoinHeightNotBelowBlock {
                        coin_height: nz(bad_h),
                        block_height: nz(spend_h_u32),
                    }
                ))
            );
        }

        let mut wrong_cb_flag = blocks.clone();
        wrong_cb_flag[spend_idx].1[0] = super::SpentCoin::from_raw(
            cb1_value.satoshis(),
            spend_coins[0].script_pubkey().as_slice().to_vec(),
            1,
            false,
        )
        .unwrap();
        assert_eq!(
            run_swiftsync_chain(&wrong_cb_flag, &hints_per_block, &mtps, &order, 1, salt),
            Err(Err(super::SwiftSyncFinishError::NonZeroAccumulator))
        );

        let mut pool = crate::script_pool::ScriptPool::single_thread();
        let forward_spend_block = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce: nonce + 1,
            coinbase_value: spend_subsidy + 2_000_000,
            coinbase_script_pubkey: crate::utxo::fuzz::ScriptKind::OpTrue.script_pubkey(),
            extra_coinbase_outputs: Vec::new(),
            rest: vec![tx2.clone(), tx1.clone()],
        });
        let mut acc = super::SwiftSyncAccumulator::new(salt);
        let fake_tx1_out = super::SpentCoin::from_raw(
            2_000_000_000,
            crate::utxo::fuzz::ScriptKind::P2tr.script_pubkey(),
            1,
            false,
        )
        .unwrap();
        assert_eq!(
            acc.check_block(
                &forward_spend_block,
                &[fake_tx1_out, spend_coins[0].clone()],
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::SameBlockOutOfOrderSpend)
        );
        assert!(acc.is_zero());

        let cb_later_outpoint =
            crate::transaction::NonNullOutPoint::from_txid_vout(blocks[10].0.coinbase().txid(), 0);
        let spend_before_creation_tx = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: cb_later_outpoint,
                coin_value: cb1_value,
                script_kind: crate::utxo::fuzz::ScriptKind::OpTrue,
                sequence: u32::MAX,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: cb1_value.satoshis(),
                script_pubkey: vec![0x51],
            }],
            true,
        );
        let early_height = std::num::NonZeroUsize::new(5).unwrap();
        let spend_before_creation_block = build_block_with_txs(TestBlockSpec {
            network,
            height: early_height,
            prev_hash: headers[4].hash(),
            prev_mtp: mtps[4],
            block_time: headers[4].time + 600,
            nonce: nonce + 10,
            coinbase_value: crate::utxo::block_subsidy(network, early_height).satoshis(),
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: Vec::new(),
            rest: vec![spend_before_creation_tx],
        });
        let true_future_coin =
            super::SpentCoin::from_raw(cb1_value.satoshis(), vec![0x51], 11, false).unwrap();
        assert_eq!(
            acc.check_block(
                &spend_before_creation_block,
                &[true_future_coin],
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::SpentCoinHeightNotBelowBlock {
                coin_height: nz(11),
                block_height: nz(5),
            })
        );
        assert!(acc.is_zero());

        let lied_past_coin =
            super::SpentCoin::from_raw(cb1_value.satoshis(), vec![0x51], 4, false).unwrap();
        let mut sbc_acc = super::SwiftSyncAccumulator::new(salt);
        let _ = sbc_acc
            .check_block(
                &spend_before_creation_block,
                &[lied_past_coin],
                &super::EliasFano::from_sorted(&[0, 1]).unwrap(),
                |h| mtps[h],
                &mut pool,
            )
            .unwrap();
        let _ = sbc_acc
            .check_block(
                &blocks[10].0,
                &[],
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            )
            .unwrap();
        assert_eq!(sbc_acc.finish(), Err(super::NonZeroAccumulatorError));

        let tx_dup_same_a = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: cb2_outpoint,
                coin_value: cb2_value,
                script_kind: crate::utxo::fuzz::ScriptKind::OpTrue,
                sequence: u32::MAX,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: 1_500_000,
                script_pubkey: vec![0x51],
            }],
            true,
        );
        let tx_other = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: cb1_outpoint,
                coin_value: cb1_value,
                script_kind: crate::utxo::fuzz::ScriptKind::P2wpkh,
                sequence: u32::MAX,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: cb1_value.satoshis(),
                script_pubkey: vec![0x51],
            }],
            true,
        );
        let dup_txid_3tx_block = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce: nonce + 13,
            coinbase_value: spend_subsidy,
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: Vec::new(),
            rest: vec![tx_dup_same_a.clone(), tx_dup_same_a.clone()],
        });
        let dup_txid_4tx_block = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce: nonce + 14,
            coinbase_value: spend_subsidy,
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: Vec::new(),
            rest: vec![tx_dup_same_a.clone(), tx_other, tx_dup_same_a],
        });
        let cb2_dup_spent =
            super::SpentCoin::from_raw(cb2_value.satoshis(), vec![0x51], 2, true).unwrap();
        assert_eq!(
            acc.check_block(
                &dup_txid_3tx_block,
                std::slice::from_ref(&cb2_dup_spent),
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::MissingInputs
            ))
        );
        assert!(acc.is_zero());
        assert_eq!(
            acc.check_block(
                &dup_txid_4tx_block,
                &[cb2_dup_spent, spend_coins[0].clone()],
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::MissingInputs
            ))
        );
        assert!(acc.is_zero());

        let tx_dup_a = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: cb2_outpoint,
                coin_value: cb1_value,
                script_kind: crate::utxo::fuzz::ScriptKind::OpTrue,
                sequence: u32::MAX,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: 1_000_000,
                script_pubkey: vec![0x51],
            }],
            true,
        );
        let tx_dup_b = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: cb2_outpoint,
                coin_value: cb1_value,
                script_kind: crate::utxo::fuzz::ScriptKind::OpTrue,
                sequence: u32::MAX,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: 2_000_000,
                script_pubkey: vec![0x51],
            }],
            true,
        );
        let same_block_double_spend = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce: nonce + 2,
            coinbase_value: spend_subsidy,
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: Vec::new(),
            rest: vec![tx_dup_a, tx_dup_b],
        });
        let cb2_spent =
            super::SpentCoin::from_raw(cb1_value.satoshis(), vec![0x51], 2, true).unwrap();
        assert_eq!(
            acc.check_block(
                &same_block_double_spend,
                &[cb2_spent.clone(), cb2_spent],
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::MissingInputs
            ))
        );
        assert!(acc.is_zero());

        let tx2_dup = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: tx1_out0,
                coin_value: crate::transaction::Amount::from_satoshis(2_000_000_000).unwrap(),
                script_kind: crate::utxo::fuzz::ScriptKind::P2tr,
                sequence: u32::MAX,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: 1_998_000_000,
                script_pubkey: vec![0x51],
            }],
            true,
        );
        let intra_double_spend_block = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce: nonce + 11,
            coinbase_value: spend_subsidy,
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: Vec::new(),
            rest: vec![tx1.clone(), tx2.clone(), tx2_dup],
        });
        assert_eq!(
            acc.check_block(
                &intra_double_spend_block,
                &single_cb1_spent,
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::MissingInputs
            ))
        );
        assert!(acc.is_zero());

        let next_height = std::num::NonZeroUsize::new(headers.len()).unwrap();
        let next_prev = *headers.last().unwrap();
        let next_prev_mtp = *mtps.last().unwrap();
        let next_subsidy = crate::utxo::block_subsidy(network, next_height).satoshis();
        let double_spend_tx = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: cb1_outpoint,
                coin_value: cb1_value,
                script_kind: crate::utxo::fuzz::ScriptKind::P2wpkh,
                sequence: u32::MAX,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: cb1_value.satoshis(),
                script_pubkey: vec![0x51],
            }],
            true,
        );
        let double_spend_block = build_block_with_txs(TestBlockSpec {
            network,
            height: next_height,
            prev_hash: next_prev.hash(),
            prev_mtp: next_prev_mtp,
            block_time: next_prev.time + 600,
            nonce: nonce + 3,
            coinbase_value: next_subsidy,
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: Vec::new(),
            rest: vec![double_spend_tx],
        });
        let mut cross_block_ds = blocks.clone();
        cross_block_ds.push((double_spend_block, single_cb1_spent.clone()));
        let mut cross_ds_hints = hints_per_block.clone();
        cross_ds_hints.push(super::EliasFano::from_sorted(&[0, 2]).unwrap());
        let mut cross_ds_order = order.clone();
        cross_ds_order.push(cross_block_ds.len() - 1);
        assert_eq!(
            run_swiftsync_chain(
                &cross_block_ds,
                &cross_ds_hints,
                &mtps,
                &cross_ds_order,
                2,
                salt
            ),
            Err(Err(super::SwiftSyncFinishError::NonZeroAccumulator))
        );

        let immature_cb_outpoint =
            crate::transaction::NonNullOutPoint::from_txid_vout(blocks[2].0.coinbase().txid(), 0);
        let immature_tx = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: immature_cb_outpoint,
                coin_value: cb1_value,
                script_kind: crate::utxo::fuzz::ScriptKind::OpTrue,
                sequence: u32::MAX,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: cb1_value.satoshis(),
                script_pubkey: vec![0x51],
            }],
            true,
        );
        let immature_block = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce: nonce + 4,
            coinbase_value: spend_subsidy,
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: Vec::new(),
            rest: vec![immature_tx],
        });
        let immature_real_coin =
            super::SpentCoin::from_raw(cb1_value.satoshis(), vec![0x51], 3, true).unwrap();
        assert_eq!(
            acc.check_block(
                &immature_block,
                &[immature_real_coin],
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::PrematureCoinbaseSpend
            ))
        );
        assert!(acc.is_zero());

        let immature_lied_coin =
            super::SpentCoin::from_raw(cb1_value.satoshis(), vec![0x51], 3, false).unwrap();
        let mut lied_maturity_blocks = blocks[..spend_idx].to_vec();
        lied_maturity_blocks.push((immature_block, vec![immature_lied_coin]));
        let mut lied_maturity_hints = hints_per_block[..spend_idx].to_vec();
        lied_maturity_hints[2] = super::EliasFano::empty();
        lied_maturity_hints[0] = super::EliasFano::from_sorted(&[0]).unwrap();
        lied_maturity_hints[1] = super::EliasFano::from_sorted(&[0]).unwrap();
        lied_maturity_hints.push(super::EliasFano::from_sorted(&[0, 1]).unwrap());
        assert_eq!(
            run_swiftsync_chain(
                &lied_maturity_blocks,
                &lied_maturity_hints,
                &mtps,
                &order,
                1,
                salt
            ),
            Err(Err(super::SwiftSyncFinishError::NonZeroAccumulator))
        );

        let bip68_block_tx = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: cb1_outpoint,
                coin_value: cb1_value,
                script_kind: crate::utxo::fuzz::ScriptKind::P2wpkh,
                sequence: u32::try_from(spend_height.get()).unwrap(),
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: cb1_value.satoshis(),
                script_pubkey: vec![0x51],
            }],
            true,
        );
        let bip68_block = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce: nonce + 5,
            coinbase_value: spend_subsidy,
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: Vec::new(),
            rest: vec![bip68_block_tx],
        });
        assert_eq!(
            acc.check_block(
                &bip68_block,
                &single_cb1_spent,
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::NonFinalSequence
            ))
        );

        let bip68_time_tx = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: cb1_outpoint,
                coin_value: cb1_value,
                script_kind: crate::utxo::fuzz::ScriptKind::P2wpkh,
                sequence: crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG | 0xffff,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: cb1_value.satoshis(),
                script_pubkey: vec![0x51],
            }],
            true,
        );
        let bip68_time_block = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce: nonce + 6,
            coinbase_value: spend_subsidy,
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: Vec::new(),
            rest: vec![bip68_time_tx],
        });
        assert_eq!(
            acc.check_block(
                &bip68_time_block,
                &single_cb1_spent,
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::NonFinalSequence
            ))
        );

        let bad_sig_tx = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: cb1_outpoint,
                coin_value: cb1_value,
                script_kind: crate::utxo::fuzz::ScriptKind::P2wpkh,
                sequence: u32::MAX,
                bad_script: true,
            }],
            vec![crate::transaction::TxOut {
                value: cb1_value.satoshis(),
                script_pubkey: vec![0x51],
            }],
            true,
        );
        let bad_sig_block = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce: nonce + 7,
            coinbase_value: spend_subsidy,
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: Vec::new(),
            rest: vec![bad_sig_tx],
        });
        assert_eq!(
            acc.check_block(
                &bad_sig_block,
                &single_cb1_spent,
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::Script(crate::script::ScriptError::EvalFalse)
            ))
        );

        let needed_coinbase_sigops =
            (crate::block::SIGOPS_COST_MAX / crate::transaction::WITNESS_SCALE_FACTOR) - 1;
        let multisigs = needed_coinbase_sigops / crate::script::MULTISIG_PUBKEYS_COUNT_MAX;
        let singles = needed_coinbase_sigops % crate::script::MULTISIG_PUBKEYS_COUNT_MAX;
        let mut sigop_pad = Vec::with_capacity(1 + multisigs + singles);
        sigop_pad.push(crate::script::OP_RETURN);
        sigop_pad.resize(1 + multisigs, crate::script::OP_CHECKMULTISIG);
        sigop_pad.resize(1 + multisigs + singles, crate::script::OP_CHECKSIG);
        let sigop_overflow_block = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce: nonce + 12,
            coinbase_value: spend_subsidy,
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: sigop_pad,
            }],
            rest: vec![tx1.clone()],
        });
        assert_eq!(
            acc.check_block(
                &sigop_overflow_block,
                &single_cb1_spent,
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::SigOpsTooMany
            ))
        );

        let over_cb_block = build_block_with_txs(TestBlockSpec {
            network,
            height: spend_height,
            prev_hash: spend_prev.hash(),
            prev_mtp: spend_prev_mtp,
            block_time: spend_prev.time + 600,
            nonce: nonce + 8,
            coinbase_value: spend_subsidy + 2_000_001,
            coinbase_script_pubkey: vec![0x51],
            extra_coinbase_outputs: Vec::new(),
            rest: vec![tx1, tx2],
        });
        assert_eq!(
            acc.check_block(
                &over_cb_block,
                &single_cb1_spent,
                &super::EliasFano::empty(),
                |h| mtps[h],
                &mut pool,
            ),
            Err(super::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::CoinbaseAmount
            ))
        );

        let dup_hinted = vec![
            super::HintedCoin {
                outpoint: cb1_outpoint,
                coin: spend_coins[0].clone(),
                output_index: 0,
            },
            super::HintedCoin {
                outpoint: cb1_outpoint,
                coin: spend_coins[0].clone(),
                output_index: 0,
            },
        ];
        assert_eq!(
            super::finalize_hinted_coins(super::SwiftSyncAccumulator::new(salt), dup_hinted),
            Err(super::SwiftSyncFinishError::DuplicateHintedOutPoint)
        );
    }

    #[test]
    fn swiftsync_handles_bip30_duplicate_coinbase_pairs_like_normal_path() {
        let mainnet = crate::chainparams::Network::Mainnet;
        let salt = super::SwiftSyncSalt::from_bytes([0xb3; 32]);
        let nz_usize = |v: usize| std::num::NonZeroUsize::new(v).unwrap();
        let nz_u32 = |v: u32| std::num::NonZeroU32::new(v).unwrap();

        let raw_91842 = crate::fixtures::block(crate::fixtures::MAINNET_BLOCK_91842);
        let cb_91842 = raw_91842.transactions.as_ref().unwrap().first.clone();
        let cb_91842_outpoint =
            crate::transaction::NonNullOutPoint::from_txid_vout(cb_91842.txid(), 0);
        let mtp_91841 = raw_91842.header.time - 1;
        let pos_91842 = crate::chain::BlockPosition::new(
            mainnet,
            nz_usize(91_842),
            raw_91842.header.hash(),
            mtp_91841,
        );
        let checked_91842 = crate::block::CheckedBlock::from_checked(
            pos_91842,
            crate::block::PositionedBlock::new(raw_91842.clone(), pos_91842.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();

        let mtp_91811 = raw_91842.header.time - 20_000;
        let header_91812 = crate::block::BlockHeader {
            version: 1,
            prev: bitcoin_hashes::sha256d::Hash::from_byte_array([0x12; 32]),
            merkle_root: cb_91842.txid().to_byte_array(),
            time: mtp_91811 + 600,
            bits: raw_91842.header.bits,
            nonce: 1,
        };
        let block_91812 = crate::block::Block {
            header: header_91812,
            transactions: Some(crate::block::Transactions {
                first: cb_91842.clone(),
                rest: Vec::new(),
            }),
        };
        let pos_91812 = crate::chain::BlockPosition::new(
            mainnet,
            nz_usize(91_812),
            header_91812.hash(),
            mtp_91811,
        );
        let checked_91812 = crate::block::CheckedBlock::from_checked(
            pos_91812,
            crate::block::PositionedBlock::new(block_91812, pos_91812.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();

        let cb_91812_output = match checked_91812.coinbase().outputs().iter().next().unwrap() {
            crate::transaction::CheckedOutput::Spendable(spendable) => spendable.clone(),
            crate::transaction::CheckedOutput::Unspendable(_) => panic!("coinbase is spendable"),
        };
        let old_coin_91812 = crate::utxo_forest::ForestCoin::from_output(
            cb_91812_output,
            nz_u32(91_812),
            true,
            crate::utxo_forest::OutNum::new(0).unwrap(),
        );
        let mut normal_91842 = crate::utxo::UtxoSet::with_coins(
            mainnet,
            91_841,
            raw_91842.header.prev,
            vec![(cb_91842_outpoint, old_coin_91812)],
        );
        normal_91842
            .connect_block(&checked_91842, |_| mtp_91841)
            .unwrap();
        let expected_91842: std::collections::BTreeMap<_, _> = normal_91842
            .nursery_live_coins()
            .into_iter()
            .map(|(op, coin)| (op, super::SpentCoin::from_forest_coin(&coin).unwrap()))
            .collect();
        assert_eq!(expected_91842.len(), 1);
        assert_eq!(expected_91842[&cb_91842_outpoint].height(), nz_u32(91_842));

        let pair1_blocks = [
            (checked_91812.clone(), Vec::new()),
            (checked_91842.clone(), Vec::new()),
        ];
        let pair1_hints = [
            super::EliasFano::empty(),
            super::EliasFano::from_sorted(&[0]).unwrap(),
        ];
        for (order, workers) in [([0usize, 1], 1usize), ([1, 0], 1), ([1, 0], 2)] {
            let mut total = super::SwiftSyncAccumulator::new(salt);
            let mut hinted = Vec::new();
            for chunk in order.chunks(order.len().div_ceil(workers)) {
                let mut worker_acc = total.fork_empty();
                let mut pool = crate::script_pool::ScriptPool::single_thread();
                for &idx in chunk {
                    let mtp = if idx == 0 { mtp_91811 } else { mtp_91841 };
                    let checked = worker_acc
                        .check_block(
                            &pair1_blocks[idx].0,
                            &pair1_blocks[idx].1,
                            &pair1_hints[idx],
                            |_| mtp,
                            &mut pool,
                        )
                        .unwrap();
                    hinted.extend(checked.into_hinted_coins());
                }
                total.merge(&worker_acc);
            }
            let actual = super::finalize_hinted_coins(total, hinted).unwrap();
            assert_eq!(actual, expected_91842);
        }

        let mut before_91842_acc = super::SwiftSyncAccumulator::new(salt);
        let mut pool = crate::script_pool::ScriptPool::single_thread();
        let before_91842 = before_91842_acc
            .check_block(
                &checked_91812,
                &[],
                &super::EliasFano::from_sorted(&[0]).unwrap(),
                |_| mtp_91811,
                &mut pool,
            )
            .unwrap();
        let coins_before_91842 =
            super::finalize_hinted_coins(before_91842_acc, before_91842.into_hinted_coins())
                .unwrap();
        assert_eq!(
            coins_before_91842[&cb_91842_outpoint].height(),
            nz_u32(91_812)
        );

        let mut bad_bip30_acc = super::SwiftSyncAccumulator::new(salt);
        let h1 = bad_bip30_acc
            .check_block(
                &checked_91812,
                &[],
                &super::EliasFano::from_sorted(&[0]).unwrap(),
                |_| mtp_91811,
                &mut pool,
            )
            .unwrap();
        let h2 = bad_bip30_acc
            .check_block(
                &checked_91842,
                &[],
                &super::EliasFano::from_sorted(&[0]).unwrap(),
                |_| mtp_91841,
                &mut pool,
            )
            .unwrap();
        let mut combined = h1.into_hinted_coins();
        combined.extend(h2.into_hinted_coins());
        assert_eq!(
            super::finalize_hinted_coins(bad_bip30_acc, combined),
            Err(super::SwiftSyncFinishError::NonZeroAccumulator)
        );

        let raw_91880 = crate::fixtures::block(crate::fixtures::MAINNET_BLOCK_91880);
        let txs_91880 = raw_91880.transactions.as_ref().unwrap();
        let cb_91880 = txs_91880.first.clone();
        let cb_91880_outpoint =
            crate::transaction::NonNullOutPoint::from_txid_vout(cb_91880.txid(), 0);
        let spend_input_91880 =
            crate::transaction::NonNullOutPoint::new(txs_91880.rest[0].inputs()[0].previous_output)
                .unwrap();
        let spend_out_value: i64 = txs_91880.rest[0]
            .outputs()
            .iter()
            .map(|output| output.value)
            .sum();
        let mtp_91879 = raw_91880.header.time - 1;
        let pos_91880 = crate::chain::BlockPosition::new(
            mainnet,
            nz_usize(91_880),
            raw_91880.header.hash(),
            mtp_91879,
        );
        let checked_91880 = crate::block::CheckedBlock::from_checked(
            pos_91880,
            crate::block::PositionedBlock::new(raw_91880.clone(), pos_91880.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();

        let mtp_91721 = raw_91880.header.time - 100_000;
        let header_91722 = crate::block::BlockHeader {
            version: 1,
            prev: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
            merkle_root: cb_91880.txid().to_byte_array(),
            time: mtp_91721 + 600,
            bits: raw_91880.header.bits,
            nonce: 2,
        };
        let block_91722 = crate::block::Block {
            header: header_91722,
            transactions: Some(crate::block::Transactions {
                first: cb_91880.clone(),
                rest: Vec::new(),
            }),
        };
        let pos_91722 = crate::chain::BlockPosition::new(
            mainnet,
            nz_usize(91_722),
            header_91722.hash(),
            mtp_91721,
        );
        let checked_91722 = crate::block::CheckedBlock::from_checked(
            pos_91722,
            crate::block::PositionedBlock::new(block_91722, pos_91722.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();

        let cb_91722_output = match checked_91722.coinbase().outputs().iter().next().unwrap() {
            crate::transaction::CheckedOutput::Spendable(spendable) => spendable.clone(),
            crate::transaction::CheckedOutput::Unspendable(_) => panic!("coinbase is spendable"),
        };
        let old_coin_91722 = crate::utxo_forest::ForestCoin::from_output(
            cb_91722_output,
            nz_u32(91_722),
            true,
            crate::utxo_forest::OutNum::new(0).unwrap(),
        );
        let spent_coin_91880_forest = crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(spend_out_value).unwrap(),
            crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
            nz_u32(91_000),
            false,
            crate::utxo_forest::OutNum::new(1).unwrap(),
        );
        let spent_coin_91880 =
            super::SpentCoin::from_forest_coin(&spent_coin_91880_forest).unwrap();

        let mut normal_91880 = crate::utxo::UtxoSet::with_coins(
            mainnet,
            91_879,
            raw_91880.header.prev,
            vec![
                (cb_91880_outpoint, old_coin_91722),
                (spend_input_91880, spent_coin_91880_forest),
            ],
        );
        normal_91880
            .connect_block(&checked_91880, |_| mtp_91879)
            .unwrap();
        let expected_91880: std::collections::BTreeMap<_, _> = normal_91880
            .nursery_live_coins()
            .into_iter()
            .map(|(op, coin)| (op, super::SpentCoin::from_forest_coin(&coin).unwrap()))
            .collect();
        assert_eq!(expected_91880.len(), 3);
        assert_eq!(expected_91880[&cb_91880_outpoint].height(), nz_u32(91_880));

        let mut seed_acc = super::SwiftSyncAccumulator::new(salt);
        seed_acc.add_coin_parts(
            spend_input_91880,
            spent_coin_91880.height(),
            spent_coin_91880.is_coinbase(),
            spent_coin_91880.output(),
        );
        for order in [[0usize, 1], [1, 0]] {
            let mut total = seed_acc;
            let mut hinted = Vec::new();
            for idx in order {
                let mut worker_acc = total.fork_empty();
                if idx == 0 {
                    let checked = worker_acc
                        .check_block(
                            &checked_91722,
                            &[],
                            &super::EliasFano::empty(),
                            |_| mtp_91721,
                            &mut pool,
                        )
                        .unwrap();
                    hinted.extend(checked.into_hinted_coins());
                } else {
                    let checked = worker_acc
                        .check_block(
                            &checked_91880,
                            std::slice::from_ref(&spent_coin_91880),
                            &super::EliasFano::from_sorted(&[0, 1, 2]).unwrap(),
                            |_| mtp_91879,
                            &mut pool,
                        )
                        .unwrap();
                    hinted.extend(checked.into_hinted_coins());
                }
                total.merge(&worker_acc);
            }
            let actual = super::finalize_hinted_coins(total, hinted).unwrap();
            assert_eq!(actual, expected_91880);
        }
    }

    #[test]
    fn swiftsync_check_fuzz_corpus_replays() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/swiftsync_check");
        let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        assert!(!entries.is_empty());

        let mut total_chains = 0usize;
        let mut total_spends = 0usize;
        let mut total_rejected = 0usize;
        let mut total_mutations = 0usize;
        for path in entries {
            let data = std::fs::read(&path).unwrap();
            let stats = super::fuzz::run_swiftsync_check(&data);
            total_chains += stats.valid_chains;
            total_spends += stats.valid_spends;
            total_rejected += stats.rejected_blocks_matched;
            total_mutations += stats.mutations_rejected;
        }
        assert!(total_chains >= 3);
        assert!(total_spends > 0);
        assert!(total_rejected > 0);
        assert!(total_mutations >= 3);
    }

    #[test]
    fn hintsfile_v1_encodes_network_magic_and_rejects_wrong_network() {
        let regtest = crate::chainparams::Network::Regtest;
        let testnet4 = crate::chainparams::Network::Testnet4;
        let records = vec![super::EliasFano::from_sorted(&[0]).unwrap()];
        let v1 = super::Hintsfile::new_for_network(regtest.magic(), records.clone()).unwrap();
        let mut bytes = Vec::new();
        v1.encode(&mut bytes);
        assert_eq!(bytes[4], super::HINTSFILE_VERSION_NETWORK);
        let decoded = super::Hintsfile::decode(&bytes).unwrap();
        assert_eq!(decoded, v1);
        assert_eq!(decoded.network_magic(), Some(regtest.magic()));

        let dir = std::env::temp_dir().join(format!("elo-hints-v1-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let v1_path = dir.join("v1.hints");
        std::fs::write(&v1_path, &bytes).unwrap();
        assert_eq!(
            super::validate_hintsfile_for_network(&v1_path, regtest),
            Ok(1)
        );
        let wrong_net = super::validate_hintsfile_for_network(&v1_path, testnet4).unwrap_err();
        assert!(wrong_net.contains("another network"), "{wrong_net}");

        let v0 = super::Hintsfile::new(records).unwrap();
        let mut v0_bytes = Vec::new();
        v0.encode(&mut v0_bytes);
        let v0_path = dir.join("v0.hints");
        std::fs::write(&v0_path, &v0_bytes).unwrap();
        let v0_err = super::validate_hintsfile_for_network(&v0_path, regtest).unwrap_err();
        assert!(v0_err.contains("version 0"), "{v0_err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_block_delta_parallel_script_pool_matches_single_thread_and_reports_script_error() {
        let network = crate::chainparams::Network::Regtest;
        let height = std::num::NonZeroUsize::new(100).unwrap();
        let height_u32 = std::num::NonZeroU32::new(100).unwrap();
        let prev_hash = test_hash(0x61);
        let prev_mtp = 1_700_000_000u32;
        let p2wpkh_spk = crate::utxo::fuzz::ScriptKind::P2wpkh.script_pubkey();
        let coin_value = crate::transaction::Amount::from_satoshis(100_000).unwrap();
        let external_count = 16usize;
        let mut txs = Vec::with_capacity(external_count + 1);
        let mut spent_coins = Vec::with_capacity(external_count);
        let mut expected_external_outpoints = Vec::with_capacity(external_count);
        for i in 0..external_count {
            let mut txid_bytes = [0u8; 32];
            let index_u64 = u64::try_from(i).unwrap();
            let index_u8 = u8::try_from(i).unwrap();
            txid_bytes[..8].copy_from_slice(&(index_u64 + 1).to_le_bytes());
            let prev_txid = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
            let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(prev_txid, 0);
            expected_external_outpoints.push(outpoint);
            spent_coins.push(
                super::SpentCoin::from_raw(coin_value.satoshis(), p2wpkh_spk.clone(), 10, false)
                    .unwrap(),
            );
            let tx = build_signed_tx(
                2,
                &[crate::utxo::fuzz::InputPlan {
                    outpoint,
                    coin_value,
                    script_kind: crate::utxo::fuzz::ScriptKind::P2wpkh,
                    sequence: u32::MAX,
                    bad_script: false,
                }],
                vec![
                    crate::transaction::TxOut {
                        value: 40_000,
                        script_pubkey: p2wpkh_spk.clone(),
                    },
                    crate::transaction::TxOut {
                        value: 59_000,
                        script_pubkey: p2wpkh_spk.clone(),
                    },
                    crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![crate::script::OP_RETURN, 0x01, index_u8],
                    },
                ],
                true,
            );
            txs.push(tx);
        }

        let intra_parent_txid = txs[0].txid();
        let intra_outpoint =
            crate::transaction::NonNullOutPoint::from_txid_vout(intra_parent_txid, 0);
        let intra_tx = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: intra_outpoint,
                coin_value: crate::transaction::Amount::from_satoshis(40_000).unwrap(),
                script_kind: crate::utxo::fuzz::ScriptKind::P2wpkh,
                sequence: u32::MAX,
                bad_script: false,
            }],
            vec![crate::transaction::TxOut {
                value: 39_000,
                script_pubkey: p2wpkh_spk.clone(),
            }],
            true,
        );
        txs.push(intra_tx);

        let block = build_block_with_txs(TestBlockSpec {
            network,
            height,
            prev_hash,
            prev_mtp,
            block_time: prev_mtp + 600,
            nonce: 1,
            coinbase_value: 5_000_000_000,
            coinbase_script_pubkey: p2wpkh_spk.clone(),
            extra_coinbase_outputs: vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: p2wpkh_spk.clone(),
            }],
            rest: txs.clone(),
        });
        let hints = super::EliasFano::from_sorted(&[1, 4, 10]).unwrap();
        let hinted_set: std::collections::BTreeSet<u64> = hints.iter().collect();

        let salt = super::SwiftSyncSalt::from_bytes([0x77; 32]);
        let mut expected_acc = super::SwiftSyncAccumulator::new(salt);
        let mut output_index = 0u64;
        for (vout, output) in (0u32..).zip(block.coinbase().outputs().iter()) {
            let idx = output_index;
            output_index += 1;
            if let crate::transaction::CheckedOutput::Spendable(spendable) = output
                && !hinted_set.contains(&idx)
            {
                let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(
                    block.coinbase().txid(),
                    vout,
                );
                expected_acc.add_coin_parts(outpoint, height_u32, true, spendable);
            }
        }
        for tx in block.rest() {
            for (vout, output) in (0u32..).zip(tx.outputs().iter()) {
                let idx = output_index;
                output_index += 1;
                if let crate::transaction::CheckedOutput::Spendable(spendable) = output {
                    let outpoint =
                        crate::transaction::NonNullOutPoint::from_txid_vout(tx.txid(), vout);
                    if !hinted_set.contains(&idx) && outpoint != intra_outpoint {
                        expected_acc.add_coin_parts(outpoint, height_u32, false, spendable);
                    }
                }
            }
        }
        for (&outpoint, coin) in expected_external_outpoints.iter().zip(spent_coins.iter()) {
            expected_acc.sub_coin_parts(outpoint, coin.height(), coin.is_coinbase(), coin.output());
        }

        let acc = super::SwiftSyncAccumulator::new(salt);
        let mut single_pool =
            crate::script_pool::ScriptPool::new(crate::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap();
        let (single_checked, single_delta) = acc
            .check_block_delta(&block, &spent_coins, &hints, |_| prev_mtp, &mut single_pool)
            .unwrap();
        assert_eq!(single_delta.limbs(), expected_acc.limbs());
        assert_eq!(
            single_checked.external_spend_outpoints.as_slice(),
            expected_external_outpoints.as_slice()
        );

        for threads in [2usize, 4] {
            let mut parallel_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(threads).unwrap(),
            )
            .unwrap();
            let (parallel_checked, parallel_delta) = acc
                .check_block_delta(
                    &block,
                    &spent_coins,
                    &hints,
                    |_| prev_mtp,
                    &mut parallel_pool,
                )
                .unwrap();
            assert_eq!(parallel_delta.limbs(), single_delta.limbs());
            assert_eq!(parallel_delta.limbs(), expected_acc.limbs());
            assert_eq!(
                parallel_checked.external_spend_outpoints.as_slice(),
                expected_external_outpoints.as_slice()
            );
            assert_eq!(parallel_checked.fees(), single_checked.fees());
            assert_eq!(
                parallel_checked.hinted_coins(),
                single_checked.hinted_coins()
            );
        }

        let mut bad_txs = txs;
        let bad_index = external_count / 2;
        bad_txs[bad_index] = build_signed_tx(
            2,
            &[crate::utxo::fuzz::InputPlan {
                outpoint: expected_external_outpoints[bad_index],
                coin_value,
                script_kind: crate::utxo::fuzz::ScriptKind::P2wpkh,
                sequence: u32::MAX,
                bad_script: true,
            }],
            vec![
                crate::transaction::TxOut {
                    value: 40_000,
                    script_pubkey: p2wpkh_spk.clone(),
                },
                crate::transaction::TxOut {
                    value: 59_000,
                    script_pubkey: p2wpkh_spk.clone(),
                },
            ],
            true,
        );
        let bad_block = build_block_with_txs(TestBlockSpec {
            network,
            height,
            prev_hash,
            prev_mtp,
            block_time: prev_mtp + 600,
            nonce: 2,
            coinbase_value: 5_000_000_000,
            coinbase_script_pubkey: p2wpkh_spk.clone(),
            extra_coinbase_outputs: vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: p2wpkh_spk,
            }],
            rest: bad_txs,
        });
        let bad_hints = super::EliasFano::from_sorted(&[1, 4]).unwrap();

        for threads in [1usize, 2, 4] {
            let mut script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(threads).unwrap(),
            )
            .unwrap();
            let mut caller_acc = expected_acc;
            let before_limbs = caller_acc.limbs();
            let err = caller_acc
                .check_block(
                    &bad_block,
                    &spent_coins,
                    &bad_hints,
                    |_| prev_mtp,
                    &mut script_pool,
                )
                .unwrap_err();
            assert_eq!(
                err,
                super::SwiftSyncBlockError::Consensus(crate::utxo::ConnectError::Script(
                    crate::script::ScriptError::EvalFalse
                ))
            );
            assert_eq!(caller_acc.limbs(), before_limbs);
        }
    }
}

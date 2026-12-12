use crate::serialize::{Decode, Encode};

pub(crate) const OUT_NUM_BYTES: usize = 5;

pub(crate) const OUT_NUM_MAX: u64 = (1u64 << 40) - 1;

pub(crate) const OUT_NUM_COUNT_MAX: u64 = OUT_NUM_MAX + 1;

const FILTER_SEGMENT_LENGTH_MIN: u32 = 4;

const FILTER_SEGMENT_LENGTH_MAX: u32 = 1 << 18;

const FILTER_KEYS_MAX: u32 = 16_777_216;

const FILTER_ARRAY_LENGTH_MAX: u32 = 24_000_000;

const FILTER_BUILD_ATTEMPTS_MAX: u32 = 128;

const FILTER_HEADER_SIZE: usize = 16;

const TABLE_MAGIC: [u8; 4] = *b"ELOT";

const TABLE_VERSION: u32 = 1;

const TABLE_HEADER_SIZE: usize = 24;

const TABLE_CHECKSUM_SIZE: usize = 32;

const TABLE_ENTRIES_MAX: u32 = 16_777_216;

const TABLE_TAG_TOMBSTONE: u8 = 0;

const TABLE_TAG_COIN: u8 = 1;

const OUTPOINT_ENCODED_SIZE: usize = 36;

const TABLE_ENTRY_ENCODED_SIZE_MIN: usize = OUTPOINT_ENCODED_SIZE + 1;

const COIN_FIXED_ENCODED_SIZE: usize = 18;

const NURSERY_TOMBSTONE_BYTES: usize = 64;

const NURSERY_COIN_FIXED_BYTES: usize = 96;

const COMPACTION_TABLES_MAX: usize = 64;

const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(OUT_NUM_BYTES == 5);
const _: () = assert!(OUT_NUM_MAX == 0x00ff_ffff_ffff);
const _: () = assert!(OUT_NUM_COUNT_MAX == 1u64 << 40);
const _: () = assert!(FILTER_SEGMENT_LENGTH_MIN.is_power_of_two());
const _: () = assert!(FILTER_SEGMENT_LENGTH_MAX.is_power_of_two());
const _: () = assert!(FILTER_SEGMENT_LENGTH_MIN < FILTER_SEGMENT_LENGTH_MAX);
const _: () = assert!(FILTER_SEGMENT_LENGTH_MAX < FILTER_ARRAY_LENGTH_MAX);
const _: () = assert!(TABLE_ENTRIES_MAX <= FILTER_KEYS_MAX);
const _: () = assert!(TABLE_HEADER_SIZE == 4 + 3 * size_of::<u32>() + size_of::<u64>());
const _: () = assert!(FILTER_HEADER_SIZE == size_of::<u64>() + 2 * size_of::<u32>());
const _: () = assert!(OUTPOINT_ENCODED_SIZE == 32 + size_of::<u32>());
const _: () = assert!(TABLE_ENTRY_ENCODED_SIZE_MIN == 37);
const _: () =
    assert!(COIN_FIXED_ENCODED_SIZE == size_of::<i64>() + size_of::<u32>() + 1 + OUT_NUM_BYTES);
const _: () = assert!(NURSERY_TOMBSTONE_BYTES > 0);
const _: () = assert!(NURSERY_COIN_FIXED_BYTES > NURSERY_TOMBSTONE_BYTES);

fn u32_to_usize(value: u32) -> usize {
    const { assert!(usize::BITS >= u32::BITS) };
    usize::try_from(value).expect("u32 fits in usize")
}

fn usize_to_u32(value: usize) -> u32 {
    u32::try_from(value).expect("usize value exceeds u32::MAX")
}

fn usize_to_u64(value: usize) -> u64 {
    const { assert!(usize::BITS <= u64::BITS) };
    u64::try_from(value).expect("usize fits in u64")
}

fn mix64(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

pub(crate) fn outpoint_key_hash(outpoint: crate::transaction::NonNullOutPoint) -> u64 {
    let raw = outpoint.outpoint();
    let bytes = raw.txid.as_byte_array();
    let w0 = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let w1 = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let w2 = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let w3 = u64::from_le_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    let h0 = mix64(w0 ^ 0x243f_6a88_85a3_08d3);
    let h1 = mix64(h0 ^ w1);
    let h2 = mix64(h1 ^ w2);
    let h3 = mix64(h2 ^ w3);
    mix64(h3 ^ u64::from(raw.vout))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct OutNum(u64);

impl OutNum {
    pub(crate) fn new(value: u64) -> Option<OutNum> {
        (value <= OUT_NUM_MAX).then_some(OutNum(value))
    }

    pub(crate) fn get(self) -> u64 {
        assert!(self.0 <= OUT_NUM_MAX);
        self.0
    }

    pub(crate) fn to_le_bytes(self) -> [u8; OUT_NUM_BYTES] {
        assert!(self.0 <= OUT_NUM_MAX);
        let bytes = self.0.to_le_bytes();
        assert_eq!(bytes[5], 0);
        assert_eq!(bytes[6], 0);
        assert_eq!(bytes[7], 0);
        [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4]]
    }

    pub(crate) fn from_le_bytes(bytes: [u8; OUT_NUM_BYTES]) -> OutNum {
        let value = u64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], 0, 0, 0]);
        assert!(value <= OUT_NUM_MAX);
        OutNum(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ForestCoin {
    value: crate::transaction::Amount,
    script_pubkey: crate::transaction::SpendableScript,
    height: std::num::NonZeroU32,
    is_coinbase: bool,
    out_num: OutNum,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
impl ForestCoin {
    pub(crate) fn new(
        value: crate::transaction::Amount,
        script_pubkey: crate::transaction::SpendableScript,
        height: std::num::NonZeroU32,
        is_coinbase: bool,
        out_num: OutNum,
    ) -> ForestCoin {
        assert!(out_num.get() <= OUT_NUM_MAX);
        assert!(script_pubkey.as_slice().len() <= crate::script::SCRIPT_SIZE_MAX);
        ForestCoin {
            value,
            script_pubkey,
            height,
            is_coinbase,
            out_num,
        }
    }

    pub(crate) fn value(&self) -> crate::transaction::Amount {
        self.value
    }

    pub(crate) fn script_pubkey(&self) -> &crate::transaction::SpendableScript {
        &self.script_pubkey
    }

    pub(crate) fn height(&self) -> std::num::NonZeroU32 {
        self.height
    }

    pub(crate) fn is_coinbase(&self) -> bool {
        self.is_coinbase
    }

    pub(crate) fn out_num(&self) -> OutNum {
        self.out_num
    }

    pub(crate) fn memory_bytes(&self) -> usize {
        let script_len = self.script_pubkey.as_slice().len();
        assert!(script_len <= crate::script::SCRIPT_SIZE_MAX);
        let total = NURSERY_COIN_FIXED_BYTES + script_len;
        assert!(total >= NURSERY_COIN_FIXED_BYTES);
        total
    }

    fn encode_coin(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.value.encode(out);
        self.height.get().encode(out);
        u8::from(self.is_coinbase).encode(out);
        self.out_num.to_le_bytes().encode(out);
        self.script_pubkey.encode(out);
        let script_len = self.script_pubkey.as_slice().len();
        assert_eq!(
            out.len() - start,
            COIN_FIXED_ENCODED_SIZE
                + crate::serialize::compact_size_length(script_len)
                + script_len
        );
    }

    fn decode_coin(input: &mut &[u8]) -> Result<ForestCoin, TableError> {
        let start_len = input.len();
        let raw_value = i64::decode(input).map_err(TableError::Serialize)?;
        let value = crate::transaction::Amount::from_satoshis(raw_value)
            .map_err(|_| TableError::InvalidAmount(raw_value))?;
        let raw_height = u32::decode(input).map_err(TableError::Serialize)?;
        let height = std::num::NonZeroU32::new(raw_height).ok_or(TableError::ZeroHeight)?;
        let raw_coinbase = u8::decode(input).map_err(TableError::Serialize)?;
        let is_coinbase = match raw_coinbase {
            0 => false,
            1 => true,
            other => return Err(TableError::InvalidCoinbaseFlag(other)),
        };
        let raw_out_num: [u8; OUT_NUM_BYTES] =
            Decode::decode(input).map_err(TableError::Serialize)?;
        let out_num = OutNum::from_le_bytes(raw_out_num);
        let raw_script =
            crate::serialize::read_limited_string(input, crate::script::SCRIPT_SIZE_MAX)
                .map_err(TableError::Serialize)?;
        let script_pubkey = crate::transaction::SpendableScript::new(raw_script)
            .map_err(|_| TableError::UnspendableScript)?;
        let script_len = script_pubkey.as_slice().len();
        assert_eq!(
            start_len - input.len(),
            COIN_FIXED_ENCODED_SIZE
                + crate::serialize::compact_size_length(script_len)
                + script_len
        );
        Ok(ForestCoin::new(
            value,
            script_pubkey,
            height,
            is_coinbase,
            out_num,
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) enum FilterError {
    BuildFailed,
    UnexpectedEnd,
    TrailingBytes,
    NonCanonicalEmpty,
    InvalidSegmentLength(u32),
    InvalidSegmentCountLength {
        segment_length: u32,
        segment_count_length: u32,
    },
    ArrayTooLarge(u64),
}

impl std::fmt::Display for FilterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FilterError::BuildFailed => {
                write!(
                    f,
                    "binary fuse filter failed to peel within {FILTER_BUILD_ATTEMPTS_MAX} attempts"
                )
            }
            FilterError::UnexpectedEnd => write!(f, "binary fuse filter input ended early"),
            FilterError::TrailingBytes => write!(f, "binary fuse filter has trailing bytes"),
            FilterError::NonCanonicalEmpty => {
                write!(f, "empty binary fuse filter has non-zero header fields")
            }
            FilterError::InvalidSegmentLength(length) => {
                write!(f, "binary fuse filter segment length {length} is invalid")
            }
            FilterError::InvalidSegmentCountLength {
                segment_length,
                segment_count_length,
            } => write!(
                f,
                "binary fuse filter segment count length {segment_count_length} is invalid for segment length {segment_length}"
            ),
            FilterError::ArrayTooLarge(length) => {
                write!(
                    f,
                    "binary fuse filter array length {length} exceeds {FILTER_ARRAY_LENGTH_MAX}"
                )
            }
        }
    }
}

impl std::error::Error for FilterError {}

fn high_mul_u32(hash: u64, factor: u32) -> u32 {
    assert!(factor > 0);
    let product = u128::from(hash) * u128::from(factor);
    let result = u32::try_from(product >> 64).expect("high product fits in u32");
    assert!(result < factor);
    result
}

fn mask_u64_to_u32(value: u64, mask: u32) -> u32 {
    let masked = value & u64::from(mask);
    let converted = u32::try_from(masked).expect("masked value fits in u32");
    assert!(converted <= mask);
    converted
}

fn fingerprint8(hash: u64) -> u8 {
    let mixed = hash ^ (hash >> 32);
    mixed.to_le_bytes()[0]
}

fn calculate_filter_layout(size: u32) -> (u32, u32, u32) {
    assert!(size >= 1);
    assert!(size <= FILTER_KEYS_MAX);
    let log2 = size.ilog2();
    let shift = ((log2 * 1000 + 3905) / 1736).min(18);
    let segment_length = 1u32 << shift;
    assert!(segment_length >= FILTER_SEGMENT_LENGTH_MIN);
    assert!(segment_length <= FILTER_SEGMENT_LENGTH_MAX);
    assert!(segment_length.is_power_of_two());

    let capacity = if size <= 2 {
        0
    } else {
        assert!(log2 >= 1);
        let factor_per_mille = (875 + 5000 / log2).max(1125);
        let scaled = u64::from(size) * u64::from(factor_per_mille);
        let rounded = scaled.div_ceil(1000);
        u32::try_from(rounded).expect("filter capacity fits in u32")
    };
    let total_segments = capacity.div_ceil(segment_length).max(3);
    let segment_count = total_segments - 2;
    assert!(segment_count >= 1);
    let segment_count_length = segment_count * segment_length;
    let array_length = total_segments * segment_length;
    assert_eq!(array_length, segment_count_length + segment_length * 2);
    assert!(array_length <= FILTER_ARRAY_LENGTH_MAX);
    (segment_length, segment_count_length, array_length)
}

fn hashes_for(hash: u64, segment_length: u32, segment_count_length: u32) -> (usize, usize, usize) {
    assert!(segment_length >= FILTER_SEGMENT_LENGTH_MIN);
    assert!(segment_length <= FILTER_SEGMENT_LENGTH_MAX);
    assert!(segment_length.is_power_of_two());
    assert!(segment_count_length >= segment_length);
    assert!(segment_count_length.is_multiple_of(segment_length));

    let segment_length_mask = segment_length - 1;
    let h0 = high_mul_u32(hash, segment_count_length);
    let h1 = (h0 + segment_length) ^ mask_u64_to_u32(hash >> 18, segment_length_mask);
    let h2 = (h0 + segment_length * 2) ^ mask_u64_to_u32(hash, segment_length_mask);

    assert_ne!(h0, h1);
    assert_ne!(h1, h2);
    assert_ne!(h0, h2);
    assert!(h2 < segment_count_length + segment_length * 2);
    (u32_to_usize(h0), u32_to_usize(h1), u32_to_usize(h2))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashSlot {
    H0,
    H1,
    H2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BinaryFuse8Inner {
    Empty,
    Populated {
        seed: u64,
        segment_length: u32,
        segment_count_length: u32,
        fingerprints: Vec<u8>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) struct BinaryFuse8(BinaryFuse8Inner);

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
impl BinaryFuse8 {
    pub(crate) fn build(keys: &[u64]) -> Result<BinaryFuse8, FilterError> {
        BinaryFuse8::build_with_attempts(keys, FILTER_BUILD_ATTEMPTS_MAX)
    }

    fn build_with_attempts(keys: &[u64], attempts_max: u32) -> Result<BinaryFuse8, FilterError> {
        assert!(keys.len() <= u32_to_usize(FILTER_KEYS_MAX));
        assert!(attempts_max <= FILTER_BUILD_ATTEMPTS_MAX);
        let mut unique_keys = keys.to_vec();
        unique_keys.sort_unstable();
        unique_keys.dedup();
        if unique_keys.is_empty() {
            return Ok(BinaryFuse8(BinaryFuse8Inner::Empty));
        }

        let key_count = usize_to_u32(unique_keys.len());
        let (segment_length, segment_count_length, array_length_u32) =
            calculate_filter_layout(key_count);
        let array_length = u32_to_usize(array_length_u32);

        let mut t2count = vec![0u32; array_length];
        let mut t2hash = vec![0u64; array_length];
        let mut alone = Vec::with_capacity(array_length);
        let mut reverse_order = Vec::with_capacity(unique_keys.len());
        let mut reverse_slot = Vec::with_capacity(unique_keys.len());

        for attempt in 0..attempts_max {
            let seed = mix64(u64::from(attempt) + 0x9e37_79b9_7f4a_7c15);
            t2count.fill(0);
            t2hash.fill(0);
            alone.clear();
            reverse_order.clear();
            reverse_slot.clear();

            for &key in &unique_keys {
                let hash = mix64(key.wrapping_add(seed));
                let (h0, h1, h2) = hashes_for(hash, segment_length, segment_count_length);
                for slot in [h0, h1, h2] {
                    t2count[slot] += 1;
                    t2hash[slot] ^= hash;
                }
            }

            for (slot, &count) in t2count.iter().enumerate() {
                if count == 1 {
                    alone.push(usize_to_u32(slot));
                }
            }

            for _ in 0..array_length {
                let Some(slot_u32) = alone.pop() else {
                    break;
                };
                let slot = u32_to_usize(slot_u32);
                if t2count[slot] == 0 {
                    continue;
                }
                assert_eq!(t2count[slot], 1);
                let hash = t2hash[slot];
                let (h0, h1, h2) = hashes_for(hash, segment_length, segment_count_length);
                let found = if slot == h0 {
                    HashSlot::H0
                } else if slot == h1 {
                    HashSlot::H1
                } else {
                    assert_eq!(slot, h2);
                    HashSlot::H2
                };
                reverse_order.push(hash);
                reverse_slot.push(found);

                for neighbor in [h0, h1, h2] {
                    assert!(t2count[neighbor] >= 1);
                    t2count[neighbor] -= 1;
                    t2hash[neighbor] ^= hash;
                    if t2count[neighbor] == 1 {
                        alone.push(usize_to_u32(neighbor));
                    }
                }
            }

            if reverse_order.len() == unique_keys.len() {
                assert!(alone.is_empty());
                let mut fingerprints = vec![0u8; array_length];
                for index in (0..reverse_order.len()).rev() {
                    let hash = reverse_order[index];
                    let found = reverse_slot[index];
                    let (h0, h1, h2) = hashes_for(hash, segment_length, segment_count_length);
                    let fp = fingerprint8(hash);
                    match found {
                        HashSlot::H0 => fingerprints[h0] = fp ^ fingerprints[h1] ^ fingerprints[h2],
                        HashSlot::H1 => fingerprints[h1] = fp ^ fingerprints[h0] ^ fingerprints[h2],
                        HashSlot::H2 => fingerprints[h2] = fp ^ fingerprints[h0] ^ fingerprints[h1],
                    }
                }

                let filter = BinaryFuse8(BinaryFuse8Inner::Populated {
                    seed,
                    segment_length,
                    segment_count_length,
                    fingerprints,
                });
                for &key in &unique_keys {
                    assert!(filter.contains(key));
                }
                return Ok(filter);
            }
        }

        Err(FilterError::BuildFailed)
    }

    pub(crate) fn is_empty(&self) -> bool {
        matches!(self.0, BinaryFuse8Inner::Empty)
    }

    pub(crate) fn fingerprints_len(&self) -> usize {
        match &self.0 {
            BinaryFuse8Inner::Empty => 0,
            BinaryFuse8Inner::Populated { fingerprints, .. } => fingerprints.len(),
        }
    }

    pub(crate) fn contains(&self, key: u64) -> bool {
        let BinaryFuse8Inner::Populated {
            seed,
            segment_length,
            segment_count_length,
            fingerprints,
        } = &self.0
        else {
            return false;
        };
        assert_eq!(
            fingerprints.len(),
            u32_to_usize(*segment_count_length + *segment_length * 2)
        );
        let hash = mix64(key.wrapping_add(*seed));
        let (h0, h1, h2) = hashes_for(hash, *segment_length, *segment_count_length);
        let fp = fingerprint8(hash);
        (fingerprints[h0] ^ fingerprints[h1] ^ fingerprints[h2]) == fp
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        match &self.0 {
            BinaryFuse8Inner::Empty => {
                0u64.encode(out);
                0u32.encode(out);
                0u32.encode(out);
            }
            BinaryFuse8Inner::Populated {
                seed,
                segment_length,
                segment_count_length,
                fingerprints,
            } => {
                assert!(*segment_length >= FILTER_SEGMENT_LENGTH_MIN);
                assert!(*segment_length <= FILTER_SEGMENT_LENGTH_MAX);
                assert!(segment_length.is_power_of_two());
                assert!(*segment_count_length >= *segment_length);
                assert!(segment_count_length.is_multiple_of(*segment_length));
                assert_eq!(
                    fingerprints.len(),
                    u32_to_usize(*segment_count_length + *segment_length * 2)
                );
                seed.encode(out);
                segment_length.encode(out);
                segment_count_length.encode(out);
                out.extend_from_slice(fingerprints);
            }
        }
        assert_eq!(
            out.len() - start,
            FILTER_HEADER_SIZE + self.fingerprints_len()
        );
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<BinaryFuse8, FilterError> {
        let mut input = bytes;
        let seed = u64::decode(&mut input).map_err(|_| FilterError::UnexpectedEnd)?;
        let segment_length = u32::decode(&mut input).map_err(|_| FilterError::UnexpectedEnd)?;
        let segment_count_length =
            u32::decode(&mut input).map_err(|_| FilterError::UnexpectedEnd)?;

        if segment_length == 0 {
            if seed != 0 || segment_count_length != 0 {
                return Err(FilterError::NonCanonicalEmpty);
            }
            if !input.is_empty() {
                return Err(FilterError::TrailingBytes);
            }
            return Ok(BinaryFuse8(BinaryFuse8Inner::Empty));
        }

        if !(FILTER_SEGMENT_LENGTH_MIN..=FILTER_SEGMENT_LENGTH_MAX).contains(&segment_length)
            || !segment_length.is_power_of_two()
        {
            return Err(FilterError::InvalidSegmentLength(segment_length));
        }

        if segment_count_length == 0 || !segment_count_length.is_multiple_of(segment_length) {
            return Err(FilterError::InvalidSegmentCountLength {
                segment_length,
                segment_count_length,
            });
        }

        let array_length_u64 = u64::from(segment_count_length) + u64::from(segment_length) * 2;
        if array_length_u64 > u64::from(FILTER_ARRAY_LENGTH_MAX) {
            return Err(FilterError::ArrayTooLarge(array_length_u64));
        }
        let array_length =
            u32_to_usize(u32::try_from(array_length_u64).expect("array length fits in u32"));

        let Some((fingerprints_slice, rest)) = input.split_at_checked(array_length) else {
            return Err(FilterError::UnexpectedEnd);
        };
        if !rest.is_empty() {
            return Err(FilterError::TrailingBytes);
        }

        assert_eq!(bytes.len(), FILTER_HEADER_SIZE + array_length);
        Ok(BinaryFuse8(BinaryFuse8Inner::Populated {
            seed,
            segment_length,
            segment_count_length,
            fingerprints: fingerprints_slice.to_vec(),
        }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) enum TableValue {
    Coin(ForestCoin),
    Tombstone,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) struct TableEntry {
    outpoint: crate::transaction::NonNullOutPoint,
    value: TableValue,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
impl TableEntry {
    pub(crate) fn new(
        outpoint: crate::transaction::NonNullOutPoint,
        value: TableValue,
    ) -> TableEntry {
        TableEntry { outpoint, value }
    }

    pub(crate) fn outpoint(&self) -> crate::transaction::NonNullOutPoint {
        self.outpoint
    }

    pub(crate) fn value(&self) -> &TableValue {
        &self.value
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum NurseryState {
    Fresh(ForestCoin),
    Dirty(ForestCoin),
    Tombstone,
}

impl NurseryState {
    fn memory_bytes(&self) -> usize {
        match self {
            NurseryState::Fresh(coin) | NurseryState::Dirty(coin) => coin.memory_bytes(),
            NurseryState::Tombstone => NURSERY_TOMBSTONE_BYTES,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NurserySlot {
    state: NurseryState,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) enum NurseryLookup<'a> {
    Coin(&'a ForestCoin),
    Spent,
    Miss,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) struct OverwrittenCoin {
    pub(crate) outpoint: crate::transaction::NonNullOutPoint,
    pub(crate) previous: ForestCoin,
    pub(crate) replacement: ForestCoin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) struct BlockChanges {
    pub(crate) created: Vec<(crate::transaction::NonNullOutPoint, ForestCoin)>,
    pub(crate) spent: Vec<(crate::transaction::NonNullOutPoint, ForestCoin)>,
    pub(crate) overwritten: Vec<OverwrittenCoin>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CreatedUndo {
    outpoint: crate::transaction::NonNullOutPoint,
    previous_slot: Option<NurserySlot>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RestoredCoinUndo {
    outpoint: crate::transaction::NonNullOutPoint,
    previous_coin: ForestCoin,
    previous_slot: Option<NurserySlot>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) struct NurseryBlockUndo {
    flush_count_at_apply: u64,
    generation_applied: u64,
    created: Vec<CreatedUndo>,
    spent: Vec<RestoredCoinUndo>,
    overwritten: Vec<RestoredCoinUndo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) struct Nursery {
    bytes_budget: usize,
    bytes_used: usize,
    generation: u64,
    flush_count: u64,
    entries: std::collections::BTreeMap<crate::transaction::NonNullOutPoint, NurserySlot>,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
impl Nursery {
    pub(crate) fn new(bytes_budget: usize) -> Nursery {
        Nursery {
            bytes_budget,
            bytes_used: 0,
            generation: 0,
            flush_count: 0,
            entries: std::collections::BTreeMap::new(),
        }
    }

    pub(crate) fn bytes_budget(&self) -> usize {
        self.bytes_budget
    }

    pub(crate) fn bytes_used(&self) -> usize {
        self.bytes_used
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        assert_eq!(self.entries.is_empty(), self.bytes_used == 0);
        self.entries.is_empty()
    }

    pub(crate) fn needs_flush(&self) -> bool {
        self.bytes_used > self.bytes_budget
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn get(&self, outpoint: crate::transaction::NonNullOutPoint) -> NurseryLookup<'_> {
        match self.entries.get(&outpoint) {
            Some(slot) => match &slot.state {
                NurseryState::Fresh(coin) | NurseryState::Dirty(coin) => NurseryLookup::Coin(coin),
                NurseryState::Tombstone => NurseryLookup::Spent,
            },
            None => NurseryLookup::Miss,
        }
    }

    fn set_slot(
        &mut self,
        outpoint: crate::transaction::NonNullOutPoint,
        next: Option<NurserySlot>,
    ) -> Option<NurserySlot> {
        let added = next.as_ref().map(|slot| slot.state.memory_bytes());
        let previous = match next {
            Some(slot) => self.entries.insert(outpoint, slot),
            None => self.entries.remove(&outpoint),
        };
        if let Some(prev) = &previous {
            let removed = prev.state.memory_bytes();
            self.bytes_used = self
                .bytes_used
                .checked_sub(removed)
                .expect("nursery byte accounting underflow");
        }
        if let Some(added_bytes) = added {
            self.bytes_used = self
                .bytes_used
                .checked_add(added_bytes)
                .expect("nursery byte accounting overflow");
        }
        assert_eq!(self.entries.is_empty(), self.bytes_used == 0);
        previous
    }

    #[cfg(any(debug_assertions, test))]
    fn assert_bytes_consistent(&self) {
        let computed: usize = self
            .entries
            .values()
            .map(|slot| slot.state.memory_bytes())
            .sum();
        assert_eq!(self.bytes_used, computed);
    }

    pub(crate) fn apply_block(&mut self, block: BlockChanges) -> NurseryBlockUndo {
        let mut touched = std::collections::BTreeSet::new();
        for (outpoint, _) in &block.created {
            assert!(touched.insert(*outpoint));
        }
        for (outpoint, _) in &block.spent {
            assert!(touched.insert(*outpoint));
        }
        for item in &block.overwritten {
            assert!(touched.insert(item.outpoint));
        }

        let next_generation = self
            .generation
            .checked_add(1)
            .expect("nursery generation overflow");
        self.generation = next_generation;
        let flush_count_at_apply = self.flush_count;

        let mut undo_created = Vec::with_capacity(block.created.len());
        for (outpoint, coin) in block.created {
            let next_state = match self.entries.get(&outpoint) {
                None => NurseryState::Fresh(coin),
                Some(slot) => match slot.state {
                    NurseryState::Tombstone => NurseryState::Dirty(coin),
                    NurseryState::Fresh(_) | NurseryState::Dirty(_) => {
                        panic!("created outpoint already live in nursery")
                    }
                },
            };
            let previous_slot = self.set_slot(
                outpoint,
                Some(NurserySlot {
                    state: next_state,
                    generation: next_generation,
                }),
            );
            undo_created.push(CreatedUndo {
                outpoint,
                previous_slot,
            });
        }

        let mut undo_spent = Vec::with_capacity(block.spent.len());
        for (outpoint, previous_coin) in block.spent {
            let next_slot = match self.entries.get(&outpoint) {
                Some(slot) => match &slot.state {
                    NurseryState::Fresh(existing) => {
                        assert_eq!(existing, &previous_coin);
                        None
                    }
                    NurseryState::Dirty(existing) => {
                        assert_eq!(existing, &previous_coin);
                        Some(NurserySlot {
                            state: NurseryState::Tombstone,
                            generation: next_generation,
                        })
                    }
                    NurseryState::Tombstone => panic!("attempted to spend an already spent coin"),
                },
                None => Some(NurserySlot {
                    state: NurseryState::Tombstone,
                    generation: next_generation,
                }),
            };
            let previous_slot = self.set_slot(outpoint, next_slot);
            undo_spent.push(RestoredCoinUndo {
                outpoint,
                previous_coin,
                previous_slot,
            });
        }

        let mut undo_overwritten = Vec::with_capacity(block.overwritten.len());
        for item in block.overwritten {
            let next_state = match self.entries.get(&item.outpoint) {
                Some(slot) => match &slot.state {
                    NurseryState::Fresh(existing) => {
                        assert_eq!(existing, &item.previous);
                        NurseryState::Fresh(item.replacement)
                    }
                    NurseryState::Dirty(existing) => {
                        assert_eq!(existing, &item.previous);
                        NurseryState::Dirty(item.replacement)
                    }
                    NurseryState::Tombstone => panic!("attempted to overwrite a spent coin"),
                },
                None => NurseryState::Dirty(item.replacement),
            };
            let previous_slot = self.set_slot(
                item.outpoint,
                Some(NurserySlot {
                    state: next_state,
                    generation: next_generation,
                }),
            );
            undo_overwritten.push(RestoredCoinUndo {
                outpoint: item.outpoint,
                previous_coin: item.previous,
                previous_slot,
            });
        }

        assert_eq!(self.entries.is_empty(), self.bytes_used == 0);
        #[cfg(debug_assertions)]
        self.assert_bytes_consistent();
        NurseryBlockUndo {
            flush_count_at_apply,
            generation_applied: next_generation,
            created: undo_created,
            spent: undo_spent,
            overwritten: undo_overwritten,
        }
    }

    pub(crate) fn disconnect_block(&mut self, undo: NurseryBlockUndo) {
        assert_eq!(self.generation, undo.generation_applied);
        assert!(self.flush_count >= undo.flush_count_at_apply);
        self.generation -= 1;

        if self.flush_count == undo.flush_count_at_apply {
            for item in undo.overwritten.into_iter().rev() {
                let replaced = self
                    .set_slot(item.outpoint, item.previous_slot)
                    .expect("overwritten coin present before flush");
                assert_eq!(replaced.generation, undo.generation_applied);
                assert!(!matches!(replaced.state, NurseryState::Tombstone));
            }
            for item in undo.spent.into_iter().rev() {
                let replaced = self.set_slot(item.outpoint, item.previous_slot);
                if let Some(slot) = replaced {
                    assert_eq!(slot.generation, undo.generation_applied);
                    assert!(matches!(slot.state, NurseryState::Tombstone));
                }
            }
            for item in undo.created.into_iter().rev() {
                let replaced = self
                    .set_slot(item.outpoint, item.previous_slot)
                    .expect("created coin present before flush");
                assert_eq!(replaced.generation, undo.generation_applied);
                assert!(!matches!(replaced.state, NurseryState::Tombstone));
            }
        } else {
            let restore_generation = self.generation;
            for item in undo.created {
                let next_slot = match self.entries.get(&item.outpoint) {
                    Some(slot) => match slot.state {
                        NurseryState::Fresh(_) => None,
                        NurseryState::Dirty(_) => Some(NurserySlot {
                            state: NurseryState::Tombstone,
                            generation: restore_generation,
                        }),
                        NurseryState::Tombstone => {
                            panic!("disconnected created coin was already tombstoned")
                        }
                    },
                    None => Some(NurserySlot {
                        state: NurseryState::Tombstone,
                        generation: restore_generation,
                    }),
                };
                let replaced = self.set_slot(item.outpoint, next_slot);
                if let Some(slot) = replaced {
                    assert!(!matches!(slot.state, NurseryState::Tombstone));
                }
            }
            for item in undo.spent {
                let replaced = self.set_slot(
                    item.outpoint,
                    Some(NurserySlot {
                        state: NurseryState::Dirty(item.previous_coin),
                        generation: restore_generation,
                    }),
                );
                if let Some(slot) = replaced {
                    assert!(matches!(slot.state, NurseryState::Tombstone));
                }
            }
            for item in undo.overwritten {
                let replaced = self.set_slot(
                    item.outpoint,
                    Some(NurserySlot {
                        state: NurseryState::Dirty(item.previous_coin),
                        generation: restore_generation,
                    }),
                );
                if let Some(slot) = replaced {
                    assert!(!matches!(slot.state, NurseryState::Tombstone));
                }
            }
        }

        assert_eq!(self.entries.is_empty(), self.bytes_used == 0);
        #[cfg(debug_assertions)]
        self.assert_bytes_consistent();
    }

    pub(crate) fn take_flush_batch(&mut self, flush_bytes_min: usize) -> Vec<TableEntry> {
        self.take_flush_batch_with_entries_max(flush_bytes_min, TABLE_ENTRIES_MAX)
    }

    fn take_flush_batch_with_entries_max(
        &mut self,
        flush_bytes_min: usize,
        entries_max: u32,
    ) -> Vec<TableEntry> {
        assert!(entries_max > 0);
        assert!(entries_max <= TABLE_ENTRIES_MAX);
        if self.entries.is_empty() || flush_bytes_min == 0 {
            return Vec::new();
        }
        let entries_max_usize = u32_to_usize(entries_max);
        let bytes_used_before = self.bytes_used;
        let mut order: Vec<(u64, crate::transaction::NonNullOutPoint)> = self
            .entries
            .iter()
            .map(|(outpoint, slot)| (slot.generation, *outpoint))
            .collect();
        order.sort_unstable();

        let mut batch = Vec::new();
        let mut extracted_bytes: usize = 0;
        for (_, outpoint) in order {
            if extracted_bytes >= flush_bytes_min || batch.len() >= entries_max_usize {
                break;
            }
            let slot = self
                .set_slot(outpoint, None)
                .expect("ordered nursery entry must exist");
            extracted_bytes = extracted_bytes
                .checked_add(slot.state.memory_bytes())
                .expect("extracted flush bytes overflow");
            let value = match slot.state {
                NurseryState::Fresh(coin) | NurseryState::Dirty(coin) => TableValue::Coin(coin),
                NurseryState::Tombstone => TableValue::Tombstone,
            };
            batch.push(TableEntry::new(outpoint, value));
        }

        assert!(!batch.is_empty());
        assert!(batch.len() <= entries_max_usize);
        assert_eq!(self.bytes_used + extracted_bytes, bytes_used_before);
        self.flush_count = self
            .flush_count
            .checked_add(1)
            .expect("nursery flush count overflow");
        batch.sort_unstable_by_key(TableEntry::outpoint);
        for pair in batch.windows(2) {
            assert!(pair[0].outpoint() < pair[1].outpoint());
        }
        assert_eq!(self.entries.is_empty(), self.bytes_used == 0);
        #[cfg(debug_assertions)]
        self.assert_bytes_consistent();
        batch
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) enum TableError {
    TooManyEntries(usize),
    NullOutPoint,
    UnsortedOrDuplicateEntries,
    Truncated,
    ChecksumMismatch,
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u32),
    LengthMismatch,
    Filter(FilterError),
    FilterMismatch,
    InvalidEntryTag(u8),
    InvalidAmount(i64),
    ZeroHeight,
    InvalidCoinbaseFlag(u8),
    UnspendableScript,
    TrailingEntryBytes,
    Serialize(crate::serialize::Error),
}

impl std::fmt::Display for TableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TableError::TooManyEntries(count) => {
                write!(f, "table entry count {count} exceeds {TABLE_ENTRIES_MAX}")
            }
            TableError::NullOutPoint => write!(f, "table contains a null outpoint"),
            TableError::UnsortedOrDuplicateEntries => {
                write!(f, "table entries are not strictly sorted by outpoint")
            }
            TableError::Truncated => write!(f, "table bytes are truncated"),
            TableError::ChecksumMismatch => write!(f, "table checksum mismatch"),
            TableError::InvalidMagic(magic) => write!(f, "table has invalid magic {magic:02x?}"),
            TableError::UnsupportedVersion(version) => {
                write!(f, "table has unsupported version {version}")
            }
            TableError::LengthMismatch => {
                write!(f, "table section lengths do not match payload length")
            }
            TableError::Filter(error) => write!(f, "table filter error: {error}"),
            TableError::FilterMismatch => {
                write!(f, "table filter does not match table entries")
            }
            TableError::InvalidEntryTag(tag) => write!(f, "table has invalid entry tag {tag:#04x}"),
            TableError::InvalidAmount(value) => write!(f, "table coin has invalid amount {value}"),
            TableError::ZeroHeight => write!(f, "table coin has zero height"),
            TableError::InvalidCoinbaseFlag(flag) => {
                write!(f, "table coin has invalid coinbase flag {flag:#04x}")
            }
            TableError::UnspendableScript => write!(f, "table coin has unspendable script"),
            TableError::TrailingEntryBytes => write!(f, "table entries section has trailing bytes"),
            TableError::Serialize(error) => write!(f, "table decode error: {error}"),
        }
    }
}

impl std::error::Error for TableError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) enum TableLookup<'a> {
    Coin(&'a ForestCoin),
    Tombstone,
    Miss,
}

fn decoded_entry_capacity(entry_count: usize, entries_len: usize) -> usize {
    entry_count.min(entries_len / TABLE_ENTRY_ENCODED_SIZE_MIN)
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) struct Table {
    entries: Vec<TableEntry>,
    filter: BinaryFuse8,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
impl Table {
    pub(crate) fn build(entries: Vec<TableEntry>) -> Result<Table, TableError> {
        Table::build_with_entries_max(entries, TABLE_ENTRIES_MAX)
    }

    fn build_with_entries_max(
        entries: Vec<TableEntry>,
        entries_max: u32,
    ) -> Result<Table, TableError> {
        assert!(entries_max <= TABLE_ENTRIES_MAX);
        if entries.len() > u32_to_usize(entries_max) {
            return Err(TableError::TooManyEntries(entries.len()));
        }
        let mut keys = Vec::with_capacity(entries.len());
        let mut previous: Option<crate::transaction::NonNullOutPoint> = None;
        for entry in &entries {
            if let Some(prev) = previous
                && entry.outpoint <= prev
            {
                return Err(TableError::UnsortedOrDuplicateEntries);
            }
            previous = Some(entry.outpoint);
            keys.push(outpoint_key_hash(entry.outpoint));
        }

        let filter = BinaryFuse8::build(&keys).map_err(TableError::Filter)?;
        assert_eq!(entries.is_empty(), filter.is_empty());
        Ok(Table { entries, filter })
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        assert_eq!(self.entries.is_empty(), self.filter.is_empty());
        self.entries.is_empty()
    }

    pub(crate) fn entries(&self) -> &[TableEntry] {
        &self.entries
    }

    pub(crate) fn filter(&self) -> &BinaryFuse8 {
        &self.filter
    }

    pub(crate) fn get(&self, outpoint: crate::transaction::NonNullOutPoint) -> TableLookup<'_> {
        if !self.filter.contains(outpoint_key_hash(outpoint)) {
            return TableLookup::Miss;
        }
        match self
            .entries
            .binary_search_by_key(&outpoint, |entry| entry.outpoint)
        {
            Ok(index) => match &self.entries[index].value {
                TableValue::Coin(coin) => TableLookup::Coin(coin),
                TableValue::Tombstone => TableLookup::Tombstone,
            },
            Err(_) => TableLookup::Miss,
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut filter_bytes =
            Vec::with_capacity(FILTER_HEADER_SIZE + self.filter.fingerprints_len());
        self.filter.encode(&mut filter_bytes);

        let mut entries_bytes = Vec::new();
        for entry in &self.entries {
            let start = entries_bytes.len();
            entry.outpoint.encode(&mut entries_bytes);
            assert_eq!(entries_bytes.len() - start, OUTPOINT_ENCODED_SIZE);
            match &entry.value {
                TableValue::Tombstone => TABLE_TAG_TOMBSTONE.encode(&mut entries_bytes),
                TableValue::Coin(coin) => {
                    TABLE_TAG_COIN.encode(&mut entries_bytes);
                    coin.encode_coin(&mut entries_bytes);
                }
            }
        }

        let entry_count = usize_to_u32(self.entries.len());
        let filter_len = usize_to_u32(filter_bytes.len());
        let entries_len = usize_to_u64(entries_bytes.len());
        let total_size = TABLE_HEADER_SIZE
            .checked_add(filter_bytes.len())
            .and_then(|size| size.checked_add(entries_bytes.len()))
            .and_then(|size| size.checked_add(TABLE_CHECKSUM_SIZE))
            .expect("encoded table size fits in usize");

        let mut out = Vec::with_capacity(total_size);
        TABLE_MAGIC.encode(&mut out);
        TABLE_VERSION.encode(&mut out);
        entry_count.encode(&mut out);
        filter_len.encode(&mut out);
        entries_len.encode(&mut out);
        assert_eq!(out.len(), TABLE_HEADER_SIZE);
        out.extend_from_slice(&filter_bytes);
        out.extend_from_slice(&entries_bytes);

        let checksum = bitcoin_hashes::sha256d::Hash::hash(&out);
        checksum.encode(&mut out);
        assert_eq!(out.len(), total_size);
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Table, TableError> {
        if bytes.len() < TABLE_HEADER_SIZE + TABLE_CHECKSUM_SIZE {
            return Err(TableError::Truncated);
        }
        let body_len = bytes.len() - TABLE_CHECKSUM_SIZE;
        let (body, checksum_slice) = bytes.split_at(body_len);
        let expected_checksum = bitcoin_hashes::sha256d::Hash::hash(body);
        if expected_checksum.as_byte_array().as_slice() != checksum_slice {
            return Err(TableError::ChecksumMismatch);
        }

        let (header_bytes, header_input) = body
            .split_first_chunk::<TABLE_HEADER_SIZE>()
            .expect("table body is at least TABLE_HEADER_SIZE bytes");
        let magic = [
            header_bytes[0],
            header_bytes[1],
            header_bytes[2],
            header_bytes[3],
        ];
        if magic != TABLE_MAGIC {
            return Err(TableError::InvalidMagic(magic));
        }
        let version = u32::from_le_bytes([
            header_bytes[4],
            header_bytes[5],
            header_bytes[6],
            header_bytes[7],
        ]);
        if version != TABLE_VERSION {
            return Err(TableError::UnsupportedVersion(version));
        }
        let entry_count_u32 = u32::from_le_bytes([
            header_bytes[8],
            header_bytes[9],
            header_bytes[10],
            header_bytes[11],
        ]);
        if entry_count_u32 > TABLE_ENTRIES_MAX {
            return Err(TableError::TooManyEntries(u32_to_usize(entry_count_u32)));
        }
        let filter_len_u32 = u32::from_le_bytes([
            header_bytes[12],
            header_bytes[13],
            header_bytes[14],
            header_bytes[15],
        ]);
        let entries_len_u64 = u64::from_le_bytes([
            header_bytes[16],
            header_bytes[17],
            header_bytes[18],
            header_bytes[19],
            header_bytes[20],
            header_bytes[21],
            header_bytes[22],
            header_bytes[23],
        ]);
        assert_eq!(body.len() - header_input.len(), TABLE_HEADER_SIZE);

        let filter_len = u32_to_usize(filter_len_u32);
        let Some(expected_payload_len) = u64::from(filter_len_u32).checked_add(entries_len_u64)
        else {
            return Err(TableError::LengthMismatch);
        };
        if usize_to_u64(header_input.len()) != expected_payload_len {
            return Err(TableError::LengthMismatch);
        }

        let (filter_slice, mut entries_input) = header_input
            .split_at_checked(filter_len)
            .expect("filter_len fits within validated payload");
        let filter = BinaryFuse8::decode(filter_slice).map_err(TableError::Filter)?;

        let entry_count = u32_to_usize(entry_count_u32);
        if entry_count == 0 && !filter.is_empty() {
            return Err(TableError::FilterMismatch);
        }

        let mut entries =
            Vec::with_capacity(decoded_entry_capacity(entry_count, entries_input.len()));
        let mut previous: Option<crate::transaction::NonNullOutPoint> = None;
        for _ in 0..entry_count {
            let raw_outpoint = crate::transaction::OutPoint::decode(&mut entries_input)
                .map_err(TableError::Serialize)?;
            let outpoint = crate::transaction::NonNullOutPoint::new(raw_outpoint)
                .ok_or(TableError::NullOutPoint)?;
            if let Some(prev) = previous
                && outpoint <= prev
            {
                return Err(TableError::UnsortedOrDuplicateEntries);
            }
            previous = Some(outpoint);
            if !filter.contains(outpoint_key_hash(outpoint)) {
                return Err(TableError::FilterMismatch);
            }
            let tag = u8::decode(&mut entries_input).map_err(TableError::Serialize)?;
            let value = match tag {
                TABLE_TAG_TOMBSTONE => TableValue::Tombstone,
                TABLE_TAG_COIN => TableValue::Coin(ForestCoin::decode_coin(&mut entries_input)?),
                other => return Err(TableError::InvalidEntryTag(other)),
            };
            entries.push(TableEntry::new(outpoint, value));
        }

        if !entries_input.is_empty() {
            return Err(TableError::TrailingEntryBytes);
        }

        assert_eq!(entries.len(), entry_count);
        Ok(Table { entries, filter })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) enum CompactionMode {
    Intermediate,
    BottomLevel,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) fn compact_tables(tables: &[&Table], mode: CompactionMode) -> Result<Table, TableError> {
    compact_tables_with_entries_max(tables, mode, TABLE_ENTRIES_MAX)
}

fn compact_tables_with_entries_max(
    tables: &[&Table],
    mode: CompactionMode,
    entries_max: u32,
) -> Result<Table, TableError> {
    assert!(tables.len() <= COMPACTION_TABLES_MAX);
    assert!(entries_max <= TABLE_ENTRIES_MAX);
    let entries_max_usize = u32_to_usize(entries_max);
    let mut total_entries: usize = 0;
    for table in tables {
        total_entries = total_entries
            .checked_add(table.entries.len())
            .expect("compaction total entries overflow");
    }

    let mut cursors = vec![0usize; tables.len()];
    let mut heap: std::collections::BinaryHeap<
        std::cmp::Reverse<(crate::transaction::NonNullOutPoint, usize)>,
    > = std::collections::BinaryHeap::with_capacity(tables.len());

    for (table_index, table) in tables.iter().enumerate() {
        if let Some(first) = table.entries.first() {
            heap.push(std::cmp::Reverse((first.outpoint, table_index)));
        }
    }

    let mut merged = Vec::new();
    let mut popped: usize = 0;
    for _ in 0..total_entries {
        let Some(std::cmp::Reverse((outpoint, winning_table_index))) = heap.pop() else {
            break;
        };
        popped += 1;
        let winning_cursor = cursors[winning_table_index];
        let winning_entry = &tables[winning_table_index].entries[winning_cursor];
        assert_eq!(winning_entry.outpoint, outpoint);

        cursors[winning_table_index] += 1;
        if let Some(next) = tables[winning_table_index]
            .entries
            .get(cursors[winning_table_index])
        {
            heap.push(std::cmp::Reverse((next.outpoint, winning_table_index)));
        }

        for _ in 0..tables.len() {
            let Some(std::cmp::Reverse((peek_outpoint, dup_table_index))) = heap.peek().copied()
            else {
                break;
            };
            if peek_outpoint != outpoint {
                break;
            }
            assert!(dup_table_index > winning_table_index);
            let popped_dup = heap.pop();
            assert!(popped_dup.is_some());
            popped += 1;
            cursors[dup_table_index] += 1;
            if let Some(next) = tables[dup_table_index]
                .entries
                .get(cursors[dup_table_index])
            {
                heap.push(std::cmp::Reverse((next.outpoint, dup_table_index)));
            }
        }

        match &winning_entry.value {
            TableValue::Coin(coin) => {
                if merged.len() == entries_max_usize {
                    return Err(TableError::TooManyEntries(entries_max_usize + 1));
                }
                merged.push(TableEntry::new(outpoint, TableValue::Coin(coin.clone())));
            }
            TableValue::Tombstone => match mode {
                CompactionMode::Intermediate => {
                    if merged.len() == entries_max_usize {
                        return Err(TableError::TooManyEntries(entries_max_usize + 1));
                    }
                    merged.push(TableEntry::new(outpoint, TableValue::Tombstone));
                }
                CompactionMode::BottomLevel => {}
            },
        }
    }

    assert!(heap.is_empty());
    assert_eq!(popped, total_entries);
    for (cursor, table) in cursors.iter().zip(tables.iter()) {
        assert_eq!(*cursor, table.entries.len());
    }
    Table::build_with_entries_max(merged, entries_max)
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) fn lookup_tables<'a>(
    tables: &[&'a Table],
    outpoint: crate::transaction::NonNullOutPoint,
) -> Option<&'a ForestCoin> {
    for table in tables {
        match table.get(outpoint) {
            TableLookup::Coin(coin) => return Some(coin),
            TableLookup::Tombstone => return None,
            TableLookup::Miss => {}
        }
    }
    None
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to chainstate in a follow-up #121 slice")
)]
pub(crate) fn lookup_coin<'a>(
    nursery: &'a Nursery,
    tables: &[&'a Table],
    outpoint: crate::transaction::NonNullOutPoint,
) -> Option<&'a ForestCoin> {
    match nursery.get(outpoint) {
        NurseryLookup::Coin(coin) => Some(coin),
        NurseryLookup::Spent => None,
        NurseryLookup::Miss => lookup_tables(tables, outpoint),
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;

    fn make_outpoint(tag: u64, vout: u32) -> crate::transaction::NonNullOutPoint {
        let mut bytes = [0u8; 32];
        let a = super::mix64(tag ^ 0x1111_2222_3333_4444).to_le_bytes();
        let b = super::mix64(tag ^ 0x5555_6666_7777_8888).to_le_bytes();
        let c = super::mix64(tag ^ 0x9999_aaaa_bbbb_cccc).to_le_bytes();
        let d = super::mix64(tag ^ 0xdddd_eeee_ffff_0001).to_le_bytes();
        bytes[0..8].copy_from_slice(&a);
        bytes[8..16].copy_from_slice(&b);
        bytes[16..24].copy_from_slice(&c);
        bytes[24..32].copy_from_slice(&d);
        let outpoint = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array(bytes),
            vout,
        };
        crate::transaction::NonNullOutPoint::new(outpoint).unwrap()
    }

    fn make_coin(
        satoshis: i64,
        script_bytes: Vec<u8>,
        height: u32,
        is_coinbase: bool,
        out_num: u64,
    ) -> super::ForestCoin {
        super::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(satoshis).unwrap(),
            crate::transaction::SpendableScript::new(script_bytes).unwrap(),
            std::num::NonZeroU32::new(height).unwrap(),
            is_coinbase,
            super::OutNum::new(out_num).unwrap(),
        )
    }

    fn build_raw_table(
        magic: [u8; 4],
        version: u32,
        entry_count: u32,
        filter_len: u32,
        entries_len: u64,
        filter_bytes: &[u8],
        entries_bytes: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        magic.encode(&mut out);
        version.encode(&mut out);
        entry_count.encode(&mut out);
        filter_len.encode(&mut out);
        entries_len.encode(&mut out);
        out.extend_from_slice(filter_bytes);
        out.extend_from_slice(entries_bytes);
        let checksum = bitcoin_hashes::sha256d::Hash::hash(&out);
        checksum.encode(&mut out);
        out
    }

    struct DeterministicRng {
        state: u64,
    }

    impl DeterministicRng {
        fn new(seed: u64) -> DeterministicRng {
            DeterministicRng { state: seed }
        }

        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            super::mix64(self.state)
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            assert!(bound > 0);
            usize::try_from(self.next_u64() % u64::try_from(bound).unwrap()).unwrap()
        }
    }

    #[test]
    fn out_num_bounds_and_five_byte_roundtrip() {
        assert_eq!(super::OutNum::new(0).unwrap().get(), 0);
        assert_eq!(
            super::OutNum::new(super::OUT_NUM_MAX).unwrap().get(),
            super::OUT_NUM_MAX
        );
        assert_eq!(super::OutNum::new(super::OUT_NUM_MAX + 1), None);

        let samples: [(u64, [u8; 5]); 4] = [
            (0, [0x00, 0x00, 0x00, 0x00, 0x00]),
            (1, [0x01, 0x00, 0x00, 0x00, 0x00]),
            (0x12_3456_789a, [0x9a, 0x78, 0x56, 0x34, 0x12]),
            (super::OUT_NUM_MAX, [0xff, 0xff, 0xff, 0xff, 0xff]),
        ];
        for (value, expected_bytes) in samples {
            let out_num = super::OutNum::new(value).unwrap();
            let encoded = out_num.to_le_bytes();
            assert_eq!(encoded, expected_bytes);
            assert_eq!(super::OutNum::from_le_bytes(encoded), out_num);
        }
    }

    #[test]
    fn forest_coin_accessors_and_memory_bytes() {
        let script = vec![0x00, 0x14, 0xaa, 0xbb, 0xcc];
        let coin = make_coin(50_000, script.clone(), 123_456, true, 9_876_543_210);
        assert_eq!(
            coin.value(),
            crate::transaction::Amount::from_satoshis(50_000).unwrap()
        );
        assert_eq!(coin.script_pubkey().as_slice(), script.as_slice());
        assert_eq!(coin.height().get(), 123_456);
        assert!(coin.is_coinbase());
        assert_eq!(coin.out_num().get(), 9_876_543_210);
        assert_eq!(
            coin.memory_bytes(),
            super::NURSERY_COIN_FIXED_BYTES + script.len()
        );

        let empty_script_coin = make_coin(0, Vec::new(), 1, false, 0);
        assert!(!empty_script_coin.is_coinbase());
        assert_eq!(
            empty_script_coin.memory_bytes(),
            super::NURSERY_COIN_FIXED_BYTES
        );
    }

    #[test]
    fn outpoint_key_hash_depends_on_every_word_and_vout() {
        let base_txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
        let base = crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint {
            txid: base_txid,
            vout: 0,
        })
        .unwrap();
        let base_hash = super::outpoint_key_hash(base);
        assert_eq!(base_hash, 0x6c0a_d2fb_c5eb_8514);
        let non_zero_vout =
            crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint {
                txid: base_txid,
                vout: 0x1234_5678,
            })
            .unwrap();
        assert_eq!(
            super::outpoint_key_hash(non_zero_vout),
            0x4794_2391_0eb4_63a9
        );
        let mut seen = std::collections::BTreeSet::new();
        assert!(seen.insert(base_hash));

        for byte_index in [0usize, 7, 8, 15, 16, 23, 24, 31] {
            let mut txid_bytes = [0x11; 32];
            txid_bytes[byte_index] ^= 0x01;
            let mutated = crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint {
                txid: bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes),
                vout: 0,
            })
            .unwrap();
            assert!(seen.insert(super::outpoint_key_hash(mutated)));
        }

        let vout_one = crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint {
            txid: base_txid,
            vout: 1,
        })
        .unwrap();
        assert!(seen.insert(super::outpoint_key_hash(vout_one)));
    }

    #[test]
    fn binary_fuse_empty_and_small_to_medium_sets_have_zero_false_negatives() {
        let empty = super::BinaryFuse8::build(&[]).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.fingerprints_len(), 0);
        for probe in [0u64, 1, 42, u64::MAX] {
            assert!(!empty.contains(probe));
        }
        let mut encoded_empty = Vec::new();
        empty.encode(&mut encoded_empty);
        assert_eq!(encoded_empty, vec![0u8; super::FILTER_HEADER_SIZE]);
        assert_eq!(super::BinaryFuse8::decode(&encoded_empty), Ok(empty));

        let deduped = super::BinaryFuse8::build(&[42, 42, 7, 7, 42, 99]).unwrap();
        assert!(!deduped.is_empty());
        assert!(deduped.contains(7));
        assert!(deduped.contains(42));
        assert!(deduped.contains(99));

        for size in [1usize, 2, 3, 4, 7, 8, 9, 10, 27, 28, 64, 100, 300, 1000] {
            let keys: Vec<u64> = (0..size)
                .map(|index| super::mix64(u64::try_from(index).unwrap() ^ 0xabcd_ef01))
                .collect();
            let filter = super::BinaryFuse8::build(&keys).unwrap();
            assert!(!filter.is_empty());
            for &key in &keys {
                assert!(filter.contains(key));
            }
            let mut bytes = Vec::new();
            filter.encode(&mut bytes);
            let decoded = super::BinaryFuse8::decode(&bytes).unwrap();
            assert_eq!(decoded, filter);
        }
    }

    #[test]
    fn binary_fuse_false_positive_rate_compactness_and_structured_keys() {
        let count = 4_000usize;
        let keys: Vec<u64> = (0..count)
            .map(|i| super::mix64(u64::try_from(i).unwrap() + 1))
            .collect();
        let filter = super::BinaryFuse8::build(&keys).unwrap();
        assert!(filter.fingerprints_len() <= 5_632);
        assert!(filter.fingerprints_len() >= count);

        for &key in &keys {
            assert!(filter.contains(key));
        }

        let probes = 20_000usize;
        let mut false_positives = 0usize;
        for i in 0..probes {
            let probe = super::mix64(u64::try_from(i + count + 100_000).unwrap());
            if filter.contains(probe) {
                false_positives += 1;
            }
        }
        assert!(false_positives >= 20);
        assert!(false_positives <= 160);

        let sequential: Vec<u64> = (0..500).collect();
        let seq_filter = super::BinaryFuse8::build(&sequential).unwrap();
        for &key in &sequential {
            assert!(seq_filter.contains(key));
        }
        let seq_fps = (500..2_500u64)
            .filter(|&probe| seq_filter.contains(probe))
            .count();
        assert!(seq_fps <= 30);

        let high_bit_keys: Vec<u64> = (0..500u64).map(|i| i << 48).collect();
        let high_filter = super::BinaryFuse8::build(&high_bit_keys).unwrap();
        for &key in &high_bit_keys {
            assert!(high_filter.contains(key));
        }
    }

    #[test]
    fn binary_fuse_layout_and_canonical_encoding_are_pinned() {
        assert_eq!(super::calculate_filter_layout(1), (4, 4, 12));
        assert_eq!(super::calculate_filter_layout(2), (4, 4, 12));
        assert_eq!(super::calculate_filter_layout(3), (4, 12, 20));
        assert_eq!(super::calculate_filter_layout(1_000), (128, 1_280, 1_536));
        assert_eq!(
            super::calculate_filter_layout(super::FILTER_KEYS_MAX),
            (65_536, 18_743_296, 18_874_368)
        );

        let keys = [1u64, 2, 3, 4, 5, 6, 7, 8];
        let filter = super::BinaryFuse8::build(&keys).unwrap();
        let mut encoded = Vec::new();
        filter.encode(&mut encoded);
        assert_eq!(
            encoded.len(),
            super::FILTER_HEADER_SIZE + filter.fingerprints_len()
        );
        assert_eq!(&encoded[..8], &0xe220_a839_7b1d_cdaf_u64.to_le_bytes());
        let decoded = super::BinaryFuse8::decode(&encoded).unwrap();
        let mut reencoded = Vec::new();
        decoded.encode(&mut reencoded);
        assert_eq!(reencoded, encoded);

        assert_eq!(
            super::hashes_for(0x0123_4567_89ab_cdef, 16, 64),
            (0, 26, 47)
        );
        assert_eq!(
            super::hashes_for(0x7777_7777_7777_7777, 16, 64),
            (29, 32, 58)
        );
        assert_eq!(super::fingerprint8(0x0123_4567_89ab_cdef), 0x88);
        assert_eq!(super::mix64(0x0123_4567_89ab_cdef), 0xb2c0_58e4_ebb5_112c);
    }

    #[test]
    fn binary_fuse_decode_validation_and_error_display() {
        let build_failed = super::BinaryFuse8::build_with_attempts(&[1, 2, 3], 0).unwrap_err();
        assert_eq!(build_failed, super::FilterError::BuildFailed);

        assert_eq!(
            super::BinaryFuse8::decode(&[0u8; 15]),
            Err(super::FilterError::UnexpectedEnd)
        );

        let mut trailing_empty = vec![0u8; 17];
        assert_eq!(
            super::BinaryFuse8::decode(&trailing_empty),
            Err(super::FilterError::TrailingBytes)
        );
        trailing_empty.truncate(16);

        let mut bad_empty_seed = Vec::new();
        1u64.encode(&mut bad_empty_seed);
        0u32.encode(&mut bad_empty_seed);
        0u32.encode(&mut bad_empty_seed);
        assert_eq!(
            super::BinaryFuse8::decode(&bad_empty_seed),
            Err(super::FilterError::NonCanonicalEmpty)
        );

        let mut bad_empty_scl = Vec::new();
        0u64.encode(&mut bad_empty_scl);
        0u32.encode(&mut bad_empty_scl);
        4u32.encode(&mut bad_empty_scl);
        assert_eq!(
            super::BinaryFuse8::decode(&bad_empty_scl),
            Err(super::FilterError::NonCanonicalEmpty)
        );

        for invalid_seg_len in [1u32, 2, 3, 6, super::FILTER_SEGMENT_LENGTH_MAX * 2] {
            let mut raw = Vec::new();
            0u64.encode(&mut raw);
            invalid_seg_len.encode(&mut raw);
            invalid_seg_len.encode(&mut raw);
            assert_eq!(
                super::BinaryFuse8::decode(&raw),
                Err(super::FilterError::InvalidSegmentLength(invalid_seg_len))
            );
        }

        for invalid_scl in [0u32, 2, 6] {
            let mut raw = Vec::new();
            0u64.encode(&mut raw);
            4u32.encode(&mut raw);
            invalid_scl.encode(&mut raw);
            assert_eq!(
                super::BinaryFuse8::decode(&raw),
                Err(super::FilterError::InvalidSegmentCountLength {
                    segment_length: 4,
                    segment_count_length: invalid_scl,
                })
            );
        }

        let exact_max_scl = super::FILTER_ARRAY_LENGTH_MAX - 8;
        let mut exact_max_raw = Vec::new();
        0u64.encode(&mut exact_max_raw);
        4u32.encode(&mut exact_max_raw);
        exact_max_scl.encode(&mut exact_max_raw);
        assert_eq!(
            super::BinaryFuse8::decode(&exact_max_raw),
            Err(super::FilterError::UnexpectedEnd)
        );

        let over_max_scl = super::FILTER_ARRAY_LENGTH_MAX - 4;
        let mut over_max_raw = Vec::new();
        0u64.encode(&mut over_max_raw);
        4u32.encode(&mut over_max_raw);
        over_max_scl.encode(&mut over_max_raw);
        assert_eq!(
            super::BinaryFuse8::decode(&over_max_raw),
            Err(super::FilterError::ArrayTooLarge(
                u64::from(super::FILTER_ARRAY_LENGTH_MAX) + 4
            ))
        );

        let valid = super::BinaryFuse8::build(&[10, 20, 30]).unwrap();
        let mut valid_bytes = Vec::new();
        valid.encode(&mut valid_bytes);

        let truncated = &valid_bytes[..valid_bytes.len() - 1];
        assert_eq!(
            super::BinaryFuse8::decode(truncated),
            Err(super::FilterError::UnexpectedEnd)
        );

        let mut with_trailing = valid_bytes.clone();
        with_trailing.push(0);
        assert_eq!(
            super::BinaryFuse8::decode(&with_trailing),
            Err(super::FilterError::TrailingBytes)
        );

        let all_errors = [
            super::FilterError::BuildFailed,
            super::FilterError::UnexpectedEnd,
            super::FilterError::TrailingBytes,
            super::FilterError::NonCanonicalEmpty,
            super::FilterError::InvalidSegmentLength(6),
            super::FilterError::InvalidSegmentCountLength {
                segment_length: 4,
                segment_count_length: 6,
            },
            super::FilterError::ArrayTooLarge(25_000_000),
        ];
        for error in all_errors {
            let text = error.to_string();
            assert!(!text.is_empty());
        }
    }

    #[test]
    fn nursery_fresh_cancellation_dirty_tombstone_and_generational_flush() {
        let c1 = make_coin(1_000, vec![0x51], 1, true, 1);
        let c2 = make_coin(2_000, vec![0x51, 0x52], 1, false, 2);
        let c3 = make_coin(3_000, vec![0x51, 0x52, 0x53], 2, false, 3);
        let c4 = make_coin(4_000, vec![0x51, 0x52, 0x53, 0x54], 3, false, 4);

        let budget = c1.memory_bytes() + c2.memory_bytes();
        let mut nursery = super::Nursery::new(budget);
        assert_eq!(nursery.bytes_budget(), budget);
        assert_eq!(nursery.bytes_used(), 0);
        assert_eq!(nursery.len(), 0);
        assert!(nursery.is_empty());
        assert!(!nursery.needs_flush());
        assert_eq!(nursery.generation(), 0);
        assert!(nursery.take_flush_batch(100).is_empty());

        let op1 = make_outpoint(1, 0);
        let op2 = make_outpoint(2, 0);
        let op3 = make_outpoint(3, 0);
        let op4 = make_outpoint(4, 0);
        let op_disk = make_outpoint(99, 0);
        let disk_coin = make_coin(9_000, vec![0x51], 1, false, 99);

        let _undo1 = nursery.apply_block(super::BlockChanges {
            created: vec![(op1, c1.clone()), (op2, c2.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        assert_eq!(nursery.generation(), 1);
        assert_eq!(nursery.len(), 2);
        assert!(!nursery.is_empty());
        assert_eq!(nursery.bytes_used(), budget);
        assert!(!nursery.needs_flush());
        assert_eq!(nursery.get(op1), super::NurseryLookup::Coin(&c1));
        assert_eq!(nursery.get(op_disk), super::NurseryLookup::Miss);

        let _undo2 = nursery.apply_block(super::BlockChanges {
            created: vec![(op3, c3.clone())],
            spent: vec![(op1, c1.clone()), (op_disk, disk_coin.clone())],
            overwritten: Vec::new(),
        });
        assert_eq!(nursery.generation(), 2);
        assert_eq!(nursery.get(op1), super::NurseryLookup::Miss);
        assert_eq!(nursery.get(op_disk), super::NurseryLookup::Spent);
        assert_eq!(nursery.get(op3), super::NurseryLookup::Coin(&c3));
        assert_eq!(
            nursery.bytes_used(),
            c2.memory_bytes() + c3.memory_bytes() + super::NURSERY_TOMBSTONE_BYTES
        );
        assert!(nursery.needs_flush());

        let _undo3 = nursery.apply_block(super::BlockChanges {
            created: vec![(op_disk, c4.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        assert_eq!(nursery.get(op_disk), super::NurseryLookup::Coin(&c4));

        let _undo4 = nursery.apply_block(super::BlockChanges {
            created: vec![(op4, c4.clone())],
            spent: vec![(op_disk, c4.clone())],
            overwritten: Vec::new(),
        });
        assert_eq!(nursery.get(op_disk), super::NurseryLookup::Spent);

        assert!(nursery.take_flush_batch(0).is_empty());

        let flushed_oldest = nursery.take_flush_batch(c2.memory_bytes());
        assert_eq!(flushed_oldest.len(), 1);
        assert_eq!(flushed_oldest[0].outpoint(), op2);
        assert_eq!(
            flushed_oldest[0].value(),
            &super::TableValue::Coin(c2.clone())
        );
        assert_eq!(nursery.get(op2), super::NurseryLookup::Miss);
        assert_eq!(nursery.get(op3), super::NurseryLookup::Coin(&c3));
        assert_eq!(nursery.get(op4), super::NurseryLookup::Coin(&c4));
        assert_eq!(nursery.get(op_disk), super::NurseryLookup::Spent);

        let flushed_rest = nursery.take_flush_batch_with_entries_max(usize::MAX, 2);
        assert_eq!(flushed_rest.len(), 2);
        assert_eq!(nursery.len(), 1);
        for pair in flushed_rest.windows(2) {
            assert!(pair[0].outpoint() < pair[1].outpoint());
        }

        let flushed_final = nursery.take_flush_batch(usize::MAX);
        assert_eq!(flushed_final.len(), 1);
        assert!(nursery.is_empty());
        assert_eq!(nursery.bytes_used(), 0);
    }

    #[test]
    fn nursery_disconnect_restores_before_and_after_flush() {
        let op1 = make_outpoint(10, 0);
        let op2 = make_outpoint(20, 0);
        let op3 = make_outpoint(30, 0);
        let c1 = make_coin(100, vec![0x51], 1, true, 10);
        let c1_overwrite = make_coin(150, vec![0x52], 2, true, 11);
        let c2 = make_coin(200, vec![0x51, 0x52], 2, false, 12);
        let c3 = make_coin(300, vec![0x53], 3, false, 13);

        let mut nursery = super::Nursery::new(10_000);
        let snapshot_0 = nursery.clone();

        let undo1 = nursery.apply_block(super::BlockChanges {
            created: vec![(op1, c1.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let snapshot_1 = nursery.clone();

        let undo2 = nursery.apply_block(super::BlockChanges {
            created: vec![(op2, c2.clone())],
            spent: Vec::new(),
            overwritten: vec![super::OverwrittenCoin {
                outpoint: op1,
                previous: c1.clone(),
                replacement: c1_overwrite.clone(),
            }],
        });
        assert_eq!(nursery.get(op1), super::NurseryLookup::Coin(&c1_overwrite));

        nursery.disconnect_block(undo2);
        assert_eq!(nursery, snapshot_1);

        nursery.disconnect_block(undo1);
        assert_eq!(nursery, snapshot_0);

        let undo1 = nursery.apply_block(super::BlockChanges {
            created: vec![(op1, c1.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let batch1 = nursery.take_flush_batch(usize::MAX);
        let table1 = super::Table::build(batch1).unwrap();

        let undo2 = nursery.apply_block(super::BlockChanges {
            created: vec![(op2, c2.clone())],
            spent: Vec::new(),
            overwritten: vec![super::OverwrittenCoin {
                outpoint: op1,
                previous: c1.clone(),
                replacement: c1_overwrite.clone(),
            }],
        });
        let batch2 = nursery.take_flush_batch(usize::MAX);
        let table2 = super::Table::build(batch2).unwrap();

        let undo3 = nursery.apply_block(super::BlockChanges {
            created: vec![(op3, c3.clone())],
            spent: vec![(op2, c2.clone())],
            overwritten: Vec::new(),
        });
        let tables = [&table2, &table1];
        assert_eq!(
            super::lookup_coin(&nursery, &tables, op1),
            Some(&c1_overwrite)
        );
        assert_eq!(super::lookup_coin(&nursery, &tables, op2), None);
        assert_eq!(super::lookup_coin(&nursery, &tables, op3), Some(&c3));

        nursery.disconnect_block(undo3);
        assert_eq!(nursery.generation(), 2);
        assert_eq!(super::lookup_coin(&nursery, &tables, op2), Some(&c2));
        assert_eq!(super::lookup_coin(&nursery, &tables, op3), None);

        nursery.disconnect_block(undo2);
        assert_eq!(nursery.generation(), 1);
        assert_eq!(super::lookup_coin(&nursery, &tables, op1), Some(&c1));
        assert_eq!(super::lookup_coin(&nursery, &tables, op2), None);

        nursery.disconnect_block(undo1);
        assert_eq!(nursery.generation(), 0);
        assert_eq!(super::lookup_coin(&nursery, &tables, op1), None);

        let mut fresh_nursery = super::Nursery::new(10_000);
        let _u1 = fresh_nursery.apply_block(super::BlockChanges {
            created: vec![(op1, c1.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let u2 = fresh_nursery.apply_block(super::BlockChanges {
            created: vec![(op2, c2.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let flushed_only_gen1 = fresh_nursery.take_flush_batch(c1.memory_bytes());
        assert_eq!(flushed_only_gen1.len(), 1);
        assert_eq!(flushed_only_gen1[0].outpoint(), op1);
        fresh_nursery.disconnect_block(u2);
        assert_eq!(fresh_nursery.generation(), 1);
        assert_eq!(fresh_nursery.get(op2), super::NurseryLookup::Miss);
        assert!(fresh_nursery.is_empty());

        let _ow_fresh_create = fresh_nursery.apply_block(super::BlockChanges {
            created: vec![(op3, c1.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let _ow_fresh = fresh_nursery.apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: Vec::new(),
            overwritten: vec![super::OverwrittenCoin {
                outpoint: op3,
                previous: c1.clone(),
                replacement: c1_overwrite.clone(),
            }],
        });
        let _ow_fresh_spend = fresh_nursery.apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: vec![(op3, c1_overwrite.clone())],
            overwritten: Vec::new(),
        });
        assert_eq!(fresh_nursery.get(op3), super::NurseryLookup::Miss);

        let _ow_disk = fresh_nursery.apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: Vec::new(),
            overwritten: vec![super::OverwrittenCoin {
                outpoint: op1,
                previous: c1.clone(),
                replacement: c1_overwrite.clone(),
            }],
        });
        let _ow_dirty = fresh_nursery.apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: Vec::new(),
            overwritten: vec![super::OverwrittenCoin {
                outpoint: op1,
                previous: c1_overwrite.clone(),
                replacement: c3.clone(),
            }],
        });
        let _ow_dirty_spend = fresh_nursery.apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: vec![(op1, c3.clone())],
            overwritten: Vec::new(),
        });
        assert_eq!(fresh_nursery.get(op1), super::NurseryLookup::Spent);
    }

    #[test]
    #[should_panic]
    fn nursery_disconnect_after_flush_rejects_out_of_order_undo() {
        let op1 = make_outpoint(101, 0);
        let op2 = make_outpoint(102, 0);
        let c1 = make_coin(100, vec![0x51], 1, true, 101);
        let c2 = make_coin(200, vec![0x52], 2, false, 102);

        let mut nursery = super::Nursery::new(10_000);
        let undo1 = nursery.apply_block(super::BlockChanges {
            created: vec![(op1, c1)],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let _undo2 = nursery.apply_block(super::BlockChanges {
            created: vec![(op2, c2)],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let _ = nursery.take_flush_batch(usize::MAX);
        nursery.disconnect_block(undo1);
    }

    #[test]
    #[should_panic]
    fn nursery_assert_bytes_consistent_detects_accounting_drift() {
        let mut nursery = super::Nursery::new(1_000);
        nursery.bytes_used = 1;
        nursery.assert_bytes_consistent();
    }

    #[test]
    fn table_build_codec_lookup_and_error_validation() {
        let empty = super::Table::build(Vec::new()).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(empty.entries().is_empty());
        assert!(empty.filter().is_empty());
        assert_eq!(empty.get(make_outpoint(1, 0)), super::TableLookup::Miss);
        let empty_bytes = empty.encode();
        assert_eq!(super::Table::decode(&empty_bytes), Ok(empty));

        let mut ops = [
            make_outpoint(1, 0),
            make_outpoint(2, 1),
            make_outpoint(3, 2),
        ];
        ops.sort();

        let c0 = make_coin(5_000_000_000, vec![0x51, 0x20, 0xaa], 1, true, 0);
        let c2 = make_coin(12_345, vec![0x00, 0x14, 0xbb, 0xcc], 42, false, 777);
        let entries = vec![
            super::TableEntry::new(ops[0], super::TableValue::Coin(c0.clone())),
            super::TableEntry::new(ops[1], super::TableValue::Tombstone),
            super::TableEntry::new(ops[2], super::TableValue::Coin(c2.clone())),
        ];

        assert_eq!(
            super::Table::build(vec![entries[1].clone(), entries[0].clone()]),
            Err(super::TableError::UnsortedOrDuplicateEntries)
        );
        assert_eq!(
            super::Table::build(vec![entries[0].clone(), entries[0].clone()]),
            Err(super::TableError::UnsortedOrDuplicateEntries)
        );

        assert_eq!(
            super::Table::build_with_entries_max(entries.clone(), 2),
            Err(super::TableError::TooManyEntries(3))
        );
        assert!(super::Table::build_with_entries_max(entries.clone(), 3).is_ok());

        let table = super::Table::build(entries).unwrap();
        assert!(!table.is_empty());
        assert_eq!(table.len(), 3);
        assert_eq!(table.entries().len(), 3);
        assert_eq!(table.entries()[0].outpoint(), ops[0]);
        assert_eq!(table.get(ops[0]), super::TableLookup::Coin(&c0));
        assert_eq!(table.get(ops[1]), super::TableLookup::Tombstone);
        assert_eq!(table.get(ops[2]), super::TableLookup::Coin(&c2));
        assert_eq!(table.get(make_outpoint(999, 0)), super::TableLookup::Miss);

        let encoded = table.encode();
        let decoded = super::Table::decode(&encoded).unwrap();
        assert_eq!(decoded, table);

        assert_eq!(
            super::Table::decode(
                &encoded[..super::TABLE_HEADER_SIZE + super::TABLE_CHECKSUM_SIZE - 1]
            ),
            Err(super::TableError::Truncated)
        );
        assert_eq!(
            super::Table::decode(&encoded[..super::TABLE_HEADER_SIZE + super::TABLE_CHECKSUM_SIZE]),
            Err(super::TableError::ChecksumMismatch)
        );

        let mut bad_checksum = encoded.clone();
        bad_checksum[0] ^= 0x01;
        assert_eq!(
            super::Table::decode(&bad_checksum),
            Err(super::TableError::ChecksumMismatch)
        );

        let mut empty_filter_bytes = Vec::new();
        super::BinaryFuse8::build(&[])
            .unwrap()
            .encode(&mut empty_filter_bytes);
        let filter_len = u32::try_from(empty_filter_bytes.len()).unwrap();

        let bad_magic = build_raw_table(
            *b"NOPE",
            super::TABLE_VERSION,
            0,
            filter_len,
            0,
            &empty_filter_bytes,
            &[],
        );
        assert_eq!(
            super::Table::decode(&bad_magic),
            Err(super::TableError::InvalidMagic(*b"NOPE"))
        );

        let bad_version = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION + 1,
            0,
            filter_len,
            0,
            &empty_filter_bytes,
            &[],
        );
        assert_eq!(
            super::Table::decode(&bad_version),
            Err(super::TableError::UnsupportedVersion(
                super::TABLE_VERSION + 1
            ))
        );

        let exact_max_entries = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            super::TABLE_ENTRIES_MAX,
            filter_len + 1,
            0,
            &empty_filter_bytes,
            &[],
        );
        assert_eq!(
            super::Table::decode(&exact_max_entries),
            Err(super::TableError::LengthMismatch)
        );

        let too_many_entries = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            super::TABLE_ENTRIES_MAX + 1,
            filter_len,
            0,
            &empty_filter_bytes,
            &[],
        );
        assert_eq!(
            super::Table::decode(&too_many_entries),
            Err(super::TableError::TooManyEntries(
                usize::try_from(super::TABLE_ENTRIES_MAX).unwrap() + 1
            ))
        );

        let bad_length = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            0,
            filter_len,
            1,
            &empty_filter_bytes,
            &[],
        );
        assert_eq!(
            super::Table::decode(&bad_length),
            Err(super::TableError::LengthMismatch)
        );

        let overflow_length = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            0,
            filter_len,
            u64::MAX,
            &empty_filter_bytes,
            &[],
        );
        assert_eq!(
            super::Table::decode(&overflow_length),
            Err(super::TableError::LengthMismatch)
        );

        assert_eq!(super::decoded_entry_capacity(10, 0), 0);
        assert_eq!(super::decoded_entry_capacity(10, 36), 0);
        assert_eq!(super::decoded_entry_capacity(10, 37), 1);
        assert_eq!(super::decoded_entry_capacity(10, 74), 2);
        assert_eq!(super::decoded_entry_capacity(2, 1_000), 2);

        let huge_count_empty_entries = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            super::TABLE_ENTRIES_MAX,
            filter_len,
            0,
            &empty_filter_bytes,
            &[],
        );
        assert_eq!(
            super::Table::decode(&huge_count_empty_entries),
            Err(super::TableError::Serialize(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let bad_filter = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            0,
            3,
            0,
            &[1, 2, 3],
            &[],
        );
        assert_eq!(
            super::Table::decode(&bad_filter),
            Err(super::TableError::Filter(super::FilterError::UnexpectedEnd))
        );

        let mut non_empty_filter_bytes = Vec::new();
        super::BinaryFuse8::build(&[12345])
            .unwrap()
            .encode(&mut non_empty_filter_bytes);
        let non_empty_for_zero = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            0,
            u32::try_from(non_empty_filter_bytes.len()).unwrap(),
            0,
            &non_empty_filter_bytes,
            &[],
        );
        assert_eq!(
            super::Table::decode(&non_empty_for_zero),
            Err(super::TableError::FilterMismatch)
        );

        let mut null_entry_bytes = Vec::new();
        let null_op = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
            vout: u32::MAX,
        };
        null_op.encode(&mut null_entry_bytes);
        super::TABLE_TAG_TOMBSTONE.encode(&mut null_entry_bytes);
        let null_table = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            1,
            filter_len,
            u64::try_from(null_entry_bytes.len()).unwrap(),
            &empty_filter_bytes,
            &null_entry_bytes,
        );
        assert_eq!(
            super::Table::decode(&null_table),
            Err(super::TableError::NullOutPoint)
        );

        let mut valid_one_entry_bytes = Vec::new();
        ops[0].encode(&mut valid_one_entry_bytes);
        super::TABLE_TAG_TOMBSTONE.encode(&mut valid_one_entry_bytes);
        let mismatched_filter_table = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            1,
            filter_len,
            u64::try_from(valid_one_entry_bytes.len()).unwrap(),
            &empty_filter_bytes,
            &valid_one_entry_bytes,
        );
        assert_eq!(
            super::Table::decode(&mismatched_filter_table),
            Err(super::TableError::FilterMismatch)
        );

        let mut filter_ops_0_1 = Vec::new();
        super::BinaryFuse8::build(&[
            super::outpoint_key_hash(ops[0]),
            super::outpoint_key_hash(ops[1]),
        ])
        .unwrap()
        .encode(&mut filter_ops_0_1);
        let mut unsorted_entries_bytes = Vec::new();
        ops[1].encode(&mut unsorted_entries_bytes);
        super::TABLE_TAG_TOMBSTONE.encode(&mut unsorted_entries_bytes);
        ops[0].encode(&mut unsorted_entries_bytes);
        super::TABLE_TAG_TOMBSTONE.encode(&mut unsorted_entries_bytes);
        let unsorted_table = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            2,
            u32::try_from(filter_ops_0_1.len()).unwrap(),
            u64::try_from(unsorted_entries_bytes.len()).unwrap(),
            &filter_ops_0_1,
            &unsorted_entries_bytes,
        );
        assert_eq!(
            super::Table::decode(&unsorted_table),
            Err(super::TableError::UnsortedOrDuplicateEntries)
        );

        let mut dup_entries_bytes = Vec::new();
        ops[0].encode(&mut dup_entries_bytes);
        super::TABLE_TAG_TOMBSTONE.encode(&mut dup_entries_bytes);
        ops[0].encode(&mut dup_entries_bytes);
        super::TABLE_TAG_TOMBSTONE.encode(&mut dup_entries_bytes);
        let dup_table = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            2,
            u32::try_from(filter_ops_0_1.len()).unwrap(),
            u64::try_from(dup_entries_bytes.len()).unwrap(),
            &filter_ops_0_1,
            &dup_entries_bytes,
        );
        assert_eq!(
            super::Table::decode(&dup_table),
            Err(super::TableError::UnsortedOrDuplicateEntries)
        );

        let mut filter_op0 = Vec::new();
        super::BinaryFuse8::build(&[super::outpoint_key_hash(ops[0])])
            .unwrap()
            .encode(&mut filter_op0);
        let filter_op0_len = u32::try_from(filter_op0.len()).unwrap();

        let mut bad_tag_bytes = Vec::new();
        ops[0].encode(&mut bad_tag_bytes);
        2u8.encode(&mut bad_tag_bytes);
        let bad_tag_table = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            1,
            filter_op0_len,
            u64::try_from(bad_tag_bytes.len()).unwrap(),
            &filter_op0,
            &bad_tag_bytes,
        );
        assert_eq!(
            super::Table::decode(&bad_tag_table),
            Err(super::TableError::InvalidEntryTag(2))
        );

        let mut bad_amount_bytes = Vec::new();
        ops[0].encode(&mut bad_amount_bytes);
        super::TABLE_TAG_COIN.encode(&mut bad_amount_bytes);
        (-1i64).encode(&mut bad_amount_bytes);
        1u32.encode(&mut bad_amount_bytes);
        0u8.encode(&mut bad_amount_bytes);
        [0u8; 5].encode(&mut bad_amount_bytes);
        crate::serialize::write_string(&mut bad_amount_bytes, &[0x51]);
        let bad_amount_table = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            1,
            filter_op0_len,
            u64::try_from(bad_amount_bytes.len()).unwrap(),
            &filter_op0,
            &bad_amount_bytes,
        );
        assert_eq!(
            super::Table::decode(&bad_amount_table),
            Err(super::TableError::InvalidAmount(-1))
        );

        let mut zero_height_bytes = Vec::new();
        ops[0].encode(&mut zero_height_bytes);
        super::TABLE_TAG_COIN.encode(&mut zero_height_bytes);
        100i64.encode(&mut zero_height_bytes);
        0u32.encode(&mut zero_height_bytes);
        0u8.encode(&mut zero_height_bytes);
        [0u8; 5].encode(&mut zero_height_bytes);
        crate::serialize::write_string(&mut zero_height_bytes, &[0x51]);
        let zero_height_table = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            1,
            filter_op0_len,
            u64::try_from(zero_height_bytes.len()).unwrap(),
            &filter_op0,
            &zero_height_bytes,
        );
        assert_eq!(
            super::Table::decode(&zero_height_table),
            Err(super::TableError::ZeroHeight)
        );

        let mut bad_coinbase_bytes = Vec::new();
        ops[0].encode(&mut bad_coinbase_bytes);
        super::TABLE_TAG_COIN.encode(&mut bad_coinbase_bytes);
        100i64.encode(&mut bad_coinbase_bytes);
        1u32.encode(&mut bad_coinbase_bytes);
        2u8.encode(&mut bad_coinbase_bytes);
        [0u8; 5].encode(&mut bad_coinbase_bytes);
        crate::serialize::write_string(&mut bad_coinbase_bytes, &[0x51]);
        let bad_coinbase_table = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            1,
            filter_op0_len,
            u64::try_from(bad_coinbase_bytes.len()).unwrap(),
            &filter_op0,
            &bad_coinbase_bytes,
        );
        assert_eq!(
            super::Table::decode(&bad_coinbase_table),
            Err(super::TableError::InvalidCoinbaseFlag(2))
        );

        let mut op_return_bytes = Vec::new();
        ops[0].encode(&mut op_return_bytes);
        super::TABLE_TAG_COIN.encode(&mut op_return_bytes);
        100i64.encode(&mut op_return_bytes);
        1u32.encode(&mut op_return_bytes);
        0u8.encode(&mut op_return_bytes);
        [0u8; 5].encode(&mut op_return_bytes);
        crate::serialize::write_string(&mut op_return_bytes, &[crate::script::OP_RETURN, 0x01]);
        let op_return_table = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            1,
            filter_op0_len,
            u64::try_from(op_return_bytes.len()).unwrap(),
            &filter_op0,
            &op_return_bytes,
        );
        assert_eq!(
            super::Table::decode(&op_return_table),
            Err(super::TableError::UnspendableScript)
        );

        let mut trailing_entries_bytes = valid_one_entry_bytes.clone();
        trailing_entries_bytes.push(0xaa);
        let trailing_table = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            1,
            filter_op0_len,
            u64::try_from(trailing_entries_bytes.len()).unwrap(),
            &filter_op0,
            &trailing_entries_bytes,
        );
        assert_eq!(
            super::Table::decode(&trailing_table),
            Err(super::TableError::TrailingEntryBytes)
        );

        let truncated_entry_table = build_raw_table(
            super::TABLE_MAGIC,
            super::TABLE_VERSION,
            1,
            filter_op0_len,
            4,
            &filter_op0,
            &[1, 2, 3, 4],
        );
        assert_eq!(
            super::Table::decode(&truncated_entry_table),
            Err(super::TableError::Serialize(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let all_table_errors = [
            super::TableError::TooManyEntries(99),
            super::TableError::NullOutPoint,
            super::TableError::UnsortedOrDuplicateEntries,
            super::TableError::Truncated,
            super::TableError::ChecksumMismatch,
            super::TableError::InvalidMagic(*b"NOPE"),
            super::TableError::UnsupportedVersion(9),
            super::TableError::LengthMismatch,
            super::TableError::Filter(super::FilterError::UnexpectedEnd),
            super::TableError::FilterMismatch,
            super::TableError::InvalidEntryTag(9),
            super::TableError::InvalidAmount(-5),
            super::TableError::ZeroHeight,
            super::TableError::InvalidCoinbaseFlag(3),
            super::TableError::UnspendableScript,
            super::TableError::TrailingEntryBytes,
            super::TableError::Serialize(crate::serialize::Error::UnexpectedEnd),
        ];
        for error in all_table_errors {
            assert!(!error.to_string().is_empty());
        }
    }

    #[test]
    fn compact_tables_cancels_pairs_on_bottom_and_keeps_tombstones_on_intermediate() {
        let empty = super::compact_tables(&[], super::CompactionMode::BottomLevel).unwrap();
        assert!(empty.is_empty());

        let mut ops: Vec<crate::transaction::NonNullOutPoint> =
            (1..=6u64).map(|tag| make_outpoint(tag, 0)).collect();
        ops.sort();

        let c0_old = make_coin(100, vec![0x51], 1, false, 1);
        let c0_new = make_coin(150, vec![0x52], 3, false, 2);
        let c1 = make_coin(200, vec![0x51], 1, false, 3);
        let c2 = make_coin(300, vec![0x51], 2, false, 4);
        let c3 = make_coin(400, vec![0x51], 4, true, 5);
        let c4 = make_coin(500, vec![0x51], 1, false, 6);

        let oldest = super::Table::build(vec![
            super::TableEntry::new(ops[0], super::TableValue::Coin(c0_old)),
            super::TableEntry::new(ops[1], super::TableValue::Coin(c1.clone())),
            super::TableEntry::new(ops[2], super::TableValue::Tombstone),
            super::TableEntry::new(ops[4], super::TableValue::Coin(c4.clone())),
        ])
        .unwrap();

        let middle = super::Table::build(vec![
            super::TableEntry::new(ops[0], super::TableValue::Tombstone),
            super::TableEntry::new(ops[1], super::TableValue::Tombstone),
            super::TableEntry::new(ops[2], super::TableValue::Coin(c2.clone())),
            super::TableEntry::new(ops[5], super::TableValue::Tombstone),
        ])
        .unwrap();

        let newest = super::Table::build(vec![
            super::TableEntry::new(ops[0], super::TableValue::Coin(c0_new.clone())),
            super::TableEntry::new(ops[1], super::TableValue::Tombstone),
            super::TableEntry::new(ops[3], super::TableValue::Coin(c3.clone())),
        ])
        .unwrap();

        let intermediate = super::compact_tables(
            &[&newest, &middle, &oldest],
            super::CompactionMode::Intermediate,
        )
        .unwrap();
        assert_eq!(intermediate.len(), 6);
        assert_eq!(intermediate.get(ops[0]), super::TableLookup::Coin(&c0_new));
        assert_eq!(intermediate.get(ops[1]), super::TableLookup::Tombstone);
        assert_eq!(intermediate.get(ops[2]), super::TableLookup::Coin(&c2));
        assert_eq!(intermediate.get(ops[3]), super::TableLookup::Coin(&c3));
        assert_eq!(intermediate.get(ops[4]), super::TableLookup::Coin(&c4));
        assert_eq!(intermediate.get(ops[5]), super::TableLookup::Tombstone);

        let bottom = super::compact_tables(
            &[&newest, &middle, &oldest],
            super::CompactionMode::BottomLevel,
        )
        .unwrap();
        assert_eq!(bottom.len(), 4);
        assert_eq!(bottom.get(ops[0]), super::TableLookup::Coin(&c0_new));
        assert_eq!(bottom.get(ops[1]), super::TableLookup::Miss);
        assert_eq!(bottom.get(ops[2]), super::TableLookup::Coin(&c2));
        assert_eq!(bottom.get(ops[3]), super::TableLookup::Coin(&c3));
        assert_eq!(bottom.get(ops[4]), super::TableLookup::Coin(&c4));
        assert_eq!(bottom.get(ops[5]), super::TableLookup::Miss);

        assert_eq!(
            super::compact_tables_with_entries_max(
                &[&newest, &middle, &oldest],
                super::CompactionMode::Intermediate,
                5,
            ),
            Err(super::TableError::TooManyEntries(6))
        );
        assert_eq!(
            super::compact_tables_with_entries_max(
                &[&newest, &middle, &oldest],
                super::CompactionMode::BottomLevel,
                3,
            ),
            Err(super::TableError::TooManyEntries(4))
        );
        assert_eq!(
            super::compact_tables_with_entries_max(
                &[&newest, &middle, &oldest],
                super::CompactionMode::BottomLevel,
                4,
            )
            .unwrap(),
            bottom
        );

        for op in &ops {
            assert_eq!(
                super::lookup_tables(&[&newest, &middle, &oldest], *op),
                super::lookup_tables(&[&intermediate], *op)
            );
            assert_eq!(
                super::lookup_tables(&[&newest, &middle, &oldest], *op),
                super::lookup_tables(&[&bottom], *op)
            );
        }
    }

    #[test]
    fn randomized_model_equivalence_across_create_spend_flush_compact_disconnect() {
        for seed in [1u64, 7, 42, 1337] {
            let mut rng = DeterministicRng::new(seed);
            let mut nursery = super::Nursery::new(512);
            let mut tables: Vec<super::Table> = Vec::new();
            let mut model: std::collections::BTreeMap<
                crate::transaction::NonNullOutPoint,
                super::ForestCoin,
            > = std::collections::BTreeMap::new();
            let mut undo_stack: Vec<(
                super::NurseryBlockUndo,
                std::collections::BTreeMap<crate::transaction::NonNullOutPoint, super::ForestCoin>,
            )> = Vec::new();
            let mut all_outpoints: Vec<crate::transaction::NonNullOutPoint> = Vec::new();
            let mut next_tag: u64 = 1;
            let mut next_out_num: u64 = 0;
            let mut height: u32 = 0;

            for _step in 0..160 {
                let action = rng.next_usize(100);
                if action < 55 {
                    let prev_model = model.clone();
                    height += 1;

                    let live_keys: Vec<crate::transaction::NonNullOutPoint> =
                        model.keys().copied().collect();
                    let mut touched = std::collections::BTreeSet::new();

                    let spend_target = if live_keys.is_empty() {
                        0
                    } else {
                        rng.next_usize(live_keys.len().min(4) + 1)
                    };
                    let mut spent = Vec::new();
                    for _ in 0..spend_target {
                        let candidate = live_keys[rng.next_usize(live_keys.len())];
                        if touched.insert(candidate) {
                            let prev_coin = model.remove(&candidate).unwrap();
                            spent.push((candidate, prev_coin));
                        }
                    }

                    let mut overwritten = Vec::new();
                    if !live_keys.is_empty() && rng.next_usize(6) == 0 {
                        let candidate = live_keys[rng.next_usize(live_keys.len())];
                        if touched.insert(candidate) {
                            let prev_coin = model.get(&candidate).unwrap().clone();
                            let script_len = rng.next_usize(24);
                            let script = vec![0x51u8; script_len];
                            let new_coin = make_coin(
                                i64::try_from(rng.next_u64() % 100_000).unwrap(),
                                script,
                                height,
                                true,
                                next_out_num,
                            );
                            next_out_num += 1;
                            model.insert(candidate, new_coin.clone());
                            overwritten.push(super::OverwrittenCoin {
                                outpoint: candidate,
                                previous: prev_coin,
                                replacement: new_coin,
                            });
                        }
                    }

                    let create_count = rng.next_usize(5) + 1;
                    let mut created = Vec::new();
                    for idx in 0..create_count {
                        let op = if !all_outpoints.is_empty() && rng.next_usize(10) == 0 {
                            let reused = all_outpoints[rng.next_usize(all_outpoints.len())];
                            if !model.contains_key(&reused) && touched.insert(reused) {
                                reused
                            } else {
                                let fresh = make_outpoint(next_tag, u32::try_from(idx).unwrap());
                                next_tag += 1;
                                touched.insert(fresh);
                                all_outpoints.push(fresh);
                                fresh
                            }
                        } else {
                            let fresh = make_outpoint(next_tag, u32::try_from(idx).unwrap());
                            next_tag += 1;
                            touched.insert(fresh);
                            all_outpoints.push(fresh);
                            fresh
                        };
                        let script_len = rng.next_usize(32);
                        let script = vec![0x51u8; script_len];
                        let coin = make_coin(
                            i64::try_from(rng.next_u64() % 1_000_000).unwrap(),
                            script,
                            height,
                            idx == 0,
                            next_out_num,
                        );
                        next_out_num += 1;
                        model.insert(op, coin.clone());
                        created.push((op, coin));
                    }

                    let undo = nursery.apply_block(super::BlockChanges {
                        created,
                        spent,
                        overwritten,
                    });
                    undo_stack.push((undo, prev_model));

                    if nursery.needs_flush() && rng.next_usize(2) == 0 {
                        let flush_min = (nursery.bytes_used() / 2).max(1);
                        let batch = nursery.take_flush_batch(flush_min);
                        if !batch.is_empty() {
                            let table = super::Table::build(batch).unwrap();
                            let encoded = table.encode();
                            let decoded = super::Table::decode(&encoded).unwrap();
                            assert_eq!(decoded, table);
                            tables.insert(0, decoded);
                        }
                    }
                } else if action < 70 {
                    if !nursery.is_empty() {
                        let flush_min = if rng.next_usize(2) == 0 {
                            usize::MAX
                        } else {
                            rng.next_usize(nursery.bytes_used()) + 1
                        };
                        let batch = nursery.take_flush_batch(flush_min);
                        assert!(!batch.is_empty());
                        let table = super::Table::build(batch).unwrap();
                        let decoded = super::Table::decode(&table.encode()).unwrap();
                        assert_eq!(decoded, table);
                        tables.insert(0, decoded);
                    }
                } else if action < 85 {
                    if tables.len() >= 2 {
                        let compact_bottom = rng.next_usize(2) == 0;
                        if compact_bottom {
                            let start = rng.next_usize(tables.len() - 1);
                            let refs: Vec<&super::Table> = tables[start..].iter().collect();
                            let compacted =
                                super::compact_tables(&refs, super::CompactionMode::BottomLevel)
                                    .unwrap();
                            for entry in compacted.entries() {
                                assert!(matches!(entry.value(), super::TableValue::Coin(_)));
                            }
                            let decoded = super::Table::decode(&compacted.encode()).unwrap();
                            assert_eq!(decoded, compacted);
                            tables.truncate(start);
                            if !decoded.is_empty() {
                                tables.push(decoded);
                            }
                        } else {
                            let count = (rng.next_usize(tables.len() - 1) + 2).min(tables.len());
                            let refs: Vec<&super::Table> = tables[..count].iter().collect();
                            let compacted =
                                super::compact_tables(&refs, super::CompactionMode::Intermediate)
                                    .unwrap();
                            let decoded = super::Table::decode(&compacted.encode()).unwrap();
                            assert_eq!(decoded, compacted);
                            tables.splice(0..count, std::iter::once(decoded));
                        }
                    }
                } else if let Some((undo, prev_model)) = undo_stack.pop() {
                    nursery.disconnect_block(undo);
                    model = prev_model;
                    height -= 1;
                }

                assert_eq!(
                    nursery.generation(),
                    u64::try_from(undo_stack.len()).unwrap()
                );
                let table_refs: Vec<&super::Table> = tables.iter().collect();
                for &op in &all_outpoints {
                    assert_eq!(
                        super::lookup_coin(&nursery, &table_refs, op),
                        model.get(&op)
                    );
                }
                let absent_probe = make_outpoint(next_tag + 99_999, 7);
                assert_eq!(
                    super::lookup_coin(&nursery, &table_refs, absent_probe),
                    None
                );
            }
        }
    }
}

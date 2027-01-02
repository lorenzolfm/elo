use crate::grid::{GridBlockReader, GridReader, GridWriter};
use crate::serialize::{Decode, Encode};

pub(crate) const DEFAULT_NURSERY_BYTES_BUDGET: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(64 * 1024 * 1024).unwrap();

pub(crate) const PREFETCH_IN_FLIGHT_MAX: usize = 16;

const PREFETCH_IN_FLIGHT_CAP: usize = 64;

const MANIFEST_READ_PARALLEL_BLOCKS_MIN: usize = 64;

const MANIFEST_READ_WINDOW_BLOCKS_MAX: usize = 4096;

const _: () = assert!(DEFAULT_NURSERY_BYTES_BUDGET.get() >= 1);
const _: () = assert!(PREFETCH_IN_FLIGHT_MAX >= 1);
const _: () = assert!(PREFETCH_IN_FLIGHT_MAX <= PREFETCH_IN_FLIGHT_CAP);
const _: () = assert!(MANIFEST_READ_PARALLEL_BLOCKS_MIN <= MANIFEST_READ_WINDOW_BLOCKS_MAX);
const _: () =
    assert!(MANIFEST_READ_WINDOW_BLOCKS_MAX.is_multiple_of(crate::grid::GRID_IO_BATCH_BLOCKS_MAX));

pub(crate) const OUT_NUM_BYTES: usize = 5;

pub(crate) const OUT_NUM_MAX: u64 = (1u64 << 40) - 1;

pub(crate) const OUT_NUM_COUNT_MAX: u64 = OUT_NUM_MAX + 1;

const FILTER_SEGMENT_LENGTH_MIN: u32 = 4;

const FILTER_SEGMENT_LENGTH_MAX: u32 = 1 << 18;

pub(crate) const FILTER_KEYS_MAX: u32 = 16_777_216;

const FILTER_ARRAY_LENGTH_MAX: u32 = 24_000_000;

const FILTER_BUILD_ATTEMPTS_MAX: u32 = 128;

pub(crate) const FILTER_HEADER_SIZE: usize = 16;

#[cfg(any(test, fuzzing))]
const TABLE_MAGIC: [u8; 4] = *b"ELOT";

#[cfg(any(test, fuzzing))]
const TABLE_VERSION: u32 = 1;

#[cfg(any(test, fuzzing))]
const TABLE_HEADER_SIZE: usize = 24;

#[cfg(any(test, fuzzing))]
const TABLE_CHECKSUM_SIZE: usize = 32;

const TABLE_ENTRIES_MAX: u32 = 16_777_216;

const TABLE_TAG_TOMBSTONE: u8 = 0;

const TABLE_TAG_COIN: u8 = 1;

const OUTPOINT_ENCODED_SIZE: usize = 36;

const TABLE_ENTRY_ENCODED_SIZE_MIN: usize = OUTPOINT_ENCODED_SIZE + 1;

const COIN_FIXED_ENCODED_SIZE: usize = 18;

pub(crate) const NURSERY_TOMBSTONE_BYTES: usize = 64;

pub(crate) const NURSERY_COIN_FIXED_BYTES: usize = 96;

const COMPACTION_TABLES_MAX: usize = 64;

const COMPACTION_DEST_TABLES_MAX: usize = COMPACTION_TABLES_MAX - 1;
const _: () = assert!(COMPACTION_DEST_TABLES_MAX == 63);

const TABLE_DATA_MAGIC: [u8; 4] = *b"ELTD";

const TABLE_INDEX_MAGIC: [u8; 4] = *b"ELTI";

const MANIFEST_MAGIC: [u8; 4] = *b"ELFM";

const MANIFEST_INDEX_MAGIC: [u8; 4] = *b"ELFI";

const MANIFEST_CHUNK_MAGIC: [u8; 4] = *b"ELFC";

const GRID_FORMAT_VERSION: u32 = 1;

const TABLE_DATA_FORMAT_VERSION_V2: u32 = 2;

const TABLE_DATA_RESTART_INTERVAL: usize = 16;

const TABLE_DATA_RESTART_OFFSET_SIZE: usize = size_of::<u16>();

const TABLE_DATA_RESTART_COUNT_SIZE: usize = size_of::<u16>();

const fn table_data_v2_restart_count(entry_count: usize) -> usize {
    entry_count.div_ceil(TABLE_DATA_RESTART_INTERVAL)
}

const fn table_data_v2_trailer_len(entry_count: usize) -> usize {
    table_data_v2_restart_count(entry_count)
        .saturating_mul(TABLE_DATA_RESTART_OFFSET_SIZE)
        .saturating_add(TABLE_DATA_RESTART_COUNT_SIZE)
}

const fn table_data_v2_block_len(entries_bytes_len: usize, entry_count: usize) -> usize {
    TABLE_DATA_HEADER_SIZE
        .saturating_add(entries_bytes_len)
        .saturating_add(table_data_v2_trailer_len(entry_count))
}

const BLOCK_POINTER_ENCODED_SIZE: usize = 8 + 32;

const TABLE_DATA_HEADER_SIZE: usize = 12;

const TABLE_DATA_PAYLOAD_MAX: usize = crate::grid::BLOCK_PAYLOAD_MAX - TABLE_DATA_HEADER_SIZE;

const TABLE_DATA_ENTRIES_MAX: usize = TABLE_DATA_PAYLOAD_MAX / TABLE_ENTRY_ENCODED_SIZE_MIN;

pub(crate) const FILTER_ENCODED_SIZE_MAX: usize =
    FILTER_HEADER_SIZE + (FILTER_ARRAY_LENGTH_MAX as usize);

const TABLE_INDEX_HEADER_SIZE: usize = 16 + OUTPOINT_ENCODED_SIZE;

const TABLE_INDEX_ENTRY_SIZE: usize = OUTPOINT_ENCODED_SIZE + BLOCK_POINTER_ENCODED_SIZE;

const TABLE_INDEX_CHUNKS_MAX: usize =
    (crate::grid::BLOCK_PAYLOAD_MAX - TABLE_INDEX_HEADER_SIZE) / TABLE_INDEX_ENTRY_SIZE;

const MANIFEST_INDEX_HEADER_SIZE: usize = 20;

const MANIFEST_INDEX_CHUNKS_MAX: usize =
    (crate::grid::BLOCK_PAYLOAD_MAX - MANIFEST_INDEX_HEADER_SIZE) / BLOCK_POINTER_ENCODED_SIZE;

const MANIFEST_CHUNK_HEADER_SIZE: usize = 16;

const MANIFEST_CHUNK_DATA_MAX: usize = crate::grid::BLOCK_PAYLOAD_MAX - MANIFEST_CHUNK_HEADER_SIZE;

pub(crate) const FOREST_LEVELS_COUNT: usize = 7;

const TABLE_ENTRY_ENCODED_SIZE_MAX: usize =
    OUTPOINT_ENCODED_SIZE + 1 + COIN_FIXED_ENCODED_SIZE + 3 + crate::script::SCRIPT_SIZE_MAX;

const FOREST_TABLE_BYTES_MAX: usize = 45 * 1024 * 1024;

const FOREST_FLUSH_BYTES_MAX: usize = FOREST_TABLE_BYTES_MAX;

const FOREST_COMPACTION_BYTES_MAX: u64 = 512 * 1024 * 1024;

const _: () = assert!(BLOCK_POINTER_ENCODED_SIZE == 40);
const _: () = assert!(TABLE_DATA_HEADER_SIZE == 4 + 2 * size_of::<u32>());
const _: () = assert!(TABLE_DATA_FORMAT_VERSION_V2 == 2);
const _: () = assert!(TABLE_DATA_RESTART_INTERVAL == 16);
const _: () = assert!(TABLE_DATA_RESTART_OFFSET_SIZE == 2);
const _: () = assert!(TABLE_DATA_RESTART_COUNT_SIZE == 2);
const _: () = assert!(TABLE_DATA_PAYLOAD_MAX == 65_460);
const _: () = assert!(TABLE_DATA_PAYLOAD_MAX <= u16::MAX as usize);
const _: () = assert!(TABLE_DATA_ENTRIES_MAX == 1_769);
const _: () =
    assert!(TABLE_DATA_ENTRIES_MAX * TABLE_ENTRY_ENCODED_SIZE_MIN <= TABLE_DATA_PAYLOAD_MAX);
const _: () =
    assert!((TABLE_DATA_ENTRIES_MAX + 1) * TABLE_ENTRY_ENCODED_SIZE_MIN > TABLE_DATA_PAYLOAD_MAX);
const _: () =
    assert!(TABLE_INDEX_CHUNKS_MAX * TABLE_DATA_ENTRIES_MAX <= TABLE_ENTRIES_MAX as usize);
const _: () = assert!(
    (TABLE_INDEX_CHUNKS_MAX + crate::grid::GRID_IO_BATCH_BLOCKS_MAX) * TABLE_DATA_ENTRIES_MAX
        < TABLE_ENTRIES_MAX as usize
);
const _: () = assert!(FILTER_ENCODED_SIZE_MAX == 24_000_016);
const _: () = assert!(
    table_data_v2_block_len(TABLE_ENTRY_ENCODED_SIZE_MAX, 1) <= crate::grid::BLOCK_PAYLOAD_MAX
);
const _: () = assert!(TABLE_INDEX_HEADER_SIZE == 52);
const _: () = assert!(TABLE_INDEX_ENTRY_SIZE == 76);
const _: () = assert!(TABLE_INDEX_CHUNKS_MAX == 860);
const _: () = assert!(MANIFEST_INDEX_HEADER_SIZE == 20);
const _: () = assert!(MANIFEST_INDEX_CHUNKS_MAX == 1_636);
const _: () = assert!(MANIFEST_CHUNK_DATA_MAX == 65_456);
const _: () = assert!(FOREST_LEVELS_COUNT >= 2);
const _: () = assert!(TABLE_ENTRY_ENCODED_SIZE_MAX == 10_058);
const _: () = assert!(FOREST_TABLE_BYTES_MAX == 47_185_920);
const _: () = assert!(FOREST_COMPACTION_BYTES_MAX == 536_870_912);
const _: () = assert!(
    FOREST_TABLE_BYTES_MAX
        / (crate::grid::BLOCK_PAYLOAD_MAX
            - table_data_v2_block_len(TABLE_ENTRY_ENCODED_SIZE_MAX, TABLE_DATA_ENTRIES_MAX))
        < TABLE_INDEX_CHUNKS_MAX
);
const _: () = assert!(FOREST_FLUSH_BYTES_MAX <= FOREST_TABLE_BYTES_MAX);

const MANIFEST_TABLE_META_MIN_SIZE: usize =
    8 + BLOCK_POINTER_ENCODED_SIZE + 1 + 4 + 4 + 8 + 36 + 36 + 4 + 4;
const _: () = assert!(MANIFEST_TABLE_META_MIN_SIZE == 145);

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
#[cfg(any(test, fuzzing))]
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

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FilterProbeCounters {
    pub(crate) key_hashes: usize,
    pub(crate) filter_probes: usize,
}

#[cfg(test)]
const COMPACTION_SOURCE_LEVELS_COUNT: usize = FOREST_LEVELS_COUNT - 1;

#[cfg(test)]
const _: () = assert!(COMPACTION_SOURCE_LEVELS_COUNT >= 1);

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CompactionLevelStats {
    steps: u64,
    split_steps: u64,
    source_bytes_read: u64,
    overlap_bytes_rewritten: u64,
    dest_bytes_written: u64,
    remainder_bytes_written: u64,
    tombstones_dropped: u64,
    coins_annihilated: u64,
    source_tables_total: u64,
    dest_tables_total: u64,
}

#[cfg(test)]
impl CompactionLevelStats {
    fn bytes_read(self) -> u64 {
        self.source_bytes_read
            .saturating_add(self.overlap_bytes_rewritten)
    }

    fn bytes_written(self) -> u64 {
        self.dest_bytes_written
            .saturating_add(self.remainder_bytes_written)
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompactionStepKind {
    Full,
    Split { remainder_bytes_written: u64 },
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CompactionStepRecord {
    kind: CompactionStepKind,
    source_bytes_read: u64,
    overlap_bytes_rewritten: u64,
    dest_bytes_written: u64,
    tombstones_dropped: u64,
    coins_annihilated: u64,
    source_tables_count: u64,
    dest_tables_count: u64,
}

#[cfg(test)]
std::thread_local! {
    static FILTER_PROBE_COUNTERS: std::cell::Cell<FilterProbeCounters> =
        const { std::cell::Cell::new(FilterProbeCounters {
            key_hashes: 0,
            filter_probes: 0,
        }) };
    static COMPACTION_LEVEL_STATS: std::cell::RefCell<
        [CompactionLevelStats; COMPACTION_SOURCE_LEVELS_COUNT],
    > = const {
        std::cell::RefCell::new(
            [CompactionLevelStats {
                steps: 0,
                split_steps: 0,
                source_bytes_read: 0,
                overlap_bytes_rewritten: 0,
                dest_bytes_written: 0,
                remainder_bytes_written: 0,
                tombstones_dropped: 0,
                coins_annihilated: 0,
                source_tables_total: 0,
                dest_tables_total: 0,
            }; COMPACTION_SOURCE_LEVELS_COUNT],
        )
    };
}

#[cfg(test)]
fn take_compaction_level_stats() -> [CompactionLevelStats; COMPACTION_SOURCE_LEVELS_COUNT] {
    COMPACTION_LEVEL_STATS.with(|cell| {
        std::mem::replace(
            &mut *cell.borrow_mut(),
            [CompactionLevelStats::default(); COMPACTION_SOURCE_LEVELS_COUNT],
        )
    })
}

#[cfg(test)]
fn record_compaction_level_step(source_level: usize, step: CompactionStepRecord) {
    assert!(source_level < COMPACTION_SOURCE_LEVELS_COUNT);
    assert!(step.source_tables_count >= 1);
    assert!(
        step.source_tables_count
            .saturating_add(step.dest_tables_count)
            <= usize_to_u64(COMPACTION_TABLES_MAX)
    );
    let (split_increment, remainder_bytes_written) = match step.kind {
        CompactionStepKind::Full => (0u64, 0u64),
        CompactionStepKind::Split {
            remainder_bytes_written,
        } => {
            assert_eq!(step.source_tables_count, 1);
            (1u64, remainder_bytes_written)
        }
    };
    COMPACTION_LEVEL_STATS.with(|cell| {
        let mut stats = cell.borrow_mut();
        let entry = &mut stats[source_level];
        entry.steps = entry.steps.saturating_add(1);
        entry.split_steps = entry.split_steps.saturating_add(split_increment);
        assert!(entry.split_steps <= entry.steps);
        entry.source_bytes_read = entry
            .source_bytes_read
            .saturating_add(step.source_bytes_read);
        entry.overlap_bytes_rewritten = entry
            .overlap_bytes_rewritten
            .saturating_add(step.overlap_bytes_rewritten);
        entry.dest_bytes_written = entry
            .dest_bytes_written
            .saturating_add(step.dest_bytes_written);
        entry.remainder_bytes_written = entry
            .remainder_bytes_written
            .saturating_add(remainder_bytes_written);
        entry.tombstones_dropped = entry
            .tombstones_dropped
            .saturating_add(step.tombstones_dropped);
        entry.coins_annihilated = entry
            .coins_annihilated
            .saturating_add(step.coins_annihilated);
        entry.source_tables_total = entry
            .source_tables_total
            .saturating_add(step.source_tables_count);
        entry.dest_tables_total = entry
            .dest_tables_total
            .saturating_add(step.dest_tables_count);
    });
}

#[cfg(test)]
pub(crate) fn take_filter_probe_counters() -> FilterProbeCounters {
    FILTER_PROBE_COUNTERS.take()
}

#[cfg(test)]
fn record_key_hash() {
    let mut current = FILTER_PROBE_COUNTERS.get();
    current.key_hashes += 1;
    FILTER_PROBE_COUNTERS.set(current);
}

#[cfg(test)]
fn record_filter_probe() {
    let mut current = FILTER_PROBE_COUNTERS.get();
    current.filter_probes += 1;
    FILTER_PROBE_COUNTERS.set(current);
}

pub(crate) fn outpoint_key_hash(outpoint: crate::transaction::NonNullOutPoint) -> u64 {
    #[cfg(test)]
    record_key_hash();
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
    output: crate::transaction::SpendableOutput,
    height: std::num::NonZeroU32,
    is_coinbase: bool,
    out_num: OutNum,
}

impl ForestCoin {
    pub(crate) fn new(
        value: crate::transaction::Amount,
        script_pubkey: crate::transaction::SpendableScript,
        height: std::num::NonZeroU32,
        is_coinbase: bool,
        out_num: OutNum,
    ) -> ForestCoin {
        ForestCoin::from_output(
            crate::transaction::SpendableOutput::new(value, script_pubkey),
            height,
            is_coinbase,
            out_num,
        )
    }

    pub(crate) fn from_output(
        output: crate::transaction::SpendableOutput,
        height: std::num::NonZeroU32,
        is_coinbase: bool,
        out_num: OutNum,
    ) -> ForestCoin {
        assert!(out_num.get() <= OUT_NUM_MAX);
        assert!(output.script_pubkey().as_slice().len() <= crate::script::SCRIPT_SIZE_MAX);
        ForestCoin {
            output,
            height,
            is_coinbase,
            out_num,
        }
    }

    pub(crate) fn output(&self) -> &crate::transaction::SpendableOutput {
        &self.output
    }

    pub(crate) fn value(&self) -> crate::transaction::Amount {
        self.output.value()
    }

    pub(crate) fn script_pubkey(&self) -> &crate::transaction::SpendableScript {
        self.output.script_pubkey()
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
        let script_len = self.output.script_pubkey().as_slice().len();
        assert!(script_len <= crate::script::SCRIPT_SIZE_MAX);
        let total = NURSERY_COIN_FIXED_BYTES + script_len;
        assert!(total >= NURSERY_COIN_FIXED_BYTES);
        total
    }

    fn encode_coin(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.output.value().encode(out);
        self.height.get().encode(out);
        u8::from(self.is_coinbase).encode(out);
        self.out_num.to_le_bytes().encode(out);
        self.output.script_pubkey().encode(out);
        let script_len = self.output.script_pubkey().as_slice().len();
        assert_eq!(
            out.len() - start,
            COIN_FIXED_ENCODED_SIZE
                + crate::serialize::compact_size_length(script_len)
                + script_len
        );
    }

    fn decode_coin_ref<'a>(input: &mut &'a [u8]) -> Result<DecodedCoinRef<'a>, TableError> {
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
        let script_len =
            crate::serialize::read_compact_size(input).map_err(TableError::Serialize)?;
        if script_len > crate::script::SCRIPT_SIZE_MAX {
            return Err(TableError::Serialize(
                crate::serialize::Error::StringTooLong {
                    length: script_len,
                    length_max: crate::script::SCRIPT_SIZE_MAX,
                },
            ));
        }
        let Some((script_pubkey, rest)) = input.split_at_checked(script_len) else {
            return Err(TableError::Serialize(
                crate::serialize::Error::UnexpectedEnd,
            ));
        };
        if !crate::transaction::is_spendable_script(script_pubkey) {
            return Err(TableError::UnspendableScript);
        }
        *input = rest;
        assert_eq!(
            start_len - input.len(),
            COIN_FIXED_ENCODED_SIZE
                + crate::serialize::compact_size_length(script_len)
                + script_len
        );
        Ok(DecodedCoinRef {
            value,
            height,
            is_coinbase,
            out_num,
            script_pubkey,
        })
    }

    fn decode_coin(input: &mut &[u8]) -> Result<ForestCoin, TableError> {
        ForestCoin::decode_coin_ref(input).map(DecodedCoinRef::into_owned)
    }

    fn skip_coin(input: &mut &[u8]) -> Result<(), TableError> {
        ForestCoin::decode_coin_ref(input).map(|_| ())
    }
}

struct DecodedCoinRef<'a> {
    value: crate::transaction::Amount,
    height: std::num::NonZeroU32,
    is_coinbase: bool,
    out_num: OutNum,
    script_pubkey: &'a [u8],
}

impl DecodedCoinRef<'_> {
    fn into_owned(self) -> ForestCoin {
        let script_pubkey = crate::transaction::SpendableScript::from_slice(self.script_pubkey)
            .expect("validated spendable script");
        ForestCoin::new(
            self.value,
            script_pubkey,
            self.height,
            self.is_coinbase,
            self.out_num,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

mod filter_keys {
    use super::{FILTER_KEYS_MAX, u32_to_usize};

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct UniqueFilterKeys {
        keys: Vec<u64>,
    }

    impl UniqueFilterKeys {
        #[cfg(any(test, fuzzing))]
        pub(super) fn from_unsorted(keys: &[u64]) -> UniqueFilterKeys {
            assert!(keys.len() <= u32_to_usize(FILTER_KEYS_MAX));
            UniqueFilterKeys::from_owned(keys.to_vec())
        }

        pub(super) fn from_owned(mut keys: Vec<u64>) -> UniqueFilterKeys {
            let input_len = keys.len();
            assert!(input_len <= u32_to_usize(FILTER_KEYS_MAX));
            keys.sort_unstable();
            keys.dedup();
            assert!(keys.len() <= input_len);
            assert_eq!(keys.is_empty(), input_len == 0);
            UniqueFilterKeys { keys }
        }

        pub(crate) fn len(&self) -> usize {
            let len = self.keys.len();
            assert!(len <= u32_to_usize(FILTER_KEYS_MAX));
            len
        }

        pub(crate) fn is_empty(&self) -> bool {
            self.len() == 0
        }

        pub(super) fn as_slice(&self) -> &[u64] {
            let slice = self.keys.as_slice();
            assert!(slice.len() <= u32_to_usize(FILTER_KEYS_MAX));
            slice
        }
    }

    #[derive(Clone, Debug)]
    pub(crate) struct OrderedPrefixFilterKeys {
        keys: Vec<u64>,
        last_prefix: Option<[u8; 8]>,
    }

    impl OrderedPrefixFilterKeys {
        pub(crate) fn with_capacity(capacity: usize) -> OrderedPrefixFilterKeys {
            assert!(capacity <= u32_to_usize(FILTER_KEYS_MAX));
            OrderedPrefixFilterKeys {
                keys: Vec::with_capacity(capacity),
                last_prefix: None,
            }
        }

        pub(crate) fn push_le_bytes(&mut self, prefix: [u8; 8]) {
            if let Some(previous) = self.last_prefix {
                assert!(previous <= prefix);
                if previous == prefix {
                    return;
                }
                assert!(previous < prefix);
            }
            assert!(self.keys.len() < u32_to_usize(FILTER_KEYS_MAX));
            self.keys.push(u64::from_le_bytes(prefix));
            self.last_prefix = Some(prefix);
        }

        pub(crate) fn finish(self) -> UniqueFilterKeys {
            assert!(self.keys.len() <= u32_to_usize(FILTER_KEYS_MAX));
            assert_eq!(self.keys.is_empty(), self.last_prefix.is_none());
            UniqueFilterKeys { keys: self.keys }
        }
    }
}

pub(crate) use filter_keys::{OrderedPrefixFilterKeys, UniqueFilterKeys};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BinaryFuse8(BinaryFuse8Inner);

impl BinaryFuse8 {
    #[cfg(any(test, fuzzing))]
    pub(crate) fn build(keys: &[u64]) -> Result<BinaryFuse8, FilterError> {
        BinaryFuse8::build_with_attempts(keys, FILTER_BUILD_ATTEMPTS_MAX)
    }

    pub(crate) fn build_unique(unique_keys: &UniqueFilterKeys) -> Result<BinaryFuse8, FilterError> {
        assert!(unique_keys.len() <= u32_to_usize(FILTER_KEYS_MAX));
        let filter =
            BinaryFuse8::build_unique_with_attempts(unique_keys, FILTER_BUILD_ATTEMPTS_MAX)?;
        assert_eq!(filter.is_empty(), unique_keys.is_empty());
        Ok(filter)
    }

    #[cfg(any(test, fuzzing))]
    fn build_with_attempts(keys: &[u64], attempts_max: u32) -> Result<BinaryFuse8, FilterError> {
        assert!(keys.len() <= u32_to_usize(FILTER_KEYS_MAX));
        assert!(attempts_max <= FILTER_BUILD_ATTEMPTS_MAX);
        let unique_keys = UniqueFilterKeys::from_unsorted(keys);
        BinaryFuse8::build_unique_with_attempts(&unique_keys, attempts_max)
    }

    fn build_unique_with_attempts(
        unique_keys: &UniqueFilterKeys,
        attempts_max: u32,
    ) -> Result<BinaryFuse8, FilterError> {
        let unique_keys = unique_keys.as_slice();
        assert!(unique_keys.len() <= u32_to_usize(FILTER_KEYS_MAX));
        assert!(attempts_max <= FILTER_BUILD_ATTEMPTS_MAX);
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

            for &key in unique_keys {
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
                for &key in unique_keys {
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
        #[cfg(test)]
        record_filter_probe();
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
pub(crate) enum TableValue {
    Coin(ForestCoin),
    Tombstone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TableValueRef<'a> {
    Coin(&'a ForestCoin),
    Tombstone,
}

const _: () = assert!(size_of::<TableValueRef<'_>>() == size_of::<&ForestCoin>());

impl TableValue {
    fn as_ref(&self) -> TableValueRef<'_> {
        match self {
            TableValue::Coin(coin) => TableValueRef::Coin(coin),
            TableValue::Tombstone => TableValueRef::Tombstone,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TableEntry {
    outpoint: crate::transaction::NonNullOutPoint,
    value: TableValue,
}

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

    #[cfg(any(test, fuzzing))]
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

    fn as_table_value(&self) -> TableValueRef<'_> {
        match self {
            NurseryState::Fresh(coin) | NurseryState::Dirty(coin) => TableValueRef::Coin(coin),
            NurseryState::Tombstone => TableValueRef::Tombstone,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NurserySlot {
    state: NurseryState,
    generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NurseryLookup<'a> {
    Coin(&'a ForestCoin),
    Spent,
    Miss,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OverwrittenCoin {
    pub(crate) outpoint: crate::transaction::NonNullOutPoint,
    pub(crate) previous: ForestCoin,
    pub(crate) replacement: ForestCoin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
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
pub(crate) struct NurseryBlockUndo {
    flush_count_at_apply: u64,
    generation_applied: u64,
    created: Vec<CreatedUndo>,
    spent: Vec<RestoredCoinUndo>,
    overwritten: Vec<RestoredCoinUndo>,
}

#[cfg(any(test, fuzzing))]
struct PlannedFlush {
    exact_bytes: usize,
    entries: Vec<TableEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Nursery {
    bytes_budget: usize,
    bytes_used: usize,
    generation: u64,
    flush_count: u64,
    entries: std::collections::HashMap<crate::transaction::NonNullOutPoint, NurserySlot>,
}

impl Nursery {
    pub(crate) fn new(bytes_budget: usize) -> Nursery {
        Nursery {
            bytes_budget,
            bytes_used: 0,
            generation: 0,
            flush_count: 0,
            entries: std::collections::HashMap::new(),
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

    #[cfg(test)]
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

    fn update_slot(
        &mut self,
        outpoint: crate::transaction::NonNullOutPoint,
        transition: impl FnOnce(Option<&NurseryState>) -> Option<NurserySlot>,
    ) -> Option<NurserySlot> {
        let (previous, next_bytes) = match self.entries.entry(outpoint) {
            std::collections::hash_map::Entry::Vacant(vacant) => match transition(None) {
                Some(next) => {
                    let next_bytes = next.state.memory_bytes();
                    vacant.insert(next);
                    (None, next_bytes)
                }
                None => (None, 0),
            },
            std::collections::hash_map::Entry::Occupied(mut occupied) => {
                match transition(Some(&occupied.get().state)) {
                    Some(next) => {
                        let next_bytes = next.state.memory_bytes();
                        (Some(occupied.insert(next)), next_bytes)
                    }
                    None => (Some(occupied.remove()), 0),
                }
            }
        };
        let previous_bytes = previous
            .as_ref()
            .map_or(0, |slot| slot.state.memory_bytes());
        self.bytes_used = self
            .bytes_used
            .checked_sub(previous_bytes)
            .expect("nursery byte accounting underflow")
            .checked_add(next_bytes)
            .expect("nursery byte accounting overflow");
        assert_eq!(self.entries.is_empty(), self.bytes_used == 0);
        previous
    }

    fn set_slot(
        &mut self,
        outpoint: crate::transaction::NonNullOutPoint,
        next: Option<NurserySlot>,
    ) -> Option<NurserySlot> {
        self.update_slot(outpoint, |_| next)
    }

    fn disconnect_created(&mut self, outpoint: crate::transaction::NonNullOutPoint) {
        let generation = self.generation;
        self.update_slot(outpoint, |current| match current {
            Some(NurseryState::Fresh(_)) => None,
            Some(NurseryState::Dirty(_)) | None => Some(NurserySlot {
                state: NurseryState::Tombstone,
                generation,
            }),
            Some(NurseryState::Tombstone) => {
                panic!("disconnected created coin was already tombstoned")
            }
        });
    }

    fn sorted_slots(&self) -> Vec<(crate::transaction::NonNullOutPoint, &NurserySlot)> {
        let mut slots: Vec<(crate::transaction::NonNullOutPoint, &NurserySlot)> = self
            .entries
            .iter()
            .map(|(&outpoint, slot)| (outpoint, slot))
            .collect();
        slots.sort_unstable_by_key(|&(outpoint, _)| outpoint);
        assert!(slots.is_sorted_by(|(a, _), (b, _)| a < b));
        slots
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
        #[cfg(any(debug_assertions, test, fuzzing))]
        {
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
        }

        let next_generation = self
            .generation
            .checked_add(1)
            .expect("nursery generation overflow");
        self.generation = next_generation;
        let flush_count_at_apply = self.flush_count;

        let mut undo_created = Vec::with_capacity(block.created.len());
        for (outpoint, coin) in block.created {
            let previous_slot = self.update_slot(outpoint, |current| {
                let state = match current {
                    None => NurseryState::Fresh(coin),
                    Some(NurseryState::Tombstone) => NurseryState::Dirty(coin),
                    Some(NurseryState::Fresh(_) | NurseryState::Dirty(_)) => {
                        panic!("created outpoint already live in nursery")
                    }
                };
                Some(NurserySlot {
                    state,
                    generation: next_generation,
                })
            });
            undo_created.push(CreatedUndo {
                outpoint,
                previous_slot,
            });
        }

        let mut undo_spent = Vec::with_capacity(block.spent.len());
        for (outpoint, previous_coin) in block.spent {
            let tombstone = NurserySlot {
                state: NurseryState::Tombstone,
                generation: next_generation,
            };
            let previous_slot = self.update_slot(outpoint, |current| match current {
                None => Some(tombstone),
                Some(NurseryState::Fresh(existing)) => {
                    assert_eq!(existing, &previous_coin);
                    None
                }
                Some(NurseryState::Dirty(existing)) => {
                    assert_eq!(existing, &previous_coin);
                    Some(tombstone)
                }
                Some(NurseryState::Tombstone) => {
                    panic!("attempted to spend an already spent coin")
                }
            });
            undo_spent.push(RestoredCoinUndo {
                outpoint,
                previous_coin,
                previous_slot,
            });
        }

        let mut undo_overwritten = Vec::with_capacity(block.overwritten.len());
        for item in block.overwritten {
            let previous_slot = self.update_slot(item.outpoint, |current| {
                let state = match current {
                    None => NurseryState::Dirty(item.replacement),
                    Some(NurseryState::Fresh(existing)) => {
                        assert_eq!(existing, &item.previous);
                        NurseryState::Fresh(item.replacement)
                    }
                    Some(NurseryState::Dirty(existing)) => {
                        assert_eq!(existing, &item.previous);
                        NurseryState::Dirty(item.replacement)
                    }
                    Some(NurseryState::Tombstone) => {
                        panic!("attempted to overwrite a spent coin")
                    }
                };
                Some(NurserySlot {
                    state,
                    generation: next_generation,
                })
            });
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
            assert_eq!(self.entries.is_empty(), self.bytes_used == 0);
            #[cfg(debug_assertions)]
            self.assert_bytes_consistent();
        } else {
            self.disconnect_post_flush(
                undo.created.into_iter().map(|item| item.outpoint),
                undo.spent
                    .into_iter()
                    .map(|item| (item.outpoint, item.previous_coin)),
                undo.overwritten
                    .into_iter()
                    .map(|item| (item.outpoint, item.previous_coin)),
            );
        }
    }

    fn disconnect_post_flush(
        &mut self,
        created: impl IntoIterator<Item = crate::transaction::NonNullOutPoint>,
        spent: impl IntoIterator<Item = (crate::transaction::NonNullOutPoint, ForestCoin)>,
        overwritten: impl IntoIterator<Item = (crate::transaction::NonNullOutPoint, ForestCoin)>,
    ) {
        let restore_generation = self.generation;
        for outpoint in created {
            self.disconnect_created(outpoint);
        }
        for (outpoint, previous_coin) in spent {
            let replaced = self.set_slot(
                outpoint,
                Some(NurserySlot {
                    state: NurseryState::Dirty(previous_coin),
                    generation: restore_generation,
                }),
            );
            if let Some(slot) = replaced {
                assert!(matches!(slot.state, NurseryState::Tombstone));
            }
        }
        for (outpoint, previous_coin) in overwritten {
            let replaced = self.set_slot(
                outpoint,
                Some(NurserySlot {
                    state: NurseryState::Dirty(previous_coin),
                    generation: restore_generation,
                }),
            );
            if let Some(slot) = replaced {
                assert!(!matches!(slot.state, NurseryState::Tombstone));
            }
        }
        assert_eq!(self.entries.is_empty(), self.bytes_used == 0);
        #[cfg(debug_assertions)]
        self.assert_bytes_consistent();
    }

    pub(crate) fn disconnect_undo_delta(
        &mut self,
        created: &[crate::transaction::NonNullOutPoint],
        spent: &[(crate::transaction::NonNullOutPoint, ForestCoin)],
        overwritten: &[(crate::transaction::NonNullOutPoint, ForestCoin)],
    ) {
        let mut seen = std::collections::BTreeSet::new();
        for &outpoint in created {
            assert!(seen.insert(outpoint));
        }
        for (outpoint, _) in spent {
            assert!(seen.insert(*outpoint));
        }
        for (outpoint, _) in overwritten {
            assert!(seen.insert(*outpoint));
        }
        self.disconnect_post_flush(
            created.iter().copied(),
            spent.iter().cloned(),
            overwritten.iter().cloned(),
        );
    }

    #[cfg(test)]
    fn plan_flush_all(&self, flush_bytes_max: usize, entries_max: u32) -> Vec<Vec<TableEntry>> {
        assert!(flush_bytes_max >= 1);
        assert!(entries_max > 0);
        assert!(entries_max <= TABLE_ENTRIES_MAX);
        if self.entries.is_empty() {
            return Vec::new();
        }
        let entries_max_usize = u32_to_usize(entries_max);
        let mut batches = Vec::new();
        let mut current = Vec::new();
        let mut current_bytes: usize = 0;
        for (outpoint, slot) in self.sorted_slots() {
            let value = match &slot.state {
                NurseryState::Fresh(coin) | NurseryState::Dirty(coin) => {
                    TableValue::Coin(coin.clone())
                }
                NurseryState::Tombstone => TableValue::Tombstone,
            };
            let entry = TableEntry::new(outpoint, value);
            let entry_bytes = encoded_table_entry_size(&entry);
            assert!(entry_bytes >= TABLE_ENTRY_ENCODED_SIZE_MIN);
            assert!(entry_bytes <= TABLE_ENTRY_ENCODED_SIZE_MAX);
            if !current.is_empty()
                && (current_bytes.saturating_add(entry_bytes) > flush_bytes_max
                    || current.len() >= entries_max_usize)
            {
                batches.push(current);
                current = Vec::new();
                current_bytes = 0;
            }
            current_bytes = current_bytes.saturating_add(entry_bytes);
            current.push(entry);
        }
        if !current.is_empty() {
            batches.push(current);
        }
        let total_entries: usize = batches.iter().map(Vec::len).sum();
        assert_eq!(total_entries, self.entries.len());
        batches
    }

    fn clear_after_flush(&mut self) {
        if !self.entries.is_empty() {
            self.entries.clear();
            self.bytes_used = 0;
            self.flush_count = self
                .flush_count
                .checked_add(1)
                .expect("flush count fits in u64");
        }
        assert!(self.entries.is_empty());
        assert_eq!(self.bytes_used, 0);
    }

    pub(crate) fn sorted_entries(&self) -> Vec<TableEntry> {
        let mut out = Vec::with_capacity(self.entries.len());
        for (outpoint, slot) in self.sorted_slots() {
            let value = match &slot.state {
                NurseryState::Fresh(coin) | NurseryState::Dirty(coin) => {
                    TableValue::Coin(coin.clone())
                }
                NurseryState::Tombstone => TableValue::Tombstone,
            };
            out.push(TableEntry::new(outpoint, value));
        }
        out
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn take_flush_batch(&mut self, flush_bytes_min: usize) -> Vec<TableEntry> {
        self.take_flush_batch_with_entries_max(flush_bytes_min, TABLE_ENTRIES_MAX)
    }

    #[cfg(any(test, fuzzing))]
    fn plan_flush_batch(&self, flush_bytes_max: usize, entries_max: u32) -> Option<PlannedFlush> {
        assert!(entries_max > 0);
        assert!(entries_max <= TABLE_ENTRIES_MAX);
        if self.entries.is_empty() || flush_bytes_max == 0 {
            return None;
        }
        let entries_max_usize = u32_to_usize(entries_max);
        let mut order: Vec<(u64, crate::transaction::NonNullOutPoint)> = self
            .entries
            .iter()
            .map(|(outpoint, slot)| (slot.generation, *outpoint))
            .collect();
        order.sort_unstable();

        let mut entries = Vec::new();
        let mut extracted_bytes: usize = 0;
        for (_, outpoint) in order {
            let slot = self
                .entries
                .get(&outpoint)
                .expect("ordered nursery entry must exist");
            let entry_mem = slot.state.memory_bytes();
            if !entries.is_empty()
                && (extracted_bytes.saturating_add(entry_mem) > flush_bytes_max
                    || entries.len() >= entries_max_usize)
            {
                break;
            }
            extracted_bytes = extracted_bytes
                .checked_add(entry_mem)
                .expect("planned flush bytes overflow");
            let value = match &slot.state {
                NurseryState::Fresh(coin) | NurseryState::Dirty(coin) => {
                    TableValue::Coin(coin.clone())
                }
                NurseryState::Tombstone => TableValue::Tombstone,
            };
            entries.push(TableEntry::new(outpoint, value));
        }
        assert!(!entries.is_empty());
        assert!(extracted_bytes > 0);
        assert!(extracted_bytes <= self.bytes_used);
        entries.sort_unstable_by_key(TableEntry::outpoint);
        assert!(entries.is_sorted_by(|a, b| a.outpoint() < b.outpoint()));
        Some(PlannedFlush {
            exact_bytes: extracted_bytes,
            entries,
        })
    }

    #[cfg(any(test, fuzzing))]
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
        assert!(batch.is_sorted_by(|a, b| a.outpoint() < b.outpoint()));
        assert_eq!(self.entries.is_empty(), self.bytes_used == 0);
        #[cfg(debug_assertions)]
        self.assert_bytes_consistent();
        batch
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableError {
    TooManyEntries(usize),
    NullOutPoint,
    UnsortedOrDuplicateEntries,
    #[cfg(any(test, fuzzing))]
    Truncated,
    #[cfg(any(test, fuzzing))]
    ChecksumMismatch,
    #[cfg(any(test, fuzzing))]
    InvalidMagic([u8; 4]),
    #[cfg(any(test, fuzzing))]
    UnsupportedVersion(u32),
    #[cfg(any(test, fuzzing))]
    LengthMismatch,
    Filter(FilterError),
    #[cfg(any(test, fuzzing))]
    FilterMismatch,
    InvalidEntryTag(u8),
    InvalidAmount(i64),
    ZeroHeight,
    InvalidCoinbaseFlag(u8),
    UnspendableScript,
    #[cfg(any(test, fuzzing))]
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
            #[cfg(any(test, fuzzing))]
            TableError::Truncated => write!(f, "table bytes are truncated"),
            #[cfg(any(test, fuzzing))]
            TableError::ChecksumMismatch => write!(f, "table checksum mismatch"),
            #[cfg(any(test, fuzzing))]
            TableError::InvalidMagic(magic) => write!(f, "table has invalid magic {magic:02x?}"),
            #[cfg(any(test, fuzzing))]
            TableError::UnsupportedVersion(version) => {
                write!(f, "table has unsupported version {version}")
            }
            #[cfg(any(test, fuzzing))]
            TableError::LengthMismatch => {
                write!(f, "table section lengths do not match payload length")
            }
            TableError::Filter(error) => write!(f, "table filter error: {error}"),
            #[cfg(any(test, fuzzing))]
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
            #[cfg(any(test, fuzzing))]
            TableError::TrailingEntryBytes => write!(f, "table entries section has trailing bytes"),
            TableError::Serialize(error) => write!(f, "table decode error: {error}"),
        }
    }
}

impl std::error::Error for TableError {}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableLookup<'a> {
    Coin(&'a ForestCoin),
    Tombstone,
    Miss,
}

fn decoded_entry_capacity(entry_count: usize, entries_len: usize) -> usize {
    entry_count.min(entries_len / TABLE_ENTRY_ENCODED_SIZE_MIN)
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Table {
    entries: Vec<TableEntry>,
    filter: BinaryFuse8,
}

#[cfg(any(test, fuzzing))]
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

    #[cfg(test)]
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

    #[cfg(any(test, fuzzing))]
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
pub(crate) enum CompactionMode {
    Intermediate,
    BottomLevel,
}

#[cfg(any(test, fuzzing))]
pub(crate) fn compact_tables(tables: &[&Table], mode: CompactionMode) -> Result<Table, TableError> {
    compact_tables_with_entries_max(tables, mode, TABLE_ENTRIES_MAX)
}

#[cfg(any(test, fuzzing))]
fn compact_entry_slices_with_entries_max(
    tables: &[&[TableEntry]],
    mode: CompactionMode,
    entries_max: u32,
) -> Result<Vec<TableEntry>, TableError> {
    assert!(tables.len() <= COMPACTION_TABLES_MAX);
    assert!(entries_max <= TABLE_ENTRIES_MAX);
    let entries_max_usize = u32_to_usize(entries_max);
    let mut total_entries: usize = 0;
    for table in tables {
        total_entries = total_entries
            .checked_add(table.len())
            .expect("compaction total entries overflow");
    }

    let mut cursors = vec![0usize; tables.len()];
    let mut heap: std::collections::BinaryHeap<
        std::cmp::Reverse<(crate::transaction::NonNullOutPoint, usize)>,
    > = std::collections::BinaryHeap::with_capacity(tables.len());

    for (table_index, table) in tables.iter().enumerate() {
        if let Some(first) = table.first() {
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
        let winning_entry = &tables[winning_table_index][winning_cursor];
        assert_eq!(winning_entry.outpoint, outpoint);

        cursors[winning_table_index] += 1;
        if let Some(next) = tables[winning_table_index].get(cursors[winning_table_index]) {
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
            if let Some(next) = tables[dup_table_index].get(cursors[dup_table_index]) {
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
        assert_eq!(*cursor, table.len());
    }
    Ok(merged)
}

#[cfg(any(test, fuzzing))]
fn compact_tables_with_entries_max(
    tables: &[&Table],
    mode: CompactionMode,
    entries_max: u32,
) -> Result<Table, TableError> {
    let slices: Vec<&[TableEntry]> = tables
        .iter()
        .map(|table| table.entries.as_slice())
        .collect();
    let merged = compact_entry_slices_with_entries_max(&slices, mode, entries_max)?;
    Table::build_with_entries_max(merged, entries_max)
}

#[cfg(test)]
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

#[cfg(test)]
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

fn encoded_coin_entry_size(coin: &ForestCoin) -> usize {
    let script_len = coin.output.script_pubkey().as_slice().len();
    OUTPOINT_ENCODED_SIZE
        + 1
        + COIN_FIXED_ENCODED_SIZE
        + crate::serialize::compact_size_length(script_len)
        + script_len
}

fn encoded_table_entry_ref_size(value: TableValueRef<'_>) -> usize {
    match value {
        TableValueRef::Tombstone => TABLE_ENTRY_ENCODED_SIZE_MIN,
        TableValueRef::Coin(coin) => encoded_coin_entry_size(coin),
    }
}

fn encode_table_entry_ref(
    outpoint: crate::transaction::NonNullOutPoint,
    value: TableValueRef<'_>,
    out: &mut Vec<u8>,
) {
    let start = out.len();
    outpoint.encode(out);
    match value {
        TableValueRef::Tombstone => TABLE_TAG_TOMBSTONE.encode(out),
        TableValueRef::Coin(coin) => {
            TABLE_TAG_COIN.encode(out);
            coin.encode_coin(out);
        }
    }
    assert_eq!(out.len() - start, encoded_table_entry_ref_size(value));
}

fn encoded_table_entry_size(entry: &TableEntry) -> usize {
    encoded_table_entry_ref_size(entry.value.as_ref())
}

#[cfg(any(test, fuzzing))]
fn encode_table_entry(entry: &TableEntry, out: &mut Vec<u8>) {
    encode_table_entry_ref(entry.outpoint, entry.value.as_ref(), out);
}

fn encode_block_pointer(pointer: crate::grid::BlockPointer, out: &mut Vec<u8>) {
    let start = out.len();
    pointer.address.get().encode(out);
    out.extend_from_slice(&pointer.checksum);
    assert_eq!(out.len() - start, BLOCK_POINTER_ENCODED_SIZE);
}

fn decode_u32_le(
    input: &mut &[u8],
    err_truncated: ForestCorruptReason,
) -> Result<u32, ForestCorruptReason> {
    let Some((chunk, rest)) = input.split_first_chunk::<4>() else {
        return Err(err_truncated);
    };
    *input = rest;
    Ok(u32::from_le_bytes(*chunk))
}

fn decode_u64_le(
    input: &mut &[u8],
    err_truncated: ForestCorruptReason,
) -> Result<u64, ForestCorruptReason> {
    let Some((chunk, rest)) = input.split_first_chunk::<8>() else {
        return Err(err_truncated);
    };
    *input = rest;
    Ok(u64::from_le_bytes(*chunk))
}

fn decode_u8_byte(
    input: &mut &[u8],
    err_truncated: ForestCorruptReason,
) -> Result<u8, ForestCorruptReason> {
    let Some((&byte, rest)) = input.split_first() else {
        return Err(err_truncated);
    };
    *input = rest;
    Ok(byte)
}

fn decode_outpoint(
    input: &mut &[u8],
    err_truncated: ForestCorruptReason,
    err_null: ForestCorruptReason,
) -> Result<crate::transaction::NonNullOutPoint, ForestCorruptReason> {
    let raw = crate::transaction::OutPoint::decode(input).map_err(|_| err_truncated)?;
    crate::transaction::NonNullOutPoint::new(raw).ok_or(err_null)
}

fn decode_block_pointer(
    input: &mut &[u8],
    err_truncated: ForestCorruptReason,
    err_pointer: ForestCorruptReason,
) -> Result<crate::grid::BlockPointer, ForestCorruptReason> {
    let Some((chunk, rest)) = input.split_first_chunk::<BLOCK_POINTER_ENCODED_SIZE>() else {
        return Err(err_truncated);
    };
    *input = rest;
    let raw_addr = u64::from_le_bytes([
        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
    ]);
    let address = crate::grid::BlockAddress::new(raw_addr).ok_or(err_pointer)?;
    let mut checksum = [0u8; 32];
    checksum.copy_from_slice(&chunk[8..40]);
    Ok(crate::grid::BlockPointer { address, checksum })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForestCorruptReason {
    #[cfg(any(test, fuzzing))]
    BlockKindMismatch,
    TableDataHeader,
    TableDataTruncated,
    TableDataTrailingBytes,
    TableDataUnsorted,
    TableDataCountMismatch,
    TableDataBoundsMismatch,
    TableIndexHeader,
    TableIndexLength,
    TableIndexUnsorted,
    TableIndexPointer,
    TableIndexDuplicateAddress,
    ManifestHeader,
    ManifestTruncated,
    ManifestTrailingBytes,
    ManifestLevelCount,
    ManifestTableMeta,
    ManifestLevelUnsorted,
    ManifestDuplicateTableId,
    ManifestDuplicateBlock,
    ManifestUnallocatedBlock,
    ManifestIndexHeader,
    ManifestIndexLength,
    ManifestIndexPointer,
    ManifestIndexDuplicateAddress,
    ManifestChunkHeader,
    ManifestChunkLength,
    FilterChunkLength,
    FilterDecode(FilterError),
    FilterMismatch,
    TableDecode(TableError),
}

impl std::fmt::Display for ForestCorruptReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(any(test, fuzzing))]
            ForestCorruptReason::BlockKindMismatch => {
                write!(f, "unexpected grid block kind for utxo forest")
            }
            ForestCorruptReason::TableDataHeader => write!(f, "corrupt table data block header"),
            ForestCorruptReason::TableDataTruncated => write!(f, "table data block is truncated"),
            ForestCorruptReason::TableDataTrailingBytes => {
                write!(f, "table data block has trailing bytes")
            }
            ForestCorruptReason::TableDataUnsorted => {
                write!(f, "table data block entries are not strictly sorted")
            }
            ForestCorruptReason::TableDataCountMismatch => {
                write!(f, "table entry count does not match index or manifest")
            }
            ForestCorruptReason::TableDataBoundsMismatch => {
                write!(f, "table key bounds do not match index or manifest")
            }
            ForestCorruptReason::TableIndexHeader => {
                write!(f, "corrupt table index block header")
            }
            ForestCorruptReason::TableIndexLength => {
                write!(f, "table index block length does not match chunk count")
            }
            ForestCorruptReason::TableIndexUnsorted => {
                write!(f, "table index keys are not strictly increasing")
            }
            ForestCorruptReason::TableIndexPointer => {
                write!(f, "table index contains an invalid block pointer")
            }
            ForestCorruptReason::TableIndexDuplicateAddress => {
                write!(f, "table index contains duplicate block addresses")
            }
            ForestCorruptReason::ManifestHeader => write!(f, "corrupt forest manifest header"),
            ForestCorruptReason::ManifestTruncated => write!(f, "forest manifest is truncated"),
            ForestCorruptReason::ManifestTrailingBytes => {
                write!(f, "forest manifest has trailing bytes")
            }
            ForestCorruptReason::ManifestLevelCount => {
                write!(f, "forest manifest level count is invalid")
            }
            ForestCorruptReason::ManifestTableMeta => {
                write!(f, "forest manifest table metadata is invalid")
            }
            ForestCorruptReason::ManifestLevelUnsorted => {
                write!(
                    f,
                    "forest manifest level tables are unsorted or overlapping"
                )
            }
            ForestCorruptReason::ManifestDuplicateTableId => {
                write!(
                    f,
                    "forest manifest contains duplicate or out-of-range table id"
                )
            }
            ForestCorruptReason::ManifestDuplicateBlock => {
                write!(f, "forest manifest references duplicate block addresses")
            }
            ForestCorruptReason::ManifestUnallocatedBlock => {
                write!(f, "forest manifest references unallocated grid block")
            }
            ForestCorruptReason::ManifestIndexHeader => {
                write!(f, "corrupt forest manifest index header")
            }
            ForestCorruptReason::ManifestIndexLength => {
                write!(f, "forest manifest index length mismatch")
            }
            ForestCorruptReason::ManifestIndexPointer => {
                write!(f, "forest manifest index contains invalid pointer")
            }
            ForestCorruptReason::ManifestIndexDuplicateAddress => {
                write!(
                    f,
                    "forest manifest index contains duplicate block addresses"
                )
            }
            ForestCorruptReason::ManifestChunkHeader => {
                write!(f, "corrupt forest manifest chunk header")
            }
            ForestCorruptReason::ManifestChunkLength => {
                write!(f, "forest manifest chunk length mismatch")
            }
            ForestCorruptReason::FilterChunkLength => {
                write!(f, "table filter block length mismatch")
            }
            ForestCorruptReason::FilterDecode(error) => {
                write!(f, "table filter decode failed: {error}")
            }
            ForestCorruptReason::FilterMismatch => {
                write!(f, "table filter does not match table key bounds")
            }
            ForestCorruptReason::TableDecode(error) => {
                write!(f, "table entry decode failed: {error}")
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForestError {
    InvalidConfig,
    TableTooLarge,
    ManifestTooLarge,
    Grid(crate::grid::GridError),
    GridWrite(crate::grid::GridWriteError),
    Checkpoint(crate::grid::GridCheckpointError),
    Table(TableError),
    Corrupt(ForestCorruptReason),
}

impl std::fmt::Display for ForestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ForestError::InvalidConfig => write!(f, "invalid coin forest configuration"),
            ForestError::TableTooLarge => {
                write!(f, "table exceeds maximum indexed grid block count")
            }
            ForestError::ManifestTooLarge => {
                write!(f, "manifest exceeds maximum indexed grid block count")
            }
            ForestError::Grid(error) => write!(f, "grid error: {error}"),
            ForestError::GridWrite(error) => write!(f, "grid write error: {error}"),
            ForestError::Checkpoint(error) => write!(f, "grid checkpoint error: {error}"),
            ForestError::Table(error) => write!(f, "table error: {error}"),
            ForestError::Corrupt(reason) => write!(f, "corrupt coin forest: {reason}"),
        }
    }
}

impl std::error::Error for ForestError {}

impl From<crate::grid::GridError> for ForestError {
    fn from(error: crate::grid::GridError) -> ForestError {
        ForestError::Grid(error)
    }
}

impl From<crate::grid::GridWriteError> for ForestError {
    fn from(error: crate::grid::GridWriteError) -> ForestError {
        ForestError::GridWrite(error)
    }
}

impl From<crate::grid::GridCheckpointError> for ForestError {
    fn from(error: crate::grid::GridCheckpointError) -> ForestError {
        ForestError::Checkpoint(error)
    }
}

impl From<TableError> for ForestError {
    fn from(error: TableError) -> ForestError {
        ForestError::Table(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FilterGridReadError {
    Grid(crate::grid::GridError),
    ChunkLength,
    Decode(FilterError),
}

impl From<crate::grid::GridError> for FilterGridReadError {
    fn from(error: crate::grid::GridError) -> FilterGridReadError {
        FilterGridReadError::Grid(error)
    }
}

impl From<FilterGridReadError> for ForestError {
    fn from(error: FilterGridReadError) -> ForestError {
        match error {
            FilterGridReadError::Grid(error) => ForestError::Grid(error),
            FilterGridReadError::ChunkLength => {
                ForestError::Corrupt(ForestCorruptReason::FilterChunkLength)
            }
            FilterGridReadError::Decode(error) => {
                ForestError::Corrupt(ForestCorruptReason::FilterDecode(error))
            }
        }
    }
}

impl ForestError {
    pub(crate) fn to_storage_error(self) -> crate::storage::StorageError {
        match self {
            ForestError::Grid(crate::grid::GridError::Io(error))
            | ForestError::GridWrite(crate::grid::GridWriteError::Io(error))
            | ForestError::Checkpoint(crate::grid::GridCheckpointError::Io(error)) => error,
            ForestError::GridWrite(crate::grid::GridWriteError::NoSpace) => {
                let io = std::io::Error::from(std::io::ErrorKind::StorageFull);
                crate::storage::StorageError::from_io(
                    crate::storage::FileId::UtxoGrid,
                    crate::storage::Operation::Write,
                    &io,
                )
            }
            ForestError::Grid(crate::grid::GridError::Corrupt(_))
            | ForestError::Corrupt(_)
            | ForestError::Table(_) => {
                let io = std::io::Error::from(std::io::ErrorKind::InvalidData);
                crate::storage::StorageError::from_io(
                    crate::storage::FileId::UtxoGrid,
                    crate::storage::Operation::Read,
                    &io,
                )
            }
            ForestError::GridWrite(crate::grid::GridWriteError::NeedsRecovery)
            | ForestError::Checkpoint(crate::grid::GridCheckpointError::NeedsRecovery) => {
                crate::storage::StorageError::needs_recovery()
            }
            ForestError::InvalidConfig
            | ForestError::TableTooLarge
            | ForestError::ManifestTooLarge => {
                let io = std::io::Error::other("utxo forest error");
                crate::storage::StorageError::from_io(
                    crate::storage::FileId::UtxoGrid,
                    crate::storage::Operation::Write,
                    &io,
                )
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct RestartOffsets<'a>(&'a [[u8; TABLE_DATA_RESTART_OFFSET_SIZE]]);

impl RestartOffsets<'_> {
    fn count(self) -> usize {
        self.0.len()
    }

    fn offset(self, index: usize) -> usize {
        usize::from(u16::from_le_bytes(self.0[index]))
    }
}

#[derive(Clone, Copy, Debug)]
enum TableDataLayout<'a> {
    V1,
    V2(RestartOffsets<'a>),
}

#[derive(Clone, Copy, Debug)]
struct ParsedTableDataBlock<'a> {
    entry_count: usize,
    entries_bytes: &'a [u8],
    layout: TableDataLayout<'a>,
}

fn encode_table_data_trailer(restart_offsets: &[u16], entry_count: usize, out: &mut Vec<u8>) {
    assert_eq!(
        restart_offsets.len(),
        table_data_v2_restart_count(entry_count)
    );
    for offset in restart_offsets {
        offset.encode(out);
    }
    u16::try_from(restart_offsets.len())
        .expect("table data restart count fits in u16")
        .encode(out);
}

#[cfg(any(test, fuzzing))]
fn encode_table_data_block(entries: &[TableEntry]) -> Result<Vec<u8>, ForestError> {
    let entry_count = u32::try_from(entries.len()).map_err(|_| ForestError::TableTooLarge)?;
    let entries_bytes_len = entries.iter().fold(0usize, |acc, entry| {
        acc.saturating_add(encoded_table_entry_size(entry))
    });
    let encoded_len = table_data_v2_block_len(entries_bytes_len, entries.len());
    if encoded_len > crate::grid::BLOCK_PAYLOAD_MAX {
        return Err(ForestError::TableTooLarge);
    }
    let mut restart_offsets = Vec::with_capacity(table_data_v2_restart_count(entries.len()));
    let mut payload = Vec::with_capacity(encoded_len);
    TABLE_DATA_MAGIC.encode(&mut payload);
    TABLE_DATA_FORMAT_VERSION_V2.encode(&mut payload);
    entry_count.encode(&mut payload);
    assert_eq!(payload.len(), TABLE_DATA_HEADER_SIZE);
    for (index, entry) in entries.iter().enumerate() {
        if index.is_multiple_of(TABLE_DATA_RESTART_INTERVAL) {
            let offset = u16::try_from(payload.len() - TABLE_DATA_HEADER_SIZE)
                .expect("table data restart offset fits in u16");
            restart_offsets.push(offset);
        }
        encode_table_entry(entry, &mut payload);
    }
    encode_table_data_trailer(&restart_offsets, entries.len(), &mut payload);
    assert_eq!(payload.len(), encoded_len);
    Ok(payload)
}

fn parse_table_data_header(bytes: &[u8]) -> Result<ParsedTableDataBlock<'_>, ForestCorruptReason> {
    let Some((header, rest)) = bytes.split_first_chunk::<TABLE_DATA_HEADER_SIZE>() else {
        return Err(ForestCorruptReason::TableDataHeader);
    };
    if header[0..4] != TABLE_DATA_MAGIC {
        return Err(ForestCorruptReason::TableDataHeader);
    }
    let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if version != GRID_FORMAT_VERSION && version != TABLE_DATA_FORMAT_VERSION_V2 {
        return Err(ForestCorruptReason::TableDataHeader);
    }
    let entry_count_u32 = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let entry_count = u32_to_usize(entry_count_u32);
    if entry_count > TABLE_DATA_ENTRIES_MAX {
        return Err(ForestCorruptReason::TableDataHeader);
    }
    if version == GRID_FORMAT_VERSION {
        return Ok(ParsedTableDataBlock {
            entry_count,
            entries_bytes: rest,
            layout: TableDataLayout::V1,
        });
    }
    let (entries_bytes, restarts) = split_table_data_trailer(entry_count, rest)?;
    Ok(ParsedTableDataBlock {
        entry_count,
        entries_bytes,
        layout: TableDataLayout::V2(restarts),
    })
}

fn split_table_data_trailer(
    entry_count: usize,
    bytes: &[u8],
) -> Result<(&[u8], RestartOffsets<'_>), ForestCorruptReason> {
    let restart_count = table_data_v2_restart_count(entry_count);
    let Some((rest, stored_restart_count)) =
        bytes.split_last_chunk::<TABLE_DATA_RESTART_COUNT_SIZE>()
    else {
        return Err(ForestCorruptReason::TableDataTruncated);
    };
    if usize::from(u16::from_le_bytes(*stored_restart_count)) != restart_count {
        return Err(ForestCorruptReason::TableDataHeader);
    }
    let Some(entries_len) = rest
        .len()
        .checked_sub(restart_count * TABLE_DATA_RESTART_OFFSET_SIZE)
    else {
        return Err(ForestCorruptReason::TableDataTruncated);
    };
    let (entries_bytes, offsets_bytes) = rest.split_at(entries_len);
    let (offsets, remainder) = offsets_bytes.as_chunks::<TABLE_DATA_RESTART_OFFSET_SIZE>();
    assert!(remainder.is_empty());
    assert_eq!(offsets.len(), restart_count);
    let restarts = RestartOffsets(offsets);
    for index in 0..restarts.count() {
        let offset = restarts.offset(index);
        let ordered = if index == 0 {
            offset == 0
        } else {
            offset > restarts.offset(index - 1)
        };
        if !ordered {
            return Err(ForestCorruptReason::TableDataHeader);
        }
        if offset >= entries_bytes.len() {
            return Err(ForestCorruptReason::TableDataTruncated);
        }
    }
    Ok((entries_bytes, restarts))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ValidatedTableDataBlock<T> {
    entries: T,
    entry_count: usize,
    bounds: Option<(
        crate::transaction::NonNullOutPoint,
        crate::transaction::NonNullOutPoint,
    )>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RawEntrySpan {
    start: usize,
    end: usize,
}

impl RawEntrySpan {
    fn new(start: usize, end: usize) -> RawEntrySpan {
        assert!(end > start);
        let len = end - start;
        assert!(len >= TABLE_ENTRY_ENCODED_SIZE_MIN);
        assert!(len <= TABLE_ENTRY_ENCODED_SIZE_MAX);
        RawEntrySpan { start, end }
    }

    fn slice(self, payload: &[u8]) -> &[u8] {
        assert!(self.end > self.start);
        assert!(self.end <= payload.len());
        let raw_bytes = &payload[self.start..self.end];
        assert!(raw_bytes.len() >= TABLE_ENTRY_ENCODED_SIZE_MIN);
        assert!(raw_bytes.len() <= TABLE_ENTRY_ENCODED_SIZE_MAX);
        raw_bytes
    }
}

fn walk_table_data_block<T>(
    bytes: &[u8],
    init: impl FnOnce(usize) -> T,
    mut on_entry: impl FnMut(
        &mut T,
        crate::transaction::NonNullOutPoint,
        Option<DecodedCoinRef<'_>>,
        RawEntrySpan,
    ),
) -> Result<ValidatedTableDataBlock<T>, ForestCorruptReason> {
    let parsed = parse_table_data_header(bytes)?;
    assert!(parsed.entry_count <= TABLE_DATA_ENTRIES_MAX);
    let entries_start = TABLE_DATA_HEADER_SIZE;
    let entries_start_slice = parsed.entries_bytes;
    let entries_end = entries_start + entries_start_slice.len();
    assert!(entries_end <= bytes.len());
    let mut rest = entries_start_slice;
    let mut entries = init(decoded_entry_capacity(parsed.entry_count, rest.len()));
    let mut first_key: Option<crate::transaction::NonNullOutPoint> = None;
    let mut previous: Option<crate::transaction::NonNullOutPoint> = None;
    for entry_index in 0..parsed.entry_count {
        let entry_offset = entries_start_slice.len() - rest.len();
        if let TableDataLayout::V2(restarts) = parsed.layout
            && entry_index.is_multiple_of(TABLE_DATA_RESTART_INTERVAL)
        {
            let restart_index = entry_index / TABLE_DATA_RESTART_INTERVAL;
            if entry_offset != restarts.offset(restart_index) {
                return Err(ForestCorruptReason::TableDataHeader);
            }
        }
        let start = entries_start + entry_offset;
        let outpoint = decode_outpoint(
            &mut rest,
            ForestCorruptReason::TableDataTruncated,
            ForestCorruptReason::TableDecode(TableError::NullOutPoint),
        )?;
        if let Some(prev) = previous
            && outpoint <= prev
        {
            return Err(ForestCorruptReason::TableDataUnsorted);
        }
        if first_key.is_none() {
            first_key = Some(outpoint);
        }
        previous = Some(outpoint);
        let tag = decode_u8_byte(&mut rest, ForestCorruptReason::TableDataTruncated)?;
        let coin = match tag {
            TABLE_TAG_TOMBSTONE => None,
            TABLE_TAG_COIN => Some(
                ForestCoin::decode_coin_ref(&mut rest).map_err(ForestCorruptReason::TableDecode)?,
            ),
            other => {
                return Err(ForestCorruptReason::TableDecode(
                    TableError::InvalidEntryTag(other),
                ));
            }
        };
        let end = entries_end - rest.len();
        assert!(end <= entries_end);
        let span = RawEntrySpan::new(start, end);
        on_entry(&mut entries, outpoint, coin, span);
    }
    if !rest.is_empty() {
        return Err(ForestCorruptReason::TableDataTrailingBytes);
    }
    assert_eq!(parsed.entry_count == 0, first_key.is_none());
    assert_eq!(parsed.entry_count == 0, previous.is_none());
    Ok(ValidatedTableDataBlock {
        entries,
        entry_count: parsed.entry_count,
        bounds: first_key.zip(previous),
    })
}

fn parse_decoded_table_block(
    bytes: &[u8],
) -> Result<ValidatedTableDataBlock<Vec<TableEntry>>, ForestCorruptReason> {
    let block = walk_table_data_block(bytes, Vec::with_capacity, |entries, outpoint, coin, _| {
        let value = match coin {
            Some(coin) => TableValue::Coin(coin.into_owned()),
            None => TableValue::Tombstone,
        };
        entries.push(TableEntry::new(outpoint, value));
    })?;
    assert_eq!(block.entries.len(), block.entry_count);
    Ok(block)
}

#[cfg(any(test, fuzzing))]
fn decode_table_data_block(bytes: &[u8]) -> Result<Vec<TableEntry>, ForestCorruptReason> {
    Ok(parse_decoded_table_block(bytes)?.entries)
}

fn validate_raw_table_data_block_into(
    bytes: &[u8],
    entries_out: &mut Vec<PeekedRawEntry>,
) -> Result<ValidatedTableDataBlock<()>, ForestCorruptReason> {
    entries_out.clear();
    let result = walk_table_data_block(
        bytes,
        |cap| {
            assert!(entries_out.is_empty());
            assert!(cap <= TABLE_DATA_ENTRIES_MAX);
            if entries_out.capacity() < cap {
                let target_cap = entries_out
                    .capacity()
                    .saturating_mul(2)
                    .max(cap)
                    .min(TABLE_DATA_ENTRIES_MAX);
                entries_out.reserve_exact(target_cap);
            }
            assert!(entries_out.capacity() >= cap);
            &mut *entries_out
        },
        |entries, outpoint, coin, span| {
            let kind = match coin {
                Some(_) => RawEntryKind::Coin,
                None => RawEntryKind::Tombstone,
            };
            entries.push(PeekedRawEntry {
                outpoint,
                kind,
                span,
            });
        },
    );
    match result {
        Ok(validated) => {
            assert_eq!(validated.entries.len(), validated.entry_count);
            assert!(validated.entries.len() <= TABLE_DATA_ENTRIES_MAX);
            Ok(ValidatedTableDataBlock {
                entries: (),
                entry_count: validated.entry_count,
                bounds: validated.bounds,
            })
        }
        Err(error) => {
            entries_out.clear();
            Err(error)
        }
    }
}

#[cfg(test)]
fn validate_raw_table_data_block(
    bytes: &[u8],
) -> Result<ValidatedTableDataBlock<()>, ForestCorruptReason> {
    let mut entries = Vec::new();
    validate_raw_table_data_block_into(bytes, &mut entries)
}

fn decode_restart_key(
    entries_bytes: &[u8],
    offset: usize,
) -> Result<crate::transaction::NonNullOutPoint, ForestCorruptReason> {
    assert!(offset < entries_bytes.len());
    let mut slice = &entries_bytes[offset..];
    decode_outpoint(
        &mut slice,
        ForestCorruptReason::TableDataTruncated,
        ForestCorruptReason::TableDecode(TableError::NullOutPoint),
    )
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
enum ScannedTableDataBlock {
    Empty,
    NonEmpty {
        entry_count: std::num::NonZeroUsize,
        first_key: crate::transaction::NonNullOutPoint,
        last_key: Option<crate::transaction::NonNullOutPoint>,
        lookup: OwnedTableLookup,
    },
}

#[derive(Debug, PartialEq, Eq)]
enum ScannedTableDataBlockTargets {
    Empty,
    NonEmpty {
        entry_count: std::num::NonZeroUsize,
        first_key: crate::transaction::NonNullOutPoint,
        last_key: Option<crate::transaction::NonNullOutPoint>,
        lookups: Vec<OwnedTableLookup>,
    },
}

struct ScannedTableEntries {
    first_key: crate::transaction::NonNullOutPoint,
    last_key: Option<crate::transaction::NonNullOutPoint>,
}

fn scan_table_entries(
    entry_count: std::num::NonZeroUsize,
    mut rest: &[u8],
    targets: &[crate::transaction::NonNullOutPoint],
    lookups: &mut Vec<OwnedTableLookup>,
) -> Result<ScannedTableEntries, ForestCorruptReason> {
    assert!(!targets.is_empty());
    let entry_count = entry_count.get();
    let lookups_start = lookups.len();
    let mut first_key: Option<crate::transaction::NonNullOutPoint> = None;
    let mut previous: Option<crate::transaction::NonNullOutPoint> = None;
    let mut target_index = 0usize;
    let mut scanned_all_entries = true;

    for entry_index in 0..entry_count {
        let outpoint = decode_outpoint(
            &mut rest,
            ForestCorruptReason::TableDataTruncated,
            ForestCorruptReason::TableDecode(TableError::NullOutPoint),
        )?;
        if let Some(prev) = previous {
            if outpoint <= prev {
                return Err(ForestCorruptReason::TableDataUnsorted);
            }
        } else {
            first_key = Some(outpoint);
        }
        previous = Some(outpoint);

        while target_index < targets.len() && targets[target_index] < outpoint {
            lookups.push(OwnedTableLookup::Miss);
            target_index += 1;
        }
        if target_index == targets.len() {
            scanned_all_entries = false;
            break;
        }

        let is_match = outpoint == targets[target_index];
        let tag = decode_u8_byte(&mut rest, ForestCorruptReason::TableDataTruncated)?;
        match tag {
            TABLE_TAG_TOMBSTONE => {
                if is_match {
                    lookups.push(OwnedTableLookup::Tombstone);
                    target_index += 1;
                }
            }
            TABLE_TAG_COIN => {
                if is_match {
                    let coin = ForestCoin::decode_coin(&mut rest)
                        .map_err(ForestCorruptReason::TableDecode)?;
                    lookups.push(OwnedTableLookup::Coin(coin));
                    target_index += 1;
                } else {
                    ForestCoin::skip_coin(&mut rest).map_err(ForestCorruptReason::TableDecode)?;
                }
            }
            other => {
                return Err(ForestCorruptReason::TableDecode(
                    TableError::InvalidEntryTag(other),
                ));
            }
        }

        if target_index == targets.len() {
            if entry_index + 1 < entry_count {
                scanned_all_entries = false;
            }
            break;
        }
    }

    while target_index < targets.len() {
        lookups.push(OwnedTableLookup::Miss);
        target_index += 1;
    }
    assert_eq!(lookups.len() - lookups_start, targets.len());

    let last_key = if scanned_all_entries {
        if !rest.is_empty() {
            return Err(ForestCorruptReason::TableDataTrailingBytes);
        }
        previous
    } else {
        None
    };

    let Some(first_key) = first_key else {
        unreachable!("non-empty block has first key");
    };
    if let Some(last_key) = last_key {
        assert!(first_key <= last_key);
    }
    Ok(ScannedTableEntries {
        first_key,
        last_key,
    })
}

fn scan_table_restart_buckets(
    entry_count: std::num::NonZeroUsize,
    entries_bytes: &[u8],
    restarts: RestartOffsets<'_>,
    targets: &[crate::transaction::NonNullOutPoint],
    lookups: &mut Vec<OwnedTableLookup>,
) -> Result<ScannedTableEntries, ForestCorruptReason> {
    assert_eq!(
        restarts.count(),
        table_data_v2_restart_count(entry_count.get())
    );
    let first_key = decode_restart_key(entries_bytes, restarts.offset(0))?;
    let mut bucket_index = 0usize;
    let mut bucket_key = first_key;
    let mut last_key = None;
    let mut target_index = 0usize;

    while target_index < targets.len() {
        let mut next_index = restarts.count();
        let mut next_key: Option<crate::transaction::NonNullOutPoint> = None;
        while bucket_index + 1 < next_index {
            let mid_index = bucket_index + (next_index - bucket_index) / 2;
            let mid_key = decode_restart_key(entries_bytes, restarts.offset(mid_index))?;
            if mid_key <= bucket_key || next_key.is_some_and(|next_key| mid_key >= next_key) {
                return Err(ForestCorruptReason::TableDataUnsorted);
            }
            if mid_key <= targets[target_index] {
                bucket_index = mid_index;
                bucket_key = mid_key;
            } else {
                next_index = mid_index;
                next_key = Some(mid_key);
            }
        }
        assert_eq!(next_index, bucket_index + 1);

        let bucket_entries_start = bucket_index * TABLE_DATA_RESTART_INTERVAL;
        let bucket_entry_count = std::num::NonZeroUsize::new(
            (entry_count.get() - bucket_entries_start).min(TABLE_DATA_RESTART_INTERVAL),
        )
        .expect("restart bucket has an entry");
        let bucket_start = restarts.offset(bucket_index);
        let (bucket_bytes, bucket_targets) = match next_key {
            Some(next_key) => {
                let remaining = &targets[target_index..];
                (
                    &entries_bytes[bucket_start..restarts.offset(next_index)],
                    &remaining[..remaining.partition_point(|&target| target < next_key)],
                )
            }
            None => (&entries_bytes[bucket_start..], &targets[target_index..]),
        };
        let scanned =
            scan_table_entries(bucket_entry_count, bucket_bytes, bucket_targets, lookups)?;
        assert_eq!(scanned.first_key, bucket_key);
        target_index += bucket_targets.len();

        let Some(next_key) = next_key else {
            assert_eq!(target_index, targets.len());
            last_key = scanned.last_key;
            break;
        };
        bucket_index = next_index;
        bucket_key = next_key;
    }

    Ok(ScannedTableEntries {
        first_key,
        last_key,
    })
}

fn scan_table_data_block_targets(
    bytes: &[u8],
    targets: &[crate::transaction::NonNullOutPoint],
) -> Result<ScannedTableDataBlockTargets, ForestCorruptReason> {
    assert!(!targets.is_empty());
    assert!(targets.is_sorted_by(|a, b| a < b));
    let ParsedTableDataBlock {
        entry_count,
        entries_bytes,
        layout,
    } = parse_table_data_header(bytes)?;
    let Some(entry_count) = std::num::NonZeroUsize::new(entry_count) else {
        if !entries_bytes.is_empty() {
            return Err(ForestCorruptReason::TableDataTrailingBytes);
        }
        return Ok(ScannedTableDataBlockTargets::Empty);
    };
    let mut lookups = Vec::with_capacity(targets.len());
    let scanned = match layout {
        TableDataLayout::V1 => {
            scan_table_entries(entry_count, entries_bytes, targets, &mut lookups)?
        }
        TableDataLayout::V2(restarts) => {
            scan_table_restart_buckets(entry_count, entries_bytes, restarts, targets, &mut lookups)?
        }
    };
    assert_eq!(lookups.len(), targets.len());
    Ok(ScannedTableDataBlockTargets::NonEmpty {
        entry_count,
        first_key: scanned.first_key,
        last_key: scanned.last_key,
        lookups,
    })
}

#[cfg(test)]
fn lookup_in_table_data_block(
    bytes: &[u8],
    target: crate::transaction::NonNullOutPoint,
) -> Result<ScannedTableDataBlock, ForestCorruptReason> {
    match scan_table_data_block_targets(bytes, &[target])? {
        ScannedTableDataBlockTargets::Empty => Ok(ScannedTableDataBlock::Empty),
        ScannedTableDataBlockTargets::NonEmpty {
            entry_count,
            first_key,
            last_key,
            mut lookups,
        } => {
            let Some(lookup) = lookups.pop() else {
                unreachable!("single-target scan returns one lookup");
            };
            assert!(lookups.is_empty());
            Ok(ScannedTableDataBlock::NonEmpty {
                entry_count,
                first_key,
                last_key,
                lookup,
            })
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TableIndexChunk {
    last_key: crate::transaction::NonNullOutPoint,
    pointer: crate::grid::BlockPointer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TableIndex {
    total_entries: u32,
    min_key: crate::transaction::NonNullOutPoint,
    chunks: Vec<TableIndexChunk>,
}

fn validate_table_index_chunk_count(count: usize) -> Result<u32, ForestError> {
    if !(2..=TABLE_INDEX_CHUNKS_MAX).contains(&count) {
        return Err(ForestError::TableTooLarge);
    }
    u32::try_from(count).map_err(|_| ForestError::TableTooLarge)
}

fn validate_manifest_chunk_count(count: usize) -> Result<u32, ForestError> {
    if !(2..=MANIFEST_INDEX_CHUNKS_MAX).contains(&count) {
        return Err(ForestError::ManifestTooLarge);
    }
    u32::try_from(count).map_err(|_| ForestError::ManifestTooLarge)
}

impl TableIndex {
    fn max_key(&self) -> crate::transaction::NonNullOutPoint {
        assert!(!self.chunks.is_empty());
        self.chunks
            .last()
            .expect("table index has at least two chunks")
            .last_key
    }

    fn encode(&self) -> Result<Vec<u8>, ForestError> {
        let chunk_count = validate_table_index_chunk_count(self.chunks.len())?;
        let total_size = TABLE_INDEX_HEADER_SIZE + self.chunks.len() * TABLE_INDEX_ENTRY_SIZE;
        assert!(total_size <= crate::grid::BLOCK_PAYLOAD_MAX);
        let mut out = Vec::with_capacity(total_size);
        TABLE_INDEX_MAGIC.encode(&mut out);
        GRID_FORMAT_VERSION.encode(&mut out);
        self.total_entries.encode(&mut out);
        chunk_count.encode(&mut out);
        self.min_key.encode(&mut out);
        assert_eq!(out.len(), TABLE_INDEX_HEADER_SIZE);
        for chunk in &self.chunks {
            chunk.last_key.encode(&mut out);
            encode_block_pointer(chunk.pointer, &mut out);
        }
        assert_eq!(out.len(), total_size);
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<TableIndex, ForestCorruptReason> {
        let Some((header, mut rest)) = bytes.split_first_chunk::<16>() else {
            return Err(ForestCorruptReason::TableIndexHeader);
        };
        if header[0..4] != TABLE_INDEX_MAGIC {
            return Err(ForestCorruptReason::TableIndexHeader);
        }
        let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        if version != GRID_FORMAT_VERSION {
            return Err(ForestCorruptReason::TableIndexHeader);
        }
        let total_entries = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        let chunk_count_u32 = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
        let chunk_count = u32_to_usize(chunk_count_u32);
        if !(2..=TABLE_INDEX_CHUNKS_MAX).contains(&chunk_count)
            || total_entries < chunk_count_u32
            || u32_to_usize(total_entries) > chunk_count * TABLE_DATA_ENTRIES_MAX
        {
            return Err(ForestCorruptReason::TableIndexHeader);
        }
        let expected_rest_len = OUTPOINT_ENCODED_SIZE + chunk_count * TABLE_INDEX_ENTRY_SIZE;
        if rest.len() != expected_rest_len {
            return Err(ForestCorruptReason::TableIndexLength);
        }
        let min_key = decode_outpoint(
            &mut rest,
            ForestCorruptReason::TableIndexLength,
            ForestCorruptReason::TableIndexHeader,
        )?;

        let mut chunks = Vec::with_capacity(chunk_count);
        let mut seen_addresses = std::collections::BTreeSet::new();
        let mut previous_last: Option<crate::transaction::NonNullOutPoint> = None;
        for index in 0..chunk_count {
            let last_key = decode_outpoint(
                &mut rest,
                ForestCorruptReason::TableIndexLength,
                ForestCorruptReason::TableIndexUnsorted,
            )?;
            if index == 0 {
                if last_key < min_key {
                    return Err(ForestCorruptReason::TableIndexUnsorted);
                }
            } else if let Some(prev) = previous_last
                && last_key <= prev
            {
                return Err(ForestCorruptReason::TableIndexUnsorted);
            }
            previous_last = Some(last_key);
            let pointer = decode_block_pointer(
                &mut rest,
                ForestCorruptReason::TableIndexLength,
                ForestCorruptReason::TableIndexPointer,
            )?;
            if !seen_addresses.insert(pointer.address) {
                return Err(ForestCorruptReason::TableIndexDuplicateAddress);
            }
            chunks.push(TableIndexChunk { last_key, pointer });
        }
        assert!(rest.is_empty());
        Ok(TableIndex {
            total_entries,
            min_key,
            chunks,
        })
    }
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WrittenTable {
    storage: TableMetaStorage,
    #[cfg(test)]
    pub(crate) block_addresses: Vec<crate::grid::BlockAddress>,
    pub(crate) entry_count: u32,
    pub(crate) byte_size: u64,
    pub(crate) min_key: Option<crate::transaction::NonNullOutPoint>,
    pub(crate) max_key: Option<crate::transaction::NonNullOutPoint>,
}

#[cfg(any(test, fuzzing))]
fn partition_entries_for_blocks(entries: &[TableEntry]) -> (Vec<std::ops::Range<usize>>, u64) {
    if entries.is_empty() {
        return (Vec::new(), 0);
    }
    let mut ranges = Vec::new();
    let mut total_encoded_bytes: u64 = 0;
    let mut chunk_start: usize = 0;
    let mut chunk_entries_bytes: usize = 0;
    let mut chunk_entry_count: usize = 0;
    for (index, entry) in entries.iter().enumerate() {
        let entry_size = encoded_table_entry_size(entry);
        total_encoded_bytes = total_encoded_bytes.saturating_add(usize_to_u64(entry_size));
        if table_data_v2_block_len(
            chunk_entries_bytes.saturating_add(entry_size),
            chunk_entry_count + 1,
        ) > crate::grid::BLOCK_PAYLOAD_MAX
        {
            assert!(index > chunk_start);
            ranges.push(chunk_start..index);
            chunk_start = index;
            chunk_entries_bytes = 0;
            chunk_entry_count = 0;
        }
        chunk_entries_bytes = chunk_entries_bytes.saturating_add(entry_size);
        chunk_entry_count += 1;
        assert!(
            table_data_v2_block_len(chunk_entries_bytes, chunk_entry_count)
                <= crate::grid::BLOCK_PAYLOAD_MAX
        );
    }
    ranges.push(chunk_start..entries.len());
    (ranges, total_encoded_bytes)
}

#[cfg(any(test, fuzzing))]
pub(crate) fn write_table_to_grid<G: GridWriter>(
    grid: &mut G,
    table: &Table,
) -> Result<WrittenTable, ForestError> {
    let entries = table.entries();
    let entry_count = u32::try_from(entries.len()).map_err(|_| ForestError::TableTooLarge)?;
    let min_key = entries.first().map(TableEntry::outpoint);
    let max_key = entries.last().map(TableEntry::outpoint);
    assert_eq!(min_key.is_some(), max_key.is_some());
    assert_eq!(min_key.is_some(), entry_count > 0);
    let (ranges, byte_size) = partition_entries_for_blocks(entries);

    if ranges.len() <= 1 {
        let payload = encode_table_data_block(entries)?;
        let root = grid.write_block(crate::grid::UserBlockKind::TableData, &payload)?;
        return Ok(WrittenTable {
            storage: TableMetaStorage::SingleBlock { root },
            #[cfg(test)]
            block_addresses: vec![root.address],
            entry_count,
            byte_size,
            min_key,
            max_key,
        });
    }

    let data_block_count = validate_table_index_chunk_count(ranges.len())?;
    let Some(first_key) = min_key else {
        return Err(ForestError::TableTooLarge);
    };

    let mut chunks = Vec::with_capacity(ranges.len());
    #[cfg(test)]
    let mut block_addresses = Vec::with_capacity(ranges.len() + 1);
    let mut batch_payloads: Vec<Vec<u8>> =
        Vec::with_capacity(crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
    let mut batch_last_keys: Vec<crate::transaction::NonNullOutPoint> =
        Vec::with_capacity(crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
    for range in ranges {
        let slice = &entries[range];
        let Some(last_entry) = slice.last() else {
            return Err(ForestError::TableTooLarge);
        };
        batch_payloads.push(encode_table_data_block(slice)?);
        batch_last_keys.push(last_entry.outpoint());
        if batch_payloads.len() == crate::grid::GRID_IO_BATCH_BLOCKS_MAX {
            let batch_blocks: Vec<(crate::grid::UserBlockKind, &[u8])> = batch_payloads
                .iter()
                .map(|payload| (crate::grid::UserBlockKind::TableData, payload.as_slice()))
                .collect();
            let pointers = grid.write_blocks(&batch_blocks)?;
            assert_eq!(pointers.len(), batch_last_keys.len());
            for (pointer, last_key) in pointers.into_iter().zip(batch_last_keys.drain(..)) {
                #[cfg(test)]
                block_addresses.push(pointer.address);
                chunks.push(TableIndexChunk { last_key, pointer });
            }
            batch_payloads.clear();
        }
    }
    if !batch_payloads.is_empty() {
        let batch_blocks: Vec<(crate::grid::UserBlockKind, &[u8])> = batch_payloads
            .iter()
            .map(|payload| (crate::grid::UserBlockKind::TableData, payload.as_slice()))
            .collect();
        let pointers = grid.write_blocks(&batch_blocks)?;
        assert_eq!(pointers.len(), batch_last_keys.len());
        for (pointer, last_key) in pointers.into_iter().zip(batch_last_keys.drain(..)) {
            #[cfg(test)]
            block_addresses.push(pointer.address);
            chunks.push(TableIndexChunk { last_key, pointer });
        }
        batch_payloads.clear();
    }

    let index = TableIndex {
        total_entries: entry_count,
        min_key: first_key,
        chunks,
    };
    let index_payload = index.encode()?;
    let root = grid.write_block(crate::grid::UserBlockKind::TableIndex, &index_payload)?;
    #[cfg(test)]
    {
        block_addresses.insert(0, root.address);
        assert_eq!(block_addresses.len(), u32_to_usize(data_block_count) + 1);
    }
    assert_eq!(index.chunks.len(), u32_to_usize(data_block_count));

    Ok(WrittenTable {
        storage: TableMetaStorage::Indexed {
            index_root: root,
            index: std::sync::Arc::new(index),
        },
        #[cfg(test)]
        block_addresses,
        entry_count,
        byte_size,
        min_key,
        max_key,
    })
}

#[cfg(any(test, fuzzing))]
fn read_indexed_table_entries_from_grid<G: GridBlockReader>(
    grid: &G,
    index_address: crate::grid::BlockAddress,
    index_payload: &[u8],
) -> Result<(Vec<TableEntry>, Vec<crate::grid::BlockAddress>, TableIndex), ForestError> {
    let index = TableIndex::decode(index_payload).map_err(ForestError::Corrupt)?;
    for chunk in &index.chunks {
        if chunk.pointer.address == index_address {
            return Err(ForestError::Corrupt(
                ForestCorruptReason::TableIndexDuplicateAddress,
            ));
        }
    }
    let total_entries = u32_to_usize(index.total_entries);
    let mut entries = Vec::with_capacity(total_entries.min(TABLE_DATA_ENTRIES_MAX));
    let mut addresses = Vec::with_capacity(index.chunks.len() + 1);
    addresses.push(index_address);

    let mut batch_pointers: Vec<crate::grid::BlockPointer> =
        Vec::with_capacity(crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
    let mut read_scratch = crate::grid::RunScratch::new();
    for (batch_idx, chunk_batch) in index
        .chunks
        .chunks(crate::grid::GRID_IO_BATCH_BLOCKS_MAX)
        .enumerate()
    {
        batch_pointers.clear();
        for chunk in chunk_batch {
            batch_pointers.push(chunk.pointer);
        }
        let payloads = grid.read_blocks_into(
            &batch_pointers,
            crate::grid::UserBlockKind::TableData,
            &mut read_scratch,
        )?;
        assert_eq!(payloads.len(), chunk_batch.len());
        for (offset, (chunk, payload)) in chunk_batch.iter().zip(payloads.iter()).enumerate() {
            let chunk_index = batch_idx * crate::grid::GRID_IO_BATCH_BLOCKS_MAX + offset;
            let block = decode_verified_indexed_chunk_payload(&index, chunk_index, payload)?;
            addresses.push(chunk.pointer.address);
            entries.extend(block.entries);
        }
    }

    if entries.len() != total_entries {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataCountMismatch,
        ));
    }
    Ok((entries, addresses, index))
}

#[cfg(any(test, fuzzing))]
fn read_indexed_table_from_grid<G: GridReader>(
    grid: &G,
    index_address: crate::grid::BlockAddress,
    index_payload: &[u8],
) -> Result<(Table, Vec<crate::grid::BlockAddress>, TableIndex), ForestError> {
    let (entries, addresses, index) =
        read_indexed_table_entries_from_grid(grid, index_address, index_payload)?;
    let table = Table::build(entries)?;
    Ok((table, addresses, index))
}

#[cfg(any(test, fuzzing))]
pub(crate) fn read_table_from_grid<G: GridReader>(
    grid: &G,
    root: crate::grid::BlockPointer,
) -> Result<Table, ForestError> {
    let (kind, payload) = grid.read_user_block(root)?;
    match kind {
        crate::grid::UserBlockKind::TableData => {
            let entries = decode_table_data_block(&payload).map_err(ForestError::Corrupt)?;
            Ok(Table::build(entries)?)
        }
        crate::grid::UserBlockKind::TableIndex => {
            let (table, _, _) = read_indexed_table_from_grid(grid, root.address, &payload)?;
            Ok(table)
        }
        crate::grid::UserBlockKind::Manifest
        | crate::grid::UserBlockKind::Filter
        | crate::grid::UserBlockKind::Forest => {
            Err(ForestError::Corrupt(ForestCorruptReason::BlockKindMismatch))
        }
    }
}

pub(crate) fn is_valid_filter_grid_layout(filter_len: u32, block_count: usize) -> bool {
    let filter_len = u32_to_usize(filter_len);
    (FILTER_HEADER_SIZE..=FILTER_ENCODED_SIZE_MAX).contains(&filter_len)
        && block_count == filter_len.div_ceil(crate::grid::BLOCK_PAYLOAD_MAX)
}

pub(crate) fn write_filter_to_grid<G: GridWriter>(
    grid: &mut G,
    filter: &BinaryFuse8,
) -> Result<(u32, Vec<crate::grid::BlockPointer>), crate::grid::GridWriteError> {
    let mut bytes = Vec::with_capacity(FILTER_HEADER_SIZE + filter.fingerprints_len());
    filter.encode(&mut bytes);
    assert!(bytes.len() >= FILTER_HEADER_SIZE);
    assert!(bytes.len() <= FILTER_ENCODED_SIZE_MAX);
    let filter_len = usize_to_u32(bytes.len());
    let batch: Vec<(crate::grid::UserBlockKind, &[u8])> = bytes
        .chunks(crate::grid::BLOCK_PAYLOAD_MAX)
        .map(|chunk| (crate::grid::UserBlockKind::Filter, chunk))
        .collect();
    let pointers = grid.write_blocks(&batch)?;
    assert!(!pointers.is_empty());
    assert_eq!(pointers.len(), batch.len());
    Ok((filter_len, pointers))
}

fn decoded_record_capacity(count: usize, available_bytes: usize, min_record_bytes: usize) -> usize {
    assert!(min_record_bytes > 0);
    count.min(available_bytes / min_record_bytes)
}

fn manifest_read_worker_count(block_count: usize, parallelism: usize) -> usize {
    if block_count < MANIFEST_READ_PARALLEL_BLOCKS_MIN {
        return 1;
    }
    parallelism.clamp(1, PREFETCH_IN_FLIGHT_MAX)
}

pub(crate) fn read_manifest_blocks<G: GridReader + Sync>(
    grid: &G,
    reads: &[crate::grid::BlockRead],
    scratch: &mut crate::grid::RunScratch,
) -> impl Iterator<Item = Result<Vec<u8>, crate::grid::GridError>> {
    let parallelism = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    reads
        .chunks(MANIFEST_READ_WINDOW_BLOCKS_MAX)
        .flat_map(move |window| {
            let worker_count = manifest_read_worker_count(window.len(), parallelism);
            crate::grid::read_blocks_coalesced(grid, window, scratch, worker_count)
        })
}

pub(crate) fn read_manifest_chunks<G: GridReader + Sync>(
    grid: &G,
    pointers: &[crate::grid::BlockPointer],
    scratch: &mut crate::grid::RunScratch,
) -> impl Iterator<Item = Result<Vec<u8>, crate::grid::GridError>> {
    pointers
        .chunks(crate::grid::GRID_IO_BATCH_BLOCKS_MAX)
        .flat_map(move |batch| {
            let reads: Vec<_> = batch
                .iter()
                .map(|&pointer| crate::grid::BlockRead {
                    pointer,
                    kind: crate::grid::UserBlockKind::Manifest,
                })
                .collect();
            crate::grid::read_blocks_coalesced(grid, &reads, scratch, 1)
        })
}

pub(crate) fn filter_block_reads(
    pointers: &[crate::grid::BlockPointer],
) -> impl Iterator<Item = crate::grid::BlockRead> {
    pointers.iter().map(|&pointer| crate::grid::BlockRead {
        pointer,
        kind: crate::grid::UserBlockKind::Filter,
    })
}

pub(crate) fn decode_filter_payloads(
    filter_len: u32,
    block_count: usize,
    payloads: &mut impl Iterator<Item = Result<Vec<u8>, crate::grid::GridError>>,
) -> Result<BinaryFuse8, FilterGridReadError> {
    let expected_len = u32_to_usize(filter_len);
    if !is_valid_filter_grid_layout(filter_len, block_count) {
        return Err(FilterGridReadError::ChunkLength);
    }
    let mut bytes = Vec::with_capacity(expected_len.min(crate::grid::BLOCK_PAYLOAD_MAX * 4));
    for payload in payloads.take(block_count) {
        let chunk = payload?;
        let remaining = expected_len - bytes.len();
        if chunk.len() != remaining.min(crate::grid::BLOCK_PAYLOAD_MAX) {
            return Err(FilterGridReadError::ChunkLength);
        }
        bytes.extend_from_slice(&chunk);
    }
    assert_eq!(bytes.len(), expected_len);
    BinaryFuse8::decode(&bytes).map_err(FilterGridReadError::Decode)
}

#[cfg(test)]
pub(crate) fn read_filter_from_grid<G: GridReader + Sync>(
    grid: &G,
    filter_len: u32,
    pointers: &[crate::grid::BlockPointer],
) -> Result<BinaryFuse8, FilterGridReadError> {
    let reads: Vec<_> = filter_block_reads(pointers).collect();
    let mut scratch = crate::grid::RunScratch::new();
    let mut payloads = read_manifest_blocks(grid, &reads, &mut scratch);
    decode_filter_payloads(filter_len, pointers.len(), &mut payloads)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TableStorage {
    SingleBlock {
        root: crate::grid::BlockPointer,
    },
    Indexed {
        index_root: crate::grid::BlockPointer,
        data_block_count: u32,
    },
}

impl TableStorage {
    fn root(self) -> crate::grid::BlockPointer {
        match self {
            TableStorage::SingleBlock { root } => root,
            TableStorage::Indexed { index_root, .. } => index_root,
        }
    }

    fn is_indexed(self) -> bool {
        matches!(self, TableStorage::Indexed { .. })
    }

    fn data_block_count(self) -> u32 {
        match self {
            TableStorage::SingleBlock { .. } => 1,
            TableStorage::Indexed {
                data_block_count, ..
            } => data_block_count,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TableMetaStorage {
    SingleBlock {
        root: crate::grid::BlockPointer,
    },
    Indexed {
        index_root: crate::grid::BlockPointer,
        index: std::sync::Arc<TableIndex>,
    },
}

impl TableMetaStorage {
    fn as_descriptor(&self) -> TableStorage {
        match self {
            TableMetaStorage::SingleBlock { root } => TableStorage::SingleBlock { root: *root },
            TableMetaStorage::Indexed { index_root, index } => {
                assert!(index.chunks.len() >= 2);
                assert!(index.chunks.len() <= TABLE_INDEX_CHUNKS_MAX);
                TableStorage::Indexed {
                    index_root: *index_root,
                    data_block_count: usize_to_u32(index.chunks.len()),
                }
            }
        }
    }

    fn root(&self) -> crate::grid::BlockPointer {
        self.as_descriptor().root()
    }

    #[cfg(test)]
    fn is_indexed(&self) -> bool {
        self.as_descriptor().is_indexed()
    }

    #[cfg(test)]
    fn data_block_count(&self) -> u32 {
        self.as_descriptor().data_block_count()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TableMeta {
    id: u64,
    storage: TableMetaStorage,
    entry_count: std::num::NonZeroU32,
    byte_size: u64,
    min_key: crate::transaction::NonNullOutPoint,
    max_key: crate::transaction::NonNullOutPoint,
    filter_len: u32,
    filter_blocks: Vec<crate::grid::BlockPointer>,
    filter: BinaryFuse8,
}

impl TableMeta {
    #[cfg(test)]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn root(&self) -> crate::grid::BlockPointer {
        self.storage.root()
    }

    #[cfg(test)]
    pub(crate) fn is_indexed(&self) -> bool {
        self.storage.is_indexed()
    }

    #[cfg(test)]
    pub(crate) fn data_block_count(&self) -> u32 {
        self.storage.data_block_count()
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn entry_count(&self) -> u32 {
        self.entry_count.get()
    }

    #[cfg(test)]
    pub(crate) fn byte_size(&self) -> u64 {
        self.byte_size
    }

    #[cfg(test)]
    pub(crate) fn min_key(&self) -> crate::transaction::NonNullOutPoint {
        self.min_key
    }

    #[cfg(test)]
    pub(crate) fn max_key(&self) -> crate::transaction::NonNullOutPoint {
        self.max_key
    }

    #[cfg(test)]
    pub(crate) fn filter(&self) -> &BinaryFuse8 {
        &self.filter
    }

    #[cfg(test)]
    pub(crate) fn filter_blocks(&self) -> &[crate::grid::BlockPointer] {
        &self.filter_blocks
    }

    fn encode_record(&self, out: &mut Vec<u8>) -> Result<(), ForestError> {
        TableMetaRecord {
            id: self.id,
            storage: self.storage.as_descriptor(),
            entry_count: self.entry_count,
            byte_size: self.byte_size,
            min_key: self.min_key,
            max_key: self.max_key,
            filter_len: self.filter_len,
            filter_blocks: &self.filter_blocks,
        }
        .encode(out)
    }
}

struct TableMetaRecord<'a> {
    id: u64,
    storage: TableStorage,
    entry_count: std::num::NonZeroU32,
    byte_size: u64,
    min_key: crate::transaction::NonNullOutPoint,
    max_key: crate::transaction::NonNullOutPoint,
    filter_len: u32,
    filter_blocks: &'a [crate::grid::BlockPointer],
}

impl TableMetaRecord<'_> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), ForestError> {
        let start = out.len();
        assert!(!self.filter_blocks.is_empty());
        assert!(self.min_key <= self.max_key);
        self.id.encode(out);
        encode_block_pointer(self.storage.root(), out);
        u8::from(self.storage.is_indexed()).encode(out);
        self.storage.data_block_count().encode(out);
        self.entry_count.get().encode(out);
        self.byte_size.encode(out);
        self.min_key.encode(out);
        self.max_key.encode(out);
        self.filter_len.encode(out);
        let filter_block_count =
            u32::try_from(self.filter_blocks.len()).map_err(|_| ForestError::ManifestTooLarge)?;
        filter_block_count.encode(out);
        for &pointer in self.filter_blocks {
            encode_block_pointer(pointer, out);
        }
        assert_eq!(
            out.len() - start,
            MANIFEST_TABLE_META_MIN_SIZE + self.filter_blocks.len() * BLOCK_POINTER_ENCODED_SIZE
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RawTableMeta {
    id: u64,
    storage: TableStorage,
    entry_count: std::num::NonZeroU32,
    byte_size: u64,
    min_key: crate::transaction::NonNullOutPoint,
    max_key: crate::transaction::NonNullOutPoint,
    filter_len: u32,
    filter_blocks: Vec<crate::grid::BlockPointer>,
}

fn decode_raw_table_meta(input: &mut &[u8]) -> Result<RawTableMeta, ForestCorruptReason> {
    let id = decode_u64_le(input, ForestCorruptReason::ManifestTruncated)?;
    let root = decode_block_pointer(
        input,
        ForestCorruptReason::ManifestTruncated,
        ForestCorruptReason::ManifestTableMeta,
    )?;
    let raw_indexed = decode_u8_byte(input, ForestCorruptReason::ManifestTruncated)?;
    let is_indexed = match raw_indexed {
        0 => false,
        1 => true,
        _ => return Err(ForestCorruptReason::ManifestTableMeta),
    };
    let data_block_count = decode_u32_le(input, ForestCorruptReason::ManifestTruncated)?;
    let entry_count_u32 = decode_u32_le(input, ForestCorruptReason::ManifestTruncated)?;
    let byte_size = decode_u64_le(input, ForestCorruptReason::ManifestTruncated)?;
    let min_key = decode_outpoint(
        input,
        ForestCorruptReason::ManifestTruncated,
        ForestCorruptReason::ManifestTableMeta,
    )?;
    let max_key = decode_outpoint(
        input,
        ForestCorruptReason::ManifestTruncated,
        ForestCorruptReason::ManifestTableMeta,
    )?;
    let filter_len = decode_u32_le(input, ForestCorruptReason::ManifestTruncated)?;
    let filter_block_count_u32 = decode_u32_le(input, ForestCorruptReason::ManifestTruncated)?;

    let storage = if is_indexed {
        let count = u32_to_usize(data_block_count);
        if !(2..=TABLE_INDEX_CHUNKS_MAX).contains(&count) || entry_count_u32 < data_block_count {
            return Err(ForestCorruptReason::ManifestTableMeta);
        }
        TableStorage::Indexed {
            index_root: root,
            data_block_count,
        }
    } else {
        if data_block_count != 1 {
            return Err(ForestCorruptReason::ManifestTableMeta);
        }
        TableStorage::SingleBlock { root }
    };
    let Some(entry_count) = std::num::NonZeroU32::new(entry_count_u32) else {
        return Err(ForestCorruptReason::ManifestTableMeta);
    };
    let max_entries_for_blocks = u64::from(data_block_count) * usize_to_u64(TABLE_DATA_ENTRIES_MAX);
    let min_bytes_for_entries =
        u64::from(entry_count_u32) * usize_to_u64(TABLE_ENTRY_ENCODED_SIZE_MIN);
    let max_bytes_for_entries =
        u64::from(entry_count_u32) * usize_to_u64(TABLE_ENTRY_ENCODED_SIZE_MAX);
    let max_bytes_for_blocks = u64::from(data_block_count) * usize_to_u64(TABLE_DATA_PAYLOAD_MAX);
    let valid_entries = u64::from(entry_count_u32) <= max_entries_for_blocks
        && byte_size >= min_bytes_for_entries
        && byte_size <= max_bytes_for_entries.min(max_bytes_for_blocks);
    let valid_keys = if entry_count_u32 == 1 {
        min_key == max_key
    } else {
        min_key < max_key
    };
    let filter_block_count = u32_to_usize(filter_block_count_u32);
    let valid_filter = is_valid_filter_grid_layout(filter_len, filter_block_count);
    if !valid_entries || !valid_keys || !valid_filter {
        return Err(ForestCorruptReason::ManifestTableMeta);
    }

    let mut filter_blocks = Vec::with_capacity(decoded_record_capacity(
        filter_block_count,
        input.len(),
        BLOCK_POINTER_ENCODED_SIZE,
    ));
    for _ in 0..filter_block_count {
        let pointer = decode_block_pointer(
            input,
            ForestCorruptReason::ManifestTruncated,
            ForestCorruptReason::ManifestTableMeta,
        )?;
        filter_blocks.push(pointer);
    }

    Ok(RawTableMeta {
        id,
        storage,
        entry_count,
        byte_size,
        min_key,
        max_key,
        filter_len,
        filter_blocks,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LevelManifest {
    next_table_id: u64,
    levels: [std::sync::Arc<Vec<std::sync::Arc<TableMeta>>>; FOREST_LEVELS_COUNT],
}

impl LevelManifest {
    pub(crate) fn empty() -> LevelManifest {
        LevelManifest {
            next_table_id: 0,
            levels: std::array::from_fn(|_| std::sync::Arc::new(Vec::new())),
        }
    }

    #[cfg(test)]
    pub(crate) fn next_table_id(&self) -> u64 {
        self.next_table_id
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn levels(
        &self,
    ) -> &[std::sync::Arc<Vec<std::sync::Arc<TableMeta>>>; FOREST_LEVELS_COUNT] {
        &self.levels
    }

    #[cfg(test)]
    pub(crate) fn level(&self, index: usize) -> &[std::sync::Arc<TableMeta>] {
        &self.levels[index]
    }

    pub(crate) fn table_count(&self) -> usize {
        self.levels.iter().map(|level| level.len()).sum()
    }

    #[cfg(test)]
    pub(crate) fn total_bytes(&self) -> u64 {
        self.levels
            .iter()
            .flat_map(|level| level.iter())
            .fold(0u64, |acc, table| acc.saturating_add(table.byte_size))
    }

    fn has_overlap_below(
        &self,
        level: usize,
        min_key: crate::transaction::NonNullOutPoint,
        max_key: crate::transaction::NonNullOutPoint,
    ) -> bool {
        assert!(level < FOREST_LEVELS_COUNT);
        assert!(min_key <= max_key);
        for deeper in &self.levels[(level + 1)..] {
            let start = deeper.partition_point(|table| table.max_key < min_key);
            if let Some(table) = deeper.get(start)
                && table.min_key <= max_key
            {
                return true;
            }
        }
        false
    }

    fn encode_payload(&self) -> Result<Vec<u8>, ForestError> {
        encode_manifest_payload(self.next_table_id, &self.levels, |meta, out| {
            meta.encode_record(out)
        })
    }
}

fn encode_manifest_payload<L, T>(
    next_table_id: u64,
    levels: &[L; FOREST_LEVELS_COUNT],
    encode_meta: impl Fn(&T, &mut Vec<u8>) -> Result<(), ForestError>,
) -> Result<Vec<u8>, ForestError>
where
    L: std::borrow::Borrow<Vec<T>>,
{
    let level_count =
        u32::try_from(FOREST_LEVELS_COUNT).map_err(|_| ForestError::ManifestTooLarge)?;
    let mut out = Vec::new();
    MANIFEST_MAGIC.encode(&mut out);
    GRID_FORMAT_VERSION.encode(&mut out);
    next_table_id.encode(&mut out);
    level_count.encode(&mut out);
    for level in levels {
        let level = level.borrow();
        let table_count = u32::try_from(level.len()).map_err(|_| ForestError::ManifestTooLarge)?;
        table_count.encode(&mut out);
        for table in level {
            encode_meta(table, &mut out)?;
        }
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
struct RawManifest {
    next_table_id: u64,
    levels: [Vec<RawTableMeta>; FOREST_LEVELS_COUNT],
}

fn decode_raw_manifest(bytes: &[u8]) -> Result<RawManifest, ForestCorruptReason> {
    let Some((header, mut rest)) = bytes.split_first_chunk::<20>() else {
        return Err(ForestCorruptReason::ManifestHeader);
    };
    if header[0..4] != MANIFEST_MAGIC {
        return Err(ForestCorruptReason::ManifestHeader);
    }
    let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if version != GRID_FORMAT_VERSION {
        return Err(ForestCorruptReason::ManifestHeader);
    }
    let next_table_id = u64::from_le_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15],
    ]);
    let level_count = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
    if u32_to_usize(level_count) != FOREST_LEVELS_COUNT {
        return Err(ForestCorruptReason::ManifestLevelCount);
    }

    let mut levels: [Vec<RawTableMeta>; FOREST_LEVELS_COUNT] = std::array::from_fn(|_| Vec::new());
    let mut seen_ids = std::collections::BTreeSet::new();
    for (level_index, level_tables) in levels.iter_mut().enumerate() {
        let table_count_u32 = decode_u32_le(&mut rest, ForestCorruptReason::ManifestTruncated)?;
        let table_count = u32_to_usize(table_count_u32);
        level_tables.reserve(decoded_record_capacity(
            table_count,
            rest.len(),
            MANIFEST_TABLE_META_MIN_SIZE,
        ));
        let mut previous_max: Option<crate::transaction::NonNullOutPoint> = None;
        for _ in 0..table_count {
            let meta = decode_raw_table_meta(&mut rest)?;
            if meta.id >= next_table_id || !seen_ids.insert(meta.id) {
                return Err(ForestCorruptReason::ManifestDuplicateTableId);
            }
            if level_index >= 1 {
                if let Some(prev) = previous_max
                    && meta.min_key <= prev
                {
                    return Err(ForestCorruptReason::ManifestLevelUnsorted);
                }
                previous_max = Some(meta.max_key);
            }
            level_tables.push(meta);
        }
    }
    if !rest.is_empty() {
        return Err(ForestCorruptReason::ManifestTrailingBytes);
    }
    Ok(RawManifest {
        next_table_id,
        levels,
    })
}

fn write_manifest_payload_to_grid<G: GridWriter>(
    grid: &mut G,
    payload: &[u8],
) -> Result<(crate::grid::BlockPointer, Vec<crate::grid::BlockPointer>), ForestError> {
    if payload.len() <= crate::grid::BLOCK_PAYLOAD_MAX {
        let root = grid.write_block(crate::grid::UserBlockKind::Manifest, payload)?;
        return Ok((root, vec![root]));
    }

    let chunk_count = payload.len().div_ceil(MANIFEST_CHUNK_DATA_MAX);
    let chunk_count_u32 = validate_manifest_chunk_count(chunk_count)?;

    let mut chunk_pointers = Vec::with_capacity(chunk_count);
    for (index, chunk) in payload.chunks(MANIFEST_CHUNK_DATA_MAX).enumerate() {
        let index_u32 = u32::try_from(index).map_err(|_| ForestError::ManifestTooLarge)?;
        let mut block_payload = Vec::with_capacity(MANIFEST_CHUNK_HEADER_SIZE + chunk.len());
        MANIFEST_CHUNK_MAGIC.encode(&mut block_payload);
        GRID_FORMAT_VERSION.encode(&mut block_payload);
        index_u32.encode(&mut block_payload);
        chunk_count_u32.encode(&mut block_payload);
        block_payload.extend_from_slice(chunk);
        assert!(block_payload.len() <= crate::grid::BLOCK_PAYLOAD_MAX);
        let pointer = grid.write_block(crate::grid::UserBlockKind::Manifest, &block_payload)?;
        chunk_pointers.push(pointer);
    }

    let total_len = usize_to_u64(payload.len());
    let mut index_payload =
        Vec::with_capacity(MANIFEST_INDEX_HEADER_SIZE + chunk_count * BLOCK_POINTER_ENCODED_SIZE);
    MANIFEST_INDEX_MAGIC.encode(&mut index_payload);
    GRID_FORMAT_VERSION.encode(&mut index_payload);
    total_len.encode(&mut index_payload);
    chunk_count_u32.encode(&mut index_payload);
    for &pointer in &chunk_pointers {
        encode_block_pointer(pointer, &mut index_payload);
    }
    assert!(index_payload.len() <= crate::grid::BLOCK_PAYLOAD_MAX);
    let root = grid.write_block(crate::grid::UserBlockKind::Manifest, &index_payload)?;
    let mut all_blocks = Vec::with_capacity(chunk_pointers.len() + 1);
    all_blocks.push(root);
    all_blocks.extend(chunk_pointers);
    Ok((root, all_blocks))
}

#[cfg(test)]
fn read_manifest_payload_from_grid<G: GridReader + Sync>(
    grid: &G,
    root: crate::grid::BlockPointer,
) -> Result<(Vec<u8>, Vec<crate::grid::BlockPointer>), ForestError> {
    read_manifest_payload_from_grid_into(grid, root, &mut crate::grid::RunScratch::new())
}

fn read_manifest_payload_from_grid_into<G: GridReader + Sync>(
    grid: &G,
    root: crate::grid::BlockPointer,
    scratch: &mut crate::grid::RunScratch,
) -> Result<(Vec<u8>, Vec<crate::grid::BlockPointer>), ForestError> {
    let root_payload = scratch
        .read_block(grid, root, crate::grid::UserBlockKind::Manifest)?
        .to_vec();
    let Some((magic, _)) = root_payload.split_first_chunk::<4>() else {
        return Err(ForestError::Corrupt(ForestCorruptReason::ManifestHeader));
    };
    if *magic == MANIFEST_MAGIC {
        return Ok((root_payload, vec![root]));
    }
    if *magic != MANIFEST_INDEX_MAGIC {
        return Err(ForestError::Corrupt(ForestCorruptReason::ManifestHeader));
    }

    let Some((header, mut rest)) = root_payload.split_first_chunk::<MANIFEST_INDEX_HEADER_SIZE>()
    else {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::ManifestIndexHeader,
        ));
    };
    let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if version != GRID_FORMAT_VERSION {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::ManifestIndexHeader,
        ));
    }
    let total_len_u64 = u64::from_le_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15],
    ]);
    let chunk_count_u32 = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
    let chunk_count = u32_to_usize(chunk_count_u32);
    if !(2..=MANIFEST_INDEX_CHUNKS_MAX).contains(&chunk_count) {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::ManifestIndexHeader,
        ));
    }
    let Ok(total_len) = usize::try_from(total_len_u64) else {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::ManifestIndexLength,
        ));
    };
    if total_len <= crate::grid::BLOCK_PAYLOAD_MAX
        || total_len.div_ceil(MANIFEST_CHUNK_DATA_MAX) != chunk_count
    {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::ManifestIndexLength,
        ));
    }
    if rest.len() != chunk_count * BLOCK_POINTER_ENCODED_SIZE {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::ManifestIndexLength,
        ));
    }

    let mut all_blocks = Vec::with_capacity(chunk_count + 1);
    all_blocks.push(root);
    let mut seen_addresses = std::collections::BTreeSet::new();
    seen_addresses.insert(root.address);

    let mut chunk_pointers = Vec::with_capacity(chunk_count);
    for _ in 0..chunk_count {
        let pointer = decode_block_pointer(
            &mut rest,
            ForestCorruptReason::ManifestIndexLength,
            ForestCorruptReason::ManifestIndexPointer,
        )
        .map_err(ForestError::Corrupt)?;
        if !seen_addresses.insert(pointer.address) {
            return Err(ForestError::Corrupt(
                ForestCorruptReason::ManifestIndexDuplicateAddress,
            ));
        }
        chunk_pointers.push(pointer);
    }

    let mut payload = Vec::with_capacity(total_len.min(MANIFEST_CHUNK_DATA_MAX * 4));
    let chunk_payloads = read_manifest_chunks(grid, &chunk_pointers, scratch);
    for (expected_index, (&pointer, chunk_payload)) in
        chunk_pointers.iter().zip(chunk_payloads).enumerate()
    {
        let chunk_payload = chunk_payload?;
        let Some((chunk_header, data)) =
            chunk_payload.split_first_chunk::<MANIFEST_CHUNK_HEADER_SIZE>()
        else {
            return Err(ForestError::Corrupt(
                ForestCorruptReason::ManifestChunkHeader,
            ));
        };
        if chunk_header[0..4] != MANIFEST_CHUNK_MAGIC {
            return Err(ForestError::Corrupt(
                ForestCorruptReason::ManifestChunkHeader,
            ));
        }
        let chunk_version = u32::from_le_bytes([
            chunk_header[4],
            chunk_header[5],
            chunk_header[6],
            chunk_header[7],
        ]);
        let stored_index = u32::from_le_bytes([
            chunk_header[8],
            chunk_header[9],
            chunk_header[10],
            chunk_header[11],
        ]);
        let stored_count = u32::from_le_bytes([
            chunk_header[12],
            chunk_header[13],
            chunk_header[14],
            chunk_header[15],
        ]);
        let expected_index_u32 = u32::try_from(expected_index)
            .map_err(|_| ForestError::Corrupt(ForestCorruptReason::ManifestChunkHeader))?;
        if chunk_version != GRID_FORMAT_VERSION
            || stored_index != expected_index_u32
            || stored_count != chunk_count_u32
        {
            return Err(ForestError::Corrupt(
                ForestCorruptReason::ManifestChunkHeader,
            ));
        }
        let is_last = expected_index + 1 == chunk_count;
        if !is_last && data.len() != MANIFEST_CHUNK_DATA_MAX {
            return Err(ForestError::Corrupt(
                ForestCorruptReason::ManifestChunkLength,
            ));
        }
        if is_last && data.is_empty() {
            return Err(ForestError::Corrupt(
                ForestCorruptReason::ManifestChunkLength,
            ));
        }
        payload.extend_from_slice(data);
        all_blocks.push(pointer);
    }

    if payload.len() != total_len {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::ManifestChunkLength,
        ));
    }
    Ok((payload, all_blocks))
}

fn read_verified_table_index<G: GridReader>(
    grid: &G,
    index_root: crate::grid::BlockPointer,
    data_block_count: u32,
    entry_count: std::num::NonZeroU32,
    min_key: crate::transaction::NonNullOutPoint,
    max_key: crate::transaction::NonNullOutPoint,
) -> Result<TableIndex, ForestError> {
    let index_payload = grid.read_block(index_root, crate::grid::UserBlockKind::TableIndex)?;
    decode_verified_table_index(
        &index_payload,
        index_root,
        data_block_count,
        entry_count,
        min_key,
        max_key,
    )
}

fn decode_verified_table_index(
    index_payload: &[u8],
    index_root: crate::grid::BlockPointer,
    data_block_count: u32,
    entry_count: std::num::NonZeroU32,
    min_key: crate::transaction::NonNullOutPoint,
    max_key: crate::transaction::NonNullOutPoint,
) -> Result<TableIndex, ForestError> {
    assert!(u32_to_usize(data_block_count) >= 2);
    assert!(u32_to_usize(data_block_count) <= TABLE_INDEX_CHUNKS_MAX);
    let index = TableIndex::decode(index_payload).map_err(ForestError::Corrupt)?;
    if index
        .chunks
        .iter()
        .any(|chunk| chunk.pointer.address == index_root.address)
    {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableIndexDuplicateAddress,
        ));
    }
    if index.total_entries != entry_count.get()
        || index.chunks.len() != u32_to_usize(data_block_count)
    {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataCountMismatch,
        ));
    }
    if index.min_key != min_key || index.max_key() != max_key {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataBoundsMismatch,
        ));
    }
    Ok(index)
}

fn check_release_block(
    free_set: &crate::grid::FreeSet,
    free_set_pointers: &[crate::grid::BlockPointer],
    is_releasable: fn(&crate::grid::FreeSet, crate::grid::BlockAddress) -> bool,
    seen_addresses: &mut std::collections::BTreeSet<crate::grid::BlockAddress>,
    address: crate::grid::BlockAddress,
) -> Result<(), ForestError> {
    if !is_releasable(free_set, address) {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::ManifestUnallocatedBlock,
        ));
    }
    if free_set_pointers
        .iter()
        .any(|pointer| pointer.address == address)
        || !seen_addresses.insert(address)
    {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::ManifestDuplicateBlock,
        ));
    }
    Ok(())
}

fn claim_manifest_block(
    free_set: &crate::grid::FreeSet,
    claimed: &mut crate::grid::BlockAddressSet,
    address: crate::grid::BlockAddress,
) -> Result<(), ForestError> {
    if address.get() > free_set.block_count_max() || !free_set.is_allocated(address) {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::ManifestUnallocatedBlock,
        ));
    }
    if !claimed.insert(address) {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::ManifestDuplicateBlock,
        ));
    }
    Ok(())
}

fn plan_manifest_reads(
    free_set: &crate::grid::FreeSet,
    mut claimed: crate::grid::BlockAddressSet,
    levels: &[Vec<RawTableMeta>; FOREST_LEVELS_COUNT],
) -> Vec<crate::grid::BlockRead> {
    let mut reads = Vec::new();
    for raw_meta in levels.iter().flatten() {
        let root = raw_meta.storage.root();
        if claim_manifest_block(free_set, &mut claimed, root.address).is_err() {
            break;
        }
        if raw_meta.storage.is_indexed() {
            reads.push(crate::grid::BlockRead {
                pointer: root,
                kind: crate::grid::UserBlockKind::TableIndex,
            });
        }
        if raw_meta
            .filter_blocks
            .iter()
            .any(|pointer| claim_manifest_block(free_set, &mut claimed, pointer.address).is_err())
        {
            break;
        }
        reads.extend(filter_block_reads(&raw_meta.filter_blocks));
    }
    reads
}

fn load_manifest_from_grid<G: GridReader + Sync>(
    grid: &G,
) -> Result<(LevelManifest, Vec<crate::grid::BlockPointer>), ForestError> {
    let Some(root) = grid.user_root() else {
        return Ok((LevelManifest::empty(), Vec::new()));
    };
    let mut scratch = crate::grid::RunScratch::new();
    let (payload, manifest_blocks) =
        read_manifest_payload_from_grid_into(grid, root, &mut scratch)?;
    let raw = decode_raw_manifest(&payload).map_err(ForestError::Corrupt)?;

    let free_set = grid.free_set();
    let mut claimed = crate::grid::BlockAddressSet::new(free_set.block_count_max());
    for pointer in grid.free_set_pointers() {
        let inserted = claimed.insert(pointer.address);
        assert!(inserted);
    }
    for pointer in &manifest_blocks {
        claim_manifest_block(free_set, &mut claimed, pointer.address)?;
    }

    let reads = plan_manifest_reads(free_set, claimed.clone(), &raw.levels);
    let mut payloads = read_manifest_blocks(grid, &reads, &mut scratch);

    let mut levels: [Vec<std::sync::Arc<TableMeta>>; FOREST_LEVELS_COUNT] =
        std::array::from_fn(|_| Vec::new());
    for (level_tables, raw_level) in levels.iter_mut().zip(raw.levels) {
        level_tables.reserve(raw_level.len());
        for raw_meta in raw_level {
            claim_manifest_block(free_set, &mut claimed, raw_meta.storage.root().address)?;
            let storage = match raw_meta.storage {
                TableStorage::SingleBlock { root } => TableMetaStorage::SingleBlock { root },
                TableStorage::Indexed {
                    index_root,
                    data_block_count,
                } => {
                    let index_payload = payloads
                        .next()
                        .expect("claimed index root has a planned read")?;
                    let index = decode_verified_table_index(
                        &index_payload,
                        index_root,
                        data_block_count,
                        raw_meta.entry_count,
                        raw_meta.min_key,
                        raw_meta.max_key,
                    )?;
                    for chunk in &index.chunks {
                        claim_manifest_block(free_set, &mut claimed, chunk.pointer.address)?;
                    }
                    TableMetaStorage::Indexed {
                        index_root,
                        index: std::sync::Arc::new(index),
                    }
                }
            };
            for pointer in &raw_meta.filter_blocks {
                claim_manifest_block(free_set, &mut claimed, pointer.address)?;
            }
            let filter = decode_filter_payloads(
                raw_meta.filter_len,
                raw_meta.filter_blocks.len(),
                &mut payloads,
            )?;
            if filter.is_empty()
                || !filter.contains(outpoint_key_hash(raw_meta.min_key))
                || !filter.contains(outpoint_key_hash(raw_meta.max_key))
            {
                return Err(ForestError::Corrupt(ForestCorruptReason::FilterMismatch));
            }
            level_tables.push(std::sync::Arc::new(TableMeta {
                id: raw_meta.id,
                storage,
                entry_count: raw_meta.entry_count,
                byte_size: raw_meta.byte_size,
                min_key: raw_meta.min_key,
                max_key: raw_meta.max_key,
                filter_len: raw_meta.filter_len,
                filter_blocks: raw_meta.filter_blocks,
                filter,
            }));
        }
    }

    Ok((
        LevelManifest {
            next_table_id: raw.next_table_id,
            levels: levels.map(std::sync::Arc::new),
        },
        manifest_blocks,
    ))
}

#[derive(Debug, PartialEq, Eq)]
enum OwnedTableLookup {
    Coin(ForestCoin),
    Tombstone,
    Miss,
}

fn read_verified_single_block_with<'a, G, T, F>(
    grid: &G,
    root: crate::grid::BlockPointer,
    expected_entry_count: usize,
    expected_min_key: crate::transaction::NonNullOutPoint,
    expected_max_key: crate::transaction::NonNullOutPoint,
    scratch: &'a mut crate::grid::RunScratch,
    parse: F,
) -> Result<(&'a [u8], ValidatedTableDataBlock<T>), ForestError>
where
    G: GridBlockReader,
    F: FnOnce(&[u8]) -> Result<ValidatedTableDataBlock<T>, ForestCorruptReason>,
{
    assert!(expected_entry_count >= 1);
    assert!(expected_entry_count <= TABLE_DATA_ENTRIES_MAX);
    let valid_expected_bounds = if expected_entry_count == 1 {
        expected_min_key == expected_max_key
    } else {
        expected_min_key < expected_max_key
    };
    if !valid_expected_bounds {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataBoundsMismatch,
        ));
    }
    let payload = scratch.read_block(grid, root, crate::grid::UserBlockKind::TableData)?;
    let parsed = parse(payload).map_err(ForestError::Corrupt)?;
    let Some((first_key, last_key)) = parsed.bounds else {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataBoundsMismatch,
        ));
    };
    if parsed.entry_count != expected_entry_count {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataCountMismatch,
        ));
    }
    if first_key != expected_min_key || last_key != expected_max_key {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataBoundsMismatch,
        ));
    }
    assert_eq!(parsed.entry_count, expected_entry_count);
    assert_eq!(first_key, expected_min_key);
    assert_eq!(last_key, expected_max_key);
    Ok((payload, parsed))
}

fn verify_indexed_chunk_payload_with<T, F>(
    index: &TableIndex,
    chunk_index: usize,
    chunk_payload: &[u8],
    parse: F,
) -> Result<ValidatedTableDataBlock<T>, ForestError>
where
    F: FnOnce(&[u8]) -> Result<ValidatedTableDataBlock<T>, ForestCorruptReason>,
{
    assert!(index.chunks.len() >= 2);
    assert!(index.chunks.len() <= TABLE_INDEX_CHUNKS_MAX);
    assert!(chunk_index < index.chunks.len());
    let chunk = &index.chunks[chunk_index];
    let parsed = parse(chunk_payload).map_err(ForestError::Corrupt)?;
    let Some((first_key, last_key)) = parsed.bounds else {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataBoundsMismatch,
        ));
    };
    if chunk_index == 0 {
        if first_key != index.min_key {
            return Err(ForestError::Corrupt(
                ForestCorruptReason::TableDataBoundsMismatch,
            ));
        }
    } else {
        let previous_chunk = &index.chunks[chunk_index - 1];
        if first_key <= previous_chunk.last_key {
            return Err(ForestError::Corrupt(ForestCorruptReason::TableDataUnsorted));
        }
    }
    if last_key != chunk.last_key {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataBoundsMismatch,
        ));
    }
    Ok(parsed)
}

fn read_verified_single_block<G: GridBlockReader>(
    grid: &G,
    root: crate::grid::BlockPointer,
    expected_entry_count: usize,
    expected_min_key: crate::transaction::NonNullOutPoint,
    expected_max_key: crate::transaction::NonNullOutPoint,
    scratch: &mut crate::grid::RunScratch,
) -> Result<Vec<TableEntry>, ForestError> {
    let (_, block) = read_verified_single_block_with(
        grid,
        root,
        expected_entry_count,
        expected_min_key,
        expected_max_key,
        scratch,
        parse_decoded_table_block,
    )?;
    Ok(block.entries)
}

fn decode_verified_indexed_chunk_payload(
    index: &TableIndex,
    chunk_index: usize,
    chunk_payload: &[u8],
) -> Result<ValidatedTableDataBlock<Vec<TableEntry>>, ForestError> {
    verify_indexed_chunk_payload_with(index, chunk_index, chunk_payload, parse_decoded_table_block)
}

#[derive(Debug)]
struct VerifiedTableChunk<T> {
    payload: Vec<u8>,
    block: ValidatedTableDataBlock<T>,
}

fn read_verified_raw_single_block_into<G: GridBlockReader>(
    grid: &G,
    root: crate::grid::BlockPointer,
    expected_entry_count: usize,
    expected_bounds: (
        crate::transaction::NonNullOutPoint,
        crate::transaction::NonNullOutPoint,
    ),
    scratch: &mut crate::grid::RunScratch,
    entries_out: &mut Vec<PeekedRawEntry>,
) -> Result<VerifiedTableChunk<()>, ForestError> {
    let (expected_min_key, expected_max_key) = expected_bounds;
    entries_out.clear();
    let result = read_verified_single_block_with(
        grid,
        root,
        expected_entry_count,
        expected_min_key,
        expected_max_key,
        scratch,
        |payload| validate_raw_table_data_block_into(payload, entries_out),
    );
    match result {
        Ok((payload, block)) => {
            assert!(payload.len() <= crate::grid::BLOCK_PAYLOAD_MAX);
            assert_eq!(block.entry_count, expected_entry_count);
            assert_eq!(entries_out.len(), expected_entry_count);
            Ok(VerifiedTableChunk {
                payload: payload.to_vec(),
                block,
            })
        }
        Err(error) => {
            entries_out.clear();
            Err(error)
        }
    }
}

#[cfg(test)]
fn read_verified_raw_single_block<G: GridBlockReader>(
    grid: &G,
    root: crate::grid::BlockPointer,
    expected_entry_count: usize,
    expected_min_key: crate::transaction::NonNullOutPoint,
    expected_max_key: crate::transaction::NonNullOutPoint,
    scratch: &mut crate::grid::RunScratch,
) -> Result<VerifiedTableChunk<()>, ForestError> {
    let mut entries = Vec::new();
    read_verified_raw_single_block_into(
        grid,
        root,
        expected_entry_count,
        (expected_min_key, expected_max_key),
        scratch,
        &mut entries,
    )
}

fn validate_verified_indexed_chunk_payload_into(
    index: &TableIndex,
    chunk_index: usize,
    chunk_payload: &[u8],
    entries_out: &mut Vec<PeekedRawEntry>,
) -> Result<ValidatedTableDataBlock<()>, ForestError> {
    entries_out.clear();
    let result = verify_indexed_chunk_payload_with(index, chunk_index, chunk_payload, |payload| {
        validate_raw_table_data_block_into(payload, entries_out)
    });
    match result {
        Ok(validated) => {
            assert!(validated.entry_count >= 1);
            assert_eq!(entries_out.len(), validated.entry_count);
            assert!(entries_out.len() <= TABLE_DATA_ENTRIES_MAX);
            Ok(validated)
        }
        Err(error) => {
            entries_out.clear();
            Err(error)
        }
    }
}

#[cfg(test)]
fn validate_verified_indexed_chunk_payload(
    index: &TableIndex,
    chunk_index: usize,
    chunk_payload: &[u8],
) -> Result<ValidatedTableDataBlock<()>, ForestError> {
    let mut entries = Vec::new();
    validate_verified_indexed_chunk_payload_into(index, chunk_index, chunk_payload, &mut entries)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TableDataFirstKeyBound {
    Exact(crate::transaction::NonNullOutPoint),
    StrictlyAfter(crate::transaction::NonNullOutPoint),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TableDataBlockExpectation {
    pointer: crate::grid::BlockPointer,
    expected_entry_count: Option<std::num::NonZeroU32>,
    first_key_bound: TableDataFirstKeyBound,
    expected_last_key: crate::transaction::NonNullOutPoint,
}

fn resolve_table_data_block_expectation(
    meta: &TableMeta,
    outpoint: crate::transaction::NonNullOutPoint,
) -> Result<Option<TableDataBlockExpectation>, ForestError> {
    match &meta.storage {
        TableMetaStorage::SingleBlock { root } => {
            assert!(u32_to_usize(meta.entry_count.get()) <= TABLE_DATA_ENTRIES_MAX);
            Ok(Some(TableDataBlockExpectation {
                pointer: *root,
                expected_entry_count: Some(meta.entry_count),
                first_key_bound: TableDataFirstKeyBound::Exact(meta.min_key),
                expected_last_key: meta.max_key,
            }))
        }
        TableMetaStorage::Indexed { index, .. } => {
            assert!(index.chunks.len() >= 2);
            assert!(index.chunks.len() <= TABLE_INDEX_CHUNKS_MAX);
            if index.total_entries != meta.entry_count.get() {
                return Err(ForestError::Corrupt(
                    ForestCorruptReason::TableDataCountMismatch,
                ));
            }
            if index.min_key != meta.min_key || index.max_key() != meta.max_key {
                return Err(ForestError::Corrupt(
                    ForestCorruptReason::TableDataBoundsMismatch,
                ));
            }
            let chunk_index = index
                .chunks
                .partition_point(|chunk| chunk.last_key < outpoint);
            let Some(chunk) = index.chunks.get(chunk_index) else {
                return Ok(None);
            };
            let first_key_bound = if chunk_index == 0 {
                TableDataFirstKeyBound::Exact(index.min_key)
            } else {
                TableDataFirstKeyBound::StrictlyAfter(index.chunks[chunk_index - 1].last_key)
            };
            Ok(Some(TableDataBlockExpectation {
                pointer: chunk.pointer,
                expected_entry_count: None,
                first_key_bound,
                expected_last_key: chunk.last_key,
            }))
        }
    }
}

fn lookup_targets_in_table_data_block_on_grid<G: GridBlockReader>(
    grid: &G,
    expectation: TableDataBlockExpectation,
    targets: &[crate::transaction::NonNullOutPoint],
    scratch: &mut crate::storage::AlignedSectorBuf,
) -> Result<Vec<OwnedTableLookup>, ForestError> {
    let payload = grid.read_block_into(
        expectation.pointer,
        crate::grid::UserBlockKind::TableData,
        scratch,
    )?;
    let ScannedTableDataBlockTargets::NonEmpty {
        entry_count,
        first_key,
        last_key,
        lookups,
    } = scan_table_data_block_targets(payload, targets).map_err(ForestError::Corrupt)?
    else {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataBoundsMismatch,
        ));
    };
    if let Some(expected_count) = expectation.expected_entry_count
        && entry_count.get() != u32_to_usize(expected_count.get())
    {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataCountMismatch,
        ));
    }
    match expectation.first_key_bound {
        TableDataFirstKeyBound::Exact(expected_first) => {
            if first_key != expected_first {
                return Err(ForestError::Corrupt(
                    ForestCorruptReason::TableDataBoundsMismatch,
                ));
            }
        }
        TableDataFirstKeyBound::StrictlyAfter(previous_last) => {
            if first_key <= previous_last {
                return Err(ForestError::Corrupt(ForestCorruptReason::TableDataUnsorted));
            }
        }
    }
    let last_key_mismatch = match last_key {
        Some(last_key) => last_key != expectation.expected_last_key,
        None => targets.last() == Some(&expectation.expected_last_key),
    };
    if last_key_mismatch {
        return Err(ForestError::Corrupt(
            ForestCorruptReason::TableDataBoundsMismatch,
        ));
    }
    Ok(lookups)
}

#[cfg(any(test, fuzzing))]
fn lookup_table_on_grid<G: GridBlockReader>(
    grid: &G,
    meta: &TableMeta,
    outpoint: crate::transaction::NonNullOutPoint,
) -> Result<OwnedTableLookup, ForestError> {
    let Some(expectation) = resolve_table_data_block_expectation(meta, outpoint)? else {
        return Ok(OwnedTableLookup::Miss);
    };
    let mut scratch = crate::storage::AlignedSectorBuf::new(crate::grid::BLOCK_SECTORS);
    let mut lookups =
        lookup_targets_in_table_data_block_on_grid(grid, expectation, &[outpoint], &mut scratch)?;
    let Some(lookup) = lookups.pop() else {
        unreachable!("single-target scan returns one lookup");
    };
    assert!(lookups.is_empty());
    Ok(lookup)
}

#[cfg(any(test, fuzzing))]
fn read_table_entries_with_blocks<G: GridBlockReader>(
    grid: &G,
    meta: &TableMeta,
) -> Result<(Vec<TableEntry>, Vec<crate::grid::BlockAddress>), ForestError> {
    match meta.storage.as_descriptor() {
        TableStorage::SingleBlock { root } => {
            let mut scratch = crate::grid::RunScratch::new();
            let entries = read_verified_single_block(
                grid,
                root,
                u32_to_usize(meta.entry_count.get()),
                meta.min_key,
                meta.max_key,
                &mut scratch,
            )?;
            Ok((entries, vec![root.address]))
        }
        TableStorage::Indexed {
            index_root,
            data_block_count,
        } => {
            let index_payload =
                grid.read_block(index_root, crate::grid::UserBlockKind::TableIndex)?;
            let (entries, addresses, index) =
                read_indexed_table_entries_from_grid(grid, index_root.address, &index_payload)?;
            if index.total_entries != meta.entry_count.get()
                || index.chunks.len() != u32_to_usize(data_block_count)
            {
                return Err(ForestError::Corrupt(
                    ForestCorruptReason::TableDataCountMismatch,
                ));
            }
            if index.min_key != meta.min_key || index.max_key() != meta.max_key {
                return Err(ForestError::Corrupt(
                    ForestCorruptReason::TableDataBoundsMismatch,
                ));
            }
            Ok((entries, addresses))
        }
    }
}

#[cfg(any(test, fuzzing))]
fn read_table_meta_with_blocks<G: GridReader>(
    grid: &G,
    meta: &TableMeta,
) -> Result<(Table, Vec<crate::grid::BlockAddress>), ForestError> {
    let (entries, addresses) = read_table_entries_with_blocks(grid, meta)?;
    let table = Table::build(entries)?;
    Ok((table, addresses))
}

#[cfg(any(test, fuzzing))]
fn write_table_meta_to_grid<G: GridWriter>(
    grid: &mut G,
    id: u64,
    table: &Table,
) -> Result<std::sync::Arc<TableMeta>, ForestError> {
    assert!(!table.is_empty());
    let written = write_table_to_grid(grid, table)?;
    let (Some(min_key), Some(max_key)) = (written.min_key, written.max_key) else {
        unreachable!("non-empty table has key bounds");
    };
    let entry_count = std::num::NonZeroU32::new(written.entry_count)
        .expect("non-empty table has non-zero entry count");
    assert!(table.filter().contains(outpoint_key_hash(min_key)));
    assert!(table.filter().contains(outpoint_key_hash(max_key)));
    let (filter_len, filter_blocks) = write_filter_to_grid(grid, table.filter())?;
    Ok(std::sync::Arc::new(TableMeta {
        id,
        storage: written.storage,
        entry_count,
        byte_size: written.byte_size,
        min_key,
        max_key,
        filter_len,
        filter_blocks,
        filter: table.filter().clone(),
    }))
}

#[cfg(any(test, fuzzing))]
fn split_entries_by_target_bytes(
    entries: Vec<TableEntry>,
    target_table_bytes: usize,
) -> Result<Vec<Table>, ForestError> {
    assert!(target_table_bytes >= 1);
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let original_len = entries.len();
    let limit = target_table_bytes.min(FOREST_TABLE_BYTES_MAX);
    let total_bytes: usize = entries.iter().fold(0usize, |acc, entry| {
        acc.saturating_add(encoded_table_entry_size(entry))
    });
    if total_bytes <= limit {
        return Ok(vec![Table::build(entries)?]);
    }
    let mut output = Vec::new();
    let mut current: Vec<TableEntry> = Vec::new();
    let mut current_bytes: usize = 0;
    for entry in entries {
        let entry_bytes = encoded_table_entry_size(&entry);
        if !current.is_empty() && current_bytes.saturating_add(entry_bytes) > limit {
            output.push(Table::build(current)?);
            current = Vec::new();
            current_bytes = 0;
        }
        current_bytes = current_bytes.saturating_add(entry_bytes);
        current.push(entry);
    }
    if !current.is_empty() {
        output.push(Table::build(current)?);
    }
    let split_len: usize = output.iter().map(Table::len).sum();
    assert_eq!(split_len, original_len);
    for [prev, next] in output.array_windows() {
        let prev_last = prev.entries().last().expect("split table is non-empty");
        let next_first = next.entries().first().expect("split table is non-empty");
        assert!(prev_last.outpoint() < next_first.outpoint());
    }
    Ok(output)
}

#[cfg(any(test, fuzzing))]
fn split_table_by_target_bytes(
    table: Table,
    target_table_bytes: usize,
) -> Result<Vec<Table>, ForestError> {
    assert!(target_table_bytes >= 1);
    if table.is_empty() {
        return Ok(Vec::new());
    }
    let limit = target_table_bytes.min(FOREST_TABLE_BYTES_MAX);
    let total_bytes: usize = table.entries().iter().fold(0usize, |acc, entry| {
        acc.saturating_add(encoded_table_entry_size(entry))
    });
    if total_bytes <= limit {
        return Ok(vec![table]);
    }
    split_entries_by_target_bytes(table.entries, target_table_bytes)
}

fn overlapping_range_in_level(
    level: &[std::sync::Arc<TableMeta>],
    min_key: crate::transaction::NonNullOutPoint,
    max_key: crate::transaction::NonNullOutPoint,
) -> std::ops::Range<usize> {
    assert!(min_key <= max_key);
    let start = level.partition_point(|table| table.max_key < min_key);
    let end = level.partition_point(|table| table.min_key <= max_key);
    assert!(start <= end);
    assert!(end <= level.len());
    start..end
}

fn sum_table_bytes(tables: &[std::sync::Arc<TableMeta>]) -> u64 {
    tables
        .iter()
        .fold(0u64, |acc, table| acc.saturating_add(table.byte_size))
}

fn key_bounds(
    tables: &[std::sync::Arc<TableMeta>],
) -> Option<(
    crate::transaction::NonNullOutPoint,
    crate::transaction::NonNullOutPoint,
)> {
    let first = tables.first()?;
    let mut min_key = first.min_key;
    let mut max_key = first.max_key;
    for table in &tables[1..] {
        min_key = min_key.min(table.min_key);
        max_key = max_key.max(table.max_key);
    }
    assert!(min_key <= max_key);
    Some((min_key, max_key))
}

fn plan_l0_compaction(
    source: &[std::sync::Arc<TableMeta>],
    dest: &[std::sync::Arc<TableMeta>],
    compaction_bytes_max: u64,
    tables_max: usize,
) -> Option<(std::ops::Range<usize>, std::ops::Range<usize>)> {
    assert!(compaction_bytes_max >= 1);
    assert!(tables_max >= 2);
    if source.is_empty() {
        return None;
    }
    let mut start = source.len() - 1;
    let (min_key, max_key) = key_bounds(&source[start..])?;
    let mut dest_range = overlapping_range_in_level(dest, min_key, max_key);
    while start > 0 {
        let candidate_start = start - 1;
        let candidate_source = &source[candidate_start..];
        let (cand_min, cand_max) = key_bounds(candidate_source)?;
        let cand_dest_range = overlapping_range_in_level(dest, cand_min, cand_max);
        let cand_count = candidate_source.len() + cand_dest_range.len();
        let cand_bytes = sum_table_bytes(candidate_source)
            .saturating_add(sum_table_bytes(&dest[cand_dest_range.clone()]));
        if cand_count <= tables_max && cand_bytes <= compaction_bytes_max {
            start = candidate_start;
            dest_range = cand_dest_range;
        } else {
            break;
        }
    }
    assert!(start < source.len());
    Some((start..source.len(), dest_range))
}

fn should_split_compaction(
    source_count: usize,
    dest_count: usize,
    total_bytes: u64,
    compaction_bytes_max: u64,
    tables_max: usize,
) -> bool {
    source_count == 1
        && dest_count > 1
        && (source_count + dest_count > tables_max || total_bytes > compaction_bytes_max)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ForestConfig {
    pub(crate) nursery_bytes_budget: usize,
    pub(crate) flush_bytes_max: usize,
    pub(crate) compaction_bytes_max: u64,
    pub(crate) target_table_bytes: usize,
    pub(crate) l0_tables_max: usize,
    pub(crate) l1_bytes_max: u64,
    pub(crate) level_size_multiplier: u64,
}

impl ForestConfig {
    pub(crate) fn for_chain(nursery_bytes_budget: std::num::NonZeroUsize) -> ForestConfig {
        let config = ForestConfig {
            nursery_bytes_budget: nursery_bytes_budget.get(),
            flush_bytes_max: FOREST_FLUSH_BYTES_MAX,
            compaction_bytes_max: FOREST_COMPACTION_BYTES_MAX,
            target_table_bytes: 8 * 1024 * 1024,
            l0_tables_max: 4,
            l1_bytes_max: 256 * 1024 * 1024,
            level_size_multiplier: 10,
        };
        assert!(config.is_valid());
        config
    }

    pub(crate) fn is_valid(&self) -> bool {
        self.nursery_bytes_budget >= 1
            && self.flush_bytes_max >= 1
            && self.flush_bytes_max <= FOREST_FLUSH_BYTES_MAX
            && self.compaction_bytes_max >= 1
            && self.compaction_bytes_max <= FOREST_COMPACTION_BYTES_MAX
            && self.target_table_bytes >= 1
            && self.target_table_bytes <= FOREST_TABLE_BYTES_MAX
            && self.l0_tables_max >= 1
            && self.l0_tables_max <= COMPACTION_TABLES_MAX
            && self.l1_bytes_max >= 1
            && self.level_size_multiplier >= 2
    }
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FlushReport {
    pub(crate) flushed_entries: usize,
    pub(crate) flushed_nursery_bytes: usize,
    pub(crate) flushed_table_bytes: u64,
    pub(crate) table_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ForestLookupStats {
    pub(crate) lookups: u64,
    pub(crate) grid_reads: u64,
    pub(crate) filter_false_positives: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CompactionReport {
    pub(crate) compacted: bool,
    pub(crate) steps: u64,
    pub(crate) source_level: usize,
    pub(crate) dest_level: usize,
    pub(crate) input_tables: usize,
    pub(crate) output_tables: usize,
    pub(crate) input_bytes: u64,
    pub(crate) output_bytes: u64,
    pub(crate) released_blocks: usize,
}

#[cfg(any(test, fuzzing))]
#[derive(Debug)]
pub(crate) struct CoinForest<S: crate::storage::Storage> {
    grid: crate::grid::Grid<S>,
    nursery: Nursery,
    manifest: LevelManifest,
    manifest_blocks: Vec<crate::grid::BlockPointer>,
    config: ForestConfig,
}

#[cfg(any(test, fuzzing))]
impl<S: crate::storage::Storage> CoinForest<S> {
    pub(crate) fn open(
        storage: S,
        file: crate::storage::FileId,
        block_count_max: u64,
        config: ForestConfig,
    ) -> Result<CoinForest<S>, ForestError> {
        if !config.is_valid() {
            return Err(ForestError::InvalidConfig);
        }
        let grid = crate::grid::Grid::open(storage, file, block_count_max)?;
        let (manifest, manifest_blocks) = load_manifest_from_grid(&grid)?;
        Ok(CoinForest {
            grid,
            nursery: Nursery::new(config.nursery_bytes_budget),
            manifest,
            manifest_blocks,
            config,
        })
    }

    pub(crate) fn nursery(&self) -> &Nursery {
        &self.nursery
    }

    pub(crate) fn manifest(&self) -> &LevelManifest {
        &self.manifest
    }

    pub(crate) fn grid(&self) -> &crate::grid::Grid<S> {
        &self.grid
    }

    #[cfg(test)]
    pub(crate) fn needs_recovery(&self) -> bool {
        self.grid.needs_recovery()
    }

    #[cfg(test)]
    pub(crate) fn needs_flush(&self) -> bool {
        self.nursery.needs_flush()
    }

    pub(crate) fn apply_block(&mut self, block: BlockChanges) -> NurseryBlockUndo {
        self.nursery.apply_block(block)
    }

    pub(crate) fn disconnect_block(&mut self, undo: NurseryBlockUndo) {
        self.nursery.disconnect_block(undo);
    }

    pub(crate) fn get(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> Result<Option<ForestCoin>, ForestError> {
        match self.nursery.get(outpoint) {
            NurseryLookup::Coin(coin) => return Ok(Some(coin.clone())),
            NurseryLookup::Spent => return Ok(None),
            NurseryLookup::Miss => {}
        }

        let key_hash = outpoint_key_hash(outpoint);
        for table in self.manifest.levels[0].iter() {
            if outpoint < table.min_key || outpoint > table.max_key {
                continue;
            }
            if !table.filter.contains(key_hash) {
                continue;
            }
            match lookup_table_on_grid(&self.grid, table, outpoint)? {
                OwnedTableLookup::Coin(coin) => return Ok(Some(coin)),
                OwnedTableLookup::Tombstone => return Ok(None),
                OwnedTableLookup::Miss => {}
            }
        }

        for level in &self.manifest.levels[1..] {
            let idx = level.partition_point(|table| table.max_key < outpoint);
            if let Some(table) = level.get(idx)
                && outpoint >= table.min_key
                && table.filter.contains(key_hash)
            {
                match lookup_table_on_grid(&self.grid, table, outpoint)? {
                    OwnedTableLookup::Coin(coin) => return Ok(Some(coin)),
                    OwnedTableLookup::Tombstone => return Ok(None),
                    OwnedTableLookup::Miss => {}
                }
            }
        }

        Ok(None)
    }

    pub(crate) fn flush_step(&mut self) -> Result<FlushReport, ForestError> {
        if self.grid.needs_recovery() {
            return Err(ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            ));
        }
        let Some(PlannedFlush {
            exact_bytes,
            entries,
        }) = self
            .nursery
            .plan_flush_batch(self.config.flush_bytes_max, TABLE_ENTRIES_MAX)
        else {
            return Ok(FlushReport {
                flushed_entries: 0,
                flushed_nursery_bytes: 0,
                flushed_table_bytes: 0,
                table_id: None,
            });
        };

        let flushed_entries = entries.len();
        let table = Table::build(entries)?;

        let table_id = self.manifest.next_table_id;
        let next_table_id = table_id
            .checked_add(1)
            .ok_or(ForestError::ManifestTooLarge)?;

        let write_outcome = (|| -> Result<
            (
                LevelManifest,
                crate::grid::BlockPointer,
                Vec<crate::grid::BlockPointer>,
                u64,
            ),
            ForestError,
        > {
            let meta = write_table_meta_to_grid(&mut self.grid, table_id, &table)?;
            let flushed_table_bytes = meta.byte_size;
            let mut next_manifest = self.manifest.clone();
            next_manifest.next_table_id = next_table_id;
            std::sync::Arc::make_mut(&mut next_manifest.levels[0]).insert(0, meta);
            let manifest_payload = next_manifest.encode_payload()?;
            let (new_manifest_root, new_manifest_blocks) =
                write_manifest_payload_to_grid(&mut self.grid, &manifest_payload)?;
            Ok((
                next_manifest,
                new_manifest_root,
                new_manifest_blocks,
                flushed_table_bytes,
            ))
        })();

        let (next_manifest, new_manifest_root, new_manifest_blocks, flushed_table_bytes) =
            match write_outcome {
                Ok(result) => result,
                Err(error) => {
                    self.grid.rollback();
                    return Err(error);
                }
            };

        for old_ptr in &self.manifest_blocks {
            self.grid.release_block(old_ptr.address);
        }
        if let Err(error) = self.grid.checkpoint(Some(new_manifest_root)) {
            if !self.grid.needs_recovery() {
                self.grid.rollback();
            }
            return Err(ForestError::Checkpoint(error));
        }
        let drained = self.nursery.take_flush_batch(exact_bytes);
        assert_eq!(drained.len(), flushed_entries);
        self.manifest = next_manifest;
        self.manifest_blocks = new_manifest_blocks;

        Ok(FlushReport {
            flushed_entries,
            flushed_nursery_bytes: exact_bytes,
            flushed_table_bytes,
            table_id: Some(table_id),
        })
    }

    pub(crate) fn needs_compaction(&self) -> Option<usize> {
        manifest_needs_compaction(&self.manifest, &self.config)
    }

    fn plan_compaction(
        &self,
        source_level: usize,
    ) -> Option<(std::ops::Range<usize>, std::ops::Range<usize>)> {
        plan_manifest_compaction(&self.manifest, &self.config, source_level)
    }

    pub(crate) fn compact_step(&mut self) -> Result<CompactionReport, ForestError> {
        if self.grid.needs_recovery() {
            return Err(ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            ));
        }
        let Some(source_level) = self.needs_compaction() else {
            return Ok(CompactionReport {
                compacted: false,
                steps: 0,
                source_level: 0,
                dest_level: 0,
                input_tables: 0,
                output_tables: 0,
                input_bytes: 0,
                output_bytes: 0,
                released_blocks: 0,
            });
        };
        let dest_level = source_level + 1;
        let Some((source_range, dest_range)) = self.plan_compaction(source_level) else {
            return Ok(CompactionReport {
                compacted: false,
                steps: 0,
                source_level,
                dest_level,
                input_tables: 0,
                output_tables: 0,
                input_bytes: 0,
                output_bytes: 0,
                released_blocks: 0,
            });
        };

        let source_slice = &self.manifest.levels[source_level][source_range.clone()];
        let dest_slice = &self.manifest.levels[dest_level][dest_range.clone()];

        let total_unsplit_bytes =
            sum_table_bytes(source_slice).saturating_add(sum_table_bytes(dest_slice));
        let needs_split = should_split_compaction(
            source_slice.len(),
            dest_slice.len(),
            total_unsplit_bytes,
            self.config.compaction_bytes_max,
            COMPACTION_TABLES_MAX,
        );

        let mut source_tables: Vec<Table> = Vec::with_capacity(source_slice.len());
        let mut release_addresses: Vec<crate::grid::BlockAddress> = Vec::new();
        for meta in source_slice {
            let (table, blocks) = read_table_meta_with_blocks(&self.grid, meta)?;
            source_tables.push(table);
            release_addresses.extend(blocks);
            for pointer in &meta.filter_blocks {
                release_addresses.push(pointer.address);
            }
        }

        let (effective_dest_range, remaining_source_table, merge_inputs_bytes) = if needs_split {
            let plan = plan_source_split_from_prepared(
                &prepare_input_table(&source_slice[0])?,
                dest_slice,
                self.config.compaction_bytes_max,
                COMPACTION_DEST_TABLES_MAX,
            );
            let mut left_entries = source_tables.remove(0).entries;
            let entry_cursor =
                left_entries.partition_point(|entry| entry.outpoint() <= plan.max_key_limit);
            let right_entries = left_entries.split_off(entry_cursor);
            assert!(!left_entries.is_empty());
            let merge_bytes = left_entries.iter().fold(
                sum_table_bytes(&dest_slice[..plan.dest_count]),
                |bytes, entry| bytes.saturating_add(usize_to_u64(encoded_table_entry_size(entry))),
            );
            let left_table = Table::build(left_entries)?;
            let right_table = if right_entries.is_empty() {
                None
            } else {
                Some(Table::build(right_entries)?)
            };
            source_tables.push(left_table);
            (
                dest_range.start..(dest_range.start + plan.dest_count),
                right_table,
                merge_bytes,
            )
        } else {
            (dest_range.clone(), None, total_unsplit_bytes)
        };

        let consumed_dest_slice = &self.manifest.levels[dest_level][effective_dest_range.clone()];
        let mut dest_tables: Vec<Table> = Vec::with_capacity(consumed_dest_slice.len());
        for meta in consumed_dest_slice {
            let (table, blocks) = read_table_meta_with_blocks(&self.grid, meta)?;
            dest_tables.push(table);
            release_addresses.extend(blocks);
            for pointer in &meta.filter_blocks {
                release_addresses.push(pointer.address);
            }
        }

        let mut merge_min: Option<crate::transaction::NonNullOutPoint> = None;
        let mut merge_max: Option<crate::transaction::NonNullOutPoint> = None;
        for table in source_tables.iter().chain(dest_tables.iter()) {
            if let Some(first) = table.entries().first() {
                let key = first.outpoint();
                merge_min = Some(match merge_min {
                    Some(current) => current.min(key),
                    None => key,
                });
            }
            if let Some(last) = table.entries().last() {
                let key = last.outpoint();
                merge_max = Some(match merge_max {
                    Some(current) => current.max(key),
                    None => key,
                });
            }
        }
        let is_bottom_level = match (merge_min, merge_max) {
            (Some(min_key), Some(max_key)) => !self
                .manifest
                .has_overlap_below(dest_level, min_key, max_key),
            _ => true,
        };
        let mode = if is_bottom_level {
            CompactionMode::BottomLevel
        } else {
            CompactionMode::Intermediate
        };

        let mut table_refs: Vec<&Table> =
            Vec::with_capacity(source_tables.len() + dest_tables.len());
        for table in &source_tables {
            table_refs.push(table);
        }
        for table in &dest_tables {
            table_refs.push(table);
        }
        assert!(table_refs.len() <= COMPACTION_TABLES_MAX);
        let merged = compact_tables(&table_refs, mode)?;
        let output_tables = split_table_by_target_bytes(merged, self.config.target_table_bytes)?;

        for old_ptr in &self.manifest_blocks {
            release_addresses.push(old_ptr.address);
        }
        let mut release_unique = std::collections::BTreeSet::new();
        for &address in &release_addresses {
            check_release_block(
                self.grid.free_set(),
                self.grid.free_set_pointers(),
                crate::grid::FreeSet::is_committed,
                &mut release_unique,
                address,
            )?;
        }

        let input_tables_count = source_slice.len() + consumed_dest_slice.len();
        let output_tables_count = output_tables.len();

        let write_outcome = (|| -> Result<
            (
                LevelManifest,
                crate::grid::BlockPointer,
                Vec<crate::grid::BlockPointer>,
                u64,
            ),
            ForestError,
        > {
            let mut next_id = self.manifest.next_table_id;
            let mut new_dest_metas = Vec::with_capacity(output_tables.len());
            let mut output_bytes: u64 = 0;
            for table in &output_tables {
                let id = next_id;
                next_id = next_id.checked_add(1).ok_or(ForestError::ManifestTooLarge)?;
                let meta = write_table_meta_to_grid(&mut self.grid, id, table)?;
                output_bytes = output_bytes.saturating_add(meta.byte_size);
                new_dest_metas.push(meta);
            }
            let remaining_meta = match &remaining_source_table {
                Some(table) => {
                    let id = next_id;
                    next_id = next_id.checked_add(1).ok_or(ForestError::ManifestTooLarge)?;
                    Some(write_table_meta_to_grid(&mut self.grid, id, table)?)
                }
                None => None,
            };

            let mut next_manifest = self.manifest.clone();
            next_manifest.next_table_id = next_id;
            match remaining_meta {
                Some(meta) => {
                    std::sync::Arc::make_mut(&mut next_manifest.levels[source_level])
                        .splice(source_range.clone(), std::iter::once(meta));
                }
                None => {
                    std::sync::Arc::make_mut(&mut next_manifest.levels[source_level])
                        .drain(source_range.clone());
                }
            }
            if !effective_dest_range.is_empty() || !new_dest_metas.is_empty() {
                std::sync::Arc::make_mut(&mut next_manifest.levels[dest_level])
                    .splice(effective_dest_range.clone(), new_dest_metas);
            }
            assert!(
                next_manifest.levels[dest_level].is_sorted_by(|a, b| a.max_key < b.min_key)
            );
            if source_level >= 1 {
                assert!(
                    next_manifest.levels[source_level].is_sorted_by(|a, b| a.max_key < b.min_key)
                );
            }

            let manifest_payload = next_manifest.encode_payload()?;
            let (new_manifest_root, new_manifest_blocks) =
                write_manifest_payload_to_grid(&mut self.grid, &manifest_payload)?;
            Ok((
                next_manifest,
                new_manifest_root,
                new_manifest_blocks,
                output_bytes,
            ))
        })();

        let (next_manifest, new_manifest_root, new_manifest_blocks, output_bytes) =
            match write_outcome {
                Ok(result) => result,
                Err(error) => {
                    self.grid.rollback();
                    return Err(error);
                }
            };

        let released_blocks = release_addresses.len();
        for address in release_addresses {
            self.grid.release_block(address);
        }

        if let Err(error) = self.grid.checkpoint(Some(new_manifest_root)) {
            if !self.grid.needs_recovery() {
                self.grid.rollback();
            }
            return Err(ForestError::Checkpoint(error));
        }
        self.manifest = next_manifest;
        self.manifest_blocks = new_manifest_blocks;

        Ok(CompactionReport {
            compacted: true,
            steps: 1,
            source_level,
            dest_level,
            input_tables: input_tables_count,
            output_tables: output_tables_count,
            input_bytes: merge_inputs_bytes,
            output_bytes,
            released_blocks,
        })
    }

    pub(crate) fn live_block_pointers(
        &self,
    ) -> Result<Vec<crate::grid::BlockPointer>, ForestError> {
        collect_live_block_pointers(&self.grid, &self.manifest, &self.manifest_blocks)
    }

    #[cfg(test)]
    pub(crate) fn prefetch(
        &self,
        outpoints: &[crate::transaction::NonNullOutPoint],
        in_flight_max: usize,
    ) -> Result<PrefetchedCoins, ForestError> {
        prefetch_from_reader(
            &self.grid,
            &self.nursery,
            &self.manifest,
            outpoints,
            in_flight_max,
        )
    }
}

fn collect_live_block_pointers<G: GridReader>(
    grid: &G,
    manifest: &LevelManifest,
    manifest_blocks: &[crate::grid::BlockPointer],
) -> Result<Vec<crate::grid::BlockPointer>, ForestError> {
    let mut pointers = Vec::new();
    pointers.extend_from_slice(manifest_blocks);
    for level in &manifest.levels {
        for table in level.iter() {
            pointers.push(table.storage.root());
            pointers.extend_from_slice(&table.filter_blocks);
            if let TableStorage::Indexed {
                index_root,
                data_block_count,
            } = table.storage.as_descriptor()
            {
                let index = read_verified_table_index(
                    grid,
                    index_root,
                    data_block_count,
                    table.entry_count,
                    table.min_key,
                    table.max_key,
                )?;
                for chunk in index.chunks {
                    pointers.push(chunk.pointer);
                }
            }
        }
    }
    Ok(pointers)
}

fn might_exist_in_manifest(
    manifest: &LevelManifest,
    outpoint: crate::transaction::NonNullOutPoint,
) -> bool {
    let key_hash = outpoint_key_hash(outpoint);
    for table in manifest.levels[0].iter() {
        if outpoint >= table.min_key && outpoint <= table.max_key && table.filter.contains(key_hash)
        {
            return true;
        }
    }
    for level in &manifest.levels[1..] {
        let idx = level.partition_point(|table| table.max_key < outpoint);
        if let Some(table) = level.get(idx)
            && outpoint >= table.min_key
            && table.filter.contains(key_hash)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
fn lookup_manifest_on_grid<G: GridBlockReader>(
    grid: &G,
    manifest: &LevelManifest,
    outpoint: crate::transaction::NonNullOutPoint,
) -> Result<Option<ForestCoin>, ForestError> {
    let key_hash = outpoint_key_hash(outpoint);
    for table in manifest.levels[0].iter() {
        if !(table.min_key..=table.max_key).contains(&outpoint) {
            continue;
        }
        if !table.filter.contains(key_hash) {
            continue;
        }
        match lookup_table_on_grid(grid, table, outpoint)? {
            OwnedTableLookup::Coin(coin) => return Ok(Some(coin)),
            OwnedTableLookup::Tombstone => return Ok(None),
            OwnedTableLookup::Miss => {}
        }
    }

    for level in &manifest.levels[1..] {
        let idx = level.partition_point(|table| table.max_key < outpoint);
        if let Some(table) = level.get(idx)
            && outpoint >= table.min_key
            && table.filter.contains(key_hash)
        {
            match lookup_table_on_grid(grid, table, outpoint)? {
                OwnedTableLookup::Coin(coin) => return Ok(Some(coin)),
                OwnedTableLookup::Tombstone => return Ok(None),
                OwnedTableLookup::Miss => {}
            }
        }
    }

    Ok(None)
}

pub(crate) enum PrefetchSource<'a> {
    Storage(&'a dyn crate::storage::Storage),
    SectorReader(std::sync::Arc<dyn crate::storage::SectorReader>),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PrefetchedCoins {
    entries: Vec<(crate::transaction::NonNullOutPoint, Option<ForestCoin>)>,
    stats: ForestLookupStats,
}

impl PrefetchedCoins {
    pub(crate) fn get(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> Option<Option<&ForestCoin>> {
        self.entries
            .binary_search_by_key(&outpoint, |&(key, _)| key)
            .ok()
            .map(|index| self.entries[index].1.as_ref())
    }

    pub(crate) fn stats(&self) -> ForestLookupStats {
        self.stats
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

fn manifest_level_bytes_max(config: &ForestConfig, level: usize) -> u64 {
    assert!(level >= 1);
    assert!(level < FOREST_LEVELS_COUNT);
    let mut limit = config.l1_bytes_max;
    for _ in 1..level {
        limit = limit.saturating_mul(config.level_size_multiplier);
    }
    limit
}

fn manifest_needs_compaction(manifest: &LevelManifest, config: &ForestConfig) -> Option<usize> {
    if manifest.levels[0].len() > config.l0_tables_max {
        return Some(0);
    }
    (1..(FOREST_LEVELS_COUNT - 1)).find(|&level| {
        sum_table_bytes(&manifest.levels[level]) > manifest_level_bytes_max(config, level)
    })
}

fn plan_manifest_compaction(
    manifest: &LevelManifest,
    config: &ForestConfig,
    source_level: usize,
) -> Option<(std::ops::Range<usize>, std::ops::Range<usize>)> {
    assert!(source_level + 1 < FOREST_LEVELS_COUNT);
    let dest_level = source_level + 1;
    let source = &manifest.levels[source_level];
    let dest = &manifest.levels[dest_level];
    if source.is_empty() {
        return None;
    }
    if source_level == 0 {
        plan_l0_compaction(
            source,
            dest,
            config.compaction_bytes_max,
            COMPACTION_TABLES_MAX,
        )
    } else {
        let mut best_index = 0usize;
        let mut best_dest_range =
            overlapping_range_in_level(dest, source[0].min_key, source[0].max_key);
        let mut best_overlap_bytes = sum_table_bytes(&dest[best_dest_range.clone()]);
        for (index, table) in source.iter().enumerate().skip(1) {
            let range = overlapping_range_in_level(dest, table.min_key, table.max_key);
            let overlap_bytes = sum_table_bytes(&dest[range.clone()]);
            if overlap_bytes < best_overlap_bytes {
                best_overlap_bytes = overlap_bytes;
                best_index = index;
                best_dest_range = range;
            }
        }
        Some((best_index..(best_index + 1), best_dest_range))
    }
}

struct PrefetchGroupError {
    candidate_indices: Vec<usize>,
    error: ForestError,
}

struct PrefetchGroupSuccess {
    resolved: Vec<(usize, Option<ForestCoin>)>,
    filter_false_positives: u64,
}

struct PrefetchGroupResult {
    step_rank: usize,
    outcome: Result<PrefetchGroupSuccess, PrefetchGroupError>,
}

#[derive(Default)]
struct PrefetchWorkerOutput {
    results: Vec<PrefetchGroupResult>,
}

#[derive(Clone, Copy)]
struct PrefetchCandidate {
    candidate_index: usize,
    outpoint: crate::transaction::NonNullOutPoint,
    key_hash: u64,
}

struct PrefetchBlockGroup {
    step_rank: usize,
    expectation: TableDataBlockExpectation,
    candidate_indices: Vec<usize>,
    outpoints: Vec<crate::transaction::NonNullOutPoint>,
}

fn push_prefetch_group_target(
    group_indices: &mut std::collections::HashMap<(usize, crate::grid::BlockPointer), usize>,
    groups: &mut Vec<PrefetchBlockGroup>,
    step_rank: usize,
    expectation: TableDataBlockExpectation,
    candidate: PrefetchCandidate,
) {
    if let Some(&group_index) = group_indices.get(&(step_rank, expectation.pointer)) {
        let group = &mut groups[group_index];
        assert_eq!(group.candidate_indices.len(), group.outpoints.len());
        if let Some(&last_outpoint) = group.outpoints.last() {
            assert!(last_outpoint < candidate.outpoint);
        }
        group.candidate_indices.push(candidate.candidate_index);
        group.outpoints.push(candidate.outpoint);
    } else {
        let group_index = groups.len();
        group_indices.insert((step_rank, expectation.pointer), group_index);
        groups.push(PrefetchBlockGroup {
            step_rank,
            expectation,
            candidate_indices: vec![candidate.candidate_index],
            outpoints: vec![candidate.outpoint],
        });
    }
}

fn append_manifest_prefetch_step_groups<'a, F>(
    step_rank: usize,
    candidates: &[PrefetchCandidate],
    mut select_table: F,
    group_indices: &mut std::collections::HashMap<(usize, crate::grid::BlockPointer), usize>,
    groups: &mut Vec<PrefetchBlockGroup>,
    metadata_errors: &mut Vec<PrefetchGroupResult>,
) where
    F: FnMut(crate::transaction::NonNullOutPoint) -> Option<&'a TableMeta>,
{
    for &candidate in candidates {
        let Some(table) = select_table(candidate.outpoint) else {
            continue;
        };
        assert!(table.min_key <= candidate.outpoint);
        assert!(candidate.outpoint <= table.max_key);
        if !table.filter.contains(candidate.key_hash) {
            continue;
        }
        match resolve_table_data_block_expectation(table, candidate.outpoint) {
            Ok(Some(expectation)) => {
                push_prefetch_group_target(
                    group_indices,
                    groups,
                    step_rank,
                    expectation,
                    candidate,
                );
            }
            Ok(None) => {}
            Err(error) => {
                metadata_errors.push(PrefetchGroupResult {
                    step_rank,
                    outcome: Err(PrefetchGroupError {
                        candidate_indices: vec![candidate.candidate_index],
                        error,
                    }),
                });
            }
        }
    }
}

fn advance_level_table_index(
    level: &[std::sync::Arc<TableMeta>],
    table_index: usize,
    outpoint: crate::transaction::NonNullOutPoint,
) -> usize {
    assert!(table_index <= level.len());
    let mut start = table_index;
    let mut stride = 1usize;
    while let Some(table) = level.get(start + stride - 1)
        && table.max_key < outpoint
    {
        start += stride;
        stride <<= 1;
    }
    let end = level.len().min(start + stride - 1);
    assert!(end - start < stride);
    start + level[start..end].partition_point(|table| table.max_key < outpoint)
}

fn build_manifest_prefetch_groups(
    manifest: &LevelManifest,
    nursery_misses: &[crate::transaction::NonNullOutPoint],
) -> (Vec<PrefetchBlockGroup>, Vec<PrefetchGroupResult>) {
    let candidates: Vec<PrefetchCandidate> = nursery_misses
        .iter()
        .enumerate()
        .map(|(candidate_index, &outpoint)| PrefetchCandidate {
            candidate_index,
            outpoint,
            key_hash: outpoint_key_hash(outpoint),
        })
        .collect();
    let mut group_indices = std::collections::HashMap::new();
    let mut groups = Vec::new();
    let mut metadata_errors = Vec::new();
    let l0_len = manifest.levels[0].len();

    for (step_rank, table) in manifest.levels[0].iter().enumerate() {
        append_manifest_prefetch_step_groups(
            step_rank,
            &candidates,
            |outpoint| {
                (table.min_key..=table.max_key)
                    .contains(&outpoint)
                    .then_some(table.as_ref())
            },
            &mut group_indices,
            &mut groups,
            &mut metadata_errors,
        );
    }

    for (level_offset, level) in manifest.levels[1..].iter().enumerate() {
        let step_rank = l0_len + level_offset;
        let mut table_index = 0usize;
        append_manifest_prefetch_step_groups(
            step_rank,
            &candidates,
            |outpoint| {
                table_index = advance_level_table_index(level, table_index, outpoint);
                level
                    .get(table_index)
                    .filter(|table| outpoint >= table.min_key)
                    .map(std::sync::Arc::as_ref)
            },
            &mut group_indices,
            &mut groups,
            &mut metadata_errors,
        );
    }

    (groups, metadata_errors)
}

fn execute_prefetch_group<G: GridBlockReader>(
    grid: &G,
    group: &PrefetchBlockGroup,
    scratch: &mut crate::storage::AlignedSectorBuf,
) -> PrefetchGroupResult {
    assert!(!group.outpoints.is_empty());
    assert_eq!(group.candidate_indices.len(), group.outpoints.len());
    let outcome = match lookup_targets_in_table_data_block_on_grid(
        grid,
        group.expectation,
        &group.outpoints,
        scratch,
    ) {
        Ok(lookups) => {
            assert_eq!(lookups.len(), group.outpoints.len());
            let mut filter_false_positives = 0u64;
            let resolved = group
                .candidate_indices
                .iter()
                .copied()
                .zip(lookups)
                .filter_map(|(candidate_index, lookup)| match lookup {
                    OwnedTableLookup::Coin(coin) => Some((candidate_index, Some(coin))),
                    OwnedTableLookup::Tombstone => Some((candidate_index, None)),
                    OwnedTableLookup::Miss => {
                        filter_false_positives = filter_false_positives.saturating_add(1);
                        None
                    }
                })
                .collect();
            assert!(
                filter_false_positives
                    <= u64::try_from(group.outpoints.len()).expect("usize fits in u64")
            );
            Ok(PrefetchGroupSuccess {
                resolved,
                filter_false_positives,
            })
        }
        Err(error) => Err(PrefetchGroupError {
            candidate_indices: group.candidate_indices.clone(),
            error,
        }),
    };
    PrefetchGroupResult {
        step_rank: group.step_rank,
        outcome,
    }
}

fn execute_prefetch_groups_sequential<G: GridBlockReader>(
    grid: &G,
    groups: &[PrefetchBlockGroup],
) -> Vec<PrefetchGroupResult> {
    if groups.is_empty() {
        return Vec::new();
    }
    let mut scratch = crate::storage::AlignedSectorBuf::new(crate::grid::BLOCK_SECTORS);
    let mut results = Vec::with_capacity(groups.len());
    for group in groups {
        results.push(execute_prefetch_group(grid, group, &mut scratch));
    }
    results
}

struct ActivePrefetchJob {
    grid: std::sync::Arc<crate::grid::OwnedGridBlockReader>,
    groups: Vec<PrefetchBlockGroup>,
    next_index: std::sync::atomic::AtomicUsize,
}

struct RunningPrefetchJob {
    job: std::sync::Arc<ActivePrefetchJob>,
    worker_limit: usize,
    claimed_workers: usize,
    finished_workers: usize,
    results: Vec<PrefetchWorkerOutput>,
}

enum PrefetchPoolPhase {
    Idle,
    Running(RunningPrefetchJob),
    Completed(Vec<PrefetchWorkerOutput>),
    Stopped,
    Panicked,
}

struct PrefetchQueueState {
    generation: u64,
    phase: PrefetchPoolPhase,
}

struct SharedPrefetchPool {
    state: std::sync::Mutex<PrefetchQueueState>,
    worker_cv: std::sync::Condvar,
    caller_cv: std::sync::Condvar,
}

fn lock_prefetch_state(
    mutex: &std::sync::Mutex<PrefetchQueueState>,
) -> std::sync::MutexGuard<'_, PrefetchQueueState> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn wait_prefetch_condvar<'a>(
    condvar: &std::sync::Condvar,
    guard: std::sync::MutexGuard<'a, PrefetchQueueState>,
) -> std::sync::MutexGuard<'a, PrefetchQueueState> {
    match condvar.wait(guard) {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn lock_prefetch_workers(
    mutex: &std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>,
) -> std::sync::MutexGuard<'_, Vec<std::thread::JoinHandle<()>>> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

struct PrefetchPanicGuard<'a> {
    shared: &'a SharedPrefetchPool,
    armed: bool,
}

impl Drop for PrefetchPanicGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut state = lock_prefetch_state(&self.shared.state);
            state.phase = PrefetchPoolPhase::Panicked;
            self.shared.worker_cv.notify_all();
            self.shared.caller_cv.notify_all();
        }
    }
}

fn run_prefetch_job_worker(
    job: &ActivePrefetchJob,
    scratch: &mut crate::storage::AlignedSectorBuf,
) -> PrefetchWorkerOutput {
    let mut results = Vec::new();
    for _ in 0..job.groups.len() {
        let index = job
            .next_index
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(group) = job.groups.get(index) else {
            break;
        };
        results.push(execute_prefetch_group(job.grid.as_ref(), group, scratch));
    }
    PrefetchWorkerOutput { results }
}

fn prefetch_worker_loop(shared: std::sync::Arc<SharedPrefetchPool>, mut last_generation: u64) {
    let mut guard = PrefetchPanicGuard {
        shared: &shared,
        armed: true,
    };
    let mut scratch = crate::storage::AlignedSectorBuf::new(crate::grid::BLOCK_SECTORS);
    loop {
        let job = {
            let mut state = lock_prefetch_state(&shared.state);
            loop {
                let current_generation = state.generation;
                match &mut state.phase {
                    PrefetchPoolPhase::Stopped | PrefetchPoolPhase::Panicked => {
                        guard.armed = false;
                        return;
                    }
                    PrefetchPoolPhase::Running(running)
                        if current_generation != last_generation =>
                    {
                        last_generation = current_generation;
                        if running.claimed_workers < running.worker_limit {
                            running.claimed_workers += 1;
                            break std::sync::Arc::clone(&running.job);
                        }
                    }
                    PrefetchPoolPhase::Idle
                    | PrefetchPoolPhase::Running(_)
                    | PrefetchPoolPhase::Completed(_) => {}
                }
                state = wait_prefetch_condvar(&shared.worker_cv, state);
            }
        };
        let output = run_prefetch_job_worker(&job, &mut scratch);
        drop(job);
        let mut state = lock_prefetch_state(&shared.state);
        if let PrefetchPoolPhase::Running(running) = &mut state.phase {
            running.results.push(output);
            running.finished_workers += 1;
            assert!(running.finished_workers <= running.claimed_workers);
            assert!(running.claimed_workers <= running.worker_limit);
            if running.finished_workers == running.worker_limit {
                let results = std::mem::take(&mut running.results);
                state.phase = PrefetchPoolPhase::Completed(results);
                shared.caller_cv.notify_one();
            }
        }
    }
}

struct PrefetchPool {
    shared: std::sync::Arc<SharedPrefetchPool>,
    workers: std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>,
    #[cfg(test)]
    execute_rounds: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Debug for PrefetchPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = lock_prefetch_workers(&self.workers).len();
        f.debug_struct("PrefetchPool")
            .field("workers", &count)
            .finish()
    }
}

impl PrefetchPool {
    fn new() -> PrefetchPool {
        PrefetchPool {
            shared: std::sync::Arc::new(SharedPrefetchPool {
                state: std::sync::Mutex::new(PrefetchQueueState {
                    generation: 0,
                    phase: PrefetchPoolPhase::Idle,
                }),
                worker_cv: std::sync::Condvar::new(),
                caller_cv: std::sync::Condvar::new(),
            }),
            workers: std::sync::Mutex::new(Vec::new()),
            #[cfg(test)]
            execute_rounds: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    fn execute_rounds(&self) -> usize {
        self.execute_rounds
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn execute(
        &self,
        grid: std::sync::Arc<crate::grid::OwnedGridBlockReader>,
        groups: Vec<PrefetchBlockGroup>,
        worker_count: usize,
    ) -> Vec<PrefetchGroupResult> {
        assert!(worker_count >= 2);
        assert!(worker_count <= PREFETCH_IN_FLIGHT_CAP);
        assert!(worker_count <= groups.len());
        #[cfg(test)]
        self.execute_rounds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut workers = lock_prefetch_workers(&self.workers);
        let mut spawn_range = workers.len()..worker_count;
        if let Some(first_index) = spawn_range.next() {
            let initial_generation = lock_prefetch_state(&self.shared.state).generation;
            for index in std::iter::once(first_index).chain(spawn_range) {
                let shared = std::sync::Arc::clone(&self.shared);
                match std::thread::Builder::new()
                    .name(format!("prefetch-{index}"))
                    .spawn(move || prefetch_worker_loop(shared, initial_generation))
                {
                    Ok(handle) => workers.push(handle),
                    Err(_) => break,
                }
            }
        }
        let active_workers = worker_count.min(workers.len());
        if active_workers == 0 {
            return execute_prefetch_groups_sequential(grid.as_ref(), &groups);
        }

        let group_count = groups.len();
        let job = std::sync::Arc::new(ActivePrefetchJob {
            grid,
            groups,
            next_index: std::sync::atomic::AtomicUsize::new(0),
        });
        let outputs = {
            let mut state = lock_prefetch_state(&self.shared.state);
            assert!(matches!(state.phase, PrefetchPoolPhase::Idle));
            state.generation = state.generation.wrapping_add(1);
            state.phase = PrefetchPoolPhase::Running(RunningPrefetchJob {
                job,
                worker_limit: active_workers,
                claimed_workers: 0,
                finished_workers: 0,
                results: Vec::with_capacity(active_workers),
            });
            self.shared.worker_cv.notify_all();
            while matches!(state.phase, PrefetchPoolPhase::Running(_)) {
                state = wait_prefetch_condvar(&self.shared.caller_cv, state);
            }
            match std::mem::replace(&mut state.phase, PrefetchPoolPhase::Idle) {
                PrefetchPoolPhase::Completed(results) => Ok(results),
                PrefetchPoolPhase::Panicked => {
                    state.phase = PrefetchPoolPhase::Panicked;
                    Err(())
                }
                PrefetchPoolPhase::Idle
                | PrefetchPoolPhase::Running(_)
                | PrefetchPoolPhase::Stopped => unreachable!("unexpected prefetch pool phase"),
            }
        };
        drop(workers);
        let Ok(outputs) = outputs else {
            panic!("prefetch worker thread panicked");
        };
        flatten_prefetch_worker_outputs(outputs, group_count)
    }
}

impl Drop for PrefetchPool {
    fn drop(&mut self) {
        {
            let mut state = lock_prefetch_state(&self.shared.state);
            state.phase = PrefetchPoolPhase::Stopped;
        }
        self.shared.worker_cv.notify_all();
        let mut workers = lock_prefetch_workers(&self.workers);
        for handle in workers.drain(..) {
            let joined = handle.join();
            assert!(
                std::thread::panicking() || joined.is_ok(),
                "prefetch worker thread panicked"
            );
        }
    }
}

fn is_strictly_ascending(outpoints: &[crate::transaction::NonNullOutPoint]) -> bool {
    outpoints.windows(2).all(|pair| pair[0] < pair[1])
}

fn collect_nursery_misses(
    nursery: &Nursery,
    outpoints: &[crate::transaction::NonNullOutPoint],
) -> Vec<crate::transaction::NonNullOutPoint> {
    let mut misses: Vec<crate::transaction::NonNullOutPoint> = outpoints
        .iter()
        .copied()
        .filter(|&outpoint| matches!(nursery.get(outpoint), NurseryLookup::Miss))
        .collect();
    misses.sort_unstable();
    misses.dedup();
    misses
}

fn flatten_prefetch_worker_outputs(
    worker_outputs: Vec<PrefetchWorkerOutput>,
    expected_groups: usize,
) -> Vec<PrefetchGroupResult> {
    let mut combined = Vec::with_capacity(expected_groups);
    for output in worker_outputs {
        combined.extend(output.results);
    }
    assert_eq!(combined.len(), expected_groups);
    combined
}

fn prefetch_groups_from_reader<G: GridReader + Sync>(
    grid: &G,
    groups: &[PrefetchBlockGroup],
    in_flight_max: usize,
) -> Vec<PrefetchGroupResult> {
    assert!(in_flight_max >= 2);
    assert!(in_flight_max <= PREFETCH_IN_FLIGHT_CAP);
    assert!(groups.len() >= 2);
    let worker_count = in_flight_max.min(groups.len());
    assert!(worker_count >= 2);
    assert!(worker_count <= in_flight_max);
    let next_index = std::sync::atomic::AtomicUsize::new(0);
    let mut worker_outputs: Vec<PrefetchWorkerOutput> = (0..worker_count)
        .map(|_| PrefetchWorkerOutput::default())
        .collect();

    let next_ref = &next_index;
    let run_worker = |output: &mut PrefetchWorkerOutput| {
        let mut scratch = crate::storage::AlignedSectorBuf::new(crate::grid::BLOCK_SECTORS);
        let mut results = Vec::new();
        for _ in 0..groups.len() {
            let index = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(group) = groups.get(index) else {
                break;
            };
            results.push(execute_prefetch_group(grid, group, &mut scratch));
        }
        *output = PrefetchWorkerOutput { results };
    };
    let mut fallback_output = PrefetchWorkerOutput::default();
    std::thread::scope(|scope| {
        let mut need_fallback = false;
        for output in &mut worker_outputs {
            let spawned = std::thread::Builder::new().spawn_scoped(scope, move || {
                run_worker(output);
            });
            if spawned.is_err() {
                need_fallback = true;
                break;
            }
        }
        if need_fallback {
            run_worker(&mut fallback_output);
        }
    });
    worker_outputs.push(fallback_output);

    flatten_prefetch_worker_outputs(worker_outputs, groups.len())
}

fn merge_manifest_prefetch_results(
    nursery_misses: &[crate::transaction::NonNullOutPoint],
    mut group_results: Vec<PrefetchGroupResult>,
    grid_reads: u64,
) -> Result<PrefetchedCoins, ForestError> {
    group_results.sort_unstable_by_key(|result| result.step_rank);

    let mut outcomes: Vec<Option<Result<Option<ForestCoin>, ForestError>>> =
        vec![None; nursery_misses.len()];
    let mut filter_false_positives = 0u64;
    for result in group_results {
        match result.outcome {
            Ok(PrefetchGroupSuccess {
                resolved,
                filter_false_positives: group_false_positives,
            }) => {
                filter_false_positives =
                    filter_false_positives.saturating_add(group_false_positives);
                for (candidate_index, coin) in resolved {
                    outcomes[candidate_index].get_or_insert(Ok(coin));
                }
            }
            Err(PrefetchGroupError {
                candidate_indices,
                error,
            }) => {
                for candidate_index in candidate_indices {
                    outcomes[candidate_index].get_or_insert(Err(error));
                }
            }
        }
    }

    let mut entries = Vec::with_capacity(nursery_misses.len());
    for (&outpoint, outcome) in nursery_misses.iter().zip(outcomes) {
        let coin = outcome.transpose()?.flatten();
        if let Some(&(previous, _)) = entries.last() {
            assert!(previous < outpoint);
        }
        entries.push((outpoint, coin));
    }
    let lookups = u64::try_from(nursery_misses.len()).expect("usize fits in u64");
    if lookups == 0 {
        assert_eq!(grid_reads, 0);
        assert_eq!(filter_false_positives, 0);
    }
    if grid_reads == 0 {
        assert_eq!(filter_false_positives, 0);
    }
    Ok(PrefetchedCoins {
        entries,
        stats: ForestLookupStats {
            lookups,
            grid_reads,
            filter_false_positives,
        },
    })
}

fn prefetch_manifest_grouped(
    manifest: &LevelManifest,
    nursery_misses: &[crate::transaction::NonNullOutPoint],
    execute_groups: impl FnOnce(Vec<PrefetchBlockGroup>) -> Vec<PrefetchGroupResult>,
) -> Result<PrefetchedCoins, ForestError> {
    let sorted_storage;
    let sorted_misses = if is_strictly_ascending(nursery_misses) {
        nursery_misses
    } else {
        let mut sorted = nursery_misses.to_vec();
        sorted.sort_unstable();
        assert!(is_strictly_ascending(&sorted));
        sorted_storage = sorted;
        sorted_storage.as_slice()
    };
    let (groups, mut group_results) = build_manifest_prefetch_groups(manifest, sorted_misses);
    let grid_reads = u64::try_from(groups.len()).expect("usize fits in u64");
    if !groups.is_empty() {
        group_results.extend(execute_groups(groups));
    }
    merge_manifest_prefetch_results(sorted_misses, group_results, grid_reads)
}

fn execute_prefetch_groups_on_grid<G: GridReader + Sync>(
    grid: &G,
    groups: &[PrefetchBlockGroup],
    in_flight_max: usize,
) -> Vec<PrefetchGroupResult> {
    assert!(in_flight_max >= 1);
    assert!(in_flight_max <= PREFETCH_IN_FLIGHT_CAP);
    if groups.len() == 1 || in_flight_max == 1 {
        execute_prefetch_groups_sequential(grid, groups)
    } else {
        prefetch_groups_from_reader(grid, groups, in_flight_max)
    }
}

#[cfg(test)]
fn prefetch_from_reader<G: GridReader + Sync>(
    grid: &G,
    nursery: &Nursery,
    manifest: &LevelManifest,
    outpoints: &[crate::transaction::NonNullOutPoint],
    in_flight_max: usize,
) -> Result<PrefetchedCoins, ForestError> {
    assert!(in_flight_max >= 1);
    assert!(in_flight_max <= PREFETCH_IN_FLIGHT_CAP);
    let nursery_misses = collect_nursery_misses(nursery, outpoints);
    prefetch_manifest_grouped(manifest, &nursery_misses, |groups| {
        execute_prefetch_groups_on_grid(grid, &groups, in_flight_max)
    })
}

enum LevelCursor<'a> {
    Entries {
        entries: Vec<TableEntry>,
        entry_index: usize,
    },
    Table {
        reader: Box<StreamingTableReader<'a>>,
        remaining_tables: &'a [std::sync::Arc<TableMeta>],
    },
    Exhausted,
}

impl<'a> LevelCursor<'a> {
    fn from_entries(entries: Vec<TableEntry>) -> LevelCursor<'static> {
        if entries.is_empty() {
            LevelCursor::Exhausted
        } else {
            LevelCursor::Entries {
                entries,
                entry_index: 0,
            }
        }
    }

    fn from_tables<G: GridBlockReader>(
        grid: &G,
        tables: &'a [std::sync::Arc<TableMeta>],
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<LevelCursor<'a>, ForestError> {
        let Some((meta, remaining_tables)) = tables.split_first() else {
            return Ok(LevelCursor::Exhausted);
        };
        let mut reader = StreamingTableReader::from_table_meta(meta)?;
        reader.fill_next_entry(grid, read_scratch)?;
        assert!(reader.peek_entry().is_some());
        Ok(LevelCursor::Table {
            reader: Box::new(reader),
            remaining_tables,
        })
    }

    fn current(&self) -> Option<&TableEntry> {
        match self {
            LevelCursor::Entries {
                entries,
                entry_index,
            } => {
                assert!(*entry_index < entries.len());
                Some(&entries[*entry_index])
            }
            LevelCursor::Table { reader, .. } => {
                let entry = reader
                    .peek_entry()
                    .expect("active table cursor has peeked entry");
                Some(entry)
            }
            LevelCursor::Exhausted => None,
        }
    }

    fn advance<G: GridBlockReader>(
        &mut self,
        grid: &G,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<(), ForestError> {
        match self {
            LevelCursor::Entries {
                entries,
                entry_index,
            } => {
                assert!(*entry_index < entries.len());
                *entry_index += 1;
                if *entry_index == entries.len() {
                    *self = LevelCursor::Exhausted;
                }
                Ok(())
            }
            LevelCursor::Table {
                reader,
                remaining_tables,
            } => {
                let next_tables = *remaining_tables;
                if let Err(error) = reader.advance(grid, read_scratch) {
                    *self = LevelCursor::Exhausted;
                    return Err(error);
                }
                if reader.peek_entry().is_none() {
                    assert_eq!(reader.yielded_entries(), reader.entry_count());
                    *self = LevelCursor::Exhausted;
                    *self = LevelCursor::from_tables(grid, next_tables, read_scratch)?;
                }
                Ok(())
            }
            LevelCursor::Exhausted => {
                panic!("cannot advance exhausted level cursor");
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum CoinVisitError<E> {
    Forest(ForestError),
    Visit(E),
}

fn for_each_coin_from_reader<G: GridBlockReader>(
    grid: &G,
    nursery_entries: Vec<TableEntry>,
    manifest: &LevelManifest,
    mut visit: impl FnMut(crate::transaction::NonNullOutPoint, &ForestCoin),
) -> Result<(), ForestError> {
    match try_for_each_coin_from_reader(
        grid,
        nursery_entries,
        manifest,
        |outpoint, coin| -> Result<(), std::convert::Infallible> {
            visit(outpoint, coin);
            Ok(())
        },
    ) {
        Ok(()) => Ok(()),
        Err(CoinVisitError::Forest(error)) => Err(error),
        Err(CoinVisitError::Visit(never)) => match never {},
    }
}

fn try_for_each_coin_from_reader<G: GridBlockReader, E>(
    grid: &G,
    nursery_entries: Vec<TableEntry>,
    manifest: &LevelManifest,
    mut visit: impl FnMut(crate::transaction::NonNullOutPoint, &ForestCoin) -> Result<(), E>,
) -> Result<(), CoinVisitError<E>> {
    if manifest.table_count() == 0 {
        for entry in &nursery_entries {
            if let TableValue::Coin(coin) = &entry.value {
                visit(entry.outpoint(), coin).map_err(CoinVisitError::Visit)?;
            }
        }
        return Ok(());
    }
    let mut read_scratch = crate::grid::RunScratch::new();
    let mut cursors: Vec<LevelCursor<'_>> =
        Vec::with_capacity(1 + manifest.levels[0].len() + (FOREST_LEVELS_COUNT - 1));
    let mut total_entries: usize = nursery_entries.len();
    for level in &manifest.levels {
        for table in level.iter() {
            total_entries = total_entries
                .checked_add(u32_to_usize(table.entry_count.get()))
                .expect("forest entry count fits in usize");
        }
    }
    if !nursery_entries.is_empty() {
        let cursor = LevelCursor::from_entries(nursery_entries);
        assert!(cursor.current().is_some());
        cursors.push(cursor);
    }
    for table in manifest.levels[0].iter() {
        let cursor = LevelCursor::from_tables(grid, std::slice::from_ref(table), &mut read_scratch)
            .map_err(CoinVisitError::Forest)?;
        assert!(cursor.current().is_some());
        cursors.push(cursor);
    }
    for level in &manifest.levels[1..] {
        if !level.is_empty() {
            let cursor = LevelCursor::from_tables(grid, level, &mut read_scratch)
                .map_err(CoinVisitError::Forest)?;
            assert!(cursor.current().is_some());
            cursors.push(cursor);
        }
    }

    let mut heap: std::collections::BinaryHeap<
        std::cmp::Reverse<(crate::transaction::NonNullOutPoint, usize)>,
    > = std::collections::BinaryHeap::with_capacity(cursors.len());
    for (index, cursor) in cursors.iter().enumerate() {
        if let Some(entry) = cursor.current() {
            heap.push(std::cmp::Reverse((entry.outpoint(), index)));
        }
    }

    let mut popped: usize = 0;
    for _ in 0..total_entries {
        let Some(std::cmp::Reverse((outpoint, winner_index))) = heap.pop() else {
            break;
        };
        popped += 1;
        {
            let entry = cursors[winner_index]
                .current()
                .expect("heap cursor has current entry");
            assert_eq!(entry.outpoint(), outpoint);
            if let TableValue::Coin(coin) = &entry.value {
                visit(outpoint, coin).map_err(CoinVisitError::Visit)?;
            }
        }
        cursors[winner_index]
            .advance(grid, &mut read_scratch)
            .map_err(CoinVisitError::Forest)?;
        if let Some(next) = cursors[winner_index].current() {
            assert!(next.outpoint() > outpoint);
            heap.push(std::cmp::Reverse((next.outpoint(), winner_index)));
        }

        for _ in 0..cursors.len() {
            let Some(std::cmp::Reverse((peek_outpoint, dup_index))) = heap.peek().copied() else {
                break;
            };
            if peek_outpoint != outpoint {
                break;
            }
            assert!(dup_index > winner_index);
            assert_eq!(heap.pop(), Some(std::cmp::Reverse((outpoint, dup_index))));
            popped += 1;
            cursors[dup_index]
                .advance(grid, &mut read_scratch)
                .map_err(CoinVisitError::Forest)?;
            if let Some(next) = cursors[dup_index].current() {
                assert!(next.outpoint() > outpoint);
                heap.push(std::cmp::Reverse((next.outpoint(), dup_index)));
            }
        }
    }

    assert!(heap.is_empty());
    assert_eq!(popped, total_entries);
    Ok(())
}

#[must_use]
#[derive(Debug)]
pub(crate) struct PreparedForestFlush {
    grid: crate::grid::ExternalGrid,
    prepared_grid: crate::grid::PreparedGridCheckpoint,
    next_manifest: LevelManifest,
    new_manifest_blocks: Vec<crate::grid::BlockPointer>,
    flushed_table_bytes: u64,
    had_entries: bool,
}

impl PreparedForestFlush {
    pub(crate) fn grid_checkpoint(&self) -> &crate::grid::GridCheckpoint {
        self.prepared_grid.checkpoint()
    }
}

#[must_use]
#[derive(Debug)]
pub(crate) struct PreparedForestCompaction {
    grid: crate::grid::ExternalGrid,
    prepared_grid: crate::grid::PreparedGridCheckpoint,
    next_manifest: LevelManifest,
    new_manifest_blocks: Vec<crate::grid::BlockPointer>,
    report: CompactionReport,
}

impl PreparedForestCompaction {
    pub(crate) fn grid_checkpoint(&self) -> &crate::grid::GridCheckpoint {
        self.prepared_grid.checkpoint()
    }
}

#[derive(Debug)]
struct ForestWriter {
    grid: crate::grid::ExternalGrid,
    manifest: std::sync::Arc<LevelManifest>,
    manifest_blocks: Vec<crate::grid::BlockPointer>,
    config: ForestConfig,
}

#[must_use]
#[derive(Debug)]
pub(crate) struct ForestFlushJob {
    writer: ForestWriter,
    nursery: std::sync::Arc<Nursery>,
    force_init: bool,
}

impl ForestFlushJob {
    pub(crate) fn write(
        self,
        storage: &mut dyn crate::storage::Storage,
    ) -> Result<crate::storage::Unsynced<Option<PreparedForestFlush>>, ForestError> {
        self.writer
            .write_flush(storage, &self.nursery, self.force_init)
    }
}

#[must_use]
#[derive(Debug)]
pub(crate) struct ForestCompactionJob {
    writer: ForestWriter,
    steps_max: usize,
}

impl ForestCompactionJob {
    pub(crate) fn run(
        self,
        storage: &mut dyn crate::storage::Storage,
    ) -> Result<Option<PreparedForestCompaction>, ForestError> {
        self.writer.write_compaction(storage, self.steps_max)
    }
}

#[must_use]
#[derive(Debug)]
pub(crate) struct PreparedForestReset {
    prepared_grid: crate::grid::PreparedGridCheckpoint,
}

impl PreparedForestReset {
    pub(crate) fn grid_checkpoint(&self) -> &crate::grid::GridCheckpoint {
        self.prepared_grid.checkpoint()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ForestVersion(std::sync::Arc<LevelManifest>);

impl PartialEq for ForestVersion {
    fn eq(&self, other: &ForestVersion) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ForestVersion {}

#[derive(Debug)]
struct ScannedTables {
    version: ForestVersion,
    reader: crate::grid::OwnedGridBlockReader,
}

#[must_use]
#[derive(Debug)]
pub(crate) struct CoinScan {
    nursery_entries: Vec<TableEntry>,
    tables: Option<ScannedTables>,
}

impl CoinScan {
    pub(crate) fn from_nursery_entries(nursery_entries: Vec<TableEntry>) -> CoinScan {
        CoinScan {
            nursery_entries,
            tables: None,
        }
    }

    pub(crate) fn version(&self) -> Option<ForestVersion> {
        self.tables.as_ref().map(|tables| tables.version.clone())
    }

    pub(crate) fn for_each_coin(
        self,
        mut visit: impl FnMut(crate::transaction::NonNullOutPoint, &ForestCoin),
    ) -> Result<(), ForestError> {
        let Some(ScannedTables { version, reader }) = self.tables else {
            for entry in &self.nursery_entries {
                if let TableValue::Coin(coin) = &entry.value {
                    visit(entry.outpoint(), coin);
                }
            }
            return Ok(());
        };
        for_each_coin_from_reader(&reader, self.nursery_entries, &version.0, visit)
    }

    pub(crate) fn try_for_each_coin<E>(
        self,
        mut visit: impl FnMut(crate::transaction::NonNullOutPoint, &ForestCoin) -> Result<(), E>,
    ) -> Result<(), CoinVisitError<E>> {
        let Some(ScannedTables { version, reader }) = self.tables else {
            for entry in &self.nursery_entries {
                if let TableValue::Coin(coin) = &entry.value {
                    visit(entry.outpoint(), coin).map_err(CoinVisitError::Visit)?;
                }
            }
            return Ok(());
        };
        try_for_each_coin_from_reader(&reader, self.nursery_entries, &version.0, visit)
    }
}

#[derive(Debug)]
pub(crate) struct ExternalCoinForest {
    grid: crate::grid::ExternalGrid,
    nursery: std::sync::Arc<Nursery>,
    manifest: std::sync::Arc<LevelManifest>,
    manifest_blocks: Vec<crate::grid::BlockPointer>,
    config: ForestConfig,
    has_pending_checkpoint: bool,
    prefetch_pool: PrefetchPool,
    #[cfg(test)]
    prefetch_calls: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    last_prefetch_in_flight_max: std::sync::atomic::AtomicUsize,
}

#[cfg(any(test, fuzzing))]
impl Clone for ExternalCoinForest {
    fn clone(&self) -> ExternalCoinForest {
        ExternalCoinForest {
            grid: self.grid.clone(),
            nursery: std::sync::Arc::new((*self.nursery).clone()),
            manifest: std::sync::Arc::clone(&self.manifest),
            manifest_blocks: self.manifest_blocks.clone(),
            config: self.config,
            has_pending_checkpoint: self.has_pending_checkpoint,
            prefetch_pool: PrefetchPool::new(),
            #[cfg(test)]
            prefetch_calls: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            last_prefetch_in_flight_max: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

fn manifest_encoded_byte_len(manifest: &LevelManifest) -> usize {
    let mut total = 20 + FOREST_LEVELS_COUNT * 4;
    for level in &manifest.levels {
        for meta in level.iter() {
            total = total.saturating_add(
                MANIFEST_TABLE_META_MIN_SIZE
                    + meta.filter_blocks.len() * BLOCK_POINTER_ENCODED_SIZE,
            );
        }
    }
    total
}

fn estimate_manifest_blocks_for_bytes(payload_len: usize) -> u64 {
    if payload_len <= crate::grid::BLOCK_PAYLOAD_MAX {
        return 1;
    }
    usize_to_u64(payload_len.div_ceil(MANIFEST_CHUNK_DATA_MAX) + 1)
}

fn estimate_step_and_manifest_blocks(
    working_manifest: &LevelManifest,
    merge_inputs_bytes: u64,
    remaining_source_bytes: u64,
    total_merge_entries: usize,
    remaining_source_entries: usize,
    target_table_bytes: usize,
) -> u64 {
    let total_merge_entries_u64 = usize_to_u64(total_merge_entries);
    let remaining_source_entries_u64 = usize_to_u64(remaining_source_entries);
    let target_bytes_u64 = usize_to_u64(target_table_bytes.max(1));
    let max_dest_tables = if total_merge_entries_u64 == 0 {
        0
    } else {
        merge_inputs_bytes
            .saturating_mul(2)
            .checked_div(target_bytes_u64)
            .unwrap_or(0)
            .saturating_add(2)
            .min(total_merge_entries_u64)
    };
    let max_output_tables = max_dest_tables.saturating_add(u64::from(remaining_source_entries > 0));
    let total_output_bytes = merge_inputs_bytes.saturating_add(remaining_source_bytes);
    let total_output_entries = total_merge_entries_u64.saturating_add(remaining_source_entries_u64);
    let payload_max = usize_to_u64(TABLE_DATA_PAYLOAD_MAX);
    let max_data_blocks = total_output_bytes
        .div_ceil(payload_max)
        .saturating_mul(2)
        .saturating_add(max_output_tables)
        .min(total_output_entries);
    let max_index_blocks = max_output_tables;
    let block_payload_max = usize_to_u64(crate::grid::BLOCK_PAYLOAD_MAX);
    let max_filter_bytes = max_output_tables
        .saturating_mul(28)
        .saturating_add(total_output_entries.saturating_mul(7));
    let max_filter_blocks = max_output_tables.saturating_add(max_filter_bytes / block_payload_max);

    let current_manifest_bytes = usize_to_u64(manifest_encoded_byte_len(working_manifest));
    let extra_manifest_bytes = max_output_tables
        .saturating_mul(usize_to_u64(MANIFEST_TABLE_META_MIN_SIZE))
        .saturating_add(max_filter_blocks.saturating_mul(usize_to_u64(BLOCK_POINTER_ENCODED_SIZE)));
    let max_manifest_bytes =
        usize::try_from(current_manifest_bytes.saturating_add(extra_manifest_bytes))
            .unwrap_or(usize::MAX);
    let max_manifest_blocks = estimate_manifest_blocks_for_bytes(max_manifest_bytes);

    max_data_blocks
        .saturating_add(max_index_blocks)
        .saturating_add(max_filter_blocks)
        .saturating_add(max_manifest_blocks)
}

enum PreparedInputStorage {
    SingleBlock { root: crate::grid::BlockPointer },
    Indexed { index: std::sync::Arc<TableIndex> },
}

struct PreparedInputTable {
    storage: PreparedInputStorage,
    entry_count: usize,
    byte_size: u64,
    min_key: crate::transaction::NonNullOutPoint,
    max_key: crate::transaction::NonNullOutPoint,
    release_blocks: Vec<crate::grid::BlockAddress>,
}

fn prepare_input_table(meta: &TableMeta) -> Result<PreparedInputTable, ForestError> {
    let source = StreamingTableSource::from_table_meta(meta)?;
    match &meta.storage {
        TableMetaStorage::SingleBlock { root } => {
            assert!(matches!(
                source.storage,
                StreamingTableStorage::SingleBlock { .. }
            ));
            let mut release_blocks = Vec::with_capacity(1 + meta.filter_blocks.len());
            release_blocks.push(root.address);
            for pointer in &meta.filter_blocks {
                release_blocks.push(pointer.address);
            }
            assert_eq!(release_blocks.len(), 1 + meta.filter_blocks.len());
            Ok(PreparedInputTable {
                storage: PreparedInputStorage::SingleBlock { root: *root },
                entry_count: source.entry_count,
                byte_size: meta.byte_size,
                min_key: source.min_key,
                max_key: source.max_key,
                release_blocks,
            })
        }
        TableMetaStorage::Indexed { index_root, index } => {
            assert!(matches!(
                source.storage,
                StreamingTableStorage::Indexed { .. }
            ));
            let chunk_count = index.chunks.len();
            let mut release_blocks = Vec::with_capacity(1 + chunk_count + meta.filter_blocks.len());
            release_blocks.push(index_root.address);
            for chunk in &index.chunks {
                release_blocks.push(chunk.pointer.address);
            }
            for pointer in &meta.filter_blocks {
                release_blocks.push(pointer.address);
            }
            assert_eq!(
                release_blocks.len(),
                1 + chunk_count + meta.filter_blocks.len()
            );
            Ok(PreparedInputTable {
                storage: PreparedInputStorage::Indexed {
                    index: std::sync::Arc::clone(index),
                },
                entry_count: source.entry_count,
                byte_size: meta.byte_size,
                min_key: source.min_key,
                max_key: source.max_key,
                release_blocks,
            })
        }
    }
}

#[derive(Clone, Copy)]
enum StreamingTableStorage<'a> {
    SingleBlock { root: crate::grid::BlockPointer },
    Indexed { index: &'a TableIndex },
}

#[derive(Clone, Copy)]
struct StreamingTableSource<'a> {
    storage: StreamingTableStorage<'a>,
    entry_count: usize,
    min_key: crate::transaction::NonNullOutPoint,
    max_key: crate::transaction::NonNullOutPoint,
}

impl<'a> StreamingTableSource<'a> {
    fn from_prepared(table: &'a PreparedInputTable) -> StreamingTableSource<'a> {
        assert!(table.entry_count >= 1);
        if table.entry_count == 1 {
            assert_eq!(table.min_key, table.max_key);
        } else {
            assert!(table.min_key < table.max_key);
        }
        let storage = match &table.storage {
            PreparedInputStorage::SingleBlock { root } => {
                assert!(table.entry_count <= TABLE_DATA_ENTRIES_MAX);
                StreamingTableStorage::SingleBlock { root: *root }
            }
            PreparedInputStorage::Indexed { index } => {
                assert!(index.chunks.len() >= 2);
                assert!(index.chunks.len() <= TABLE_INDEX_CHUNKS_MAX);
                assert_eq!(u32_to_usize(index.total_entries), table.entry_count);
                assert_eq!(index.min_key, table.min_key);
                assert_eq!(index.max_key(), table.max_key);
                StreamingTableStorage::Indexed { index }
            }
        };
        StreamingTableSource {
            storage,
            entry_count: table.entry_count,
            min_key: table.min_key,
            max_key: table.max_key,
        }
    }

    fn from_table_meta(meta: &'a TableMeta) -> Result<StreamingTableSource<'a>, ForestError> {
        let entry_count = u32_to_usize(meta.entry_count.get());
        assert!(entry_count >= 1);
        let storage = match &meta.storage {
            TableMetaStorage::SingleBlock { root } => {
                if entry_count > TABLE_DATA_ENTRIES_MAX {
                    return Err(ForestError::Corrupt(
                        ForestCorruptReason::TableDataCountMismatch,
                    ));
                }
                let valid_keys = if entry_count == 1 {
                    meta.min_key == meta.max_key
                } else {
                    meta.min_key < meta.max_key
                };
                if !valid_keys {
                    return Err(ForestError::Corrupt(
                        ForestCorruptReason::TableDataBoundsMismatch,
                    ));
                }
                StreamingTableStorage::SingleBlock { root: *root }
            }
            TableMetaStorage::Indexed { index_root, index } => {
                let chunk_count = index.chunks.len();
                if !(2..=TABLE_INDEX_CHUNKS_MAX).contains(&chunk_count) {
                    return Err(ForestError::Corrupt(
                        ForestCorruptReason::TableDataCountMismatch,
                    ));
                }
                if index.total_entries != meta.entry_count.get()
                    || entry_count < chunk_count
                    || entry_count > chunk_count * TABLE_DATA_ENTRIES_MAX
                {
                    return Err(ForestError::Corrupt(
                        ForestCorruptReason::TableDataCountMismatch,
                    ));
                }
                if index.min_key != meta.min_key || index.max_key() != meta.max_key {
                    return Err(ForestError::Corrupt(
                        ForestCorruptReason::TableDataBoundsMismatch,
                    ));
                }
                let mut seen_addresses = std::collections::BTreeSet::new();
                let root_inserted = seen_addresses.insert(index_root.address);
                assert!(root_inserted);
                let mut previous_last: Option<crate::transaction::NonNullOutPoint> = None;
                for (chunk_idx, chunk) in index.chunks.iter().enumerate() {
                    if chunk_idx == 0 {
                        if chunk.last_key < index.min_key {
                            return Err(ForestError::Corrupt(
                                ForestCorruptReason::TableIndexUnsorted,
                            ));
                        }
                    } else if let Some(prev) = previous_last
                        && chunk.last_key <= prev
                    {
                        return Err(ForestError::Corrupt(
                            ForestCorruptReason::TableIndexUnsorted,
                        ));
                    }
                    previous_last = Some(chunk.last_key);
                    if !seen_addresses.insert(chunk.pointer.address) {
                        return Err(ForestError::Corrupt(
                            ForestCorruptReason::TableIndexDuplicateAddress,
                        ));
                    }
                }
                assert!(meta.min_key < meta.max_key);
                StreamingTableStorage::Indexed { index }
            }
        };
        Ok(StreamingTableSource {
            storage,
            entry_count,
            min_key: meta.min_key,
            max_key: meta.max_key,
        })
    }
}

enum StreamingTableState<'a> {
    SingleBlock {
        root: crate::grid::BlockPointer,
        loaded: bool,
    },
    Indexed(IndexedTableStream<'a>),
}

struct IndexedTableStream<'a> {
    index: &'a TableIndex,
    next_chunk_index: usize,
    pending_payloads: std::collections::VecDeque<Vec<u8>>,
    free_payload_bufs: Vec<Vec<u8>>,
}

impl<'a> StreamingTableState<'a> {
    fn from_source(table: &StreamingTableSource<'a>) -> StreamingTableState<'a> {
        assert!(table.entry_count >= 1);
        if table.entry_count == 1 {
            assert_eq!(table.min_key, table.max_key);
        } else {
            assert!(table.min_key < table.max_key);
        }
        match table.storage {
            StreamingTableStorage::SingleBlock { root } => {
                assert!(table.entry_count <= TABLE_DATA_ENTRIES_MAX);
                StreamingTableState::SingleBlock {
                    root,
                    loaded: false,
                }
            }
            StreamingTableStorage::Indexed { index } => {
                assert!(index.chunks.len() >= 2);
                assert!(index.chunks.len() <= TABLE_INDEX_CHUNKS_MAX);
                assert_eq!(u32_to_usize(index.total_entries), table.entry_count);
                let pool_capacity = index
                    .chunks
                    .len()
                    .min(crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
                StreamingTableState::Indexed(IndexedTableStream {
                    index,
                    next_chunk_index: 0,
                    pending_payloads: std::collections::VecDeque::with_capacity(pool_capacity),
                    free_payload_bufs: Vec::with_capacity(pool_capacity),
                })
            }
        }
    }
}

impl IndexedTableStream<'_> {
    fn recycle_payload(&mut self, mut payload: Vec<u8>) {
        assert!(payload.capacity() >= crate::grid::BLOCK_PAYLOAD_MAX);
        assert!(
            self.pending_payloads.len() + self.free_payload_bufs.len()
                < crate::grid::GRID_IO_BATCH_BLOCKS_MAX
        );
        payload.clear();
        self.free_payload_bufs.push(payload);
    }

    fn next_chunk<G, T, F>(
        &mut self,
        grid: &G,
        read_scratch: &mut crate::grid::RunScratch,
        processed_entries_total: &mut usize,
        verify: F,
    ) -> Result<Option<VerifiedTableChunk<T>>, ForestError>
    where
        G: GridBlockReader,
        F: FnOnce(&TableIndex, usize, &[u8]) -> Result<ValidatedTableDataBlock<T>, ForestError>,
    {
        let chunk_count = self.index.chunks.len();
        let chunk_index = self.next_chunk_index;
        let expected_total = u32_to_usize(self.index.total_entries);
        assert!(chunk_count >= 2);
        assert!(chunk_count <= TABLE_INDEX_CHUNKS_MAX);
        assert!(self.pending_payloads.len() <= crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
        assert!(self.free_payload_bufs.len() <= crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
        assert!(
            self.pending_payloads.len() + self.free_payload_bufs.len()
                <= crate::grid::GRID_IO_BATCH_BLOCKS_MAX
        );
        assert!(chunk_index + self.pending_payloads.len() <= chunk_count);
        if chunk_index == chunk_count {
            assert_eq!(*processed_entries_total, expected_total);
            return Ok(None);
        }
        if self.pending_payloads.is_empty() {
            let batch_end = (chunk_index + crate::grid::GRID_IO_BATCH_BLOCKS_MAX).min(chunk_count);
            let batch_len = batch_end - chunk_index;
            assert!(batch_len >= 1);
            assert!(batch_len <= crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
            let mut pointers =
                [self.index.chunks[chunk_index].pointer; crate::grid::GRID_IO_BATCH_BLOCKS_MAX];
            for (slot, chunk) in pointers[..batch_len]
                .iter_mut()
                .zip(&self.index.chunks[chunk_index..batch_end])
            {
                *slot = chunk.pointer;
            }
            grid.read_blocks_pooled(
                &pointers[..batch_len],
                crate::grid::UserBlockKind::TableData,
                read_scratch,
                &mut self.free_payload_bufs,
                &mut self.pending_payloads,
            )?;
            assert_eq!(self.pending_payloads.len(), batch_len);
            assert!(
                self.pending_payloads.len() + self.free_payload_bufs.len()
                    <= crate::grid::GRID_IO_BATCH_BLOCKS_MAX
            );
        }
        let payload = self.pending_payloads.front().expect("non-empty batch");
        let block = verify(self.index, chunk_index, payload)?;
        let processed = processed_entries_total
            .checked_add(block.entry_count)
            .expect("streamed entry count fits in usize");
        let remaining_chunks = chunk_count - (chunk_index + 1);
        let min_final_total = processed
            .checked_add(remaining_chunks)
            .expect("minimum final entry count fits in usize");
        let max_final_total = processed
            .checked_add(remaining_chunks * TABLE_DATA_ENTRIES_MAX)
            .expect("maximum final entry count fits in usize");
        if min_final_total > expected_total || max_final_total < expected_total {
            return Err(ForestError::Corrupt(
                ForestCorruptReason::TableDataCountMismatch,
            ));
        }
        let payload = self.pending_payloads.pop_front().expect("verified payload");
        self.next_chunk_index += 1;
        *processed_entries_total = processed;
        Ok(Some(VerifiedTableChunk { payload, block }))
    }
}

fn checked_peeked_outpoint(
    outpoint: Option<crate::transaction::NonNullOutPoint>,
    min_key: crate::transaction::NonNullOutPoint,
    max_key: crate::transaction::NonNullOutPoint,
    max_key_limit: Option<crate::transaction::NonNullOutPoint>,
) -> Option<crate::transaction::NonNullOutPoint> {
    let outpoint = outpoint?;
    assert!(outpoint >= min_key);
    assert!(outpoint <= max_key);
    if let Some(limit) = max_key_limit
        && outpoint > limit
    {
        return None;
    }
    Some(outpoint)
}

struct StreamingTableReader<'a> {
    state: StreamingTableState<'a>,
    entry_count: usize,
    min_key: crate::transaction::NonNullOutPoint,
    max_key: crate::transaction::NonNullOutPoint,
    decoded_entries_total: usize,
    yielded_entries: usize,
    #[cfg(test)]
    yielded_bytes: u64,
    max_key_limit: Option<crate::transaction::NonNullOutPoint>,
    current_iter: std::vec::IntoIter<TableEntry>,
    peeked: Option<TableEntry>,
}

impl<'a> StreamingTableReader<'a> {
    fn from_source(
        table: StreamingTableSource<'a>,
        max_key_limit: Option<crate::transaction::NonNullOutPoint>,
    ) -> StreamingTableReader<'a> {
        let state = StreamingTableState::from_source(&table);
        StreamingTableReader {
            state,
            entry_count: table.entry_count,
            min_key: table.min_key,
            max_key: table.max_key,
            decoded_entries_total: 0,
            yielded_entries: 0,
            #[cfg(test)]
            yielded_bytes: 0,
            max_key_limit,
            current_iter: Vec::new().into_iter(),
            peeked: None,
        }
    }

    #[cfg(test)]
    fn new(
        table: &'a PreparedInputTable,
        max_key_limit: Option<crate::transaction::NonNullOutPoint>,
    ) -> StreamingTableReader<'a> {
        Self::from_source(StreamingTableSource::from_prepared(table), max_key_limit)
    }

    fn from_table_meta(meta: &'a TableMeta) -> Result<StreamingTableReader<'a>, ForestError> {
        Ok(Self::from_source(
            StreamingTableSource::from_table_meta(meta)?,
            None,
        ))
    }

    fn entry_count(&self) -> usize {
        self.entry_count
    }

    #[cfg(test)]
    fn clear_max_key_limit(&mut self) {
        self.max_key_limit = None;
    }

    fn yielded_entries(&self) -> usize {
        self.yielded_entries
    }

    #[cfg(test)]
    fn yielded_bytes(&self) -> u64 {
        self.yielded_bytes
    }

    #[cfg(test)]
    fn buffered_entry_count(&self) -> usize {
        self.current_iter.len() + usize::from(self.peeked.is_some())
    }

    #[cfg(test)]
    fn pending_payload_count(&self) -> usize {
        match &self.state {
            StreamingTableState::SingleBlock { .. } => 0,
            StreamingTableState::Indexed(stream) => stream.pending_payloads.len(),
        }
    }

    #[cfg(test)]
    fn free_payload_buf_count(&self) -> usize {
        match &self.state {
            StreamingTableState::SingleBlock { .. } => 0,
            StreamingTableState::Indexed(stream) => stream.free_payload_bufs.len(),
        }
    }

    fn peek_entry(&self) -> Option<&TableEntry> {
        assert!(self.max_key_limit.is_none());
        self.peeked.as_ref()
    }

    fn consume_peeked(&mut self) -> TableEntry {
        let entry = self.peeked.take().expect("peeked entry present");
        assert!(self.yielded_entries < self.entry_count);
        assert!(entry.outpoint() >= self.min_key);
        assert!(entry.outpoint() <= self.max_key);
        let entry_bytes = encoded_table_entry_size(&entry);
        assert!(entry_bytes >= TABLE_ENTRY_ENCODED_SIZE_MIN);
        self.yielded_entries += 1;
        #[cfg(test)]
        {
            self.yielded_bytes = self.yielded_bytes.saturating_add(usize_to_u64(entry_bytes));
        }
        assert_eq!(
            self.yielded_entries + self.current_iter.len(),
            self.decoded_entries_total
        );
        entry
    }

    fn advance<G: GridBlockReader>(
        &mut self,
        grid: &G,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<(), ForestError> {
        assert!(self.max_key_limit.is_none());
        assert!(self.peeked.is_some());
        let previous_outpoint = self.consume_peeked().outpoint();
        self.fill_next_entry(grid, read_scratch)?;
        if let Some(next) = self.peeked.as_ref() {
            assert!(next.outpoint() > previous_outpoint);
            assert!(next.outpoint() >= self.min_key);
            assert!(next.outpoint() <= self.max_key);
        } else {
            assert_eq!(self.yielded_entries, self.entry_count);
        }
        Ok(())
    }

    fn fill_next_entry<G: GridBlockReader>(
        &mut self,
        grid: &G,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<(), ForestError> {
        assert_eq!(
            self.yielded_entries + self.current_iter.len() + usize::from(self.peeked.is_some()),
            self.decoded_entries_total
        );
        if self.peeked.is_some() {
            return Ok(());
        }
        if let Some(entry) = self.current_iter.next() {
            assert!(entry.outpoint() >= self.min_key);
            assert!(entry.outpoint() <= self.max_key);
            self.peeked = Some(entry);
            return Ok(());
        }
        let entries = match &mut self.state {
            StreamingTableState::SingleBlock { root, loaded } => {
                if *loaded {
                    assert_eq!(self.decoded_entries_total, self.entry_count);
                    return Ok(());
                }
                let entries = read_verified_single_block(
                    grid,
                    *root,
                    self.entry_count,
                    self.min_key,
                    self.max_key,
                    read_scratch,
                )?;
                *loaded = true;
                self.decoded_entries_total = entries.len();
                assert_eq!(self.decoded_entries_total, self.entry_count);
                entries
            }
            StreamingTableState::Indexed(stream) => {
                let Some(VerifiedTableChunk { payload, block }) = stream.next_chunk(
                    grid,
                    read_scratch,
                    &mut self.decoded_entries_total,
                    decode_verified_indexed_chunk_payload,
                )?
                else {
                    return Ok(());
                };
                stream.recycle_payload(payload);
                block.entries
            }
        };
        self.current_iter = entries.into_iter();
        let first = self
            .current_iter
            .next()
            .expect("verified block is non-empty");
        if self.yielded_entries == 0 {
            assert_eq!(first.outpoint(), self.min_key);
        } else {
            assert!(first.outpoint() >= self.min_key);
        }
        assert!(first.outpoint() <= self.max_key);
        self.peeked = Some(first);
        Ok(())
    }

    #[cfg(test)]
    fn peek_outpoint<G: GridBlockReader>(
        &mut self,
        grid: &G,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<Option<crate::transaction::NonNullOutPoint>, ForestError> {
        self.fill_next_entry(grid, read_scratch)?;
        Ok(checked_peeked_outpoint(
            self.peeked.as_ref().map(TableEntry::outpoint),
            self.min_key,
            self.max_key,
            self.max_key_limit,
        ))
    }

    #[cfg(test)]
    fn take_entry<G: GridBlockReader>(
        &mut self,
        grid: &G,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<Option<TableEntry>, ForestError> {
        self.fill_next_entry(grid, read_scratch)?;
        if let Some(limit) = self.max_key_limit
            && let Some(entry) = self.peeked.as_ref()
            && entry.outpoint() > limit
        {
            return Ok(None);
        }
        if self.peeked.is_some() {
            let entry = self.consume_peeked();
            if let Some(limit) = self.max_key_limit {
                assert!(entry.outpoint() <= limit);
            }
            Ok(Some(entry))
        } else {
            Ok(None)
        }
    }

    #[cfg(test)]
    fn verify_exhausted<G: GridBlockReader>(
        &mut self,
        grid: &G,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<(), ForestError> {
        self.clear_max_key_limit();
        self.fill_next_entry(grid, read_scratch)?;
        assert!(self.peeked.is_none());
        assert_eq!(self.yielded_entries, self.entry_count);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RawEntryKind {
    Coin,
    Tombstone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeekedRawEntry {
    outpoint: crate::transaction::NonNullOutPoint,
    kind: RawEntryKind,
    span: RawEntrySpan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RawTableEntry<'a> {
    outpoint: crate::transaction::NonNullOutPoint,
    kind: RawEntryKind,
    raw_bytes: &'a [u8],
}

struct StreamingRawTableReader<'a> {
    state: StreamingTableState<'a>,
    entry_count: usize,
    min_key: crate::transaction::NonNullOutPoint,
    max_key: crate::transaction::NonNullOutPoint,
    validated_entries_total: usize,
    yielded_entries: usize,
    yielded_bytes: u64,
    max_key_limit: Option<crate::transaction::NonNullOutPoint>,
    active_payload: Option<Vec<u8>>,
    validated_entries: Vec<PeekedRawEntry>,
    validated_cursor: usize,
    peeked: Option<PeekedRawEntry>,
}

impl<'a> StreamingRawTableReader<'a> {
    fn from_source(
        table: StreamingTableSource<'a>,
        max_key_limit: Option<crate::transaction::NonNullOutPoint>,
    ) -> StreamingRawTableReader<'a> {
        let state = StreamingTableState::from_source(&table);
        StreamingRawTableReader {
            state,
            entry_count: table.entry_count,
            min_key: table.min_key,
            max_key: table.max_key,
            validated_entries_total: 0,
            yielded_entries: 0,
            yielded_bytes: 0,
            max_key_limit,
            active_payload: None,
            validated_entries: Vec::new(),
            validated_cursor: 0,
            peeked: None,
        }
    }

    fn new(
        table: &'a PreparedInputTable,
        max_key_limit: Option<crate::transaction::NonNullOutPoint>,
    ) -> StreamingRawTableReader<'a> {
        Self::from_source(StreamingTableSource::from_prepared(table), max_key_limit)
    }

    fn clear_max_key_limit(&mut self) {
        self.max_key_limit = None;
    }

    fn yielded_entries(&self) -> usize {
        self.yielded_entries
    }

    fn yielded_bytes(&self) -> u64 {
        self.yielded_bytes
    }

    #[cfg(test)]
    fn free_payload_buf_count(&self) -> usize {
        match &self.state {
            StreamingTableState::SingleBlock { .. } => 0,
            StreamingTableState::Indexed(stream) => stream.free_payload_bufs.len(),
        }
    }

    fn block_remaining_entries(&self) -> usize {
        assert!(self.validated_cursor <= self.validated_entries.len());
        self.validated_entries.len() - self.validated_cursor
    }

    fn next_validated_entry(&mut self) -> PeekedRawEntry {
        assert!(self.validated_cursor < self.validated_entries.len());
        let active_payload = self
            .active_payload
            .as_deref()
            .expect("validated entries require active payload");
        let entry = self.validated_entries[self.validated_cursor];
        assert!(entry.span.end <= active_payload.len());
        self.validated_cursor += 1;
        entry
    }

    fn fill_next_entry<G: GridBlockReader>(
        &mut self,
        grid: &G,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<(), ForestError> {
        assert_eq!(
            self.yielded_entries
                + self.block_remaining_entries()
                + usize::from(self.peeked.is_some()),
            self.validated_entries_total
        );
        if self.peeked.is_some() || self.block_remaining_entries() > 0 {
            assert!(self.active_payload.is_some());
        }
        if self.peeked.is_some() {
            return Ok(());
        }
        if self.block_remaining_entries() > 0 {
            let entry = self.next_validated_entry();
            assert!(entry.outpoint >= self.min_key);
            assert!(entry.outpoint <= self.max_key);
            self.peeked = Some(entry);
            return Ok(());
        }
        assert_eq!(self.validated_cursor, self.validated_entries.len());
        match &mut self.state {
            StreamingTableState::SingleBlock { root, loaded } => {
                if *loaded {
                    self.active_payload = None;
                    self.validated_entries.clear();
                    self.validated_cursor = 0;
                    assert_eq!(self.validated_entries_total, self.entry_count);
                    return Ok(());
                }
                assert!(self.active_payload.is_none());
                let chunk = read_verified_raw_single_block_into(
                    grid,
                    *root,
                    self.entry_count,
                    (self.min_key, self.max_key),
                    read_scratch,
                    &mut self.validated_entries,
                )?;
                *loaded = true;
                self.validated_entries_total = chunk.block.entry_count;
                self.active_payload = Some(chunk.payload);
                assert_eq!(self.validated_entries_total, self.entry_count);
            }
            StreamingTableState::Indexed(stream) => {
                if let Some(previous_payload) = self.active_payload.take() {
                    stream.recycle_payload(previous_payload);
                }
                self.validated_entries.clear();
                self.validated_cursor = 0;
                let chunk_result = stream.next_chunk(
                    grid,
                    read_scratch,
                    &mut self.validated_entries_total,
                    |index, chunk_index, payload| {
                        validate_verified_indexed_chunk_payload_into(
                            index,
                            chunk_index,
                            payload,
                            &mut self.validated_entries,
                        )
                    },
                );
                let Some(chunk) = (match chunk_result {
                    Ok(chunk) => chunk,
                    Err(error) => {
                        self.validated_entries.clear();
                        self.validated_cursor = 0;
                        assert!(self.active_payload.is_none());
                        return Err(error);
                    }
                }) else {
                    assert!(self.active_payload.is_none());
                    assert!(self.validated_entries.is_empty());
                    return Ok(());
                };
                self.active_payload = Some(chunk.payload);
            }
        }
        self.validated_cursor = 0;
        let first = self.next_validated_entry();
        if self.yielded_entries == 0 {
            assert_eq!(first.outpoint, self.min_key);
        } else {
            assert!(first.outpoint >= self.min_key);
        }
        assert!(first.outpoint <= self.max_key);
        self.peeked = Some(first);
        Ok(())
    }

    fn peek_outpoint<G: GridBlockReader>(
        &mut self,
        grid: &G,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<Option<crate::transaction::NonNullOutPoint>, ForestError> {
        self.fill_next_entry(grid, read_scratch)?;
        Ok(checked_peeked_outpoint(
            self.peeked.map(|entry| entry.outpoint),
            self.min_key,
            self.max_key,
            self.max_key_limit,
        ))
    }

    fn take_raw_entry<G: GridBlockReader>(
        &mut self,
        grid: &G,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<Option<RawTableEntry<'_>>, ForestError> {
        let Some(outpoint) = self.peek_outpoint(grid, read_scratch)? else {
            return Ok(None);
        };
        let entry = self.peeked.take().expect("peeked raw entry present");
        assert_eq!(entry.outpoint, outpoint);
        assert!(self.yielded_entries < self.entry_count);
        let active_payload = self
            .active_payload
            .as_deref()
            .expect("peeked raw entry requires active payload");
        let raw_bytes = entry.span.slice(active_payload);
        self.yielded_entries += 1;
        self.yielded_bytes = self
            .yielded_bytes
            .saturating_add(usize_to_u64(raw_bytes.len()));
        assert_eq!(
            self.yielded_entries + self.block_remaining_entries(),
            self.validated_entries_total
        );
        Ok(Some(RawTableEntry {
            outpoint,
            kind: entry.kind,
            raw_bytes,
        }))
    }

    fn verify_exhausted<G: GridBlockReader>(
        &mut self,
        grid: &G,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<(), ForestError> {
        self.clear_max_key_limit();
        self.fill_next_entry(grid, read_scratch)?;
        assert!(self.peeked.is_none());
        assert!(self.active_payload.is_none());
        assert_eq!(self.block_remaining_entries(), 0);
        assert_eq!(self.validated_cursor, self.validated_entries.len());
        assert_eq!(self.yielded_entries, self.entry_count);
        Ok(())
    }
}

fn init_table_data_block_buf(buf: &mut Vec<u8>) {
    buf.clear();
    buf.reserve(crate::grid::BLOCK_PAYLOAD_MAX);
    TABLE_DATA_MAGIC.encode(buf);
    TABLE_DATA_FORMAT_VERSION_V2.encode(buf);
    0u32.encode(buf);
    assert_eq!(buf.len(), TABLE_DATA_HEADER_SIZE);
}

struct StreamingTableWriter {
    target_table_bytes: usize,
    next_table_id: u64,
    active_block: Vec<u8>,
    active_block_entries: u32,
    active_block_restarts: Vec<u16>,
    active_block_last_key: Option<crate::transaction::NonNullOutPoint>,
    pending_blocks: Vec<(crate::transaction::NonNullOutPoint, Vec<u8>)>,
    free_block_bufs: Vec<Vec<u8>>,
    chunks: Vec<TableIndexChunk>,
    filter_keys: Vec<u64>,
    table_entries: u32,
    table_bytes: usize,
    table_min_key: Option<crate::transaction::NonNullOutPoint>,
    table_max_key: Option<crate::transaction::NonNullOutPoint>,
    emitted_metas: Vec<std::sync::Arc<TableMeta>>,
    output_bytes: u64,
}

impl StreamingTableWriter {
    fn new(target_table_bytes: usize, next_table_id: u64) -> StreamingTableWriter {
        assert!(target_table_bytes >= 1);
        let mut active_block = Vec::with_capacity(crate::grid::BLOCK_PAYLOAD_MAX);
        init_table_data_block_buf(&mut active_block);
        StreamingTableWriter {
            target_table_bytes,
            next_table_id,
            active_block,
            active_block_entries: 0,
            active_block_restarts: Vec::with_capacity(table_data_v2_restart_count(
                TABLE_DATA_ENTRIES_MAX,
            )),
            active_block_last_key: None,
            pending_blocks: Vec::with_capacity(crate::grid::GRID_IO_BATCH_BLOCKS_MAX),
            free_block_bufs: Vec::with_capacity(crate::grid::GRID_IO_BATCH_BLOCKS_MAX),
            chunks: Vec::new(),
            filter_keys: Vec::new(),
            table_entries: 0,
            table_bytes: 0,
            table_min_key: None,
            table_max_key: None,
            emitted_metas: Vec::new(),
            output_bytes: 0,
        }
    }

    fn flush_pending_blocks<G: GridWriter>(&mut self, grid: &mut G) -> Result<(), ForestError> {
        if self.pending_blocks.is_empty() {
            return Ok(());
        }
        if self.chunks.len() + self.pending_blocks.len() > TABLE_INDEX_CHUNKS_MAX {
            return Err(ForestError::TableTooLarge);
        }
        let batch_blocks: Vec<(crate::grid::UserBlockKind, &[u8])> = self
            .pending_blocks
            .iter()
            .map(|(_, buf)| (crate::grid::UserBlockKind::TableData, buf.as_slice()))
            .collect();
        let pointers = grid.write_blocks(&batch_blocks)?;
        assert_eq!(pointers.len(), self.pending_blocks.len());
        for ((last_key, mut buf), pointer) in self.pending_blocks.drain(..).zip(pointers) {
            self.chunks.push(TableIndexChunk { last_key, pointer });
            buf.clear();
            self.free_block_bufs.push(buf);
        }
        Ok(())
    }

    fn finalize_active_block<G: GridWriter>(
        &mut self,
        grid: &mut G,
        force_flush: bool,
    ) -> Result<(), ForestError> {
        if self.active_block_entries == 0 {
            assert!(self.active_block_restarts.is_empty());
            if force_flush {
                self.flush_pending_blocks(grid)?;
            }
            return Ok(());
        }
        encode_table_data_trailer(
            &self.active_block_restarts,
            u32_to_usize(self.active_block_entries),
            &mut self.active_block,
        );
        assert!(self.active_block.len() <= crate::grid::BLOCK_PAYLOAD_MAX);
        self.active_block[8..12].copy_from_slice(&self.active_block_entries.to_le_bytes());
        let last_key = self
            .active_block_last_key
            .expect("non-empty active block has last key");
        let mut next_buf = self
            .free_block_bufs
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(crate::grid::BLOCK_PAYLOAD_MAX));
        init_table_data_block_buf(&mut next_buf);
        let completed_buf = std::mem::replace(&mut self.active_block, next_buf);
        self.pending_blocks.push((last_key, completed_buf));
        self.active_block_entries = 0;
        self.active_block_restarts.clear();
        self.active_block_last_key = None;
        if force_flush || self.pending_blocks.len() == crate::grid::GRID_IO_BATCH_BLOCKS_MAX {
            self.flush_pending_blocks(grid)?;
        }
        Ok(())
    }

    fn finish_active_table<G: GridWriter>(&mut self, grid: &mut G) -> Result<(), ForestError> {
        if self.table_entries == 0 {
            assert_eq!(self.active_block_entries, 0);
            assert!(self.pending_blocks.is_empty());
            assert!(self.chunks.is_empty());
            assert!(self.filter_keys.is_empty());
            return Ok(());
        }
        self.finalize_active_block(grid, true)?;
        assert!(self.pending_blocks.is_empty());
        assert!(!self.chunks.is_empty());
        let min_key = self.table_min_key.expect("non-empty table has min key");
        let max_key = self.table_max_key.expect("non-empty table has max key");
        let entry_count = std::num::NonZeroU32::new(self.table_entries)
            .expect("non-empty table has non-zero entry count");
        let storage = if self.chunks.len() == 1 {
            let only = self.chunks.pop().expect("single chunk exists");
            TableMetaStorage::SingleBlock { root: only.pointer }
        } else {
            let data_block_count = validate_table_index_chunk_count(self.chunks.len())?;
            let index = TableIndex {
                total_entries: entry_count.get(),
                min_key,
                chunks: std::mem::take(&mut self.chunks),
            };
            let index_payload = index.encode()?;
            let root = grid.write_block(crate::grid::UserBlockKind::TableIndex, &index_payload)?;
            assert_eq!(index.chunks.len(), u32_to_usize(data_block_count));
            TableMetaStorage::Indexed {
                index_root: root,
                index: std::sync::Arc::new(index),
            }
        };
        assert_eq!(self.filter_keys.len(), u32_to_usize(self.table_entries));
        let filter = BinaryFuse8::build_unique(&UniqueFilterKeys::from_owned(std::mem::take(
            &mut self.filter_keys,
        )))
        .map_err(TableError::Filter)?;
        assert!(filter.contains(outpoint_key_hash(min_key)));
        assert!(filter.contains(outpoint_key_hash(max_key)));
        let (filter_len, filter_blocks) = write_filter_to_grid(grid, &filter)?;
        let id = self.next_table_id;
        self.next_table_id = self
            .next_table_id
            .checked_add(1)
            .ok_or(ForestError::ManifestTooLarge)?;
        let byte_size = usize_to_u64(self.table_bytes);
        self.output_bytes = self.output_bytes.saturating_add(byte_size);
        self.emitted_metas.push(std::sync::Arc::new(TableMeta {
            id,
            storage,
            entry_count,
            byte_size,
            min_key,
            max_key,
            filter_len,
            filter_blocks,
            filter,
        }));
        assert!(self.chunks.is_empty());
        assert!(self.filter_keys.is_empty());
        self.table_entries = 0;
        self.table_bytes = 0;
        self.table_min_key = None;
        self.table_max_key = None;
        Ok(())
    }

    fn prepare_entry_slot<G: GridWriter>(
        &mut self,
        grid: &mut G,
        outpoint: crate::transaction::NonNullOutPoint,
        entry_bytes: usize,
    ) -> Result<(), ForestError> {
        assert!(entry_bytes >= TABLE_ENTRY_ENCODED_SIZE_MIN);
        assert!(entry_bytes <= TABLE_ENTRY_ENCODED_SIZE_MAX);
        if self.table_entries > 0
            && self.table_bytes.saturating_add(entry_bytes) > self.target_table_bytes
        {
            self.finish_active_table(grid)?;
        }
        assert!(self.table_entries < TABLE_ENTRIES_MAX);
        if let Some(prev) = self.table_max_key {
            assert!(outpoint > prev);
        } else {
            if let Some(last_meta) = self.emitted_metas.last() {
                assert!(outpoint > last_meta.max_key);
            }
            self.table_min_key = Some(outpoint);
        }
        self.table_max_key = Some(outpoint);
        let active_entries_bytes = self.active_block.len() - TABLE_DATA_HEADER_SIZE;
        let next_active_entries = u32_to_usize(self.active_block_entries) + 1;
        if table_data_v2_block_len(
            active_entries_bytes.saturating_add(entry_bytes),
            next_active_entries,
        ) > crate::grid::BLOCK_PAYLOAD_MAX
        {
            assert!(self.active_block_entries >= 1);
            self.finalize_active_block(grid, false)?;
        }
        if u32_to_usize(self.active_block_entries).is_multiple_of(TABLE_DATA_RESTART_INTERVAL) {
            let offset = u16::try_from(self.active_block.len() - TABLE_DATA_HEADER_SIZE)
                .expect("table data restart offset fits in u16");
            self.active_block_restarts.push(offset);
        }
        Ok(())
    }

    fn record_pushed_entry(
        &mut self,
        outpoint: crate::transaction::NonNullOutPoint,
        entry_bytes: usize,
    ) {
        self.active_block_entries = self
            .active_block_entries
            .checked_add(1)
            .expect("block entry count fits in u32");
        assert!(
            table_data_v2_block_len(
                self.active_block.len() - TABLE_DATA_HEADER_SIZE,
                u32_to_usize(self.active_block_entries),
            ) <= crate::grid::BLOCK_PAYLOAD_MAX
        );
        self.active_block_last_key = Some(outpoint);
        self.table_entries += 1;
        self.table_bytes = self.table_bytes.saturating_add(entry_bytes);
        self.filter_keys.push(outpoint_key_hash(outpoint));
    }

    fn push_entry<G: GridWriter>(
        &mut self,
        grid: &mut G,
        entry: TableEntry,
    ) -> Result<(), ForestError> {
        self.push_entry_ref(grid, entry.outpoint, entry.value.as_ref())
    }

    fn push_entry_ref<G: GridWriter>(
        &mut self,
        grid: &mut G,
        outpoint: crate::transaction::NonNullOutPoint,
        value: TableValueRef<'_>,
    ) -> Result<(), ForestError> {
        let entry_bytes = encoded_table_entry_ref_size(value);
        self.prepare_entry_slot(grid, outpoint, entry_bytes)?;
        let start_len = self.active_block.len();
        encode_table_entry_ref(outpoint, value, &mut self.active_block);
        assert_eq!(self.active_block.len() - start_len, entry_bytes);
        self.record_pushed_entry(outpoint, entry_bytes);
        Ok(())
    }

    fn push_raw_entry<G: GridWriter>(
        &mut self,
        grid: &mut G,
        entry: RawTableEntry<'_>,
    ) -> Result<(), ForestError> {
        let RawTableEntry {
            outpoint,
            kind,
            raw_bytes: raw_entry_bytes,
        } = entry;
        let entry_bytes = raw_entry_bytes.len();
        assert!(entry_bytes >= TABLE_ENTRY_ENCODED_SIZE_MIN);
        assert!(entry_bytes <= TABLE_ENTRY_ENCODED_SIZE_MAX);
        assert_eq!(
            &raw_entry_bytes[..32],
            outpoint.outpoint().txid.as_byte_array()
        );
        assert_eq!(
            &raw_entry_bytes[32..OUTPOINT_ENCODED_SIZE],
            &outpoint.outpoint().vout.to_le_bytes()
        );
        let tag = match kind {
            RawEntryKind::Coin => TABLE_TAG_COIN,
            RawEntryKind::Tombstone => TABLE_TAG_TOMBSTONE,
        };
        assert_eq!(raw_entry_bytes[OUTPOINT_ENCODED_SIZE], tag);
        self.prepare_entry_slot(grid, outpoint, entry_bytes)?;
        let start_len = self.active_block.len();
        self.active_block.extend_from_slice(raw_entry_bytes);
        assert_eq!(self.active_block.len() - start_len, entry_bytes);
        self.record_pushed_entry(outpoint, entry_bytes);
        Ok(())
    }

    fn finish<G: GridWriter>(
        mut self,
        grid: &mut G,
    ) -> Result<(Vec<std::sync::Arc<TableMeta>>, u64, u64), ForestError> {
        self.finish_active_table(grid)?;
        Ok((self.emitted_metas, self.next_table_id, self.output_bytes))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IndexedChunkCoverage {
    full_chunks: usize,
    covered_chunks: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SourceRemainderUpperBound {
    bytes_upper: u64,
    entries_upper: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SourceSplitPlan {
    dest_count: usize,
    max_key_limit: crate::transaction::NonNullOutPoint,
    merge_source_bytes_upper: u64,
    merge_source_entries_upper: usize,
    remainder: Option<SourceRemainderUpperBound>,
}

fn estimate_indexed_covered_chunks(
    index: &TableIndex,
    dest_max_key: crate::transaction::NonNullOutPoint,
) -> IndexedChunkCoverage {
    assert!(index.chunks.len() >= 2);
    assert!(index.chunks.len() <= TABLE_INDEX_CHUNKS_MAX);
    assert!(dest_max_key >= index.min_key);
    let full_chunks = index
        .chunks
        .partition_point(|chunk| chunk.last_key <= dest_max_key);
    let exact_chunk_boundary =
        full_chunks > 0 && index.chunks[full_chunks - 1].last_key == dest_max_key;
    let covered_chunks = if full_chunks == index.chunks.len() || exact_chunk_boundary {
        full_chunks
    } else {
        full_chunks + 1
    };
    assert!(covered_chunks >= 1);
    assert!(covered_chunks <= index.chunks.len());
    assert!(full_chunks <= covered_chunks);
    IndexedChunkCoverage {
        full_chunks,
        covered_chunks,
    }
}

fn estimate_indexed_source_bytes(
    byte_size: u64,
    covered_chunks: usize,
    total_chunks: usize,
) -> u64 {
    assert!(total_chunks >= 2);
    assert!(total_chunks <= TABLE_INDEX_CHUNKS_MAX);
    assert!(covered_chunks >= 1);
    assert!(covered_chunks <= total_chunks);
    let scaled = u128::from(byte_size) * u128::from(usize_to_u64(covered_chunks));
    let estimated = scaled.div_ceil(u128::from(usize_to_u64(total_chunks)));
    let estimated_u64 = u64::try_from(estimated).expect("indexed source byte estimate fits in u64");
    assert!(estimated_u64 <= byte_size);
    estimated_u64
}

fn plan_source_split_from_prepared(
    source_table: &PreparedInputTable,
    dest_slice: &[std::sync::Arc<TableMeta>],
    compaction_bytes_max: u64,
    dest_tables_max: usize,
) -> SourceSplitPlan {
    assert!(source_table.entry_count >= 1);
    assert!(source_table.min_key <= source_table.max_key);
    assert!(!dest_slice.is_empty());
    assert!(compaction_bytes_max >= 1);
    assert!(dest_tables_max >= 1);
    assert!(dest_slice[0].max_key >= source_table.min_key);
    let max_dest_tables = dest_slice.len().min(dest_tables_max);
    assert!(dest_slice[..max_dest_tables].is_sorted_by(|a, b| a.max_key < b.min_key));
    let mut chosen_dest_count = 0usize;
    let mut chosen_dest_bytes = 0u64;

    for (index, dest) in dest_slice.iter().take(max_dest_tables).enumerate() {
        let candidate_dest_bytes = chosen_dest_bytes.saturating_add(dest.byte_size);
        let estimated_source_bytes = match &source_table.storage {
            PreparedInputStorage::SingleBlock { .. } => source_table.byte_size,
            PreparedInputStorage::Indexed { index: table_index } => {
                let coverage = estimate_indexed_covered_chunks(table_index, dest.max_key);
                estimate_indexed_source_bytes(
                    source_table.byte_size,
                    coverage.covered_chunks,
                    table_index.chunks.len(),
                )
            }
        };
        if index > 0
            && estimated_source_bytes.saturating_add(candidate_dest_bytes) > compaction_bytes_max
        {
            break;
        }
        chosen_dest_count = index + 1;
        chosen_dest_bytes = candidate_dest_bytes;
    }

    assert!(chosen_dest_count >= 1);
    assert!(chosen_dest_count <= max_dest_tables);
    let max_key_limit = dest_slice[chosen_dest_count - 1].max_key;
    assert!(max_key_limit >= source_table.min_key);
    let has_remaining = max_key_limit < source_table.max_key;
    let payload_max = usize_to_u64(TABLE_DATA_PAYLOAD_MAX);
    let (merge_source_bytes_upper, merge_source_entries_upper, remainder) =
        match &source_table.storage {
            PreparedInputStorage::SingleBlock { .. } => {
                let remainder = if has_remaining {
                    assert!(source_table.entry_count >= 2);
                    Some(SourceRemainderUpperBound {
                        bytes_upper: source_table.byte_size,
                        entries_upper: source_table.entry_count - 1,
                    })
                } else {
                    None
                };
                (source_table.byte_size, source_table.entry_count, remainder)
            }
            PreparedInputStorage::Indexed { index: table_index } => {
                let coverage = estimate_indexed_covered_chunks(table_index, max_key_limit);
                let merge_bytes = usize_to_u64(coverage.covered_chunks)
                    .saturating_mul(payload_max)
                    .min(source_table.byte_size);
                let merge_entries = coverage
                    .covered_chunks
                    .saturating_mul(TABLE_DATA_ENTRIES_MAX)
                    .min(source_table.entry_count);
                let remainder = if has_remaining {
                    let remaining_chunks = table_index.chunks.len() - coverage.full_chunks;
                    assert!(remaining_chunks >= 1);
                    let min_consumed = coverage.full_chunks.max(1);
                    assert!(source_table.entry_count > min_consumed);
                    let entries_upper = remaining_chunks
                        .saturating_mul(TABLE_DATA_ENTRIES_MAX)
                        .min(source_table.entry_count - min_consumed);
                    let bytes_upper = usize_to_u64(remaining_chunks)
                        .saturating_mul(payload_max)
                        .min(source_table.byte_size);
                    Some(SourceRemainderUpperBound {
                        bytes_upper,
                        entries_upper,
                    })
                } else {
                    None
                };
                (merge_bytes, merge_entries, remainder)
            }
        };

    assert!(merge_source_entries_upper >= 1);
    assert!(merge_source_entries_upper <= source_table.entry_count);
    assert!(merge_source_bytes_upper <= source_table.byte_size);
    if let Some(rem) = remainder {
        assert!(rem.entries_upper >= 1);
        assert!(rem.entries_upper < source_table.entry_count);
        assert!(rem.bytes_upper <= source_table.byte_size);
    }

    SourceSplitPlan {
        dest_count: chosen_dest_count,
        max_key_limit,
        merge_source_bytes_upper,
        merge_source_entries_upper,
        remainder,
    }
}

struct KwayMergeOutcome {
    popped: usize,
    #[cfg(test)]
    tombstones_dropped: u64,
    #[cfg(test)]
    coins_annihilated: u64,
}

fn validate_merged_entry_count(count: usize) -> Result<(), TableError> {
    if count > u32_to_usize(TABLE_ENTRIES_MAX) {
        return Err(TableError::TooManyEntries(count));
    }
    Ok(())
}

fn stream_kway_merge<G: GridReader + GridWriter>(
    grid: &mut G,
    readers: &mut [StreamingRawTableReader<'_>],
    max_input_entries: usize,
    mode: CompactionMode,
    writer: &mut StreamingTableWriter,
    read_scratch: &mut crate::grid::RunScratch,
) -> Result<KwayMergeOutcome, ForestError> {
    assert!(readers.len() <= COMPACTION_TABLES_MAX);
    for reader in readers.iter() {
        assert_eq!(reader.yielded_entries(), 0);
    }
    let mut heap: std::collections::BinaryHeap<
        std::cmp::Reverse<(crate::transaction::NonNullOutPoint, usize)>,
    > = std::collections::BinaryHeap::with_capacity(readers.len());
    for (index, reader) in readers.iter_mut().enumerate() {
        if let Some(outpoint) = reader.peek_outpoint(&*grid, read_scratch)? {
            heap.push(std::cmp::Reverse((outpoint, index)));
        }
    }

    let mut popped: usize = 0;
    let mut merged_entries: usize = 0;
    #[cfg(test)]
    let mut tombstones_dropped: u64 = 0;
    #[cfg(test)]
    let mut coins_annihilated: u64 = 0;
    for _ in 0..max_input_entries {
        let Some(std::cmp::Reverse((outpoint, winner_index))) = heap.pop() else {
            break;
        };
        let winner_entry = readers[winner_index]
            .take_raw_entry(&*grid, read_scratch)?
            .expect("heap reader has winning entry");
        assert_eq!(winner_entry.outpoint, outpoint);
        let winner_is_tombstone = winner_entry.kind == RawEntryKind::Tombstone;
        if winner_is_tombstone && matches!(mode, CompactionMode::BottomLevel) {
            #[cfg(test)]
            {
                tombstones_dropped = tombstones_dropped.saturating_add(1);
            }
        } else {
            merged_entries += 1;
            validate_merged_entry_count(merged_entries)?;
            writer.push_raw_entry(grid, winner_entry)?;
        }
        popped += 1;
        if let Some(next_outpoint) = readers[winner_index].peek_outpoint(&*grid, read_scratch)? {
            assert!(next_outpoint > outpoint);
            heap.push(std::cmp::Reverse((next_outpoint, winner_index)));
        }

        for _ in 0..readers.len() {
            let Some(std::cmp::Reverse((peek_outpoint, dup_index))) = heap.peek().copied() else {
                break;
            };
            if peek_outpoint != outpoint {
                break;
            }
            assert!(dup_index > winner_index);
            let popped_dup = heap.pop();
            assert!(popped_dup.is_some());
            popped += 1;
            let discarded = readers[dup_index]
                .take_raw_entry(&*grid, read_scratch)?
                .expect("heap reader has duplicate entry");
            assert_eq!(discarded.outpoint, outpoint);
            #[cfg(test)]
            if winner_is_tombstone && discarded.kind == RawEntryKind::Coin {
                coins_annihilated = coins_annihilated.saturating_add(1);
            }
            if let Some(next_outpoint) = readers[dup_index].peek_outpoint(&*grid, read_scratch)? {
                assert!(next_outpoint > outpoint);
                heap.push(std::cmp::Reverse((next_outpoint, dup_index)));
            }
        }
    }

    assert!(heap.is_empty());
    let mut total_yielded: usize = 0;
    for reader in readers.iter() {
        total_yielded = total_yielded.saturating_add(reader.yielded_entries());
    }
    assert_eq!(popped, total_yielded);
    assert!(popped <= max_input_entries);
    #[cfg(test)]
    {
        let written_entries = writer
            .emitted_metas
            .iter()
            .map(|meta| u32_to_usize(meta.entry_count.get()))
            .sum::<usize>()
            + u32_to_usize(writer.table_entries);
        assert_eq!(merged_entries, written_entries);
        assert!(tombstones_dropped <= usize_to_u64(popped));
        assert!(coins_annihilated <= usize_to_u64(popped));
        if matches!(mode, CompactionMode::Intermediate) {
            assert_eq!(tombstones_dropped, 0);
        }
    }
    Ok(KwayMergeOutcome {
        popped,
        #[cfg(test)]
        tombstones_dropped,
        #[cfg(test)]
        coins_annihilated,
    })
}

#[derive(Debug)]
pub(crate) enum SnapshotIngestError<E> {
    Forest(ForestError),
    Feed(E),
}

impl ExternalCoinForest {
    pub(crate) fn new_empty(
        file: crate::storage::FileId,
        block_count_max: u64,
        config: ForestConfig,
    ) -> Result<ExternalCoinForest, ForestError> {
        if !config.is_valid() {
            return Err(ForestError::InvalidConfig);
        }
        assert!(block_count_max >= crate::grid::GRID_BLOCKS_MIN);
        assert!(block_count_max <= crate::grid::GRID_BLOCKS_MAX);
        Ok(ExternalCoinForest {
            grid: crate::grid::ExternalGrid::new_empty(file, block_count_max),
            nursery: std::sync::Arc::new(Nursery::new(config.nursery_bytes_budget)),
            manifest: std::sync::Arc::new(LevelManifest::empty()),
            manifest_blocks: Vec::new(),
            config,
            has_pending_checkpoint: false,
            prefetch_pool: PrefetchPool::new(),
            #[cfg(test)]
            prefetch_calls: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            last_prefetch_in_flight_max: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub(crate) fn open(
        storage: &dyn crate::storage::Storage,
        file: crate::storage::FileId,
        checkpoint: &crate::grid::GridCheckpoint,
        config: ForestConfig,
    ) -> Result<ExternalCoinForest, ForestError> {
        if !config.is_valid() {
            return Err(ForestError::InvalidConfig);
        }
        let grid = crate::grid::ExternalGrid::open(storage, file, checkpoint)?;
        let (manifest, manifest_blocks) = load_manifest_from_grid(&grid.as_reader(storage))?;
        assert_eq!(manifest.table_count() == 0, manifest_blocks.is_empty());
        Ok(ExternalCoinForest {
            grid,
            nursery: std::sync::Arc::new(Nursery::new(config.nursery_bytes_budget)),
            manifest: std::sync::Arc::new(manifest),
            manifest_blocks,
            config,
            has_pending_checkpoint: false,
            prefetch_pool: PrefetchPool::new(),
            #[cfg(test)]
            prefetch_calls: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            last_prefetch_in_flight_max: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub(crate) fn ingest_snapshot_bottom_level<E>(
        storage: &mut dyn crate::storage::Storage,
        file: crate::storage::FileId,
        block_count_max: u64,
        config: ForestConfig,
        mut feed: impl FnMut(&mut dyn FnMut(TableEntry) -> Result<(), ForestError>) -> Result<(), E>,
    ) -> Result<(ExternalCoinForest, crate::grid::GridCheckpoint), SnapshotIngestError<E>> {
        if !config.is_valid() {
            return Err(SnapshotIngestError::Forest(ForestError::InvalidConfig));
        }
        assert!(block_count_max >= crate::grid::GRID_BLOCKS_MIN);
        assert!(block_count_max <= crate::grid::GRID_BLOCKS_MAX);
        let mut grid = crate::grid::ExternalGrid::new_empty(file, block_count_max);
        let mut table_writer = StreamingTableWriter::new(config.target_table_bytes, 1);
        let mut forest_error: Option<ForestError> = None;
        let mut last_outpoint: Option<crate::transaction::NonNullOutPoint> = None;
        {
            let mut grid_writer = grid.as_writer(storage);
            let mut push = |entry: TableEntry| -> Result<(), ForestError> {
                let outpoint = entry.outpoint();
                if let Some(prev) = last_outpoint
                    && outpoint <= prev
                {
                    let error = ForestError::Table(TableError::UnsortedOrDuplicateEntries);
                    forest_error = Some(error);
                    return Err(error);
                }
                last_outpoint = Some(outpoint);
                match table_writer.push_entry(&mut grid_writer, entry) {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        forest_error = Some(error);
                        Err(error)
                    }
                }
            };
            if let Err(error) = feed(&mut push) {
                if let Some(forest_error) = forest_error {
                    return Err(SnapshotIngestError::Forest(forest_error));
                }
                return Err(SnapshotIngestError::Feed(error));
            }
            let (emitted_metas, next_table_id, _output_bytes) = table_writer
                .finish(&mut grid_writer)
                .map_err(SnapshotIngestError::Forest)?;
            let mut manifest = LevelManifest::empty();
            manifest.next_table_id = next_table_id;
            let (manifest_root, manifest_blocks) = if emitted_metas.is_empty() {
                (None, Vec::new())
            } else {
                manifest.levels[FOREST_LEVELS_COUNT - 1] = std::sync::Arc::new(emitted_metas);
                for level in 0..(FOREST_LEVELS_COUNT - 1) {
                    assert!(manifest.levels[level].is_empty());
                }
                let payload = manifest
                    .encode_payload()
                    .map_err(SnapshotIngestError::Forest)?;
                let (root, blocks) = write_manifest_payload_to_grid(&mut grid_writer, &payload)
                    .map_err(SnapshotIngestError::Forest)?;
                (Some(root), blocks)
            };
            let written_grid = grid
                .write_checkpoint(storage, manifest_root)
                .map_err(|error| SnapshotIngestError::Forest(ForestError::Checkpoint(error)))?;
            let prepared = written_grid
                .sync(storage)
                .map_err(|error| SnapshotIngestError::Forest(ForestError::Grid(error.into())))?;
            let checkpoint = prepared.checkpoint().clone();
            grid.finish_checkpoint(prepared);
            Ok((
                ExternalCoinForest {
                    grid,
                    nursery: std::sync::Arc::new(Nursery::new(config.nursery_bytes_budget)),
                    manifest: std::sync::Arc::new(manifest),
                    manifest_blocks,
                    config,
                    has_pending_checkpoint: false,
                    prefetch_pool: PrefetchPool::new(),
                    #[cfg(test)]
                    prefetch_calls: std::sync::atomic::AtomicU64::new(0),
                    #[cfg(test)]
                    last_prefetch_in_flight_max: std::sync::atomic::AtomicUsize::new(0),
                },
                checkpoint,
            ))
        }
    }

    pub(crate) fn config(&self) -> ForestConfig {
        self.config
    }

    pub(crate) fn nursery(&self) -> &Nursery {
        &self.nursery
    }

    pub(crate) fn nursery_mut(&mut self) -> &mut Nursery {
        assert!(!self.grid.needs_recovery());
        assert!(!self.has_pending_checkpoint);
        self.unshared_nursery_mut()
    }

    fn unshared_nursery_mut(&mut self) -> &mut Nursery {
        std::sync::Arc::get_mut(&mut self.nursery)
            .expect("a flush job gives its nursery back before it completes")
    }

    pub(crate) fn needs_flush(&self) -> bool {
        self.nursery.needs_flush()
    }

    pub(crate) fn needs_recovery(&self) -> bool {
        self.grid.needs_recovery()
    }

    pub(crate) fn mark_needs_recovery(&mut self) {
        self.has_pending_checkpoint = false;
        self.grid.mark_needs_recovery();
    }

    pub(crate) fn might_exist_on_disk(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> bool {
        might_exist_in_manifest(&self.manifest, outpoint)
    }

    #[cfg(test)]
    pub(crate) fn get(
        &self,
        storage: &dyn crate::storage::Storage,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> Result<Option<ForestCoin>, ForestError> {
        if self.grid.needs_recovery() {
            return Err(ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            ));
        }
        match self.nursery.get(outpoint) {
            NurseryLookup::Coin(coin) => return Ok(Some(coin.clone())),
            NurseryLookup::Spent => return Ok(None),
            NurseryLookup::Miss => {}
        }
        lookup_manifest_on_grid(&self.grid.as_reader(storage), &self.manifest, outpoint)
    }

    #[cfg(test)]
    pub(crate) fn prefetch_calls(&self) -> u64 {
        self.prefetch_calls
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn last_prefetch_in_flight_max(&self) -> usize {
        self.last_prefetch_in_flight_max
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn level_table_counts(&self) -> [usize; FOREST_LEVELS_COUNT] {
        std::array::from_fn(|level| self.manifest.levels[level].len())
    }

    #[cfg(test)]
    pub(crate) fn prefetch_pool_rounds(&self) -> usize {
        self.prefetch_pool.execute_rounds()
    }

    fn execute_prefetch_groups(
        &self,
        source: PrefetchSource<'_>,
        groups: Vec<PrefetchBlockGroup>,
        in_flight_max: usize,
    ) -> Vec<PrefetchGroupResult> {
        assert!(!groups.is_empty());
        assert!((1..=PREFETCH_IN_FLIGHT_CAP).contains(&in_flight_max));
        let worker_count = in_flight_max.min(groups.len());
        let block_reader = match source {
            PrefetchSource::SectorReader(reader) => {
                self.grid.block_reader_with_sector_reader(reader)
            }
            PrefetchSource::Storage(storage) => {
                if worker_count > 1
                    && let Some(reader) = self.grid.block_reader(storage)
                {
                    reader
                } else {
                    return execute_prefetch_groups_on_grid(
                        &self.grid.as_reader(storage),
                        &groups,
                        in_flight_max,
                    );
                }
            }
        };
        if worker_count == 1 {
            execute_prefetch_groups_sequential(&block_reader, &groups)
        } else {
            self.prefetch_pool
                .execute(std::sync::Arc::new(block_reader), groups, worker_count)
        }
    }

    pub(crate) fn prefetch(
        &self,
        storage: &dyn crate::storage::Storage,
        outpoints: &[crate::transaction::NonNullOutPoint],
        in_flight_max: usize,
    ) -> Result<PrefetchedCoins, ForestError> {
        self.prefetch_from_source(PrefetchSource::Storage(storage), outpoints, in_flight_max)
    }

    pub(crate) fn prefetch_from_source(
        &self,
        source: PrefetchSource<'_>,
        outpoints: &[crate::transaction::NonNullOutPoint],
        in_flight_max: usize,
    ) -> Result<PrefetchedCoins, ForestError> {
        let nursery_misses = collect_nursery_misses(&self.nursery, outpoints);
        self.prefetch_nursery_misses(source, &nursery_misses, in_flight_max)
    }

    pub(crate) fn prefetch_nursery_misses(
        &self,
        source: PrefetchSource<'_>,
        nursery_misses: &[crate::transaction::NonNullOutPoint],
        in_flight_max: usize,
    ) -> Result<PrefetchedCoins, ForestError> {
        #[cfg(test)]
        {
            self.prefetch_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.last_prefetch_in_flight_max
                .store(in_flight_max, std::sync::atomic::Ordering::Relaxed);
        }
        if self.grid.needs_recovery() {
            return Err(ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            ));
        }
        assert!(in_flight_max >= 1);
        assert!(in_flight_max <= PREFETCH_IN_FLIGHT_CAP);
        #[cfg(any(debug_assertions, test, fuzzing))]
        for &outpoint in nursery_misses {
            assert!(matches!(self.nursery.get(outpoint), NurseryLookup::Miss));
        }
        prefetch_manifest_grouped(&self.manifest, nursery_misses, |groups| {
            self.execute_prefetch_groups(source, groups, in_flight_max)
        })
    }

    pub(crate) fn coin_scan(
        &self,
        reader: Option<std::sync::Arc<dyn crate::storage::SectorReader>>,
    ) -> Result<CoinScan, ForestError> {
        if self.grid.needs_recovery() {
            return Err(ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            ));
        }
        let nursery_entries = self.nursery.sorted_entries();
        if self.manifest.table_count() == 0 {
            return Ok(CoinScan::from_nursery_entries(nursery_entries));
        }
        let reader = reader.ok_or_else(|| {
            crate::grid::GridError::Io(crate::storage::StorageError::from_io(
                crate::storage::FileId::UtxoGrid,
                crate::storage::Operation::Read,
                &std::io::ErrorKind::Unsupported.into(),
            ))
        })?;
        Ok(CoinScan {
            nursery_entries,
            tables: Some(ScannedTables {
                version: self.version(),
                reader: self.grid.block_reader_with_sector_reader(reader),
            }),
        })
    }

    pub(crate) fn version(&self) -> ForestVersion {
        ForestVersion(std::sync::Arc::clone(&self.manifest))
    }

    #[cfg(test)]
    pub(crate) fn for_each_coin(
        &self,
        storage: &dyn crate::storage::Storage,
        visit: impl FnMut(crate::transaction::NonNullOutPoint, &ForestCoin),
    ) -> Result<(), ForestError> {
        if self.grid.needs_recovery() {
            return Err(ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            ));
        }
        for_each_coin_from_reader(
            &self.grid.as_reader(storage),
            self.nursery.sorted_entries(),
            &self.manifest,
            visit,
        )
    }

    fn begin_checkpoint(&mut self) -> Result<ForestWriter, ForestError> {
        if self.grid.needs_recovery() {
            return Err(ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            ));
        }
        assert!(!self.has_pending_checkpoint);
        self.has_pending_checkpoint = true;
        Ok(ForestWriter {
            grid: self.grid.clone_taking_write_scratch(),
            manifest: std::sync::Arc::clone(&self.manifest),
            manifest_blocks: self.manifest_blocks.clone(),
            config: self.config,
        })
    }

    pub(crate) fn cancel_checkpoint(&mut self) {
        assert!(self.has_pending_checkpoint);
        self.has_pending_checkpoint = false;
    }

    fn cancel_unless_prepared<T>(
        &mut self,
        prepared: Result<Option<T>, ForestError>,
    ) -> Result<Option<T>, ForestError> {
        if !matches!(prepared, Ok(Some(_))) {
            self.cancel_checkpoint();
        }
        prepared
    }

    pub(crate) fn begin_flush(&mut self, force_init: bool) -> Result<ForestFlushJob, ForestError> {
        Ok(ForestFlushJob {
            writer: self.begin_checkpoint()?,
            nursery: std::sync::Arc::clone(&self.nursery),
            force_init,
        })
    }

    pub(crate) fn prepare_flush_all(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        force_init: bool,
    ) -> Result<Option<PreparedForestFlush>, ForestError> {
        let written = self.begin_flush(force_init)?.write(storage);
        self.sync_flush(storage, written)
    }

    pub(crate) fn prepare_flush_with_nursery(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        nursery: &Nursery,
        force_init: bool,
    ) -> Result<Option<PreparedForestFlush>, ForestError> {
        let written = self
            .begin_checkpoint()?
            .write_flush(storage, nursery, force_init);
        self.sync_flush(storage, written)
    }

    fn sync_flush(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        written: Result<crate::storage::Unsynced<Option<PreparedForestFlush>>, ForestError>,
    ) -> Result<Option<PreparedForestFlush>, ForestError> {
        let prepared = written.and_then(|flush| {
            Ok(flush
                .sync(storage)
                .map_err(crate::grid::GridCheckpointError::Io)?)
        });
        self.cancel_unless_prepared(prepared)
    }

    pub(crate) fn finish_flush(&mut self, prepared: PreparedForestFlush) -> (u64, u64) {
        assert!(self.has_pending_checkpoint);
        self.has_pending_checkpoint = false;
        self.grid = prepared.grid;
        self.grid.finish_checkpoint(prepared.prepared_grid);
        self.manifest = std::sync::Arc::new(prepared.next_manifest);
        self.manifest_blocks = prepared.new_manifest_blocks;
        self.unshared_nursery_mut().clear_after_flush();
        assert!(self.nursery.is_empty());
        assert_eq!(
            self.manifest.table_count() == 0,
            self.manifest_blocks.is_empty()
        );
        if prepared.had_entries {
            assert!(prepared.flushed_table_bytes > 0);
            (1, prepared.flushed_table_bytes)
        } else {
            assert_eq!(prepared.flushed_table_bytes, 0);
            (0, 0)
        }
    }

    pub(crate) fn needs_compaction(&self) -> Option<usize> {
        manifest_needs_compaction(&self.manifest, &self.config)
    }

    #[cfg(test)]
    pub(crate) fn set_config_for_test(&mut self, config: ForestConfig) {
        assert!(config.is_valid());
        self.config = config;
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn prepare_compact_step(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
    ) -> Result<Option<PreparedForestCompaction>, ForestError> {
        self.prepare_compact_batch(storage, 1)
    }

    pub(crate) fn begin_compaction(
        &mut self,
        steps_max: usize,
    ) -> Result<ForestCompactionJob, ForestError> {
        assert!(steps_max >= 1);
        Ok(ForestCompactionJob {
            writer: self.begin_checkpoint()?,
            steps_max,
        })
    }

    pub(crate) fn prepare_compact_batch(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        steps_max: usize,
    ) -> Result<Option<PreparedForestCompaction>, ForestError> {
        let prepared = self.begin_compaction(steps_max)?.run(storage);
        self.cancel_unless_prepared(prepared)
    }

    pub(crate) fn finish_compact_step(
        &mut self,
        prepared: PreparedForestCompaction,
    ) -> CompactionReport {
        assert!(self.has_pending_checkpoint);
        assert!(prepared.report.compacted);
        assert!(prepared.report.steps >= 1);
        self.has_pending_checkpoint = false;
        self.grid = prepared.grid;
        self.grid.finish_checkpoint(prepared.prepared_grid);
        self.manifest = std::sync::Arc::new(prepared.next_manifest);
        self.manifest_blocks = prepared.new_manifest_blocks;
        assert_eq!(
            self.manifest.table_count() == 0,
            self.manifest_blocks.is_empty()
        );
        prepared.report
    }

    pub(crate) fn prepare_reset_empty(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
    ) -> Result<Option<PreparedForestReset>, ForestError> {
        if self.grid.needs_recovery() {
            return Err(ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            ));
        }
        assert!(!self.has_pending_checkpoint);
        if self.grid.free_set_pointers().is_empty() {
            assert!(self.manifest.table_count() == 0);
            assert!(self.manifest_blocks.is_empty());
            return Ok(None);
        }
        let pointers = collect_live_block_pointers(
            &self.grid.as_reader(storage),
            &self.manifest,
            &self.manifest_blocks,
        )?;
        for pointer in pointers {
            self.grid.release_block(pointer.address);
        }
        let prepared_grid = match self.grid.prepare_checkpoint(storage, None) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.grid.rollback();
                return Err(ForestError::Checkpoint(error));
            }
        };
        self.has_pending_checkpoint = true;
        Ok(Some(PreparedForestReset { prepared_grid }))
    }

    pub(crate) fn finish_reset_empty(&mut self, prepared: PreparedForestReset) {
        assert!(self.has_pending_checkpoint);
        self.has_pending_checkpoint = false;
        self.grid.finish_checkpoint(prepared.prepared_grid);
        self.manifest = std::sync::Arc::new(LevelManifest::empty());
        self.manifest_blocks.clear();
        self.unshared_nursery_mut().clear_after_flush();
        assert!(self.nursery.is_empty());
        assert_eq!(self.manifest.table_count(), 0);
        assert!(self.manifest_blocks.is_empty());
    }
}

impl ForestWriter {
    fn write_flush(
        mut self,
        storage: &mut dyn crate::storage::Storage,
        nursery: &Nursery,
        force_init: bool,
    ) -> Result<crate::storage::Unsynced<Option<PreparedForestFlush>>, ForestError> {
        if nursery.is_empty() {
            if self.grid.free_set_pointers().is_empty() && force_init {
                assert_eq!(self.manifest.table_count(), 0);
                assert!(self.manifest_blocks.is_empty());
                let written_grid = self.grid.write_checkpoint(storage, None)?;
                return Ok(written_grid.map(|prepared_grid| {
                    Some(PreparedForestFlush {
                        grid: self.grid,
                        prepared_grid,
                        next_manifest: (*self.manifest).clone(),
                        new_manifest_blocks: Vec::new(),
                        flushed_table_bytes: 0,
                        had_entries: false,
                    })
                }));
            }
            return Ok(crate::storage::Unsynced::new(None, Vec::new()));
        }

        assert!(self.config.is_valid());
        let mut next_manifest = (*self.manifest).clone();
        let mut writer = self.grid.as_writer(storage);
        let mut table_writer =
            StreamingTableWriter::new(self.config.flush_bytes_max, next_manifest.next_table_id);
        for (outpoint, slot) in nursery.sorted_slots() {
            table_writer.push_entry_ref(&mut writer, outpoint, slot.state.as_table_value())?;
        }
        let (emitted_metas, next_table_id, flushed_table_bytes) =
            table_writer.finish(&mut writer)?;
        assert!(!emitted_metas.is_empty());
        assert!(flushed_table_bytes > 0);
        let emitted_count = emitted_metas.len();
        assert_eq!(
            next_table_id,
            self.manifest.next_table_id + usize_to_u64(emitted_count)
        );
        let emitted_entries: usize = emitted_metas
            .iter()
            .map(|meta| u32_to_usize(meta.entry_count.get()))
            .sum();
        assert_eq!(emitted_entries, nursery.len());
        next_manifest.next_table_id = next_table_id;
        let l0 = std::sync::Arc::make_mut(&mut next_manifest.levels[0]);
        l0.splice(0..0, emitted_metas.into_iter().rev());
        let manifest_payload = next_manifest.encode_payload()?;
        let (new_manifest_root, new_manifest_blocks) =
            write_manifest_payload_to_grid(&mut writer, &manifest_payload)?;
        assert!(!new_manifest_blocks.is_empty());
        assert_eq!(
            next_manifest.levels[0].len(),
            self.manifest.levels[0].len() + emitted_count
        );

        for old_ptr in &self.manifest_blocks {
            self.grid.release_block(old_ptr.address);
        }
        let written_grid = self
            .grid
            .write_checkpoint(storage, Some(new_manifest_root))?;

        Ok(written_grid.map(|prepared_grid| {
            Some(PreparedForestFlush {
                grid: self.grid,
                prepared_grid,
                next_manifest,
                new_manifest_blocks,
                flushed_table_bytes,
                had_entries: true,
            })
        }))
    }

    fn write_compaction(
        mut self,
        storage: &mut dyn crate::storage::Storage,
        steps_max: usize,
    ) -> Result<Option<PreparedForestCompaction>, ForestError> {
        assert!(steps_max >= 1);
        if manifest_needs_compaction(&self.manifest, &self.config).is_none() {
            return Ok(None);
        }

        struct BatchOutcome {
            working_manifest: LevelManifest,
            new_manifest_root: Option<crate::grid::BlockPointer>,
            new_manifest_blocks: Vec<crate::grid::BlockPointer>,
            release_addresses: Vec<crate::grid::BlockAddress>,
            report: CompactionReport,
        }

        let target_table_bytes = self.config.target_table_bytes.min(FOREST_TABLE_BYTES_MAX);
        let batch_result = (|| -> Result<Option<BatchOutcome>, ForestError> {
            let mut working_manifest = (*self.manifest).clone();
            let mut release_addresses: Vec<crate::grid::BlockAddress> =
                Vec::with_capacity(self.manifest_blocks.len());
            let mut release_unique = std::collections::BTreeSet::new();
            for old_ptr in &self.manifest_blocks {
                let address = old_ptr.address;
                check_release_block(
                    self.grid.free_set(),
                    self.grid.free_set_pointers(),
                    crate::grid::FreeSet::is_allocated,
                    &mut release_unique,
                    address,
                )?;
                release_addresses.push(address);
            }

            let mut steps_completed: usize = 0;
            let mut first_source_level: usize = 0;
            let mut last_dest_level: usize = 0;
            let mut total_input_tables: usize = 0;
            let mut total_output_tables: usize = 0;
            let mut total_input_bytes: u64 = 0;
            let mut total_output_bytes: u64 = 0;
            let mut read_scratch: Option<crate::grid::RunScratch> = None;

            for _ in 0..steps_max {
                let Some(source_level) = manifest_needs_compaction(&working_manifest, &self.config)
                else {
                    break;
                };
                let dest_level = source_level + 1;
                let Some((source_range, dest_range)) =
                    plan_manifest_compaction(&working_manifest, &self.config, source_level)
                else {
                    break;
                };

                let source_slice = &working_manifest.levels[source_level][source_range.clone()];
                let dest_slice = &working_manifest.levels[dest_level][dest_range.clone()];
                let total_unsplit_bytes =
                    sum_table_bytes(source_slice).saturating_add(sum_table_bytes(dest_slice));
                let needs_split = should_split_compaction(
                    source_slice.len(),
                    dest_slice.len(),
                    total_unsplit_bytes,
                    self.config.compaction_bytes_max,
                    COMPACTION_TABLES_MAX,
                );

                let mut prepared_sources: Vec<PreparedInputTable> =
                    Vec::with_capacity(source_slice.len());
                for meta in source_slice {
                    prepared_sources.push(prepare_input_table(meta)?);
                }

                let (effective_dest_range, split_plan) = if needs_split {
                    assert_eq!(prepared_sources.len(), 1);
                    let plan = plan_source_split_from_prepared(
                        &prepared_sources[0],
                        dest_slice,
                        self.config.compaction_bytes_max,
                        COMPACTION_DEST_TABLES_MAX,
                    );
                    (
                        dest_range.start..(dest_range.start + plan.dest_count),
                        Some(plan),
                    )
                } else {
                    (dest_range.clone(), None)
                };

                let consumed_dest_slice =
                    &working_manifest.levels[dest_level][effective_dest_range.clone()];
                let mut prepared_dests: Vec<PreparedInputTable> =
                    Vec::with_capacity(consumed_dest_slice.len());
                for meta in consumed_dest_slice {
                    prepared_dests.push(prepare_input_table(meta)?);
                }

                let input_tables_count = prepared_sources.len() + prepared_dests.len();
                assert!(input_tables_count <= COMPACTION_TABLES_MAX);
                let mut max_merge_entries: usize = 0;
                for (index, prepared) in prepared_sources.iter().enumerate() {
                    let count = if index == 0 {
                        match split_plan {
                            Some(plan) => plan.merge_source_entries_upper,
                            None => prepared.entry_count,
                        }
                    } else {
                        prepared.entry_count
                    };
                    max_merge_entries = max_merge_entries
                        .checked_add(count)
                        .expect("compaction total entries overflow");
                }
                for prepared in &prepared_dests {
                    max_merge_entries = max_merge_entries
                        .checked_add(prepared.entry_count)
                        .expect("compaction total entries overflow");
                }

                let (
                    merge_inputs_bytes_upper,
                    remaining_source_bytes_upper,
                    remaining_source_entries_upper,
                ) = match split_plan {
                    Some(plan) => (
                        plan.merge_source_bytes_upper
                            .saturating_add(sum_table_bytes(consumed_dest_slice)),
                        plan.remainder.map_or(0, |rem| rem.bytes_upper),
                        plan.remainder.map_or(0, |rem| rem.entries_upper),
                    ),
                    None => (total_unsplit_bytes, 0, 0),
                };

                if steps_completed >= 1 {
                    let required_blocks = estimate_step_and_manifest_blocks(
                        &working_manifest,
                        merge_inputs_bytes_upper,
                        remaining_source_bytes_upper,
                        max_merge_entries,
                        remaining_source_entries_upper,
                        target_table_bytes,
                    );
                    if self.grid.writable_block_count() < required_blocks {
                        break;
                    }
                }

                for prepared in prepared_sources.iter().chain(prepared_dests.iter()) {
                    for &address in &prepared.release_blocks {
                        check_release_block(
                            self.grid.free_set(),
                            self.grid.free_set_pointers(),
                            crate::grid::FreeSet::is_allocated,
                            &mut release_unique,
                            address,
                        )?;
                        release_addresses.push(address);
                    }
                }

                let (merge_min, merge_max) = if split_plan.is_some() {
                    let first_dest = consumed_dest_slice
                        .first()
                        .expect("split compaction consumes at least one destination table");
                    let last_dest = consumed_dest_slice
                        .last()
                        .expect("split compaction consumes at least one destination table");
                    (
                        Some(prepared_sources[0].min_key.min(first_dest.min_key)),
                        Some(last_dest.max_key),
                    )
                } else {
                    let mut min_bound: Option<crate::transaction::NonNullOutPoint> = None;
                    let mut max_bound: Option<crate::transaction::NonNullOutPoint> = None;
                    for prepared in prepared_sources.iter().chain(prepared_dests.iter()) {
                        min_bound = Some(match min_bound {
                            Some(current) => current.min(prepared.min_key),
                            None => prepared.min_key,
                        });
                        max_bound = Some(match max_bound {
                            Some(current) => current.max(prepared.max_key),
                            None => prepared.max_key,
                        });
                    }
                    (min_bound, max_bound)
                };
                let is_bottom_level = match (merge_min, merge_max) {
                    (Some(min_key), Some(max_key)) => {
                        !working_manifest.has_overlap_below(dest_level, min_key, max_key)
                    }
                    _ => true,
                };
                let mode = if is_bottom_level {
                    CompactionMode::BottomLevel
                } else {
                    CompactionMode::Intermediate
                };

                let mut readers: Vec<StreamingRawTableReader<'_>> =
                    Vec::with_capacity(input_tables_count);
                for (index, prepared) in prepared_sources.iter().enumerate() {
                    let limit = if index == 0 {
                        split_plan.map(|plan| plan.max_key_limit)
                    } else {
                        None
                    };
                    readers.push(StreamingRawTableReader::new(prepared, limit));
                }
                for prepared in &prepared_dests {
                    readers.push(StreamingRawTableReader::new(prepared, None));
                }

                let mut grid_io = self.grid.as_writer(storage);
                let read_scratch = read_scratch.get_or_insert_with(crate::grid::RunScratch::new);
                let mut dest_writer =
                    StreamingTableWriter::new(target_table_bytes, working_manifest.next_table_id);
                let merge_outcome = stream_kway_merge(
                    &mut grid_io,
                    &mut readers,
                    max_merge_entries,
                    mode,
                    &mut dest_writer,
                    read_scratch,
                )?;
                let mut expected_popped: usize = 0;
                for reader in &readers {
                    expected_popped = expected_popped.saturating_add(reader.yielded_entries());
                }
                assert_eq!(merge_outcome.popped, expected_popped);
                let overlap_bytes = sum_table_bytes(consumed_dest_slice);
                #[cfg(test)]
                let source_bytes_total = sum_table_bytes(source_slice);
                let step_input_bytes = if split_plan.is_some() {
                    readers[0].yielded_bytes().saturating_add(overlap_bytes)
                } else {
                    total_unsplit_bytes
                };
                let (new_dest_metas, mut next_id, output_bytes) =
                    dest_writer.finish(&mut grid_io)?;
                let output_tables_count = new_dest_metas.len();

                for reader in readers.iter_mut().skip(1) {
                    reader.verify_exhausted(&grid_io, read_scratch)?;
                }

                let remaining_meta = if let Some(plan) = split_plan {
                    let source_reader = &mut readers[0];
                    let source_consumed_entries = source_reader.yielded_entries();
                    assert!(source_consumed_entries >= 1);
                    assert!(source_consumed_entries <= plan.merge_source_entries_upper);
                    assert!(source_consumed_entries <= prepared_sources[0].entry_count);
                    let remaining_source_entries =
                        prepared_sources[0].entry_count - source_consumed_entries;
                    assert_eq!(remaining_source_entries > 0, plan.remainder.is_some());
                    if let Some(rem) = plan.remainder {
                        assert!(remaining_source_entries <= rem.entries_upper);
                    }
                    source_reader.clear_max_key_limit();
                    if remaining_source_entries > 0 {
                        let mut rem_writer = StreamingTableWriter::new(usize::MAX, next_id);
                        for _ in 0..remaining_source_entries {
                            let entry = source_reader
                                .take_raw_entry(&grid_io, read_scratch)?
                                .ok_or(ForestError::Corrupt(
                                    ForestCorruptReason::TableDataCountMismatch,
                                ))?;
                            rem_writer.push_raw_entry(&mut grid_io, entry)?;
                        }
                        source_reader.verify_exhausted(&grid_io, read_scratch)?;
                        let (mut rem_metas, updated_next_id, rem_bytes) =
                            rem_writer.finish(&mut grid_io)?;
                        assert_eq!(rem_metas.len(), 1);
                        assert_eq!(rem_metas[0].byte_size, rem_bytes);
                        next_id = updated_next_id;
                        rem_metas.pop()
                    } else {
                        source_reader.verify_exhausted(&grid_io, read_scratch)?;
                        None
                    }
                } else {
                    if let Some(first_reader) = readers.first_mut() {
                        first_reader.verify_exhausted(&grid_io, read_scratch)?;
                    }
                    None
                };

                #[cfg(test)]
                {
                    let step_kind = if split_plan.is_some() {
                        CompactionStepKind::Split {
                            remainder_bytes_written: remaining_meta
                                .as_ref()
                                .map_or(0, |meta| meta.byte_size),
                        }
                    } else {
                        assert!(remaining_meta.is_none());
                        CompactionStepKind::Full
                    };
                    record_compaction_level_step(
                        source_level,
                        CompactionStepRecord {
                            kind: step_kind,
                            source_bytes_read: source_bytes_total,
                            overlap_bytes_rewritten: overlap_bytes,
                            dest_bytes_written: output_bytes,
                            tombstones_dropped: merge_outcome.tombstones_dropped,
                            coins_annihilated: merge_outcome.coins_annihilated,
                            source_tables_count: usize_to_u64(prepared_sources.len()),
                            dest_tables_count: usize_to_u64(prepared_dests.len()),
                        },
                    );
                }

                working_manifest.next_table_id = next_id;
                match remaining_meta {
                    Some(meta) => {
                        std::sync::Arc::make_mut(&mut working_manifest.levels[source_level])
                            .splice(source_range.clone(), std::iter::once(meta));
                    }
                    None => {
                        std::sync::Arc::make_mut(&mut working_manifest.levels[source_level])
                            .drain(source_range.clone());
                    }
                }
                if !effective_dest_range.is_empty() || !new_dest_metas.is_empty() {
                    std::sync::Arc::make_mut(&mut working_manifest.levels[dest_level])
                        .splice(effective_dest_range.clone(), new_dest_metas);
                }
                assert!(
                    working_manifest.levels[dest_level].is_sorted_by(|a, b| a.max_key < b.min_key)
                );
                if source_level >= 1 {
                    assert!(
                        working_manifest.levels[source_level]
                            .is_sorted_by(|a, b| a.max_key < b.min_key)
                    );
                }

                if steps_completed == 0 {
                    first_source_level = source_level;
                }
                last_dest_level = dest_level;
                steps_completed += 1;
                total_input_tables = total_input_tables.saturating_add(input_tables_count);
                total_output_tables = total_output_tables.saturating_add(output_tables_count);
                total_input_bytes = total_input_bytes.saturating_add(step_input_bytes);
                total_output_bytes = total_output_bytes.saturating_add(output_bytes);
            }

            if steps_completed == 0 {
                return Ok(None);
            }

            let (new_manifest_root, new_manifest_blocks) = if working_manifest.table_count() == 0 {
                (None, Vec::new())
            } else {
                let manifest_payload = working_manifest.encode_payload()?;
                let mut grid_io = self.grid.as_writer(storage);
                let (root, blocks) =
                    write_manifest_payload_to_grid(&mut grid_io, &manifest_payload)?;
                (Some(root), blocks)
            };

            let released_blocks = release_addresses.len();
            assert!(steps_completed >= 1);
            Ok(Some(BatchOutcome {
                working_manifest,
                new_manifest_root,
                new_manifest_blocks,
                release_addresses,
                report: CompactionReport {
                    compacted: true,
                    steps: u64::try_from(steps_completed).expect("usize fits in u64"),
                    source_level: first_source_level,
                    dest_level: last_dest_level,
                    input_tables: total_input_tables,
                    output_tables: total_output_tables,
                    input_bytes: total_input_bytes,
                    output_bytes: total_output_bytes,
                    released_blocks,
                },
            }))
        })();

        let Some(BatchOutcome {
            working_manifest,
            new_manifest_root,
            new_manifest_blocks,
            release_addresses,
            report,
        }) = batch_result?
        else {
            return Ok(None);
        };

        for address in release_addresses {
            self.grid.release_block(address);
        }

        let prepared_grid = self.grid.prepare_checkpoint(storage, new_manifest_root)?;

        Ok(Some(PreparedForestCompaction {
            grid: self.grid,
            prepared_grid,
            next_manifest: working_manifest,
            new_manifest_blocks,
            report,
        }))
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const STEPS_MAX: usize = 40;

    fn next_byte(cursor: &mut &[u8]) -> u8 {
        if let Some((&first, rest)) = cursor.split_first() {
            *cursor = rest;
            first
        } else {
            0
        }
    }

    fn next_u64(cursor: &mut &[u8]) -> u64 {
        let mut bytes = [0u8; 8];
        for slot in &mut bytes {
            *slot = next_byte(cursor);
        }
        u64::from_le_bytes(bytes)
    }

    fn make_outpoint(tag: u64, vout: u32) -> crate::transaction::NonNullOutPoint {
        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(&super::mix64(tag ^ 0x1111_2222_3333_4444).to_le_bytes());
        bytes[8..16].copy_from_slice(&super::mix64(tag ^ 0x5555_6666_7777_8888).to_le_bytes());
        bytes[16..24].copy_from_slice(&super::mix64(tag ^ 0x9999_aaaa_bbbb_cccc).to_le_bytes());
        bytes[24..32].copy_from_slice(&super::mix64(tag ^ 0xdddd_eeee_ffff_0001).to_le_bytes());
        let outpoint = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array(bytes),
            vout,
        };
        match crate::transaction::NonNullOutPoint::new(outpoint) {
            Some(valid) => valid,
            None => {
                let fallback = crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1u8; 32]),
                    vout: 0,
                };
                match crate::transaction::NonNullOutPoint::new(fallback) {
                    Some(valid) => valid,
                    None => unreachable!(),
                }
            }
        }
    }

    fn make_coin(
        satoshis: i64,
        script_len: usize,
        height: u32,
        is_coinbase: bool,
        out_num: u64,
    ) -> super::ForestCoin {
        let amount = match crate::transaction::Amount::from_satoshis(satoshis) {
            Ok(v) => v,
            Err(_) => crate::transaction::Amount::ZERO,
        };
        let script = match crate::transaction::SpendableScript::new(vec![0x51; script_len]) {
            Ok(v) => v,
            Err(_) => unreachable!(),
        };
        let nz_height = match std::num::NonZeroU32::new(height.max(1)) {
            Some(v) => v,
            None => unreachable!(),
        };
        let num = match super::OutNum::new(out_num & super::OUT_NUM_MAX) {
            Some(v) => v,
            None => unreachable!(),
        };
        super::ForestCoin::new(amount, script, nz_height, is_coinbase, num)
    }

    fn verify_invariants(
        forest: &super::CoinForest<crate::grid::sim::SimStorage>,
        live_model: &std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            super::ForestCoin,
        >,
        all_ops: &[crate::transaction::NonNullOutPoint],
    ) {
        for &op in all_ops {
            let Ok(actual) = forest.get(op) else {
                panic!("forest lookup failed on healthy disk");
            };
            assert_eq!(actual.as_ref(), live_model.get(&op));
        }
        let Ok(live_ptrs) = forest.live_block_pointers() else {
            panic!("live_block_pointers failed on healthy disk");
        };
        let expected_alloc =
            super::usize_to_u64(live_ptrs.len() + forest.grid().free_set().chunk_count());
        assert_eq!(forest.grid().free_set().allocated_count(), expected_alloc);
        assert_eq!(forest.grid().free_set().committed_count(), expected_alloc);
        assert_eq!(forest.grid().free_set().pending_release_count(), 0);
    }

    fn check_table_bytes(bytes: &[u8]) {
        if let Ok(table) = super::Table::decode(bytes) {
            assert!(table.len() <= super::u32_to_usize(super::TABLE_ENTRIES_MAX));
            assert_eq!(table.is_empty(), table.entries().is_empty());
            assert!(table.entries().is_sorted_by(|a, b| a.outpoint < b.outpoint));
            assert_eq!(table.encode(), bytes);
        }
    }

    fn check_table_data_scan(data: &[u8], entries: &[super::TableEntry]) {
        let expected = |entry: &super::TableEntry| match &entry.value {
            super::TableValue::Coin(coin) => super::OwnedTableLookup::Coin(coin.clone()),
            super::TableValue::Tombstone => super::OwnedTableLookup::Tombstone,
        };
        for stride in [1, 17, entries.len().max(1)] {
            let probed: Vec<&super::TableEntry> = entries.iter().step_by(stride).collect();
            let targets: Vec<crate::transaction::NonNullOutPoint> =
                probed.iter().map(|entry| entry.outpoint()).collect();
            if targets.is_empty() {
                return;
            }
            let Ok(super::ScannedTableDataBlockTargets::NonEmpty {
                entry_count,
                first_key,
                last_key,
                lookups,
            }) = super::scan_table_data_block_targets(data, &targets)
            else {
                panic!("scan failed on a decodable table data block");
            };
            assert_eq!(entry_count.get(), entries.len());
            assert_eq!(Some(first_key), targets.first().copied());
            let reaches_end =
                targets.last().copied() == entries.last().map(super::TableEntry::outpoint);
            assert_eq!(last_key, targets.last().copied().filter(|_| reaches_end));
            assert!(lookups.into_iter().eq(probed.into_iter().map(expected)));
        }
    }

    fn check_decoders(data: &[u8]) {
        let mut probes: Vec<crate::transaction::NonNullOutPoint> =
            (0..4).map(|tag| make_outpoint(tag, 0)).collect();
        probes.sort();
        if let Ok(super::ScannedTableDataBlockTargets::NonEmpty { lookups, .. }) =
            super::scan_table_data_block_targets(data, &probes)
        {
            assert_eq!(lookups.len(), probes.len());
        }

        if let Ok(filter) = super::BinaryFuse8::decode(data) {
            assert!(
                filter.fingerprints_len() <= super::u32_to_usize(super::FILTER_ARRAY_LENGTH_MAX)
            );
            let mut encoded =
                Vec::with_capacity(super::FILTER_HEADER_SIZE + filter.fingerprints_len());
            filter.encode(&mut encoded);
            assert_eq!(encoded, data);
        }

        check_table_bytes(data);
        if data.len() >= super::TABLE_HEADER_SIZE {
            let mut stamped = Vec::with_capacity(data.len() + super::TABLE_CHECKSUM_SIZE);
            stamped.extend_from_slice(data);
            let checksum = bitcoin_hashes::sha256d::Hash::hash(data);
            stamped.extend_from_slice(checksum.as_byte_array());
            check_table_bytes(&stamped);
        }

        let mut raw_entries = Vec::new();
        let raw_validated = super::validate_raw_table_data_block_into(data, &mut raw_entries);
        match super::decode_table_data_block(data) {
            Ok(entries) => {
                let validated = raw_validated.expect("raw validation matches decoded block");
                assert_eq!(validated.entry_count, entries.len());
                assert_eq!(raw_entries.len(), entries.len());
                assert_eq!(
                    validated.bounds,
                    entries
                        .first()
                        .zip(entries.last())
                        .map(|(first, last)| (first.outpoint(), last.outpoint()))
                );
                let mut expected_raw = Vec::new();
                for (raw_entry, entry) in raw_entries.iter().zip(&entries) {
                    assert_eq!(raw_entry.outpoint, entry.outpoint());
                    let expected_kind = match entry.value {
                        super::TableValue::Coin(_) => super::RawEntryKind::Coin,
                        super::TableValue::Tombstone => super::RawEntryKind::Tombstone,
                    };
                    assert_eq!(raw_entry.kind, expected_kind);
                    expected_raw.clear();
                    super::encode_table_entry(entry, &mut expected_raw);
                    assert_eq!(raw_entry.span.slice(data), expected_raw.as_slice());
                }
                assert!(entries.len() <= super::TABLE_DATA_ENTRIES_MAX);
                assert!(entries.is_sorted_by(|a, b| a.outpoint < b.outpoint));
                check_table_data_scan(data, &entries);
                let parsed = super::parse_table_data_header(data)
                    .expect("decoded table data block has valid header");
                match parsed.layout {
                    super::TableDataLayout::V2(_) => {
                        if data.len() <= crate::grid::BLOCK_PAYLOAD_MAX {
                            assert_eq!(super::encode_table_data_block(&entries), Ok(data.to_vec()));
                        } else {
                            assert_eq!(
                                super::encode_table_data_block(&entries),
                                Err(super::ForestError::TableTooLarge)
                            );
                        }
                    }
                    super::TableDataLayout::V1 => match super::encode_table_data_block(&entries) {
                        Ok(reencoded) => {
                            assert_eq!(super::decode_table_data_block(&reencoded), Ok(entries));
                        }
                        Err(super::ForestError::TableTooLarge) => {
                            assert!(
                                super::table_data_v2_block_len(
                                    parsed.entries_bytes.len(),
                                    entries.len()
                                ) > crate::grid::BLOCK_PAYLOAD_MAX
                            );
                        }
                        Err(other) => panic!("unexpected re-encode error for v1 block: {other:?}"),
                    },
                }
            }
            Err(reason) => {
                assert_eq!(raw_validated, Err(reason));
                assert!(raw_entries.is_empty());
            }
        }

        if let Ok(index) = super::TableIndex::decode(data) {
            assert!((2..=super::TABLE_INDEX_CHUNKS_MAX).contains(&index.chunks.len()));
            assert!(index.min_key <= index.max_key());
            assert_eq!(index.encode(), Ok(data.to_vec()));
        }

        if let Ok(raw) = super::decode_raw_manifest(data) {
            for (level_index, level) in raw.levels.iter().enumerate() {
                for meta in level {
                    assert!(meta.id < raw.next_table_id);
                    assert!(meta.min_key <= meta.max_key);
                    assert!(!meta.filter_blocks.is_empty());
                }
                if level_index >= 1 {
                    assert!(level.is_sorted_by(|a, b| a.max_key < b.min_key));
                }
            }
            assert_eq!(
                super::encode_manifest_payload(raw.next_table_id, &raw.levels, |meta, out| {
                    super::TableMetaRecord {
                        id: meta.id,
                        storage: meta.storage,
                        entry_count: meta.entry_count,
                        byte_size: meta.byte_size,
                        min_key: meta.min_key,
                        max_key: meta.max_key,
                        filter_len: meta.filter_len,
                        filter_blocks: &meta.filter_blocks,
                    }
                    .encode(out)
                }),
                Ok(data.to_vec())
            );
        }
    }

    pub(super) fn external_compaction(
        forest: &super::CoinForest<crate::grid::sim::SimStorage>,
        file: crate::storage::FileId,
        capacity: u64,
        cfg: super::ForestConfig,
        fail_at: Option<usize>,
    ) -> Result<Option<(super::LevelManifest, super::CompactionReport)>, super::ForestError> {
        if forest.needs_compaction().is_none() {
            return Ok(None);
        }
        let mut storage = forest.grid().storage().reboot();
        let checkpoint = crate::grid::GridCheckpoint {
            block_count_max: capacity,
            allocated_count: forest.grid().free_set().allocated_count(),
            user_root: forest.grid().user_root(),
            free_set_pointers: forest.grid().free_set_pointers().to_vec(),
        };
        let mut external = super::ExternalCoinForest::open(&storage, file, &checkpoint, cfg)?;
        assert_eq!(*external.manifest, *forest.manifest());
        if let Some(op_index) = fail_at {
            storage.set_fail_at(op_index, std::io::ErrorKind::Other);
            let failed = external.prepare_compact_step(&mut storage).is_err();
            storage.clear_fail();
            if failed {
                assert_eq!(
                    external.grid.free_set().allocated_count(),
                    checkpoint.allocated_count
                );
                assert_eq!(external.grid.free_set().pending_release_count(), 0);
                assert_eq!(*external.manifest, *forest.manifest());
            } else {
                external = super::ExternalCoinForest::open(&storage, file, &checkpoint, cfg)?;
            }
        }
        let Some(prepared) = external.prepare_compact_step(&mut storage)? else {
            return Ok(None);
        };
        let report = external.finish_compact_step(prepared);
        Ok(Some(((*external.manifest).clone(), report)))
    }

    fn check_external_compaction(
        forest: &super::CoinForest<crate::grid::sim::SimStorage>,
        outcome: &Result<super::CompactionReport, super::ForestError>,
        external: Result<
            Option<(super::LevelManifest, super::CompactionReport)>,
            super::ForestError,
        >,
    ) {
        let no_space = super::ForestError::GridWrite(crate::grid::GridWriteError::NoSpace);
        match (outcome, external) {
            (Ok(report), Ok(Some((manifest, external_report)))) => {
                assert_eq!(external_report, *report);
                assert_eq!(manifest, *forest.manifest());
            }
            (Ok(report), Ok(None)) => assert!(!report.compacted),
            (Err(error), Ok(Some((manifest, _)))) if *error == no_space => {
                assert_eq!(manifest.table_count(), 0);
            }
            (Err(error), Ok(_)) => assert_ne!(*error, no_space),
            (Ok(_), Err(error)) => panic!("external compaction failed alone: {error}"),
            (Err(_), Err(error)) => assert_eq!(error, no_space),
        }
    }

    pub fn utxo_forest(data: &[u8]) {
        check_decoders(data);

        let mut cursor = data;
        let capacity = 24 + u64::from(next_byte(&mut cursor) % 48);
        let file = crate::storage::FileId::Reorg;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 256 + usize::from(next_byte(&mut cursor)) * 8,
            compaction_bytes_max: 512 + u64::from(next_byte(&mut cursor)) * 16,
            target_table_bytes: 200 + usize::from(next_byte(&mut cursor)) * 4,
            l0_tables_max: 1 + usize::from(next_byte(&mut cursor) % 3),
            l1_bytes_max: 400 + u64::from(next_byte(&mut cursor)) * 8,
            level_size_multiplier: 2,
        };
        let Ok(mut forest) =
            super::CoinForest::open(crate::grid::sim::SimStorage::new(), file, capacity, cfg)
        else {
            panic!("fresh coin forest open must succeed");
        };

        let mut durable_model: std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            super::ForestCoin,
        > = std::collections::BTreeMap::new();
        let mut live_model = durable_model.clone();
        let mut undo_stack: Vec<(
            super::NurseryBlockUndo,
            std::collections::BTreeMap<crate::transaction::NonNullOutPoint, super::ForestCoin>,
        )> = Vec::new();
        let mut all_ops: Vec<crate::transaction::NonNullOutPoint> = Vec::new();
        let mut next_tag = 1u64;
        let mut next_out = 0u64;
        let mut height = 0u32;

        for _ in 0..STEPS_MAX {
            if cursor.is_empty() {
                break;
            }
            let op = next_byte(&mut cursor) % 8;
            match op {
                0..=2 => {
                    let prev_live = live_model.clone();
                    height = height.saturating_add(1);
                    let live_keys: Vec<crate::transaction::NonNullOutPoint> =
                        live_model.keys().copied().collect();
                    let mut touched = std::collections::BTreeSet::new();

                    let spend_n = if live_keys.is_empty() {
                        0
                    } else {
                        usize::from(next_byte(&mut cursor) % 3).min(live_keys.len())
                    };
                    let mut spent = Vec::new();
                    for _ in 0..spend_n {
                        let pick = usize::from(next_byte(&mut cursor)) % live_keys.len();
                        let cand = live_keys[pick];
                        if touched.insert(cand)
                            && let Some(prev) = live_model.remove(&cand)
                        {
                            spent.push((cand, prev));
                        }
                    }

                    let mut overwritten = Vec::new();
                    if !live_keys.is_empty() && next_byte(&mut cursor).is_multiple_of(5) {
                        let pick = usize::from(next_byte(&mut cursor)) % live_keys.len();
                        let cand = live_keys[pick];
                        if touched.insert(cand)
                            && let Some(prev) = live_model.get(&cand).cloned()
                        {
                            let replacement = make_coin(
                                i64::from(next_byte(&mut cursor)) * 100,
                                usize::from(next_byte(&mut cursor) % 32),
                                height,
                                true,
                                next_out,
                            );
                            next_out = next_out.saturating_add(1);
                            live_model.insert(cand, replacement.clone());
                            overwritten.push(super::OverwrittenCoin {
                                outpoint: cand,
                                previous: prev,
                                replacement,
                            });
                        }
                    }

                    let create_n = 1 + usize::from(next_byte(&mut cursor) % 3);
                    let mut created = Vec::new();
                    for idx in 0..create_n {
                        let outpoint = make_outpoint(next_tag, u32::try_from(idx).unwrap_or(0));
                        next_tag = next_tag.saturating_add(1);
                        touched.insert(outpoint);
                        all_ops.push(outpoint);
                        let script_len = if next_byte(&mut cursor).is_multiple_of(31) {
                            6_000
                        } else {
                            usize::from(next_byte(&mut cursor) % 32)
                        };
                        let coin = make_coin(
                            i64::from(next_byte(&mut cursor)) * 1_000,
                            script_len,
                            height,
                            idx == 0,
                            next_out,
                        );
                        next_out = next_out.saturating_add(1);
                        live_model.insert(outpoint, coin.clone());
                        created.push((outpoint, coin));
                    }

                    let undo = forest.apply_block(super::BlockChanges {
                        created,
                        spent,
                        overwritten,
                    });
                    undo_stack.push((undo, prev_live));
                }
                3..=4 => {
                    let inject_io = next_byte(&mut cursor).is_multiple_of(9);
                    if inject_io {
                        let fail_at = usize::from(next_byte(&mut cursor) % 6);
                        forest
                            .grid()
                            .storage()
                            .set_fail_at(fail_at, std::io::ErrorKind::Other);
                    }
                    let outcome = forest.flush_step();
                    forest.grid().storage().clear_fail();
                    match outcome {
                        Ok(rep) => {
                            if rep.flushed_entries > 0 {
                                if forest.nursery().is_empty() {
                                    durable_model = live_model.clone();
                                } else {
                                    let probe_disk = forest.grid().storage().reboot();
                                    let Ok(probe) =
                                        super::CoinForest::open(probe_disk, file, capacity, cfg)
                                    else {
                                        panic!("probe reopen after flush must succeed");
                                    };
                                    durable_model.clear();
                                    for &op in &all_ops {
                                        if let Ok(Some(coin)) = probe.get(op) {
                                            durable_model.insert(op, coin);
                                        }
                                    }
                                }
                            }
                        }
                        Err(super::ForestError::GridWrite(
                            crate::grid::GridWriteError::NoSpace,
                        )) => {}
                        Err(super::ForestError::GridWrite(crate::grid::GridWriteError::Io(_))) => {
                            assert!(inject_io);
                        }
                        Err(super::ForestError::Checkpoint(
                            crate::grid::GridCheckpointError::Io(_),
                        )) => {
                            assert!(inject_io);
                            let crashed = forest.grid().storage().reboot();
                            let Ok(reopened) =
                                super::CoinForest::open(crashed, file, capacity, cfg)
                            else {
                                panic!("reopen after checkpoint io failure must succeed");
                            };
                            durable_model.clear();
                            for &op in &all_ops {
                                if let Ok(Some(coin)) = reopened.get(op) {
                                    durable_model.insert(op, coin);
                                }
                            }
                            live_model = durable_model.clone();
                            undo_stack.clear();
                            forest = reopened;
                        }
                        Err(other) => panic!("unexpected flush error: {other}"),
                    }
                }
                5 => {
                    let inject_io = next_byte(&mut cursor).is_multiple_of(9);
                    let fail_at = inject_io.then(|| usize::from(next_byte(&mut cursor) % 8));
                    let external = external_compaction(&forest, file, capacity, cfg, fail_at);
                    if let Some(op_index) = fail_at {
                        forest
                            .grid()
                            .storage()
                            .set_fail_at(op_index, std::io::ErrorKind::Other);
                    }
                    let outcome = forest.compact_step();
                    forest.grid().storage().clear_fail();
                    check_external_compaction(&forest, &outcome, external);
                    match outcome {
                        Ok(_) => {}
                        Err(super::ForestError::GridWrite(
                            crate::grid::GridWriteError::NoSpace,
                        )) => {}
                        Err(
                            super::ForestError::Grid(crate::grid::GridError::Io(_))
                            | super::ForestError::GridWrite(crate::grid::GridWriteError::Io(_)),
                        ) => {
                            assert!(inject_io);
                        }
                        Err(super::ForestError::Checkpoint(
                            crate::grid::GridCheckpointError::Io(_),
                        )) => {
                            assert!(inject_io);
                            let crashed = forest.grid().storage().reboot();
                            let Ok(reopened) =
                                super::CoinForest::open(crashed, file, capacity, cfg)
                            else {
                                panic!("reopen after compaction checkpoint io error must succeed");
                            };
                            live_model = durable_model.clone();
                            undo_stack.clear();
                            forest = reopened;
                        }
                        Err(other) => panic!("unexpected compaction error: {other}"),
                    }
                }
                6 => {
                    if let Some((undo, prev_live)) = undo_stack.pop() {
                        forest.disconnect_block(undo);
                        live_model = prev_live;
                        height = height.saturating_sub(1);
                    }
                }
                _ => {
                    let pending = forest.grid().storage().pending_count(file);
                    let flush_mask = next_u64(&mut cursor);
                    let torn = if pending > 0 && next_byte(&mut cursor).is_multiple_of(2) {
                        let torn_index = usize::from(next_byte(&mut cursor)) % pending;
                        let limit = (usize::from(next_byte(&mut cursor)) * 17)
                            % crate::storage::SECTOR_SIZE;
                        Some((torn_index, limit))
                    } else {
                        None
                    };
                    let crashed = forest
                        .grid()
                        .storage()
                        .crash_with_faults(file, flush_mask, torn);
                    let Ok(reopened) = super::CoinForest::open(crashed, file, capacity, cfg) else {
                        panic!("reopen after out-of-order crash must succeed");
                    };
                    live_model = durable_model.clone();
                    undo_stack.clear();
                    forest = reopened;
                }
            }

            verify_invariants(&forest, &live_model, &all_ops);
        }

        if let Some(first_table) = forest
            .manifest()
            .levels()
            .iter()
            .flat_map(|level| level.iter())
            .next()
        {
            let Ok(read_back) = super::read_table_from_grid(forest.grid(), first_table.root())
            else {
                panic!("read_table_from_grid failed on healthy table");
            };
            assert_eq!(
                read_back.len(),
                super::u32_to_usize(first_table.entry_count())
            );
        }

        if let Ok(live_ptrs) = forest.live_block_pointers() {
            let mut scrubber = crate::grid::Scrubber::new(64);
            let mut faults = Vec::new();
            let mut completed_tour = false;
            for _ in 0..=live_ptrs.len() {
                let report = scrubber.step(forest.grid(), &live_ptrs, &mut faults);
                assert_eq!(report.blocks_corrupt, 0);
                assert_eq!(report.io_errors, 0);
                if report.completed_tour {
                    completed_tour = true;
                    break;
                }
            }
            assert!(completed_tour);
            assert!(faults.is_empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;

    fn clone_table_meta(meta: &super::TableMeta) -> super::TableMeta {
        super::TableMeta {
            id: meta.id,
            storage: meta.storage.clone(),
            entry_count: meta.entry_count,
            byte_size: meta.byte_size,
            min_key: meta.min_key,
            max_key: meta.max_key,
            filter_len: meta.filter_len,
            filter_blocks: meta.filter_blocks.clone(),
            filter: meta.filter.clone(),
        }
    }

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
    fn binary_fuse_build_unique_matches_build_for_ordered_prefixes() {
        let empty_keys = super::OrderedPrefixFilterKeys::with_capacity(0).finish();
        assert!(empty_keys.is_empty());
        assert_eq!(empty_keys.len(), 0);
        let empty_unique = super::BinaryFuse8::build_unique(&empty_keys).unwrap();
        let empty_build = super::BinaryFuse8::build(&[]).unwrap();
        assert_eq!(empty_unique, empty_build);
        let mut empty_unique_bytes = Vec::new();
        let mut empty_build_bytes = Vec::new();
        empty_unique.encode(&mut empty_unique_bytes);
        empty_build.encode(&mut empty_build_bytes);
        assert_eq!(empty_unique_bytes, empty_build_bytes);

        let single_prefix = 42u64.to_le_bytes();
        let mut single_builder = super::OrderedPrefixFilterKeys::with_capacity(1);
        single_builder.push_le_bytes(single_prefix);
        single_builder.push_le_bytes(single_prefix);
        let single_keys = single_builder.finish();
        assert_eq!(single_keys.len(), 1);
        let single_unique = super::BinaryFuse8::build_unique(&single_keys).unwrap();
        let single_build = super::BinaryFuse8::build(&[42]).unwrap();
        assert_eq!(single_unique, single_build);
        assert!(single_unique.contains(42));

        for size in [2usize, 3, 7, 16, 64, 300] {
            let mut prefixes: Vec<[u8; 8]> = (0..size)
                .map(|index| {
                    super::mix64(u64::try_from(index).unwrap() ^ 0x1357_9bdf).to_be_bytes()
                })
                .collect();
            prefixes.sort_unstable();
            prefixes.dedup();
            assert_eq!(prefixes.len(), size);

            let le_keys: Vec<u64> = prefixes
                .iter()
                .map(|&prefix| u64::from_le_bytes(prefix))
                .collect();
            if size >= 16 {
                assert!(!le_keys.is_sorted());
            }

            let mut builder = super::OrderedPrefixFilterKeys::with_capacity(0);
            for (index, &prefix) in prefixes.iter().enumerate() {
                for _ in 0..=(index % 3) {
                    builder.push_le_bytes(prefix);
                }
            }
            let unique_keys = builder.finish();
            assert_eq!(unique_keys.len(), size);

            let expected = super::BinaryFuse8::build(&le_keys).unwrap();
            let mut expected_bytes = Vec::new();
            expected.encode(&mut expected_bytes);

            let unique = super::BinaryFuse8::build_unique(&unique_keys).unwrap();
            assert_eq!(unique, expected);
            let mut unique_bytes = Vec::new();
            unique.encode(&mut unique_bytes);
            assert_eq!(unique_bytes, expected_bytes);
            for &key in &le_keys {
                assert!(unique.contains(key));
            }
        }

        let zero_attempt_keys = super::UniqueFilterKeys::from_unsorted(&[1, 2, 3]);
        assert_eq!(
            super::BinaryFuse8::build_unique_with_attempts(&zero_attempt_keys, 0),
            Err(super::FilterError::BuildFailed)
        );
    }

    #[test]
    fn unique_filter_keys_from_owned_matches_from_unsorted() {
        let cases: &[&[u64]] = &[
            &[],
            &[42],
            &[7, 7, 7],
            &[99, 1, 42, 1, 7, 99, 0, u64::MAX, 42, u64::MAX],
        ];
        for &case in cases {
            let from_unsorted = super::UniqueFilterKeys::from_unsorted(case);
            let from_owned = super::UniqueFilterKeys::from_owned(case.to_vec());
            assert_eq!(from_owned, from_unsorted);
            assert_eq!(from_owned.as_slice(), from_unsorted.as_slice());
            assert_eq!(from_owned.len(), from_unsorted.len());
            assert_eq!(from_owned.is_empty(), from_unsorted.is_empty());
            assert_eq!(
                super::BinaryFuse8::build_unique(&from_owned).unwrap(),
                super::BinaryFuse8::build_unique(&from_unsorted).unwrap(),
            );
        }
    }

    #[test]
    #[should_panic]
    fn ordered_prefix_filter_keys_rejects_out_of_order_prefix() {
        let mut builder = super::OrderedPrefixFilterKeys::with_capacity(2);
        builder.push_le_bytes(2u64.to_be_bytes());
        builder.push_le_bytes(1u64.to_be_bytes());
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
    #[should_panic(expected = "touched.insert")]
    fn nursery_rejects_an_outpoint_in_both_created_and_spent() {
        let mut nursery = super::Nursery::new(10_000);
        let outpoint = make_outpoint(1, 0);
        let coin = make_coin(1_000, vec![0x51], 1, false, 1);
        nursery.apply_block(super::BlockChanges {
            created: vec![(outpoint, coin.clone())],
            spent: vec![(outpoint, coin)],
            overwritten: Vec::new(),
        });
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
        assert!(flushed_rest.is_sorted_by(|a, b| a.outpoint() < b.outpoint()));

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
    fn nursery_disconnect_undo_delta_restores_created_spent_and_overwritten_slots() {
        let op_fresh = make_outpoint(110, 0);
        let op_dirty = make_outpoint(111, 0);
        let op_absent_created = make_outpoint(112, 0);
        let op_spent_tombstone = make_outpoint(113, 0);
        let op_spent_absent = make_outpoint(114, 0);
        let op_overwritten_live = make_outpoint(115, 0);
        let op_overwritten_absent = make_outpoint(116, 0);

        let coin_fresh = make_coin(100, vec![0x51], 3, false, 110);
        let coin_dirty_v1 = make_coin(200, vec![0x52], 1, true, 111);
        let coin_dirty_v2 = make_coin(250, vec![0x52, 0x52], 3, true, 112);
        let coin_absent_created = make_coin(300, vec![0x53], 2, false, 113);
        let coin_spent_tombstone = make_coin(400, vec![0x54], 1, false, 114);
        let coin_spent_absent = make_coin(500, vec![0x55], 1, false, 115);
        let coin_overwritten_live_prev = make_coin(600, vec![0x56], 1, true, 116);
        let coin_overwritten_live_next = make_coin(650, vec![0x56, 0x56], 3, true, 117);
        let coin_overwritten_absent_prev = make_coin(700, vec![0x57], 1, true, 118);
        let coin_overwritten_absent_next = make_coin(750, vec![0x57, 0x57], 2, true, 119);

        let mut nursery = super::Nursery::new(10_000);
        let _ = nursery.apply_block(super::BlockChanges {
            created: vec![
                (op_dirty, coin_dirty_v1.clone()),
                (op_spent_tombstone, coin_spent_tombstone.clone()),
                (op_spent_absent, coin_spent_absent.clone()),
                (op_overwritten_live, coin_overwritten_live_prev.clone()),
                (op_overwritten_absent, coin_overwritten_absent_prev.clone()),
            ],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let _ = nursery.take_flush_batch(usize::MAX);

        let _ = nursery.apply_block(super::BlockChanges {
            created: vec![(op_absent_created, coin_absent_created)],
            spent: vec![(op_spent_absent, coin_spent_absent.clone())],
            overwritten: vec![super::OverwrittenCoin {
                outpoint: op_overwritten_absent,
                previous: coin_overwritten_absent_prev.clone(),
                replacement: coin_overwritten_absent_next,
            }],
        });
        let _ = nursery.take_flush_batch(usize::MAX);

        let _ = nursery.apply_block(super::BlockChanges {
            created: vec![(op_fresh, coin_fresh)],
            spent: vec![(op_spent_tombstone, coin_spent_tombstone.clone())],
            overwritten: vec![
                super::OverwrittenCoin {
                    outpoint: op_dirty,
                    previous: coin_dirty_v1,
                    replacement: coin_dirty_v2,
                },
                super::OverwrittenCoin {
                    outpoint: op_overwritten_live,
                    previous: coin_overwritten_live_prev.clone(),
                    replacement: coin_overwritten_live_next,
                },
            ],
        });
        let generation_before = nursery.generation();

        nursery.disconnect_undo_delta(
            &[op_fresh, op_dirty, op_absent_created],
            &[
                (op_spent_tombstone, coin_spent_tombstone.clone()),
                (op_spent_absent, coin_spent_absent.clone()),
            ],
            &[
                (op_overwritten_live, coin_overwritten_live_prev.clone()),
                (op_overwritten_absent, coin_overwritten_absent_prev.clone()),
            ],
        );

        assert_eq!(nursery.generation(), generation_before);
        assert_eq!(nursery.get(op_fresh), super::NurseryLookup::Miss);
        assert_eq!(nursery.get(op_dirty), super::NurseryLookup::Spent);
        assert_eq!(nursery.get(op_absent_created), super::NurseryLookup::Spent);
        assert_eq!(
            nursery.get(op_spent_tombstone),
            super::NurseryLookup::Coin(&coin_spent_tombstone)
        );
        assert_eq!(
            nursery.get(op_spent_absent),
            super::NurseryLookup::Coin(&coin_spent_absent)
        );
        assert_eq!(
            nursery.get(op_overwritten_live),
            super::NurseryLookup::Coin(&coin_overwritten_live_prev)
        );
        assert_eq!(
            nursery.get(op_overwritten_absent),
            super::NurseryLookup::Coin(&coin_overwritten_absent_prev)
        );
        assert_eq!(nursery.len(), 6);
        nursery.assert_bytes_consistent();

        let mut fresh_only = super::Nursery::new(10_000);
        let _ = fresh_only.apply_block(super::BlockChanges {
            created: vec![(op_fresh, make_coin(10, vec![0x51], 1, false, 120))],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        fresh_only.disconnect_undo_delta(&[op_fresh], &[], &[]);
        assert!(fresh_only.is_empty());
        assert_eq!(fresh_only.bytes_used(), 0);
        fresh_only.assert_bytes_consistent();
    }

    #[test]
    #[should_panic(expected = "seen.insert(outpoint)")]
    fn nursery_disconnect_undo_delta_panics_on_duplicate_created_outpoint() {
        let op = make_outpoint(120, 0);
        let mut nursery = super::Nursery::new(1_000);
        nursery.disconnect_undo_delta(&[op, op], &[], &[]);
    }

    #[test]
    #[should_panic(expected = "seen.insert(*outpoint)")]
    fn nursery_disconnect_undo_delta_panics_on_created_and_spent_overlap() {
        let op = make_outpoint(121, 0);
        let coin = make_coin(100, vec![0x51], 1, false, 121);
        let mut nursery = super::Nursery::new(1_000);
        nursery.disconnect_undo_delta(&[op], &[(op, coin)], &[]);
    }

    #[test]
    #[should_panic(expected = "seen.insert(*outpoint)")]
    fn nursery_disconnect_undo_delta_panics_on_spent_and_overwritten_overlap() {
        let op = make_outpoint(122, 0);
        let coin = make_coin(100, vec![0x51], 1, false, 122);
        let mut nursery = super::Nursery::new(1_000);
        nursery.disconnect_undo_delta(&[], &[(op, coin.clone())], &[(op, coin)]);
    }

    #[test]
    #[should_panic(expected = "disconnected created coin was already tombstoned")]
    fn nursery_disconnect_undo_delta_panics_on_tombstoned_created_outpoint() {
        let op = make_outpoint(123, 0);
        let coin = make_coin(100, vec![0x51], 1, false, 123);
        let mut nursery = super::Nursery::new(1_000);
        let _ = nursery.apply_block(super::BlockChanges {
            created: vec![(op, coin.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let _ = nursery.take_flush_batch(usize::MAX);
        let _ = nursery.apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: vec![(op, coin)],
            overwritten: Vec::new(),
        });
        nursery.disconnect_undo_delta(&[op], &[], &[]);
    }

    #[test]
    #[should_panic(expected = "assertion failed: matches!(slot.state, NurseryState::Tombstone)")]
    fn nursery_disconnect_undo_delta_panics_on_live_spent_outpoint() {
        let op = make_outpoint(124, 0);
        let coin = make_coin(100, vec![0x51], 1, false, 124);
        let mut nursery = super::Nursery::new(1_000);
        let _ = nursery.apply_block(super::BlockChanges {
            created: vec![(op, coin.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        nursery.disconnect_undo_delta(&[], &[(op, coin)], &[]);
    }

    #[test]
    #[should_panic(expected = "assertion failed: !matches!(slot.state, NurseryState::Tombstone)")]
    fn nursery_disconnect_undo_delta_panics_on_tombstoned_overwritten_outpoint() {
        let op = make_outpoint(125, 0);
        let coin = make_coin(100, vec![0x51], 1, false, 125);
        let mut nursery = super::Nursery::new(1_000);
        let _ = nursery.apply_block(super::BlockChanges {
            created: vec![(op, coin.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let _ = nursery.take_flush_batch(usize::MAX);
        let _ = nursery.apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: vec![(op, coin.clone())],
            overwritten: Vec::new(),
        });
        nursery.disconnect_undo_delta(&[], &[], &[(op, coin)]);
    }

    #[test]
    fn nursery_plan_flush_all_and_sorted_entries_are_strictly_ascending() {
        let mut nursery = super::Nursery::new(1024 * 1024);
        let tags: [u64; 24] = [
            19, 3, 42, 7, 100, 1, 88, 15, 64, 2, 55, 29, 91, 11, 37, 6, 73, 24, 48, 9, 81, 13, 60,
            4,
        ];
        let mut created = Vec::new();
        for (idx, &tag) in tags.iter().enumerate() {
            let vout = (idx % 3) as u32;
            let op = make_outpoint(tag, vout);
            let coin = make_coin(
                1_000 + idx as i64,
                vec![0x51; 10 + (idx % 5)],
                1,
                idx == 0,
                idx as u64,
            );
            created.push((op, coin));
        }
        let _ = nursery.apply_block(super::BlockChanges {
            created,
            spent: Vec::new(),
            overwritten: Vec::new(),
        });

        let tomb_a = make_outpoint(200, 1);
        let tomb_b = make_outpoint(5, 2);
        let tomb_coin = make_coin(500, vec![0x52; 12], 1, false, 500);
        let overwrite_op = make_outpoint(42, 2);
        let prev_coin = make_coin(1_002, vec![0x51; 12], 1, false, 2);
        let replacement_coin = make_coin(9_999, vec![0x53; 20], 2, false, 999);
        let _ = nursery.apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: vec![(tomb_a, tomb_coin.clone()), (tomb_b, tomb_coin)],
            overwritten: vec![super::OverwrittenCoin {
                outpoint: overwrite_op,
                previous: prev_coin,
                replacement: replacement_coin,
            }],
        });

        let sorted = nursery.sorted_entries();
        assert_eq!(sorted.len(), nursery.len());
        assert!(sorted.is_sorted_by(|a, b| a.outpoint() < b.outpoint()));

        let batches_by_count = nursery.plan_flush_all(usize::MAX, 5);
        assert!(batches_by_count.len() > 1);
        let mut flattened_by_count = Vec::new();
        for batch in batches_by_count {
            assert!(!batch.is_empty());
            assert!(batch.is_sorted_by(|a, b| a.outpoint() < b.outpoint()));
            let table = super::Table::build(batch.clone()).unwrap();
            assert_eq!(table.len(), batch.len());
            flattened_by_count.extend(batch);
        }
        assert!(flattened_by_count.is_sorted_by(|a, b| a.outpoint() < b.outpoint()));
        assert_eq!(flattened_by_count, sorted);

        let batches_by_bytes = nursery.plan_flush_all(256, super::TABLE_ENTRIES_MAX);
        assert!(batches_by_bytes.len() > 1);
        let mut flattened_by_bytes = Vec::new();
        for batch in batches_by_bytes {
            assert!(!batch.is_empty());
            assert!(batch.is_sorted_by(|a, b| a.outpoint() < b.outpoint()));
            let table = super::Table::build(batch.clone()).unwrap();
            assert_eq!(table.len(), batch.len());
            flattened_by_bytes.extend(batch);
        }
        assert!(flattened_by_bytes.is_sorted_by(|a, b| a.outpoint() < b.outpoint()));
        assert_eq!(flattened_by_bytes, sorted);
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

    #[derive(Debug)]
    struct CountingStorage<S> {
        inner: S,
        reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl<S> CountingStorage<S> {
        fn new(
            inner: S,
        ) -> (
            CountingStorage<S>,
            std::sync::Arc<std::sync::atomic::AtomicUsize>,
        ) {
            let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            (
                CountingStorage {
                    inner,
                    reads: std::sync::Arc::clone(&reads),
                },
                reads,
            )
        }
    }

    impl<S: crate::storage::Storage> crate::storage::Storage for CountingStorage<S> {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.read_sectors(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.write_sectors(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.truncate_sectors(file, sector_count)
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            self.inner.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            kind: crate::storage::SegmentKind,
            max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_above(kind, max_segment)
        }

        fn remove_segments_below(
            &mut self,
            kind: crate::storage::SegmentKind,
            min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_below(kind, min_segment)
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            self.inner.block_sector_reader()
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            self.inner.index_sector_reader()
        }
    }

    fn small_test_config() -> super::ForestConfig {
        super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 512,
            compaction_bytes_max: 2_048,
            target_table_bytes: 512,
            l0_tables_max: 2,
            l1_bytes_max: 1_024,
            level_size_multiplier: 2,
        }
    }

    fn assert_no_block_leaks<S: crate::storage::Storage>(forest: &super::CoinForest<S>) {
        let live = forest.live_block_pointers().unwrap();
        let unique: std::collections::BTreeSet<crate::grid::BlockAddress> =
            live.iter().map(|pointer| pointer.address).collect();
        assert_eq!(unique.len(), live.len());
        let expected_allocated =
            u64::try_from(live.len() + forest.grid().free_set().chunk_count()).unwrap();
        assert_eq!(
            forest.grid().free_set().allocated_count(),
            expected_allocated
        );
        assert_eq!(
            forest.grid().free_set().committed_count(),
            expected_allocated
        );
        assert_eq!(forest.grid().free_set().pending_release_count(), 0);
    }

    fn assert_scrub_clean<S: crate::storage::Storage>(forest: &super::CoinForest<S>) {
        let live = forest.live_block_pointers().unwrap();
        let mut scrubber = crate::grid::Scrubber::new(64);
        let mut faults = Vec::new();
        loop {
            let report = scrubber.step(forest.grid(), &live, &mut faults);
            assert_eq!(report.blocks_corrupt, 0);
            assert_eq!(report.io_errors, 0);
            if report.completed_tour {
                break;
            }
        }
        assert!(faults.is_empty());
    }

    fn assert_forest_matches_model<S: crate::storage::Storage>(
        forest: &super::CoinForest<S>,
        model: &std::collections::BTreeMap<crate::transaction::NonNullOutPoint, super::ForestCoin>,
        all_outpoints: &[crate::transaction::NonNullOutPoint],
    ) {
        for &op in all_outpoints {
            assert_eq!(forest.get(op).unwrap().as_ref(), model.get(&op));
        }
    }

    fn make_sorted_table(
        start_tag: u64,
        count: usize,
        script_len: usize,
        include_tombstones: bool,
    ) -> super::Table {
        let mut ops: Vec<crate::transaction::NonNullOutPoint> = (0..count)
            .map(|i| make_outpoint(start_tag + u64::try_from(i).unwrap(), 0))
            .collect();
        ops.sort();
        let mut entries = Vec::with_capacity(count);
        for (idx, op) in ops.into_iter().enumerate() {
            if include_tombstones && idx % 3 == 1 {
                entries.push(super::TableEntry::new(op, super::TableValue::Tombstone));
            } else {
                let coin = make_coin(
                    i64::try_from(idx + 1).unwrap() * 100,
                    vec![0x51; script_len],
                    u32::try_from(idx + 1).unwrap(),
                    idx == 0,
                    start_tag + u64::try_from(idx).unwrap(),
                );
                entries.push(super::TableEntry::new(op, super::TableValue::Coin(coin)));
            }
        }
        super::Table::build(entries).unwrap()
    }

    #[test]
    fn table_grid_roundtrip_single_and_multi_block_with_checksum_verification() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 32u64;
        let mut grid =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, capacity).unwrap();

        let empty = super::Table::build(Vec::new()).unwrap();
        let written_empty = super::write_table_to_grid(&mut grid, &empty).unwrap();
        assert!(!written_empty.storage.is_indexed());
        assert_eq!(written_empty.storage.data_block_count(), 1);
        assert_eq!(written_empty.block_addresses.len(), 1);
        assert_eq!(written_empty.entry_count, 0);
        assert_eq!(written_empty.byte_size, 0);
        assert_eq!(written_empty.min_key, None);
        assert_eq!(written_empty.max_key, None);
        assert_eq!(
            super::read_table_from_grid(&grid, written_empty.storage.root()),
            Ok(empty)
        );

        let small = make_sorted_table(1, 5, 32, true);
        let written_small = super::write_table_to_grid(&mut grid, &small).unwrap();
        assert!(!written_small.storage.is_indexed());
        assert_eq!(written_small.storage.data_block_count(), 1);
        assert_eq!(written_small.block_addresses.len(), 1);
        assert_eq!(written_small.entry_count, 5);
        assert_eq!(written_small.min_key, Some(small.entries()[0].outpoint()));
        assert_eq!(
            written_small.max_key,
            Some(small.entries().last().unwrap().outpoint())
        );
        assert_eq!(
            super::read_table_from_grid(&grid, written_small.storage.root()),
            Ok(small.clone())
        );

        let multi = make_sorted_table(100, 16, 6_000, false);
        let written_multi = super::write_table_to_grid(&mut grid, &multi).unwrap();
        assert!(written_multi.storage.is_indexed());
        assert!(written_multi.storage.data_block_count() >= 2);
        assert_eq!(
            written_multi.block_addresses.len(),
            usize::try_from(written_multi.storage.data_block_count()).unwrap() + 1
        );
        assert_eq!(
            written_multi.block_addresses[0],
            written_multi.storage.root().address
        );
        assert_eq!(written_multi.entry_count, 16);
        assert_eq!(written_multi.min_key, Some(multi.entries()[0].outpoint()));
        assert_eq!(
            written_multi.max_key,
            Some(multi.entries().last().unwrap().outpoint())
        );
        assert_eq!(
            super::read_table_from_grid(&grid, written_multi.storage.root()),
            Ok(multi.clone())
        );

        let wrong_kind_ptr = grid
            .write_block(crate::grid::UserBlockKind::Forest, b"wrong")
            .unwrap();
        assert_eq!(
            super::read_table_from_grid(&grid, wrong_kind_ptr),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::BlockKindMismatch
            ))
        );
        let manifest_kind_ptr = grid
            .write_block(crate::grid::UserBlockKind::Manifest, b"m")
            .unwrap();
        assert_eq!(
            super::read_table_from_grid(&grid, manifest_kind_ptr),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::BlockKindMismatch
            ))
        );
        let filter_kind_ptr = grid
            .write_block(crate::grid::UserBlockKind::Filter, b"f")
            .unwrap();
        assert_eq!(
            super::read_table_from_grid(&grid, filter_kind_ptr),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::BlockKindMismatch
            ))
        );

        grid.checkpoint(Some(written_multi.storage.root())).unwrap();

        let bitrot_data_disk = grid.storage().reboot();
        bitrot_data_disk.corrupt_block_bit(
            file,
            written_multi.block_addresses[1],
            crate::grid::BLOCK_HEADER_SIZE + 5,
            2,
        );
        let bitrot_data_grid = crate::grid::Grid::open(bitrot_data_disk, file, capacity).unwrap();
        assert_eq!(
            super::read_table_from_grid(&bitrot_data_grid, written_multi.storage.root()),
            Err(super::ForestError::Grid(crate::grid::GridError::Corrupt(
                crate::grid::GridCorruptReason::BlockChecksumMismatch
            )))
        );

        let bitrot_index_disk = grid.storage().reboot();
        bitrot_index_disk.corrupt_block_bit(
            file,
            written_multi.storage.root().address,
            crate::grid::BLOCK_HEADER_SIZE + 1,
            0,
        );
        let bitrot_index_grid = crate::grid::Grid::open(bitrot_index_disk, file, capacity).unwrap();
        assert_eq!(
            super::read_table_from_grid(&bitrot_index_grid, written_multi.storage.root()),
            Err(super::ForestError::Grid(crate::grid::GridError::Corrupt(
                crate::grid::GridCorruptReason::BlockChecksumMismatch
            )))
        );
    }

    #[test]
    fn table_data_and_index_decode_validation_and_corrupt_cases() {
        let mut ops = [
            make_outpoint(1, 0),
            make_outpoint(2, 0),
            make_outpoint(3, 0),
        ];
        ops.sort();

        assert_eq!(
            super::decode_table_data_block(&[0u8; 11]),
            Err(super::ForestCorruptReason::TableDataHeader)
        );
        let mut bad_magic = Vec::new();
        (*b"XXXX").encode(&mut bad_magic);
        super::GRID_FORMAT_VERSION.encode(&mut bad_magic);
        0u32.encode(&mut bad_magic);
        assert_eq!(
            super::decode_table_data_block(&bad_magic),
            Err(super::ForestCorruptReason::TableDataHeader)
        );

        let mut bad_ver = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut bad_ver);
        (super::TABLE_DATA_FORMAT_VERSION_V2 + 1).encode(&mut bad_ver);
        0u32.encode(&mut bad_ver);
        assert_eq!(
            super::decode_table_data_block(&bad_ver),
            Err(super::ForestCorruptReason::TableDataHeader)
        );

        let mut too_many = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut too_many);
        super::GRID_FORMAT_VERSION.encode(&mut too_many);
        (super::TABLE_ENTRIES_MAX + 1).encode(&mut too_many);
        assert_eq!(
            super::decode_table_data_block(&too_many),
            Err(super::ForestCorruptReason::TableDataHeader)
        );

        let mut truncated_entry = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut truncated_entry);
        super::GRID_FORMAT_VERSION.encode(&mut truncated_entry);
        1u32.encode(&mut truncated_entry);
        truncated_entry.extend_from_slice(&[0u8; 10]);
        assert_eq!(
            super::decode_table_data_block(&truncated_entry),
            Err(super::ForestCorruptReason::TableDataTruncated)
        );

        let mut null_entry = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut null_entry);
        super::GRID_FORMAT_VERSION.encode(&mut null_entry);
        1u32.encode(&mut null_entry);
        let null_op = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
            vout: u32::MAX,
        };
        null_op.encode(&mut null_entry);
        super::TABLE_TAG_TOMBSTONE.encode(&mut null_entry);
        assert_eq!(
            super::decode_table_data_block(&null_entry),
            Err(super::ForestCorruptReason::TableDecode(
                super::TableError::NullOutPoint
            ))
        );

        let mut unsorted = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut unsorted);
        super::GRID_FORMAT_VERSION.encode(&mut unsorted);
        2u32.encode(&mut unsorted);
        ops[1].encode(&mut unsorted);
        super::TABLE_TAG_TOMBSTONE.encode(&mut unsorted);
        ops[0].encode(&mut unsorted);
        super::TABLE_TAG_TOMBSTONE.encode(&mut unsorted);
        assert_eq!(
            super::decode_table_data_block(&unsorted),
            Err(super::ForestCorruptReason::TableDataUnsorted)
        );

        let mut duplicate = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut duplicate);
        super::GRID_FORMAT_VERSION.encode(&mut duplicate);
        2u32.encode(&mut duplicate);
        ops[0].encode(&mut duplicate);
        super::TABLE_TAG_TOMBSTONE.encode(&mut duplicate);
        ops[0].encode(&mut duplicate);
        super::TABLE_TAG_TOMBSTONE.encode(&mut duplicate);
        assert_eq!(
            super::decode_table_data_block(&duplicate),
            Err(super::ForestCorruptReason::TableDataUnsorted)
        );

        let mut missing_tag = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut missing_tag);
        super::GRID_FORMAT_VERSION.encode(&mut missing_tag);
        1u32.encode(&mut missing_tag);
        ops[0].encode(&mut missing_tag);
        assert_eq!(
            super::decode_table_data_block(&missing_tag),
            Err(super::ForestCorruptReason::TableDataTruncated)
        );

        let mut bad_tag = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut bad_tag);
        super::GRID_FORMAT_VERSION.encode(&mut bad_tag);
        1u32.encode(&mut bad_tag);
        ops[0].encode(&mut bad_tag);
        9u8.encode(&mut bad_tag);
        assert_eq!(
            super::decode_table_data_block(&bad_tag),
            Err(super::ForestCorruptReason::TableDecode(
                super::TableError::InvalidEntryTag(9)
            ))
        );

        let mut bad_coin = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut bad_coin);
        super::GRID_FORMAT_VERSION.encode(&mut bad_coin);
        1u32.encode(&mut bad_coin);
        ops[0].encode(&mut bad_coin);
        super::TABLE_TAG_COIN.encode(&mut bad_coin);
        (-1i64).encode(&mut bad_coin);
        assert_eq!(
            super::decode_table_data_block(&bad_coin),
            Err(super::ForestCorruptReason::TableDecode(
                super::TableError::InvalidAmount(-1)
            ))
        );

        let mut trailing = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut trailing);
        super::GRID_FORMAT_VERSION.encode(&mut trailing);
        0u32.encode(&mut trailing);
        trailing.push(0xff);
        assert_eq!(
            super::decode_table_data_block(&trailing),
            Err(super::ForestCorruptReason::TableDataTrailingBytes)
        );

        let ptr1 = crate::grid::BlockPointer {
            address: crate::grid::BlockAddress::new(2).unwrap(),
            checksum: [0x11; 32],
        };
        let ptr2 = crate::grid::BlockPointer {
            address: crate::grid::BlockAddress::new(3).unwrap(),
            checksum: [0x22; 32],
        };

        assert_eq!(
            super::TableIndex::decode(&[0u8; 15]),
            Err(super::ForestCorruptReason::TableIndexHeader)
        );
        let build_idx = |magic: [u8; 4],
                         ver: u32,
                         total: u32,
                         chunks: u32,
                         min_raw: crate::transaction::OutPoint,
                         entries: &[(crate::transaction::OutPoint, u64)]| {
            let mut buf = Vec::new();
            magic.encode(&mut buf);
            ver.encode(&mut buf);
            total.encode(&mut buf);
            chunks.encode(&mut buf);
            min_raw.encode(&mut buf);
            for &(op, addr) in entries {
                op.encode(&mut buf);
                addr.encode(&mut buf);
                buf.extend_from_slice(&[0xaa; 32]);
            }
            buf
        };
        assert_eq!(
            super::TableIndex::decode(&build_idx(
                *b"BAD!",
                1,
                2,
                2,
                ops[0].outpoint(),
                &[(ops[0].outpoint(), 2), (ops[1].outpoint(), 3)]
            )),
            Err(super::ForestCorruptReason::TableIndexHeader)
        );
        assert_eq!(
            super::TableIndex::decode(&build_idx(
                super::TABLE_INDEX_MAGIC,
                2,
                2,
                2,
                ops[0].outpoint(),
                &[(ops[0].outpoint(), 2), (ops[1].outpoint(), 3)]
            )),
            Err(super::ForestCorruptReason::TableIndexHeader)
        );
        assert_eq!(
            super::TableIndex::decode(&build_idx(
                super::TABLE_INDEX_MAGIC,
                1,
                2,
                1,
                ops[0].outpoint(),
                &[(ops[0].outpoint(), 2)]
            )),
            Err(super::ForestCorruptReason::TableIndexHeader)
        );
        assert_eq!(
            super::TableIndex::decode(&build_idx(
                super::TABLE_INDEX_MAGIC,
                1,
                1,
                2,
                ops[0].outpoint(),
                &[(ops[0].outpoint(), 2), (ops[1].outpoint(), 3)]
            )),
            Err(super::ForestCorruptReason::TableIndexHeader)
        );
        assert_eq!(
            super::TableIndex::decode(&build_idx(
                super::TABLE_INDEX_MAGIC,
                1,
                super::TABLE_ENTRIES_MAX + 1,
                2,
                ops[0].outpoint(),
                &[(ops[0].outpoint(), 2), (ops[1].outpoint(), 3)]
            )),
            Err(super::ForestCorruptReason::TableIndexHeader)
        );
        assert_eq!(
            super::TableIndex::decode(&build_idx(
                super::TABLE_INDEX_MAGIC,
                1,
                2,
                2,
                ops[0].outpoint(),
                &[(ops[0].outpoint(), 2)]
            )),
            Err(super::ForestCorruptReason::TableIndexLength)
        );
        assert_eq!(
            super::TableIndex::decode(&build_idx(
                super::TABLE_INDEX_MAGIC,
                1,
                2,
                2,
                null_op,
                &[(ops[0].outpoint(), 2), (ops[1].outpoint(), 3)]
            )),
            Err(super::ForestCorruptReason::TableIndexHeader)
        );
        assert_eq!(
            super::TableIndex::decode(&build_idx(
                super::TABLE_INDEX_MAGIC,
                1,
                2,
                2,
                ops[1].outpoint(),
                &[(ops[0].outpoint(), 2), (ops[2].outpoint(), 3)]
            )),
            Err(super::ForestCorruptReason::TableIndexUnsorted)
        );
        assert_eq!(
            super::TableIndex::decode(&build_idx(
                super::TABLE_INDEX_MAGIC,
                1,
                2,
                2,
                ops[0].outpoint(),
                &[(ops[1].outpoint(), 2), (ops[1].outpoint(), 3)]
            )),
            Err(super::ForestCorruptReason::TableIndexUnsorted)
        );
        assert_eq!(
            super::TableIndex::decode(&build_idx(
                super::TABLE_INDEX_MAGIC,
                1,
                2,
                2,
                ops[0].outpoint(),
                &[(ops[0].outpoint(), 0), (ops[1].outpoint(), 3)]
            )),
            Err(super::ForestCorruptReason::TableIndexPointer)
        );
        assert_eq!(
            super::TableIndex::decode(&build_idx(
                super::TABLE_INDEX_MAGIC,
                1,
                2,
                2,
                ops[0].outpoint(),
                &[(ops[0].outpoint(), 2), (ops[1].outpoint(), 2)]
            )),
            Err(super::ForestCorruptReason::TableIndexDuplicateAddress)
        );

        let too_small_index = super::TableIndex {
            total_entries: 1,
            min_key: ops[0],
            chunks: vec![super::TableIndexChunk {
                last_key: ops[0],
                pointer: ptr1,
            }],
        };
        assert_eq!(
            too_small_index.encode(),
            Err(super::ForestError::TableTooLarge)
        );

        let file = crate::storage::FileId::Reorg;
        let mut grid =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, 16).unwrap();
        let c0 = super::encode_table_data_block(&[super::TableEntry::new(
            ops[0],
            super::TableValue::Tombstone,
        )])
        .unwrap();
        let c1 = super::encode_table_data_block(&[super::TableEntry::new(
            ops[1],
            super::TableValue::Tombstone,
        )])
        .unwrap();
        let c_empty = super::encode_table_data_block(&[]).unwrap();
        let p0 = grid
            .write_block(crate::grid::UserBlockKind::TableData, &c0)
            .unwrap();
        let p1 = grid
            .write_block(crate::grid::UserBlockKind::TableData, &c1)
            .unwrap();
        let p_empty = grid
            .write_block(crate::grid::UserBlockKind::TableData, &c_empty)
            .unwrap();

        let bad_empty_chunk_idx = super::TableIndex {
            total_entries: 2,
            min_key: ops[0],
            chunks: vec![
                super::TableIndexChunk {
                    last_key: ops[0],
                    pointer: p_empty,
                },
                super::TableIndexChunk {
                    last_key: ops[1],
                    pointer: p1,
                },
            ],
        };
        let p_idx_empty = grid
            .write_block(
                crate::grid::UserBlockKind::TableIndex,
                &bad_empty_chunk_idx.encode().unwrap(),
            )
            .unwrap();
        assert_eq!(
            super::read_table_from_grid(&grid, p_idx_empty),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let bad_min_idx = super::TableIndex {
            total_entries: 2,
            min_key: ops[0],
            chunks: vec![
                super::TableIndexChunk {
                    last_key: ops[1],
                    pointer: p1,
                },
                super::TableIndexChunk {
                    last_key: ops[2],
                    pointer: p0,
                },
            ],
        };
        let p_bad_min = grid
            .write_block(
                crate::grid::UserBlockKind::TableIndex,
                &bad_min_idx.encode().unwrap(),
            )
            .unwrap();
        assert_eq!(
            super::read_table_from_grid(&grid, p_bad_min),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let bad_order_idx = super::TableIndex {
            total_entries: 2,
            min_key: ops[0],
            chunks: vec![
                super::TableIndexChunk {
                    last_key: ops[0],
                    pointer: p0,
                },
                super::TableIndexChunk {
                    last_key: ops[2],
                    pointer: p0,
                },
            ],
        };
        let p_bad_order_raw = bad_order_idx.encode().unwrap();
        let p_bad_order = grid
            .write_block(crate::grid::UserBlockKind::TableIndex, &p_bad_order_raw)
            .unwrap();
        assert_eq!(
            super::read_table_from_grid(&grid, p_bad_order),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableIndexDuplicateAddress
            ))
        );

        let bad_last_idx = super::TableIndex {
            total_entries: 2,
            min_key: ops[0],
            chunks: vec![
                super::TableIndexChunk {
                    last_key: ops[0],
                    pointer: p0,
                },
                super::TableIndexChunk {
                    last_key: ops[2],
                    pointer: p1,
                },
            ],
        };
        let p_bad_last = grid
            .write_block(
                crate::grid::UserBlockKind::TableIndex,
                &bad_last_idx.encode().unwrap(),
            )
            .unwrap();
        assert_eq!(
            super::read_table_from_grid(&grid, p_bad_last),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let bad_count_idx = super::TableIndex {
            total_entries: 3,
            min_key: ops[0],
            chunks: vec![
                super::TableIndexChunk {
                    last_key: ops[0],
                    pointer: p0,
                },
                super::TableIndexChunk {
                    last_key: ops[1],
                    pointer: p1,
                },
            ],
        };
        let p_bad_count = grid
            .write_block(
                crate::grid::UserBlockKind::TableIndex,
                &bad_count_idx.encode().unwrap(),
            )
            .unwrap();
        assert_eq!(
            super::read_table_from_grid(&grid, p_bad_count),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let c0_dup = super::encode_table_data_block(&[super::TableEntry::new(
            ops[0],
            super::TableValue::Tombstone,
        )])
        .unwrap();
        let p0_dup = grid
            .write_block(crate::grid::UserBlockKind::TableData, &c0_dup)
            .unwrap();
        let cross_unsorted_idx = super::TableIndex {
            total_entries: 2,
            min_key: ops[0],
            chunks: vec![
                super::TableIndexChunk {
                    last_key: ops[0],
                    pointer: p0,
                },
                super::TableIndexChunk {
                    last_key: ops[1],
                    pointer: p0_dup,
                },
            ],
        };
        let p_cross_unsorted = grid
            .write_block(
                crate::grid::UserBlockKind::TableIndex,
                &cross_unsorted_idx.encode().unwrap(),
            )
            .unwrap();
        assert_eq!(
            super::read_table_from_grid(&grid, p_cross_unsorted),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataUnsorted
            ))
        );

        let _ = (ptr1, ptr2);
    }

    #[test]
    fn filter_and_manifest_grid_roundtrip_multi_block_and_corrupt_validation() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 32u64;
        let mut grid =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, capacity).unwrap();

        let keys: Vec<u64> = (0..60_000u64)
            .map(|i| super::mix64(i ^ 0x1234_5678))
            .collect();
        let big_filter = super::BinaryFuse8::build(&keys).unwrap();
        let (filter_len, filter_ptrs) =
            super::write_filter_to_grid(&mut grid, &big_filter).unwrap();
        assert!(filter_ptrs.len() >= 2);
        let decoded_filter = super::read_filter_from_grid(&grid, filter_len, &filter_ptrs).unwrap();
        assert_eq!(decoded_filter, big_filter);

        assert_eq!(
            super::read_filter_from_grid(&grid, 0, &filter_ptrs).map_err(super::ForestError::from),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::FilterChunkLength
            ))
        );
        assert_eq!(
            super::read_filter_from_grid(&grid, filter_len, &[]).map_err(super::ForestError::from),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::FilterChunkLength
            ))
        );
        assert_eq!(
            super::read_filter_from_grid(&grid, filter_len, &filter_ptrs[..1])
                .map_err(super::ForestError::from),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::FilterChunkLength
            ))
        );
        assert_eq!(
            super::read_filter_from_grid(&grid, filter_len + 1, &filter_ptrs)
                .map_err(super::ForestError::from),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::FilterChunkLength
            ))
        );

        let trailing_filter = grid
            .write_block(
                crate::grid::UserBlockKind::Filter,
                &[0; super::FILTER_HEADER_SIZE + 1],
            )
            .unwrap();
        assert_eq!(
            super::read_filter_from_grid(
                &grid,
                super::usize_to_u32(super::FILTER_HEADER_SIZE + 1),
                &[trailing_filter]
            )
            .map_err(super::ForestError::from),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::FilterDecode(super::FilterError::TrailingBytes)
            ))
        );

        let short_filter_blk = grid
            .write_block(crate::grid::UserBlockKind::Filter, &[0u8; 8])
            .unwrap();
        let empty_filter_blk = grid
            .write_block(crate::grid::UserBlockKind::Filter, &[])
            .unwrap();
        assert_eq!(
            super::read_filter_from_grid(
                &grid,
                u32::try_from(crate::grid::BLOCK_PAYLOAD_MAX + 8).unwrap(),
                &[short_filter_blk, short_filter_blk]
            )
            .map_err(super::ForestError::from),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::FilterChunkLength
            ))
        );
        assert_eq!(
            super::read_filter_from_grid(
                &grid,
                u32::try_from(crate::grid::BLOCK_PAYLOAD_MAX + 1).unwrap(),
                &[filter_ptrs[0], empty_filter_blk]
            )
            .map_err(super::ForestError::from),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::FilterChunkLength
            ))
        );

        let mut big_payload = vec![0x5Au8; crate::grid::BLOCK_PAYLOAD_MAX * 2 + 123];
        big_payload[0..4].copy_from_slice(&super::MANIFEST_MAGIC);
        let (m_root, m_blocks) =
            super::write_manifest_payload_to_grid(&mut grid, &big_payload).unwrap();
        assert_eq!(m_blocks.len(), 4);
        assert_eq!(m_blocks[0], m_root);
        let (read_payload, read_blocks) =
            super::read_manifest_payload_from_grid(&grid, m_root).unwrap();
        assert_eq!(read_payload, big_payload);
        assert_eq!(read_blocks, m_blocks);

        let bad_magic_m = grid
            .write_block(crate::grid::UserBlockKind::Manifest, b"NOPE")
            .unwrap();
        assert_eq!(
            super::read_manifest_payload_from_grid(&grid, bad_magic_m),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestHeader
            ))
        );
        let tiny_m = grid
            .write_block(crate::grid::UserBlockKind::Manifest, b"EL")
            .unwrap();
        assert_eq!(
            super::read_manifest_payload_from_grid(&grid, tiny_m),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestHeader
            ))
        );

        let bad_idx_short = grid
            .write_block(
                crate::grid::UserBlockKind::Manifest,
                &super::MANIFEST_INDEX_MAGIC,
            )
            .unwrap();
        assert_eq!(
            super::read_manifest_payload_from_grid(&grid, bad_idx_short),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestIndexHeader
            ))
        );

        let mut bad_idx_ver = Vec::new();
        super::MANIFEST_INDEX_MAGIC.encode(&mut bad_idx_ver);
        2u32.encode(&mut bad_idx_ver);
        100_000u64.encode(&mut bad_idx_ver);
        2u32.encode(&mut bad_idx_ver);
        let p_bad_idx_ver = grid
            .write_block(crate::grid::UserBlockKind::Manifest, &bad_idx_ver)
            .unwrap();
        assert_eq!(
            super::read_manifest_payload_from_grid(&grid, p_bad_idx_ver),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestIndexHeader
            ))
        );

        let mut bad_idx_small_len = Vec::new();
        super::MANIFEST_INDEX_MAGIC.encode(&mut bad_idx_small_len);
        super::GRID_FORMAT_VERSION.encode(&mut bad_idx_small_len);
        100u64.encode(&mut bad_idx_small_len);
        2u32.encode(&mut bad_idx_small_len);
        let p_bad_idx_small_len = grid
            .write_block(crate::grid::UserBlockKind::Manifest, &bad_idx_small_len)
            .unwrap();
        assert_eq!(
            super::read_manifest_payload_from_grid(&grid, p_bad_idx_small_len),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestIndexLength
            ))
        );

        let mut bad_idx_dup = Vec::new();
        super::MANIFEST_INDEX_MAGIC.encode(&mut bad_idx_dup);
        super::GRID_FORMAT_VERSION.encode(&mut bad_idx_dup);
        u64::try_from(crate::grid::BLOCK_PAYLOAD_MAX + 1)
            .unwrap()
            .encode(&mut bad_idx_dup);
        2u32.encode(&mut bad_idx_dup);
        super::encode_block_pointer(m_blocks[1], &mut bad_idx_dup);
        super::encode_block_pointer(m_blocks[1], &mut bad_idx_dup);
        let p_bad_idx_dup = grid
            .write_block(crate::grid::UserBlockKind::Manifest, &bad_idx_dup)
            .unwrap();
        assert_eq!(
            super::read_manifest_payload_from_grid(&grid, p_bad_idx_dup),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestIndexDuplicateAddress
            ))
        );

        let mut bad_chunk_hdr = Vec::new();
        (*b"XXXX").encode(&mut bad_chunk_hdr);
        super::GRID_FORMAT_VERSION.encode(&mut bad_chunk_hdr);
        0u32.encode(&mut bad_chunk_hdr);
        2u32.encode(&mut bad_chunk_hdr);
        let p_bad_chunk = grid
            .write_block(crate::grid::UserBlockKind::Manifest, &bad_chunk_hdr)
            .unwrap();
        let mut idx_to_bad_chunk = Vec::new();
        super::MANIFEST_INDEX_MAGIC.encode(&mut idx_to_bad_chunk);
        super::GRID_FORMAT_VERSION.encode(&mut idx_to_bad_chunk);
        u64::try_from(crate::grid::BLOCK_PAYLOAD_MAX + 1)
            .unwrap()
            .encode(&mut idx_to_bad_chunk);
        2u32.encode(&mut idx_to_bad_chunk);
        super::encode_block_pointer(p_bad_chunk, &mut idx_to_bad_chunk);
        super::encode_block_pointer(m_blocks[2], &mut idx_to_bad_chunk);
        let p_idx_bad_chunk = grid
            .write_block(crate::grid::UserBlockKind::Manifest, &idx_to_bad_chunk)
            .unwrap();
        assert_eq!(
            super::read_manifest_payload_from_grid(&grid, p_idx_bad_chunk),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestChunkHeader
            ))
        );

        let mut short_first_chunk = Vec::new();
        super::MANIFEST_CHUNK_MAGIC.encode(&mut short_first_chunk);
        super::GRID_FORMAT_VERSION.encode(&mut short_first_chunk);
        0u32.encode(&mut short_first_chunk);
        2u32.encode(&mut short_first_chunk);
        short_first_chunk.extend_from_slice(&[1, 2, 3]);
        let p_short_first = grid
            .write_block(crate::grid::UserBlockKind::Manifest, &short_first_chunk)
            .unwrap();
        let mut idx_short_chunk = Vec::new();
        super::MANIFEST_INDEX_MAGIC.encode(&mut idx_short_chunk);
        super::GRID_FORMAT_VERSION.encode(&mut idx_short_chunk);
        u64::try_from(crate::grid::BLOCK_PAYLOAD_MAX + 1)
            .unwrap()
            .encode(&mut idx_short_chunk);
        2u32.encode(&mut idx_short_chunk);
        super::encode_block_pointer(p_short_first, &mut idx_short_chunk);
        super::encode_block_pointer(m_blocks[2], &mut idx_short_chunk);
        let p_idx_short_chunk = grid
            .write_block(crate::grid::UserBlockKind::Manifest, &idx_short_chunk)
            .unwrap();
        assert_eq!(
            super::read_manifest_payload_from_grid(&grid, p_idx_short_chunk),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestChunkLength
            ))
        );

        assert_eq!(
            super::decode_raw_manifest(&[0u8; 19]),
            Err(super::ForestCorruptReason::ManifestHeader)
        );
        let mut bad_level_count = Vec::new();
        super::MANIFEST_MAGIC.encode(&mut bad_level_count);
        super::GRID_FORMAT_VERSION.encode(&mut bad_level_count);
        0u64.encode(&mut bad_level_count);
        3u32.encode(&mut bad_level_count);
        assert_eq!(
            super::decode_raw_manifest(&bad_level_count),
            Err(super::ForestCorruptReason::ManifestLevelCount)
        );

        let mut trailing_manifest = super::LevelManifest::empty().encode_payload().unwrap();
        trailing_manifest.push(0x42);
        assert_eq!(
            super::decode_raw_manifest(&trailing_manifest),
            Err(super::ForestCorruptReason::ManifestTrailingBytes)
        );

        let mut ops = [make_outpoint(10, 0), make_outpoint(20, 0)];
        ops.sort();
        let ptr_root = crate::grid::BlockPointer {
            address: crate::grid::BlockAddress::new(2).unwrap(),
            checksum: [0x11; 32],
        };
        let ptr_filter = crate::grid::BlockPointer {
            address: crate::grid::BlockAddress::new(3).unwrap(),
            checksum: [0x22; 32],
        };
        let valid_filter = super::BinaryFuse8::build(&[super::outpoint_key_hash(ops[0])]).unwrap();
        let mut filter_bytes = Vec::new();
        valid_filter.encode(&mut filter_bytes);
        let flen = u32::try_from(filter_bytes.len()).unwrap();

        let mut dup_id_manifest = super::LevelManifest::empty();
        dup_id_manifest.next_table_id = 5;
        let meta_a = super::TableMeta {
            id: 5,
            storage: super::TableMetaStorage::SingleBlock { root: ptr_root },
            entry_count: std::num::NonZeroU32::new(1).unwrap(),
            byte_size: 40,
            min_key: ops[0],
            max_key: ops[0],
            filter_len: flen,
            filter_blocks: vec![ptr_filter],
            filter: valid_filter.clone(),
        };
        std::sync::Arc::make_mut(&mut dup_id_manifest.levels[0])
            .push(std::sync::Arc::new(clone_table_meta(&meta_a)));
        assert_eq!(
            super::decode_raw_manifest(&dup_id_manifest.encode_payload().unwrap()).err(),
            Some(super::ForestCorruptReason::ManifestDuplicateTableId)
        );

        let mut unsorted_l1 = super::LevelManifest::empty();
        unsorted_l1.next_table_id = 10;
        let mut meta_high = clone_table_meta(&meta_a);
        meta_high.id = 1;
        meta_high.min_key = ops[1];
        meta_high.max_key = ops[1];
        let mut meta_low = meta_a;
        meta_low.id = 2;
        std::sync::Arc::make_mut(&mut unsorted_l1.levels[1]).push(std::sync::Arc::new(meta_high));
        std::sync::Arc::make_mut(&mut unsorted_l1.levels[1]).push(std::sync::Arc::new(meta_low));
        assert_eq!(
            super::decode_raw_manifest(&unsorted_l1.encode_payload().unwrap()).err(),
            Some(super::ForestCorruptReason::ManifestLevelUnsorted)
        );

        let all_reasons = [
            super::ForestCorruptReason::BlockKindMismatch,
            super::ForestCorruptReason::TableDataHeader,
            super::ForestCorruptReason::TableDataTruncated,
            super::ForestCorruptReason::TableDataTrailingBytes,
            super::ForestCorruptReason::TableDataUnsorted,
            super::ForestCorruptReason::TableDataCountMismatch,
            super::ForestCorruptReason::TableDataBoundsMismatch,
            super::ForestCorruptReason::TableIndexHeader,
            super::ForestCorruptReason::TableIndexLength,
            super::ForestCorruptReason::TableIndexUnsorted,
            super::ForestCorruptReason::TableIndexPointer,
            super::ForestCorruptReason::TableIndexDuplicateAddress,
            super::ForestCorruptReason::ManifestHeader,
            super::ForestCorruptReason::ManifestTruncated,
            super::ForestCorruptReason::ManifestTrailingBytes,
            super::ForestCorruptReason::ManifestLevelCount,
            super::ForestCorruptReason::ManifestTableMeta,
            super::ForestCorruptReason::ManifestLevelUnsorted,
            super::ForestCorruptReason::ManifestDuplicateTableId,
            super::ForestCorruptReason::ManifestDuplicateBlock,
            super::ForestCorruptReason::ManifestUnallocatedBlock,
            super::ForestCorruptReason::ManifestIndexHeader,
            super::ForestCorruptReason::ManifestIndexLength,
            super::ForestCorruptReason::ManifestIndexPointer,
            super::ForestCorruptReason::ManifestIndexDuplicateAddress,
            super::ForestCorruptReason::ManifestChunkHeader,
            super::ForestCorruptReason::ManifestChunkLength,
            super::ForestCorruptReason::FilterChunkLength,
            super::ForestCorruptReason::FilterDecode(super::FilterError::UnexpectedEnd),
            super::ForestCorruptReason::FilterMismatch,
            super::ForestCorruptReason::TableDecode(super::TableError::Truncated),
        ];
        for reason in all_reasons {
            assert!(!reason.to_string().is_empty());
            assert!(!super::ForestError::Corrupt(reason).to_string().is_empty());
        }
        for err in [
            super::ForestError::InvalidConfig,
            super::ForestError::TableTooLarge,
            super::ForestError::ManifestTooLarge,
            super::ForestError::Grid(crate::grid::GridError::Corrupt(
                crate::grid::GridCorruptReason::Superblock,
            )),
            super::ForestError::GridWrite(crate::grid::GridWriteError::NoSpace),
            super::ForestError::Checkpoint(crate::grid::GridCheckpointError::NeedsRecovery),
            super::ForestError::Table(super::TableError::Truncated),
        ] {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn forest_config_validation_lookup_order_and_zero_read_filter_skip() {
        let file = crate::storage::FileId::Reorg;
        let base_cfg = small_test_config();
        assert!(base_cfg.is_valid());

        let invalid_configs = [
            super::ForestConfig {
                flush_bytes_max: 0,
                ..base_cfg
            },
            super::ForestConfig {
                flush_bytes_max: super::FOREST_FLUSH_BYTES_MAX + 1,
                ..base_cfg
            },
            super::ForestConfig {
                compaction_bytes_max: 0,
                ..base_cfg
            },
            super::ForestConfig {
                compaction_bytes_max: super::FOREST_COMPACTION_BYTES_MAX + 1,
                ..base_cfg
            },
            super::ForestConfig {
                target_table_bytes: 0,
                ..base_cfg
            },
            super::ForestConfig {
                target_table_bytes: super::FOREST_TABLE_BYTES_MAX + 1,
                ..base_cfg
            },
            super::ForestConfig {
                l0_tables_max: 0,
                ..base_cfg
            },
            super::ForestConfig {
                l0_tables_max: super::COMPACTION_TABLES_MAX + 1,
                ..base_cfg
            },
            super::ForestConfig {
                l1_bytes_max: 0,
                ..base_cfg
            },
            super::ForestConfig {
                level_size_multiplier: 1,
                ..base_cfg
            },
        ];
        for cfg in invalid_configs {
            assert!(!cfg.is_valid());
            assert_eq!(
                super::CoinForest::open(
                    crate::storage::test_support::SharedSimStorage::new(
                        crate::storage::test_support::SimDisk::new()
                    ),
                    file,
                    32,
                    cfg,
                )
                .unwrap_err(),
                super::ForestError::InvalidConfig
            );
        }

        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 256 * 1024,
            compaction_bytes_max: 512 * 1024,
            target_table_bytes: 256 * 1024,
            l0_tables_max: 2,
            l1_bytes_max: 1_024 * 1024,
            level_size_multiplier: 4,
        };
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let (counting, reads) = CountingStorage::new(shared);
        let mut forest = super::CoinForest::open(counting, file, 64, cfg).unwrap();

        let mut ops: Vec<crate::transaction::NonNullOutPoint> =
            (1..=20u64).map(|tag| make_outpoint(tag, 0)).collect();
        ops.sort();

        let created_multi: Vec<(crate::transaction::NonNullOutPoint, super::ForestCoin)> = ops
            [..16]
            .iter()
            .enumerate()
            .map(|(i, &op)| {
                (
                    op,
                    make_coin(
                        i64::try_from(i + 1).unwrap() * 1_000,
                        vec![0x51; 6_000],
                        1,
                        i == 0,
                        u64::try_from(i).unwrap(),
                    ),
                )
            })
            .collect();
        forest.apply_block(super::BlockChanges {
            created: created_multi.clone(),
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        assert!(forest.needs_flush());
        let rep1 = forest.flush_step().unwrap();
        assert_eq!(rep1.flushed_entries, 16);
        assert_eq!(rep1.table_id, Some(0));
        assert!(forest.manifest().level(0)[0].is_indexed());
        assert!(forest.manifest().level(0)[0].data_block_count() >= 2);
        assert_eq!(forest.manifest().table_count(), 1);
        assert!(forest.manifest().total_bytes() > 0);
        assert_eq!(forest.manifest().next_table_id(), 1);
        assert_no_block_leaks(&forest);

        let override_coin = make_coin(99_999, vec![0x52], 2, false, 99);
        forest.apply_block(super::BlockChanges {
            created: vec![(ops[16], override_coin.clone())],
            spent: vec![(ops[0], created_multi[0].1.clone())],
            overwritten: vec![super::OverwrittenCoin {
                outpoint: ops[1],
                previous: created_multi[1].1.clone(),
                replacement: override_coin.clone(),
            }],
        });

        reads.store(0, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(forest.get(ops[16]).unwrap(), Some(override_coin.clone()));
        assert_eq!(forest.get(ops[0]).unwrap(), None);
        assert_eq!(forest.get(ops[1]).unwrap(), Some(override_coin.clone()));
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);

        reads.store(0, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            forest.get(ops[10]).unwrap(),
            Some(created_multi[10].1.clone())
        );
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);

        let min_k = forest.manifest().level(0)[0].min_key();
        let max_k = forest.manifest().level(0)[0].max_key();
        let mut probes_in_range = 0usize;
        reads.store(0, std::sync::atomic::Ordering::SeqCst);
        for probe_tag in 1_000..1_300u64 {
            let probe = make_outpoint(probe_tag, 0);
            if probe > min_k && probe < max_k && !ops.contains(&probe) {
                probes_in_range += 1;
                assert_eq!(forest.get(probe).unwrap(), None);
            }
        }
        assert!(probes_in_range >= 50);
        let probe_reads = reads.load(std::sync::atomic::Ordering::SeqCst);
        assert!(probe_reads <= probes_in_range / 10);

        let rep2 = forest.flush_step().unwrap();
        assert_eq!(rep2.flushed_entries, 3);
        assert_eq!(rep2.table_id, Some(1));
        assert!(!forest.manifest().level(0)[0].is_indexed());
        assert_eq!(forest.manifest().level(0)[0].data_block_count(), 1);
        assert_eq!(forest.manifest().level(0)[0].entry_count(), 3);
        assert_eq!(forest.manifest().level(0)[0].id(), 1);
        assert!(forest.manifest().level(0)[0].byte_size() > 0);
        assert_eq!(
            super::read_table_from_grid(forest.grid(), forest.manifest().level(0)[0].root())
                .unwrap()
                .len(),
            3
        );
        assert!(!forest.manifest().level(0)[0].filter().is_empty());
        assert!(!forest.manifest().level(0)[0].filter_blocks().is_empty());

        reads.store(0, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(forest.get(ops[16]).unwrap(), Some(override_coin.clone()));
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(forest.get(ops[0]).unwrap(), None);
        assert_eq!(forest.get(ops[1]).unwrap(), Some(override_coin));
        assert_no_block_leaks(&forest);
    }

    #[test]
    fn forest_flush_bounds_rollback_and_multi_level_compaction_with_split() {
        let file = crate::storage::FileId::Reorg;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 128,
            flush_bytes_max: 250,
            compaction_bytes_max: 600,
            target_table_bytes: 200,
            l0_tables_max: 2,
            l1_bytes_max: 500,
            level_size_multiplier: 2,
        };
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut forest = super::CoinForest::open(shared.clone(), file, 256, cfg).unwrap();
        let mut model: std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            super::ForestCoin,
        > = std::collections::BTreeMap::new();
        let mut all_ops = Vec::new();

        let empty_flush = forest.flush_step().unwrap();
        assert_eq!(empty_flush.flushed_entries, 0);
        assert_eq!(empty_flush.table_id, None);
        let no_compact = forest.compact_step().unwrap();
        assert!(!no_compact.compacted);

        let mut next_out_num = 0u64;
        for blk in 1..=24u64 {
            let mut created = Vec::new();
            for j in 0..3u32 {
                let op = make_outpoint(blk * 10 + u64::from(j), j);
                let coin = make_coin(
                    i64::try_from(blk * 100 + u64::from(j)).unwrap(),
                    vec![0x51; 20],
                    u32::try_from(blk).unwrap(),
                    j == 0,
                    next_out_num,
                );
                next_out_num += 1;
                model.insert(op, coin.clone());
                all_ops.push(op);
                created.push((op, coin));
            }
            let mut spent = Vec::new();
            if blk >= 4 {
                let spend_op = make_outpoint((blk - 3) * 10, 0);
                if let Some(prev) = model.remove(&spend_op) {
                    spent.push((spend_op, prev));
                }
            }
            forest.apply_block(super::BlockChanges {
                created,
                spent,
                overwritten: Vec::new(),
            });

            while forest.needs_flush() {
                let rep = forest.flush_step().unwrap();
                assert!(rep.flushed_entries >= 1);
                assert!(rep.flushed_nursery_bytes <= cfg.flush_bytes_max);
                assert_no_block_leaks(&forest);
            }
            while forest.needs_compaction().is_some() {
                let rep = forest.compact_step().unwrap();
                assert!(rep.compacted);
                assert!(rep.released_blocks >= 1);
                assert_no_block_leaks(&forest);
            }
            assert_forest_matches_model(&forest, &model, &all_ops);
        }

        while !forest.nursery().is_empty() {
            forest.flush_step().unwrap();
        }
        while forest.needs_compaction().is_some() {
            forest.compact_step().unwrap();
        }
        assert!(forest.manifest().levels()[2].len() + forest.manifest().levels()[1].len() >= 1);
        assert_no_block_leaks(&forest);

        let mut ops_to_spend: Vec<(crate::transaction::NonNullOutPoint, super::ForestCoin)> =
            model.iter().map(|(&op, c)| (op, c.clone())).collect();
        model.clear();
        forest.apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: std::mem::take(&mut ops_to_spend),
            overwritten: Vec::new(),
        });
        while !forest.nursery().is_empty() {
            forest.flush_step().unwrap();
        }
        while forest.needs_compaction().is_some() {
            forest.compact_step().unwrap();
        }
        assert_forest_matches_model(&forest, &model, &all_ops);
        assert_no_block_leaks(&forest);

        let large_op = make_outpoint(999_999, 0);
        let large_coin = make_coin(50_000, vec![0x51; 1_000], 30, false, next_out_num);
        forest.apply_block(super::BlockChanges {
            created: vec![(large_op, large_coin.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let nursery_before = forest.nursery().clone();
        let alloc_before = forest.grid().free_set().allocated_count();
        shared.disk().set_fail_at(0, std::io::ErrorKind::Other);
        let io_err = forest.flush_step().unwrap_err();
        shared.disk().clear_fail();
        assert!(matches!(
            io_err,
            super::ForestError::GridWrite(crate::grid::GridWriteError::Io(_))
        ));
        assert_eq!(forest.nursery(), &nursery_before);
        assert_eq!(forest.grid().free_set().allocated_count(), alloc_before);

        let single_large_flush = forest.flush_step().unwrap();
        assert_eq!(single_large_flush.flushed_entries, 1);
        assert!(single_large_flush.flushed_nursery_bytes > cfg.flush_bytes_max);
        assert_eq!(forest.get(large_op).unwrap(), Some(large_coin));
        assert_no_block_leaks(&forest);
        assert_scrub_clean(&forest);

        let tight_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut tight = super::CoinForest::open(tight_shared, file, 4, cfg).unwrap();
        let op_t = make_outpoint(777, 0);
        tight.apply_block(super::BlockChanges {
            created: vec![(op_t, make_coin(100, vec![0x51; 10], 1, true, 0))],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let tight_nursery_before = tight.nursery().clone();
        assert_eq!(
            tight.flush_step().unwrap_err(),
            super::ForestError::GridWrite(crate::grid::GridWriteError::NoSpace)
        );
        assert_eq!(tight.nursery(), &tight_nursery_before);
    }

    #[test]
    fn simdisk_crash_at_every_write_step_during_flush_and_compaction() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 48u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 128,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 1_500,
            target_table_bytes: 300,
            l0_tables_max: 2,
            l1_bytes_max: 900,
            level_size_multiplier: 2,
        };
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut forest = super::CoinForest::open(shared.clone(), file, capacity, cfg).unwrap();
        let mut durable_model: std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            super::ForestCoin,
        > = std::collections::BTreeMap::new();
        let mut all_ops = Vec::new();
        let torn_offsets = [0usize, 1, 64, 4064, 4095];

        let check_crash_points = |before_disk: &crate::storage::test_support::SimDisk,
                                  ops: &[crate::storage::test_support::RecordedOp],
                                  before_manifest: &super::LevelManifest,
                                  after_manifest: &super::LevelManifest,
                                  before_model: &std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            super::ForestCoin,
        >,
                                  after_model: &std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            super::ForestCoin,
        >,
                                  all_ops: &[crate::transaction::NonNullOutPoint],
                                  check_torn: bool| {
            assert!(!ops.is_empty());
            for (op_index, op) in ops.iter().enumerate() {
                let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                    before_disk,
                    ops,
                    op_index,
                    None,
                );
                let reopened = super::CoinForest::open(
                    crate::storage::test_support::SharedSimStorage::new(crashed),
                    file,
                    capacity,
                    cfg,
                )
                .unwrap();
                if reopened.manifest() == before_manifest {
                    assert_forest_matches_model(&reopened, before_model, all_ops);
                } else {
                    assert_eq!(reopened.manifest(), after_manifest);
                    assert_forest_matches_model(&reopened, after_model, all_ops);
                }
                assert_no_block_leaks(&reopened);

                if check_torn
                    && matches!(op, crate::storage::test_support::RecordedOp::Write { .. })
                {
                    for &limit in &torn_offsets {
                        let torn = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                            before_disk,
                            ops,
                            op_index,
                            Some(limit),
                        );
                        let reopened = super::CoinForest::open(
                            crate::storage::test_support::SharedSimStorage::new(torn),
                            file,
                            capacity,
                            cfg,
                        )
                        .unwrap();
                        if reopened.manifest() == before_manifest {
                            assert_forest_matches_model(&reopened, before_model, all_ops);
                        } else {
                            assert_eq!(reopened.manifest(), after_manifest);
                            assert_forest_matches_model(&reopened, after_model, all_ops);
                        }
                        let live_len = reopened.live_block_pointers().unwrap().len();
                        let expected_alloc =
                            u64::try_from(live_len + reopened.grid().free_set().chunk_count())
                                .unwrap();
                        assert_eq!(reopened.grid().free_set().allocated_count(), expected_alloc);
                    }
                }
            }
        };

        let mut next_out = 0u64;
        let mut compacted_once = false;
        for round in 1..=5u64 {
            let mut created = Vec::new();
            let mut next_model = durable_model.clone();
            for j in 0..4u32 {
                let op = make_outpoint(round * 100 + u64::from(j), j);
                let coin = make_coin(
                    i64::try_from(round * 1_000 + u64::from(j)).unwrap(),
                    vec![0x51; 24],
                    u32::try_from(round).unwrap(),
                    j == 0,
                    next_out,
                );
                next_out += 1;
                next_model.insert(op, coin.clone());
                all_ops.push(op);
                created.push((op, coin));
            }
            let mut spent = Vec::new();
            if round >= 3 {
                let victim = make_outpoint((round - 2) * 100, 0);
                if let Some(prev) = next_model.remove(&victim) {
                    spent.push((victim, prev));
                }
            }
            forest.apply_block(super::BlockChanges {
                created,
                spent,
                overwritten: Vec::new(),
            });

            let before_disk = shared.disk().reboot();
            let before_manifest = forest.manifest().clone();
            shared.disk().clear_trace();
            let flush_rep = forest.flush_step().unwrap();
            assert!(flush_rep.flushed_entries > 0);
            assert!(forest.nursery().is_empty());
            let flush_ops = shared.disk().ops().to_vec();
            let after_manifest = forest.manifest().clone();
            check_crash_points(
                &before_disk,
                &flush_ops,
                &before_manifest,
                &after_manifest,
                &durable_model,
                &next_model,
                &all_ops,
                round == 1,
            );
            durable_model = next_model;

            while forest.needs_compaction().is_some() {
                let c_before_disk = shared.disk().reboot();
                let c_before_manifest = forest.manifest().clone();
                shared.disk().clear_trace();
                let c_rep = forest.compact_step().unwrap();
                assert!(c_rep.compacted);
                let c_ops = shared.disk().ops().to_vec();
                let c_after_manifest = forest.manifest().clone();
                check_crash_points(
                    &c_before_disk,
                    &c_ops,
                    &c_before_manifest,
                    &c_after_manifest,
                    &durable_model,
                    &durable_model,
                    &all_ops,
                    !compacted_once,
                );
                compacted_once = true;
            }
        }
        assert!(compacted_once);
        assert_scrub_clean(&forest);
    }

    #[test]
    fn randomized_disk_model_equivalence_with_crashes_on_simdisk() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 256u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 300,
            flush_bytes_max: 450,
            compaction_bytes_max: 1_200,
            target_table_bytes: 350,
            l0_tables_max: 2,
            l1_bytes_max: 700,
            level_size_multiplier: 2,
        };

        for seed in [11u64, 73] {
            let mut rng = DeterministicRng::new(seed);
            let mut shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let mut forest = super::CoinForest::open(shared.clone(), file, capacity, cfg).unwrap();
            let mut durable_model: std::collections::BTreeMap<
                crate::transaction::NonNullOutPoint,
                super::ForestCoin,
            > = std::collections::BTreeMap::new();
            let mut live_model = durable_model.clone();
            let mut undo_stack: Vec<(
                super::NurseryBlockUndo,
                std::collections::BTreeMap<crate::transaction::NonNullOutPoint, super::ForestCoin>,
            )> = Vec::new();
            let mut all_ops: Vec<crate::transaction::NonNullOutPoint> = Vec::new();
            let mut next_tag = 1u64;
            let mut next_out = 0u64;
            let mut height = 0u32;

            for _step in 0..55 {
                let action = rng.next_usize(100);
                if action < 45 {
                    let prev_live = live_model.clone();
                    height += 1;
                    let live_keys: Vec<crate::transaction::NonNullOutPoint> =
                        live_model.keys().copied().collect();
                    let mut touched = std::collections::BTreeSet::new();

                    let spend_n = if live_keys.is_empty() {
                        0
                    } else {
                        rng.next_usize(live_keys.len().min(3) + 1)
                    };
                    let mut spent = Vec::new();
                    for _ in 0..spend_n {
                        let cand = live_keys[rng.next_usize(live_keys.len())];
                        if touched.insert(cand) {
                            let prev = live_model.remove(&cand).unwrap();
                            spent.push((cand, prev));
                        }
                    }

                    let mut overwritten = Vec::new();
                    if !live_keys.is_empty() && rng.next_usize(7) == 0 {
                        let cand = live_keys[rng.next_usize(live_keys.len())];
                        if touched.insert(cand) {
                            let prev = live_model.get(&cand).unwrap().clone();
                            let replacement = make_coin(
                                i64::try_from(rng.next_u64() % 50_000).unwrap(),
                                vec![0x51; rng.next_usize(20)],
                                height,
                                true,
                                next_out,
                            );
                            next_out += 1;
                            live_model.insert(cand, replacement.clone());
                            overwritten.push(super::OverwrittenCoin {
                                outpoint: cand,
                                previous: prev,
                                replacement,
                            });
                        }
                    }

                    let create_n = rng.next_usize(4) + 1;
                    let mut created = Vec::new();
                    for idx in 0..create_n {
                        let op = make_outpoint(next_tag, u32::try_from(idx).unwrap());
                        next_tag += 1;
                        touched.insert(op);
                        all_ops.push(op);
                        let coin = make_coin(
                            i64::try_from(rng.next_u64() % 500_000).unwrap(),
                            vec![0x51; rng.next_usize(24)],
                            height,
                            idx == 0,
                            next_out,
                        );
                        next_out += 1;
                        live_model.insert(op, coin.clone());
                        created.push((op, coin));
                    }

                    let undo = forest.apply_block(super::BlockChanges {
                        created,
                        spent,
                        overwritten,
                    });
                    undo_stack.push((undo, prev_live));
                } else if action < 68 {
                    let rep = forest.flush_step().unwrap();
                    if rep.flushed_entries > 0 {
                        if forest.nursery().is_empty() {
                            durable_model = live_model.clone();
                        } else {
                            let rebooted = shared.disk().reboot();
                            let probe = super::CoinForest::open(
                                crate::storage::test_support::SharedSimStorage::new(rebooted),
                                file,
                                capacity,
                                cfg,
                            )
                            .unwrap();
                            durable_model.clear();
                            for &op in &all_ops {
                                if let Some(coin) = probe.get(op).unwrap() {
                                    durable_model.insert(op, coin);
                                }
                            }
                            assert_no_block_leaks(&probe);
                        }
                        assert_no_block_leaks(&forest);
                    }
                } else if action < 85 {
                    let rep = forest.compact_step().unwrap();
                    if rep.compacted {
                        assert_no_block_leaks(&forest);
                    }
                } else if action < 93 {
                    if let Some((undo, prev_live)) = undo_stack.pop() {
                        forest.disconnect_block(undo);
                        live_model = prev_live;
                        height -= 1;
                    }
                } else {
                    let rebooted = shared.disk().reboot();
                    shared = crate::storage::test_support::SharedSimStorage::new(rebooted);
                    forest = super::CoinForest::open(shared.clone(), file, capacity, cfg).unwrap();
                    live_model = durable_model.clone();
                    undo_stack.clear();
                    assert_no_block_leaks(&forest);
                }

                assert_forest_matches_model(&forest, &live_model, &all_ops);
            }
            assert_scrub_clean(&forest);
        }
    }

    #[test]
    fn single_block_split_budgets_the_whole_source_but_reports_only_the_merged_prefix() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 64;
        let coin = make_coin(100, vec![0x51], 1, false, 1);
        let entry_bytes = super::encoded_coin_entry_size(&coin);
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 4096,
            compaction_bytes_max: super::usize_to_u64(4 * entry_bytes),
            target_table_bytes: entry_bytes,
            l0_tables_max: 1,
            l1_bytes_max: 10_000,
            level_size_multiplier: 2,
        };
        let mut forest =
            super::CoinForest::open(crate::grid::sim::SimStorage::new(), file, capacity, cfg)
                .unwrap();
        let mut keys = [1, 2, 3, 4, 5, 6].map(|tag| make_outpoint(tag, 0));
        keys.sort();
        let flush = |forest: &mut super::CoinForest<_>, indices: &[usize]| {
            forest.apply_block(super::BlockChanges {
                created: indices.iter().map(|&i| (keys[i], coin.clone())).collect(),
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            assert_eq!(forest.flush_step().unwrap().flushed_entries, indices.len());
        };
        flush(&mut forest, &[1, 2, 3]);
        flush(&mut forest, &[0, 4]);
        assert_eq!(forest.compact_step().unwrap().output_tables, 3);
        flush(&mut forest, &[5]);

        let (manifest, report) =
            super::fuzz::external_compaction(&forest, file, capacity, cfg, None)
                .unwrap()
                .unwrap();
        assert_eq!(report.input_tables, 3);
        assert_eq!(report.input_bytes, super::usize_to_u64(3 * entry_bytes));
        assert_eq!(forest.compact_step().unwrap(), report);
        assert_eq!(forest.manifest(), &manifest);
        for key in keys {
            assert_eq!(forest.get(key).unwrap().as_ref(), Some(&coin));
        }
    }

    #[test]
    fn compaction_splits_wide_source_table_under_byte_bound_and_rolls_back_on_error() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 128u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 128,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 450,
            target_table_bytes: 160,
            l0_tables_max: 1,
            l1_bytes_max: 10_000,
            level_size_multiplier: 4,
        };
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut forest = super::CoinForest::open(shared.clone(), file, capacity, cfg).unwrap();

        let mut ops: Vec<crate::transaction::NonNullOutPoint> =
            (1..=20u64).map(|tag| make_outpoint(tag, 0)).collect();
        ops.sort();

        let mut model: std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            super::ForestCoin,
        > = std::collections::BTreeMap::new();

        let make_pair = |model: &mut std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            super::ForestCoin,
        >,
                         indices: &[usize],
                         height: u32,
                         base_out: u64| {
            let mut created = Vec::new();
            for (k, &idx) in indices.iter().enumerate() {
                let coin = make_coin(
                    i64::try_from(idx + 1).unwrap() * 100,
                    vec![0x51; 20],
                    height,
                    k == 0,
                    base_out + u64::try_from(k).unwrap(),
                );
                model.insert(ops[idx], coin.clone());
                created.push((ops[idx], coin));
            }
            created
        };

        let b1 = make_pair(&mut model, &[0, 1, 2, 3, 4, 5, 6, 7], 1, 0);
        forest.apply_block(super::BlockChanges {
            created: b1,
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        forest.flush_step().unwrap();

        let b2 = make_pair(&mut model, &[8, 9, 10, 11, 12, 13, 14, 15], 2, 10);
        forest.apply_block(super::BlockChanges {
            created: b2,
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        forest.flush_step().unwrap();
        assert_eq!(forest.needs_compaction(), Some(0));
        while forest.needs_compaction().is_some() {
            forest.compact_step().unwrap();
        }
        assert!(forest.manifest().level(1).len() >= 3);

        let wide = make_pair(&mut model, &[16, 17], 3, 20);
        let wide_span = vec![
            (ops[0], make_coin(9_001, vec![0x52; 20], 3, false, 30)),
            (ops[5], make_coin(9_002, vec![0x52; 20], 3, false, 31)),
            (ops[10], make_coin(9_003, vec![0x52; 20], 3, false, 32)),
            (ops[15], make_coin(9_004, vec![0x52; 20], 3, false, 33)),
        ];
        let overwritten: Vec<super::OverwrittenCoin> = wide_span
            .into_iter()
            .map(|(op, replacement)| {
                let previous = model.insert(op, replacement.clone()).unwrap();
                super::OverwrittenCoin {
                    outpoint: op,
                    previous,
                    replacement,
                }
            })
            .collect();
        forest.apply_block(super::BlockChanges {
            created: wide,
            spent: Vec::new(),
            overwritten,
        });
        forest.flush_step().unwrap();
        while forest.needs_compaction().is_some() {
            forest.compact_step().unwrap();
        }
        assert!(forest.manifest().level(1).len() >= 6);
        assert_eq!(forest.manifest().level(0).len(), 1);

        let b4 = make_pair(&mut model, &[18, 19], 4, 40);
        forest.apply_block(super::BlockChanges {
            created: b4,
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        forest.flush_step().unwrap();
        assert_eq!(forest.manifest().level(0).len(), 2);

        let manifest_before = forest.manifest().clone();
        let alloc_before = forest.grid().free_set().allocated_count();
        shared.disk().set_fail_at(0, std::io::ErrorKind::Other);
        let read_fail = forest.compact_step().unwrap_err();
        shared.disk().clear_fail();
        assert!(matches!(
            read_fail,
            super::ForestError::Grid(crate::grid::GridError::Io(_))
        ));
        assert_eq!(forest.manifest(), &manifest_before);
        assert_eq!(forest.grid().free_set().allocated_count(), alloc_before);

        let step1 = forest.compact_step().unwrap();
        assert!(step1.compacted);
        assert_eq!(step1.source_level, 0);
        assert_eq!(step1.dest_level, 1);
        assert!(step1.input_bytes <= cfg.compaction_bytes_max);
        assert_eq!(forest.manifest().level(0).len(), 2);
        assert_forest_matches_model(&forest, &model, &ops);
        assert_no_block_leaks(&forest);

        let mut steps = 1usize;
        while forest.needs_compaction().is_some() {
            let rep = forest.compact_step().unwrap();
            assert!(rep.compacted);
            assert_forest_matches_model(&forest, &model, &ops);
            assert_no_block_leaks(&forest);
            steps += 1;
            assert!(steps <= 12);
        }
        assert!(steps >= 2);
        assert_forest_matches_model(&forest, &model, &ops);
    }

    #[test]
    fn manifest_load_and_table_meta_cross_checks_reject_every_corruption() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 32u64;

        let mut ops = [
            make_outpoint(1, 0),
            make_outpoint(2, 0),
            make_outpoint(3, 0),
        ];
        ops.sort();

        let valid_table = super::Table::build(vec![
            super::TableEntry::new(ops[0], super::TableValue::Tombstone),
            super::TableEntry::new(ops[2], super::TableValue::Tombstone),
        ])
        .unwrap();
        let mut grid =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, capacity).unwrap();
        let meta = super::write_table_meta_to_grid(&mut grid, 0, &valid_table).unwrap();

        let mut wrong_count_meta = clone_table_meta(&meta);
        wrong_count_meta.entry_count = std::num::NonZeroU32::new(3).unwrap();
        assert_eq!(
            super::lookup_table_on_grid(&grid, &wrong_count_meta, ops[0]).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );
        assert_eq!(
            super::read_table_meta_with_blocks(&grid, &wrong_count_meta).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let mut wrong_bounds_meta = clone_table_meta(&meta);
        wrong_bounds_meta.min_key = ops[1];
        assert_eq!(
            super::lookup_table_on_grid(&grid, &wrong_bounds_meta, ops[1]).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );
        assert_eq!(
            super::read_table_meta_with_blocks(&grid, &wrong_bounds_meta).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let mut scratch = crate::storage::AlignedSectorBuf::new(crate::grid::BLOCK_SECTORS);
        for (wrong_max, targets) in [
            (ops[0], vec![ops[0]]),
            (ops[1], vec![ops[1]]),
            (ops[1], vec![ops[0], ops[1]]),
        ] {
            let mut wrong_max_meta = clone_table_meta(&meta);
            wrong_max_meta.max_key = wrong_max;
            let expectation =
                super::resolve_table_data_block_expectation(&wrong_max_meta, targets[0])
                    .unwrap()
                    .unwrap();
            assert_eq!(
                super::lookup_targets_in_table_data_block_on_grid(
                    &grid,
                    expectation,
                    &targets,
                    &mut scratch
                ),
                Err(super::ForestError::Corrupt(
                    super::ForestCorruptReason::TableDataBoundsMismatch
                ))
            );
        }

        let indexed_table = make_sorted_table(500, 14, 6_000, false);
        let indexed_meta = super::write_table_meta_to_grid(&mut grid, 1, &indexed_table).unwrap();
        assert!(indexed_meta.is_indexed());

        let mut idx_wrong_count = clone_table_meta(&indexed_meta);
        idx_wrong_count.entry_count =
            std::num::NonZeroU32::new(indexed_meta.entry_count() + 1).unwrap();
        assert_eq!(
            super::lookup_table_on_grid(&grid, &idx_wrong_count, indexed_meta.min_key()).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );
        assert_eq!(
            super::read_table_meta_with_blocks(&grid, &idx_wrong_count).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let mut idx_wrong_bounds = clone_table_meta(&indexed_meta);
        idx_wrong_bounds.min_key = ops[0];
        assert_eq!(
            super::lookup_table_on_grid(&grid, &idx_wrong_bounds, indexed_meta.max_key()).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );
        assert_eq!(
            super::read_table_meta_with_blocks(&grid, &idx_wrong_bounds).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let mut unalloc_manifest = super::LevelManifest::empty();
        unalloc_manifest.next_table_id = 1;
        let mut unalloc_meta = clone_table_meta(&meta);
        unalloc_meta.storage = super::TableMetaStorage::SingleBlock {
            root: crate::grid::BlockPointer {
                address: crate::grid::BlockAddress::new(capacity).unwrap(),
                checksum: meta.root().checksum,
            },
        };
        std::sync::Arc::make_mut(&mut unalloc_manifest.levels[0])
            .push(std::sync::Arc::new(unalloc_meta));
        let unalloc_payload = unalloc_manifest.encode_payload().unwrap();
        let (unalloc_root, _) =
            super::write_manifest_payload_to_grid(&mut grid, &unalloc_payload).unwrap();
        grid.checkpoint(Some(unalloc_root)).unwrap();
        assert_eq!(
            super::load_manifest_from_grid(&grid).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestUnallocatedBlock
            ))
        );

        let mut dup_block_manifest = super::LevelManifest::empty();
        dup_block_manifest.next_table_id = 1;
        let mut dup_meta = clone_table_meta(&meta);
        dup_meta.filter_blocks = vec![dup_meta.root()];
        std::sync::Arc::make_mut(&mut dup_block_manifest.levels[0])
            .push(std::sync::Arc::new(dup_meta));
        let dup_payload = dup_block_manifest.encode_payload().unwrap();
        let (dup_root, _) = super::write_manifest_payload_to_grid(&mut grid, &dup_payload).unwrap();
        grid.checkpoint(Some(dup_root)).unwrap();
        assert_eq!(
            super::load_manifest_from_grid(&grid).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestDuplicateBlock
            ))
        );

        let wrong_filter = super::BinaryFuse8::build(&[super::outpoint_key_hash(ops[1])]).unwrap();
        let (wf_len, wf_ptrs) = super::write_filter_to_grid(&mut grid, &wrong_filter).unwrap();
        let mut mismatch_manifest = super::LevelManifest::empty();
        mismatch_manifest.next_table_id = 1;
        let mut mismatch_meta = clone_table_meta(&meta);
        mismatch_meta.filter_len = wf_len;
        mismatch_meta.filter_blocks = wf_ptrs;
        std::sync::Arc::make_mut(&mut mismatch_manifest.levels[0])
            .push(std::sync::Arc::new(mismatch_meta));
        let mismatch_payload = mismatch_manifest.encode_payload().unwrap();
        let (mismatch_root, _) =
            super::write_manifest_payload_to_grid(&mut grid, &mismatch_payload).unwrap();
        grid.checkpoint(Some(mismatch_root)).unwrap();
        assert_eq!(
            super::load_manifest_from_grid(&grid).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::FilterMismatch
            ))
        );

        let mut encoded_meta = Vec::new();
        meta.encode_record(&mut encoded_meta).unwrap();
        let mut bad_indexed_flag = encoded_meta.clone();
        bad_indexed_flag[48] = 2;
        assert_eq!(
            super::decode_raw_table_meta(&mut bad_indexed_flag.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut bad_data_blocks = encoded_meta.clone();
        bad_data_blocks[49..53].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut bad_data_blocks.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut bad_entry_zero = encoded_meta.clone();
        bad_entry_zero[53..57].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut bad_entry_zero.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut bad_single_key = encoded_meta.clone();
        bad_single_key[53..57].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut bad_single_key.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut bad_byte_size = encoded_meta.clone();
        bad_byte_size[57..65].copy_from_slice(&10u64.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut bad_byte_size.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut truncated_meta = encoded_meta;
        truncated_meta.pop();
        assert_eq!(
            super::decode_raw_table_meta(&mut truncated_meta.as_slice()),
            Err(super::ForestCorruptReason::ManifestTruncated)
        );
    }

    #[test]
    fn boundary_and_exact_invariant_checks_for_forest_codecs_and_compaction() {
        let mut ops: Vec<crate::transaction::NonNullOutPoint> =
            (1..=12u64).map(|tag| make_outpoint(tag, 0)).collect();
        ops.sort();

        for script_len in [0usize, 10, 300] {
            let coin = make_coin(1_000, vec![0x51; script_len], 5, false, 7);
            let entry = super::TableEntry::new(ops[0], super::TableValue::Coin(coin));
            let mut buf = Vec::new();
            super::encode_table_entry(&entry, &mut buf);
            assert_eq!(super::encoded_table_entry_size(&entry), buf.len());
        }
        let tomb = super::TableEntry::new(ops[0], super::TableValue::Tombstone);
        let mut tomb_buf = Vec::new();
        super::encode_table_entry(&tomb, &mut tomb_buf);
        assert_eq!(super::encoded_table_entry_size(&tomb), tomb_buf.len());

        let mut nursery = super::Nursery::new(10_000);
        let c0 = make_coin(100, vec![0x51; 4], 1, true, 0);
        let c1 = make_coin(200, vec![0x51; 4], 1, false, 1);
        let c2 = make_coin(300, vec![0x51; 4], 2, false, 2);
        nursery.apply_block(super::BlockChanges {
            created: vec![(ops[0], c0.clone()), (ops[1], c1.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        nursery.apply_block(super::BlockChanges {
            created: vec![(ops[2], c2.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        assert!(
            nursery
                .plan_flush_batch(0, super::TABLE_ENTRIES_MAX)
                .is_none()
        );
        let exact_two = c0.memory_bytes() + c1.memory_bytes();
        let plan_exact = nursery
            .plan_flush_batch(exact_two, super::TABLE_ENTRIES_MAX)
            .unwrap();
        assert_eq!(plan_exact.entries.len(), 2);
        assert_eq!(plan_exact.exact_bytes, exact_two);
        let plan_cap_entries = nursery.plan_flush_batch(usize::MAX, 2).unwrap();
        assert_eq!(plan_cap_entries.entries.len(), 2);

        let exact_entries_budget = crate::grid::BLOCK_PAYLOAD_MAX
            - super::TABLE_DATA_HEADER_SIZE
            - super::table_data_v2_trailer_len(1);
        let script_big = 9_000usize;
        let big_coin_size = super::encoded_table_entry_size(&super::TableEntry::new(
            ops[0],
            super::TableValue::Coin(make_coin(1, vec![0x51; script_big], 1, false, 0)),
        ));
        let full_count = exact_entries_budget / big_coin_size;
        assert!(full_count < super::TABLE_DATA_RESTART_INTERVAL);
        let remainder = exact_entries_budget - full_count * big_coin_size;
        assert!(remainder >= 60);
        let mut exact_block_entries = Vec::new();
        for (i, &op) in ops.iter().enumerate().take(full_count) {
            exact_block_entries.push(super::TableEntry::new(
                op,
                super::TableValue::Coin(make_coin(
                    1,
                    vec![0x51; script_big],
                    1,
                    false,
                    u64::try_from(i).unwrap(),
                )),
            ));
        }
        let filler_script_len =
            remainder - (super::OUTPOINT_ENCODED_SIZE + 1 + super::COIN_FIXED_ENCODED_SIZE + 3);
        let filler_entry = super::TableEntry::new(
            ops[full_count],
            super::TableValue::Coin(make_coin(1, vec![0x51; filler_script_len], 1, false, 99)),
        );
        assert_eq!(
            full_count * big_coin_size + super::encoded_table_entry_size(&filler_entry),
            exact_entries_budget
        );
        exact_block_entries.push(filler_entry);
        let exact_encoded = super::encode_table_data_block(&exact_block_entries).unwrap();
        assert_eq!(exact_encoded.len(), crate::grid::BLOCK_PAYLOAD_MAX);
        let (exact_ranges, exact_bytes) = super::partition_entries_for_blocks(&exact_block_entries);
        assert_eq!(exact_ranges.len(), 1);
        assert_eq!(exact_bytes, u64::try_from(exact_entries_budget).unwrap());

        let mut over_block_entries = exact_block_entries;
        over_block_entries.push(super::TableEntry::new(
            ops[full_count + 1],
            super::TableValue::Tombstone,
        ));
        assert_eq!(
            super::encode_table_data_block(&over_block_entries),
            Err(super::ForestError::TableTooLarge)
        );
        let (split_ranges, _) = super::partition_entries_for_blocks(&over_block_entries);
        assert_eq!(split_ranges.len(), 2);

        let max_block_entries_u32 = u32::try_from(super::TABLE_DATA_ENTRIES_MAX).unwrap();
        let mut max_entries_data = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut max_entries_data);
        super::GRID_FORMAT_VERSION.encode(&mut max_entries_data);
        max_block_entries_u32.encode(&mut max_entries_data);
        assert_eq!(
            super::decode_table_data_block(&max_entries_data),
            Err(super::ForestCorruptReason::TableDataTruncated)
        );
        let mut over_entries_data = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut over_entries_data);
        super::GRID_FORMAT_VERSION.encode(&mut over_entries_data);
        (max_block_entries_u32 + 1).encode(&mut over_entries_data);
        assert_eq!(
            super::decode_table_data_block(&over_entries_data),
            Err(super::ForestCorruptReason::TableDataHeader)
        );

        let max_two_chunk_entries = max_block_entries_u32 * 2;
        let mut max_entries_index = Vec::new();
        super::TABLE_INDEX_MAGIC.encode(&mut max_entries_index);
        super::GRID_FORMAT_VERSION.encode(&mut max_entries_index);
        max_two_chunk_entries.encode(&mut max_entries_index);
        2u32.encode(&mut max_entries_index);
        assert_eq!(
            super::TableIndex::decode(&max_entries_index),
            Err(super::ForestCorruptReason::TableIndexLength)
        );
        let mut over_entries_index = Vec::new();
        super::TABLE_INDEX_MAGIC.encode(&mut over_entries_index);
        super::GRID_FORMAT_VERSION.encode(&mut over_entries_index);
        (max_two_chunk_entries + 1).encode(&mut over_entries_index);
        2u32.encode(&mut over_entries_index);
        assert_eq!(
            super::TableIndex::decode(&over_entries_index),
            Err(super::ForestCorruptReason::TableIndexHeader)
        );

        assert_eq!(
            super::validate_table_index_chunk_count(1),
            Err(super::ForestError::TableTooLarge)
        );
        assert_eq!(super::validate_table_index_chunk_count(2), Ok(2));
        assert_eq!(
            super::validate_table_index_chunk_count(super::TABLE_INDEX_CHUNKS_MAX),
            Ok(u32::try_from(super::TABLE_INDEX_CHUNKS_MAX).unwrap())
        );
        assert_eq!(
            super::validate_table_index_chunk_count(super::TABLE_INDEX_CHUNKS_MAX + 1),
            Err(super::ForestError::TableTooLarge)
        );
        assert_eq!(
            super::validate_manifest_chunk_count(1),
            Err(super::ForestError::ManifestTooLarge)
        );
        assert_eq!(super::validate_manifest_chunk_count(2), Ok(2));
        assert_eq!(
            super::validate_manifest_chunk_count(super::MANIFEST_INDEX_CHUNKS_MAX),
            Ok(u32::try_from(super::MANIFEST_INDEX_CHUNKS_MAX).unwrap())
        );
        assert_eq!(
            super::validate_manifest_chunk_count(super::MANIFEST_INDEX_CHUNKS_MAX + 1),
            Err(super::ForestError::ManifestTooLarge)
        );

        let file = crate::storage::FileId::Reorg;
        let capacity = 48u64;
        let mut grid =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, capacity).unwrap();

        let empty_filter = super::BinaryFuse8::build(&[]).unwrap();
        let (empty_flen, empty_fptrs) =
            super::write_filter_to_grid(&mut grid, &empty_filter).unwrap();
        assert_eq!(
            empty_flen,
            u32::try_from(super::FILTER_HEADER_SIZE).unwrap()
        );
        assert_eq!(
            super::read_filter_from_grid(&grid, empty_flen, &empty_fptrs),
            Ok(empty_filter.clone())
        );
        assert_eq!(
            super::read_filter_from_grid(&grid, 8, &empty_fptrs).map_err(super::ForestError::from),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::FilterChunkLength
            ))
        );

        let multi_table = make_sorted_table(700, 14, 6_000, false);
        let multi_meta = super::write_table_meta_to_grid(&mut grid, 2, &multi_table).unwrap();
        assert_eq!(multi_meta.id(), 2);
        assert!(multi_meta.byte_size() > 50_000);
        let mut encoded_multi_meta = Vec::new();
        multi_meta.encode_record(&mut encoded_multi_meta).unwrap();
        let decoded_multi_raw =
            super::decode_raw_table_meta(&mut encoded_multi_meta.as_slice()).unwrap();
        assert!(decoded_multi_raw.storage.is_indexed());
        assert_eq!(
            decoded_multi_raw.storage.data_block_count(),
            multi_meta.data_block_count()
        );

        let mut indexed_entry_lt_blocks = encoded_multi_meta.clone();
        indexed_entry_lt_blocks[53..57].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut indexed_entry_lt_blocks.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut indexed_too_few_blocks = encoded_multi_meta.clone();
        indexed_too_few_blocks[49..53].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut indexed_too_few_blocks.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut two_entries_same_key = encoded_multi_meta.clone();
        two_entries_same_key[48] = 0;
        two_entries_same_key[49..53].copy_from_slice(&1u32.to_le_bytes());
        two_entries_same_key[53..57].copy_from_slice(&2u32.to_le_bytes());
        let min_bytes = two_entries_same_key[65..101].to_vec();
        two_entries_same_key[101..137].copy_from_slice(&min_bytes);
        assert_eq!(
            super::decode_raw_table_meta(&mut two_entries_same_key.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut bad_filter_len_small = encoded_multi_meta.clone();
        bad_filter_len_small[137..141].copy_from_slice(&8u32.to_le_bytes());
        bad_filter_len_small[141..145].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut bad_filter_len_small.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut bad_filter_cnt_zero = encoded_multi_meta.clone();
        bad_filter_cnt_zero[137..141].copy_from_slice(&16u32.to_le_bytes());
        bad_filter_cnt_zero[141..145].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut bad_filter_cnt_zero.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut bad_filter_cnt_two = encoded_multi_meta.clone();
        bad_filter_cnt_two[137..141].copy_from_slice(&16u32.to_le_bytes());
        bad_filter_cnt_two[141..145].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut bad_filter_cnt_two.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let truncated_filter_ptrs = &encoded_multi_meta[..145 + 10];
        assert_eq!(
            super::decode_raw_table_meta(&mut &truncated_filter_ptrs[..]),
            Err(super::ForestCorruptReason::ManifestTruncated)
        );

        let mut trunc_manifest = Vec::new();
        super::MANIFEST_MAGIC.encode(&mut trunc_manifest);
        super::GRID_FORMAT_VERSION.encode(&mut trunc_manifest);
        1u64.encode(&mut trunc_manifest);
        u32::try_from(super::FOREST_LEVELS_COUNT)
            .unwrap()
            .encode(&mut trunc_manifest);
        1u32.encode(&mut trunc_manifest);
        trunc_manifest.extend_from_slice(&[0u8; 10]);
        assert_eq!(
            super::decode_raw_manifest(&trunc_manifest),
            Err(super::ForestCorruptReason::ManifestTruncated)
        );

        assert_eq!(super::decoded_record_capacity(10, 0, 40), 0);
        assert_eq!(super::decoded_record_capacity(10, 39, 40), 0);
        assert_eq!(super::decoded_record_capacity(10, 40, 40), 1);
        assert_eq!(super::decoded_record_capacity(10, 80, 40), 2);
        assert_eq!(super::decoded_record_capacity(2, 1_000, 40), 2);

        let mut bad_m_idx_count_mismatch = Vec::new();
        super::MANIFEST_INDEX_MAGIC.encode(&mut bad_m_idx_count_mismatch);
        super::GRID_FORMAT_VERSION.encode(&mut bad_m_idx_count_mismatch);
        u64::try_from(crate::grid::BLOCK_PAYLOAD_MAX)
            .unwrap()
            .encode(&mut bad_m_idx_count_mismatch);
        2u32.encode(&mut bad_m_idx_count_mismatch);
        super::encode_block_pointer(multi_meta.root(), &mut bad_m_idx_count_mismatch);
        super::encode_block_pointer(multi_meta.filter_blocks()[0], &mut bad_m_idx_count_mismatch);
        let p_bad_m_idx_cnt = grid
            .write_block(
                crate::grid::UserBlockKind::Manifest,
                &bad_m_idx_count_mismatch,
            )
            .unwrap();
        assert_eq!(
            super::read_manifest_payload_from_grid(&grid, p_bad_m_idx_cnt),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestIndexLength
            ))
        );
        let mut bad_m_idx_wrong_chunks = Vec::new();
        super::MANIFEST_INDEX_MAGIC.encode(&mut bad_m_idx_wrong_chunks);
        super::GRID_FORMAT_VERSION.encode(&mut bad_m_idx_wrong_chunks);
        u64::try_from(crate::grid::BLOCK_PAYLOAD_MAX + 1)
            .unwrap()
            .encode(&mut bad_m_idx_wrong_chunks);
        3u32.encode(&mut bad_m_idx_wrong_chunks);
        super::encode_block_pointer(multi_meta.root(), &mut bad_m_idx_wrong_chunks);
        super::encode_block_pointer(multi_meta.filter_blocks()[0], &mut bad_m_idx_wrong_chunks);
        super::encode_block_pointer(p_bad_m_idx_cnt, &mut bad_m_idx_wrong_chunks);
        let p_bad_m_idx_wrong = grid
            .write_block(
                crate::grid::UserBlockKind::Manifest,
                &bad_m_idx_wrong_chunks,
            )
            .unwrap();
        assert_eq!(
            super::read_manifest_payload_from_grid(&grid, p_bad_m_idx_wrong),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestIndexLength
            ))
        );

        let make_m_chunk = |ver: u32, idx: u32, cnt: u32, len: usize| {
            let mut b = Vec::new();
            super::MANIFEST_CHUNK_MAGIC.encode(&mut b);
            ver.encode(&mut b);
            idx.encode(&mut b);
            cnt.encode(&mut b);
            b.resize(super::MANIFEST_CHUNK_HEADER_SIZE + len, 0xaa);
            b
        };
        let p_good_c1 = grid
            .write_block(
                crate::grid::UserBlockKind::Manifest,
                &make_m_chunk(1, 1, 2, 100),
            )
            .unwrap();
        for bad_chunk in [
            make_m_chunk(2, 0, 2, super::MANIFEST_CHUNK_DATA_MAX),
            make_m_chunk(1, 1, 2, super::MANIFEST_CHUNK_DATA_MAX),
            make_m_chunk(1, 0, 3, super::MANIFEST_CHUNK_DATA_MAX),
        ] {
            let p_bad = grid
                .write_block(crate::grid::UserBlockKind::Manifest, &bad_chunk)
                .unwrap();
            let mut idx_buf = Vec::new();
            super::MANIFEST_INDEX_MAGIC.encode(&mut idx_buf);
            super::GRID_FORMAT_VERSION.encode(&mut idx_buf);
            u64::try_from(super::MANIFEST_CHUNK_DATA_MAX + 100)
                .unwrap()
                .encode(&mut idx_buf);
            2u32.encode(&mut idx_buf);
            super::encode_block_pointer(p_bad, &mut idx_buf);
            super::encode_block_pointer(p_good_c1, &mut idx_buf);
            let p_idx = grid
                .write_block(crate::grid::UserBlockKind::Manifest, &idx_buf)
                .unwrap();
            assert_eq!(
                super::read_manifest_payload_from_grid(&grid, p_idx),
                Err(super::ForestError::Corrupt(
                    super::ForestCorruptReason::ManifestChunkHeader
                ))
            );
        }

        let two_entry_table = super::Table::build(vec![
            super::TableEntry::new(ops[0], super::TableValue::Tombstone),
            super::TableEntry::new(ops[2], super::TableValue::Tombstone),
        ])
        .unwrap();
        let two_meta = super::write_table_meta_to_grid(&mut grid, 0, &two_entry_table).unwrap();
        for bad_filter in [
            empty_filter,
            super::BinaryFuse8::build(&[super::outpoint_key_hash(ops[0])]).unwrap(),
            super::BinaryFuse8::build(&[super::outpoint_key_hash(ops[2])]).unwrap(),
        ] {
            let (bf_len, bf_ptrs) = super::write_filter_to_grid(&mut grid, &bad_filter).unwrap();
            let mut m = super::LevelManifest::empty();
            m.next_table_id = 1;
            let mut tm = clone_table_meta(&two_meta);
            tm.filter_len = bf_len;
            tm.filter_blocks = bf_ptrs;
            std::sync::Arc::make_mut(&mut m.levels[0]).push(std::sync::Arc::new(tm));
            let mp = m.encode_payload().unwrap();
            let (mr, _) = super::write_manifest_payload_to_grid(&mut grid, &mp).unwrap();
            grid.checkpoint(Some(mr)).unwrap();
            assert_eq!(
                super::load_manifest_from_grid(&grid).err(),
                Some(super::ForestError::Corrupt(
                    super::ForestCorruptReason::FilterMismatch
                ))
            );
        }

        let idx_payload = grid
            .read_block(multi_meta.root(), crate::grid::UserBlockKind::TableIndex)
            .unwrap();
        let decoded_idx = super::TableIndex::decode(&idx_payload).unwrap();
        let chunk0_last = decoded_idx.chunks[0].last_key;
        let lookup_last = super::lookup_table_on_grid(&grid, &multi_meta, chunk0_last).unwrap();
        assert!(matches!(lookup_last, super::OwnedTableLookup::Coin(_)));
        let past_max = crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xff; 32]),
            vout: u32::MAX,
        })
        .unwrap();
        assert!(past_max > multi_meta.max_key());
        assert!(matches!(
            super::lookup_table_on_grid(&grid, &multi_meta, past_max).unwrap(),
            super::OwnedTableLookup::Miss
        ));

        let mut wrong_max_meta = clone_table_meta(&multi_meta);
        wrong_max_meta.max_key = ops[0];
        assert_eq!(
            super::read_table_meta_with_blocks(&grid, &wrong_max_meta).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let d0 = super::encode_table_data_block(&[super::TableEntry::new(
            ops[1],
            super::TableValue::Tombstone,
        )])
        .unwrap();
        let d1 = super::encode_table_data_block(&[super::TableEntry::new(
            ops[2],
            super::TableValue::Tombstone,
        )])
        .unwrap();
        let pd0 = grid
            .write_block(crate::grid::UserBlockKind::TableData, &d0)
            .unwrap();
        let pd1 = grid
            .write_block(crate::grid::UserBlockKind::TableData, &d1)
            .unwrap();
        let bad_first_idx = super::TableIndex {
            total_entries: 2,
            min_key: ops[0],
            chunks: vec![
                super::TableIndexChunk {
                    last_key: ops[1],
                    pointer: pd0,
                },
                super::TableIndexChunk {
                    last_key: ops[2],
                    pointer: pd1,
                },
            ],
        };
        let p_bf_idx = grid
            .write_block(
                crate::grid::UserBlockKind::TableIndex,
                &bad_first_idx.encode().unwrap(),
            )
            .unwrap();
        let bad_first_meta = super::TableMeta {
            id: 9,
            storage: super::TableMetaStorage::Indexed {
                index_root: p_bf_idx,
                index: std::sync::Arc::new(bad_first_idx),
            },
            entry_count: std::num::NonZeroU32::new(2).unwrap(),
            byte_size: 74,
            min_key: ops[0],
            max_key: ops[2],
            filter_len: multi_meta.filter_len,
            filter_blocks: multi_meta.filter_blocks.clone(),
            filter: multi_meta.filter().clone(),
        };
        assert_eq!(
            super::lookup_table_on_grid(&grid, &bad_first_meta, ops[0]).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let d1_unsorted = super::encode_table_data_block(&[
            super::TableEntry::new(ops[0], super::TableValue::Tombstone),
            super::TableEntry::new(ops[2], super::TableValue::Tombstone),
        ])
        .unwrap();
        let pd1_unsorted = grid
            .write_block(crate::grid::UserBlockKind::TableData, &d1_unsorted)
            .unwrap();
        let bad_second_idx = super::TableIndex {
            total_entries: 3,
            min_key: ops[1],
            chunks: vec![
                super::TableIndexChunk {
                    last_key: ops[1],
                    pointer: pd0,
                },
                super::TableIndexChunk {
                    last_key: ops[2],
                    pointer: pd1_unsorted,
                },
            ],
        };
        let p_bs_idx = grid
            .write_block(
                crate::grid::UserBlockKind::TableIndex,
                &bad_second_idx.encode().unwrap(),
            )
            .unwrap();
        let bad_second_meta = super::TableMeta {
            id: 10,
            storage: super::TableMetaStorage::Indexed {
                index_root: p_bs_idx,
                index: std::sync::Arc::new(bad_second_idx),
            },
            entry_count: std::num::NonZeroU32::new(3).unwrap(),
            byte_size: 111,
            min_key: ops[1],
            max_key: ops[2],
            filter_len: multi_meta.filter_len,
            filter_blocks: multi_meta.filter_blocks.clone(),
            filter: multi_meta.filter().clone(),
        };
        assert_eq!(
            super::lookup_table_on_grid(&grid, &bad_second_meta, ops[2]).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataUnsorted
            ))
        );

        let split_three = super::Table::build(vec![
            super::TableEntry::new(ops[0], super::TableValue::Tombstone),
            super::TableEntry::new(ops[1], super::TableValue::Tombstone),
            super::TableEntry::new(ops[2], super::TableValue::Tombstone),
        ])
        .unwrap();
        let two_tomb_bytes = super::TABLE_ENTRY_ENCODED_SIZE_MIN * 2;
        assert_eq!(
            super::split_table_by_target_bytes(split_three.clone(), two_tomb_bytes)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            super::split_table_by_target_bytes(split_three, two_tomb_bytes - 1)
                .unwrap()
                .len(),
            3
        );

        let make_dummy_meta = |id: u64, min_k, max_k, byte_size: u64| {
            std::sync::Arc::new(super::TableMeta {
                id,
                storage: super::TableMetaStorage::SingleBlock {
                    root: multi_meta.root(),
                },
                entry_count: std::num::NonZeroU32::new(1).unwrap(),
                byte_size,
                min_key: min_k,
                max_key: max_k,
                filter_len: multi_meta.filter_len,
                filter_blocks: multi_meta.filter_blocks.clone(),
                filter: multi_meta.filter().clone(),
            })
        };

        for tables_count in 0..=4usize {
            let level: Vec<_> = (0..tables_count)
                .map(|index| make_dummy_meta(0, ops[index * 2], ops[index * 2 + 1], 1))
                .collect();
            for &outpoint in &ops {
                let expected = level.partition_point(|table| table.max_key < outpoint);
                for table_index in 0..=expected {
                    assert_eq!(
                        super::advance_level_table_index(&level, table_index, outpoint),
                        expected
                    );
                }
            }
        }

        let mut overlap_manifest = super::LevelManifest::empty();
        overlap_manifest.next_table_id = 5;
        std::sync::Arc::make_mut(&mut overlap_manifest.levels[1])
            .push(make_dummy_meta(0, ops[2], ops[4], 100));
        std::sync::Arc::make_mut(&mut overlap_manifest.levels[2])
            .push(make_dummy_meta(1, ops[6], ops[8], 200));
        assert_eq!(overlap_manifest.next_table_id(), 5);
        assert_eq!(overlap_manifest.table_count(), 2);
        assert_eq!(overlap_manifest.total_bytes(), 300);
        assert!(!overlap_manifest.has_overlap_below(0, ops[0], ops[1]));
        assert!(overlap_manifest.has_overlap_below(0, ops[1], ops[2]));
        assert!(overlap_manifest.has_overlap_below(0, ops[4], ops[5]));
        assert!(!overlap_manifest.has_overlap_below(0, ops[5], ops[5]));
        assert!(overlap_manifest.has_overlap_below(0, ops[5], ops[6]));
        assert!(!overlap_manifest.has_overlap_below(1, ops[2], ops[4]));
        assert!(overlap_manifest.has_overlap_below(1, ops[6], ops[7]));
        assert!(!overlap_manifest.has_overlap_below(2, ops[6], ops[8]));

        let l0_three = vec![
            make_dummy_meta(2, ops[0], ops[1], 100),
            make_dummy_meta(1, ops[2], ops[3], 100),
            make_dummy_meta(0, ops[4], ops[5], 100),
        ];
        assert_eq!(
            super::plan_l0_compaction(&l0_three, &[], 500, 10),
            Some((0..3, 0..0))
        );
        assert_eq!(
            super::plan_l0_compaction(&l0_three, &[], 500, 2),
            Some((1..3, 0..0))
        );
        assert_eq!(
            super::plan_l0_compaction(&l0_three, &[], 200, 10),
            Some((1..3, 0..0))
        );
        assert_eq!(super::plan_l0_compaction(&[], &[], 500, 10), None);

        assert!(!super::should_split_compaction(1, 1, 10_000, 100, 2));
        assert!(!super::should_split_compaction(2, 2, 10_000, 100, 2));
        assert!(!super::should_split_compaction(1, 2, 100, 100, 3));
        assert!(super::should_split_compaction(1, 2, 101, 100, 3));
        assert!(super::should_split_compaction(1, 3, 50, 100, 3));

        let dest_metas = vec![
            make_dummy_meta(10, ops[0], ops[1], 100),
            make_dummy_meta(11, ops[2], ops[3], 100),
            make_dummy_meta(12, ops[4], ops[5], 100),
        ];
        let source_key_sets: [&[usize]; 4] = [&[0, 2, 4], &[1], &[0, 1, 3], &[1, 3, 5, 6]];
        for key_set in source_key_sets {
            let source_entries: Vec<_> = key_set
                .iter()
                .map(|&index| super::TableEntry::new(ops[index], super::TableValue::Tombstone))
                .collect();
            let (counting_split, split_reads) =
                CountingStorage::new(crate::grid::sim::SimStorage::new());
            let mut split_grid =
                crate::grid::Grid::open(counting_split, crate::storage::FileId::UtxoGrid, 64)
                    .unwrap();
            let source_table = super::Table::build(source_entries.clone()).unwrap();
            let source_meta =
                super::write_table_meta_to_grid(&mut split_grid, 0, &source_table).unwrap();
            split_reads.store(0, std::sync::atomic::Ordering::SeqCst);
            let prepared = super::prepare_input_table(&source_meta).unwrap();
            assert_eq!(split_reads.load(std::sync::atomic::Ordering::SeqCst), 0);
            for dest_tables_max in 1..=4usize {
                for bytes_max in 1..=500u64 {
                    let plan = super::plan_source_split_from_prepared(
                        &prepared,
                        &dest_metas,
                        bytes_max,
                        dest_tables_max,
                    );
                    let expected_dest_count = (1..=dest_metas.len().min(dest_tables_max))
                        .take_while(|&count| {
                            count == 1
                                || source_meta.byte_size
                                    + dest_metas[..count].iter().map(|d| d.byte_size).sum::<u64>()
                                    <= bytes_max
                        })
                        .last()
                        .unwrap();
                    assert_eq!(plan.dest_count, expected_dest_count);
                    assert_eq!(
                        plan.max_key_limit,
                        dest_metas[expected_dest_count - 1].max_key
                    );
                    assert_eq!(plan.merge_source_bytes_upper, source_meta.byte_size);
                    assert_eq!(plan.merge_source_entries_upper, source_entries.len());
                    if plan.max_key_limit < source_meta.max_key {
                        assert_eq!(
                            plan.remainder,
                            Some(super::SourceRemainderUpperBound {
                                bytes_upper: source_meta.byte_size,
                                entries_upper: source_entries.len() - 1,
                            })
                        );
                    } else {
                        assert_eq!(plan.remainder, None);
                    }
                }
            }
            assert_eq!(split_reads.load(std::sync::atomic::Ordering::SeqCst), 0);
        }

        let cfg_exact = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 4_096,
            target_table_bytes: 4_096,
            l0_tables_max: 4,
            l1_bytes_max: 200,
            level_size_multiplier: 2,
        };
        let (counting, reads) =
            CountingStorage::new(crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            ));
        let mut exact_forest = super::CoinForest::open(counting, file, 64, cfg_exact).unwrap();
        std::sync::Arc::make_mut(&mut exact_forest.manifest.levels[1])
            .push(make_dummy_meta(0, ops[0], ops[1], 100));
        std::sync::Arc::make_mut(&mut exact_forest.manifest.levels[1])
            .push(make_dummy_meta(1, ops[2], ops[3], 100));
        assert_eq!(exact_forest.needs_compaction(), None);
        std::sync::Arc::make_mut(&mut exact_forest.manifest.levels[1])[1] =
            make_dummy_meta(1, ops[2], ops[3], 101);
        assert_eq!(exact_forest.needs_compaction(), Some(1));
        std::sync::Arc::make_mut(&mut exact_forest.manifest.levels[1])[1] =
            make_dummy_meta(1, ops[2], ops[3], 500);
        assert_eq!(exact_forest.needs_compaction(), Some(1));
        assert_eq!(exact_forest.plan_compaction(1), Some((0..1, 0..0)));
        std::sync::Arc::make_mut(&mut exact_forest.manifest.levels[2])
            .push(make_dummy_meta(2, ops[0], ops[1], 400));
        assert_eq!(exact_forest.plan_compaction(1), Some((1..2, 1..1)));
        std::sync::Arc::make_mut(&mut exact_forest.manifest.levels[1]).clear();
        std::sync::Arc::make_mut(&mut exact_forest.manifest.levels[2]).clear();
        std::sync::Arc::make_mut(&mut exact_forest.manifest.levels[super::FOREST_LEVELS_COUNT - 1])
            .push(make_dummy_meta(3, ops[0], ops[1], u64::MAX / 2));
        assert_eq!(exact_forest.needs_compaction(), None);

        std::sync::Arc::make_mut(&mut exact_forest.manifest.levels[super::FOREST_LEVELS_COUNT - 1])
            .clear();
        let mid_op = make_outpoint(50_000, 0);
        let mid_coin = make_coin(500, vec![0x51; 10], 1, true, 0);
        exact_forest.apply_block(super::BlockChanges {
            created: vec![(mid_op, mid_coin)],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        exact_forest.flush_step().unwrap();
        let t0 = &exact_forest.manifest().level(0)[0];
        let mut fp_outside_key = None;
        for probe_tag in 1..20_000u64 {
            let probe = make_outpoint(probe_tag, 99);
            if probe < t0.min_key() && t0.filter().contains(super::outpoint_key_hash(probe)) {
                fp_outside_key = Some(probe);
                break;
            }
        }
        let fp_key = fp_outside_key.unwrap();
        reads.store(0, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(exact_forest.get(fp_key).unwrap(), None);
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);

        let cfg_count = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 4_096,
            target_table_bytes: 120,
            l0_tables_max: 1,
            l1_bytes_max: 10_000,
            level_size_multiplier: 2,
        };
        let mut cf = super::CoinForest::open(
            crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            ),
            file,
            64,
            cfg_count,
        )
        .unwrap();
        cf.apply_block(super::BlockChanges {
            created: vec![
                (ops[0], make_coin(1, vec![0x51; 20], 1, true, 0)),
                (ops[1], make_coin(2, vec![0x51; 20], 1, false, 1)),
                (ops[2], make_coin(3, vec![0x51; 20], 1, false, 2)),
                (ops[3], make_coin(4, vec![0x51; 20], 1, false, 3)),
            ],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        cf.flush_step().unwrap();
        cf.apply_block(super::BlockChanges {
            created: vec![(ops[4], make_coin(5, vec![0x51; 20], 2, true, 4))],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        cf.flush_step().unwrap();
        let rep_l0 = cf.compact_step().unwrap();
        assert_eq!(rep_l0.input_tables, 2);
        assert!(cf.manifest().level(1).len() >= 2);
        cf.apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: vec![
                (ops[0], make_coin(1, vec![0x51; 20], 1, true, 0)),
                (ops[3], make_coin(4, vec![0x51; 20], 1, false, 3)),
            ],
            overwritten: Vec::new(),
        });
        cf.flush_step().unwrap();
        cf.apply_block(super::BlockChanges {
            created: vec![(ops[5], make_coin(6, vec![0x51; 20], 3, true, 5))],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        cf.flush_step().unwrap();
        let l1_before = cf.manifest().level(1).len();
        assert!(l1_before >= 3);
        let rep_merge = cf.compact_step().unwrap();
        assert_eq!(rep_merge.input_tables, 2 + l1_before);
        assert_eq!(cf.get(ops[0]).unwrap(), None);
        assert_eq!(cf.get(ops[3]).unwrap(), None);
        assert_no_block_leaks(&cf);
    }

    #[test]
    fn checkpoint_io_failure_rolls_back_before_superblock_and_guards_needs_recovery() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 48u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 128,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 4_096,
            target_table_bytes: 4_096,
            l0_tables_max: 1,
            l1_bytes_max: 10_000,
            level_size_multiplier: 2,
        };
        let ops: Vec<crate::transaction::NonNullOutPoint> =
            (1..=6u64).map(|tag| make_outpoint(tag, 0)).collect();

        for fail_op in 0..16usize {
            let mut forest =
                super::CoinForest::open(crate::grid::sim::SimStorage::new(), file, capacity, cfg)
                    .unwrap();
            let c0 = make_coin(1_000, vec![0x51; 16], 1, true, 0);
            let c1 = make_coin(2_000, vec![0x51; 16], 2, false, 1);
            forest.apply_block(super::BlockChanges {
                created: vec![(ops[0], c0.clone())],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            forest.flush_step().unwrap();
            forest.apply_block(super::BlockChanges {
                created: vec![(ops[1], c1.clone())],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });

            forest
                .grid()
                .storage()
                .set_fail_at(fail_op, std::io::ErrorKind::Other);
            let outcome = forest.flush_step();
            forest.grid().storage().clear_fail();

            match outcome {
                Ok(rep) => {
                    assert_eq!(rep.flushed_entries, 1);
                    assert!(!forest.needs_recovery());
                    assert_no_block_leaks(&forest);
                    assert_eq!(forest.get(ops[0]).unwrap(), Some(c0));
                    assert_eq!(forest.get(ops[1]).unwrap(), Some(c1));
                }
                Err(_) if !forest.needs_recovery() => {
                    assert_eq!(forest.nursery().len(), 1);
                    assert_eq!(forest.manifest().table_count(), 1);
                    assert_no_block_leaks(&forest);
                    assert_eq!(forest.get(ops[0]).unwrap(), Some(c0.clone()));
                    assert_eq!(forest.get(ops[1]).unwrap(), Some(c1.clone()));
                    let retry = forest.flush_step().unwrap();
                    assert_eq!(retry.flushed_entries, 1);
                    assert_no_block_leaks(&forest);
                    assert_eq!(forest.get(ops[0]).unwrap(), Some(c0));
                    assert_eq!(forest.get(ops[1]).unwrap(), Some(c1));
                }
                Err(super::ForestError::Checkpoint(crate::grid::GridCheckpointError::Io(_))) => {
                    assert!(forest.needs_recovery());
                    assert_eq!(forest.nursery().len(), 1);
                    assert_eq!(
                        forest.flush_step(),
                        Err(super::ForestError::Checkpoint(
                            crate::grid::GridCheckpointError::NeedsRecovery
                        ))
                    );
                    assert_eq!(
                        forest.compact_step(),
                        Err(super::ForestError::Checkpoint(
                            crate::grid::GridCheckpointError::NeedsRecovery
                        ))
                    );
                }
                Err(other) => panic!("unexpected flush error at op {fail_op}: {other}"),
            }
        }

        let mut saw_pre_sb_compact_fail = false;
        let mut saw_needs_recovery_compact_fail = false;
        for fail_op in 0..24usize {
            let mut forest =
                super::CoinForest::open(crate::grid::sim::SimStorage::new(), file, capacity, cfg)
                    .unwrap();
            let c0 = make_coin(1_000, vec![0x51; 16], 1, true, 0);
            let c1 = make_coin(2_000, vec![0x51; 16], 2, false, 1);
            forest.apply_block(super::BlockChanges {
                created: vec![(ops[0], c0.clone())],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            forest.flush_step().unwrap();
            forest.apply_block(super::BlockChanges {
                created: vec![(ops[1], c1.clone())],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            forest.flush_step().unwrap();
            assert_eq!(forest.needs_compaction(), Some(0));

            forest
                .grid()
                .storage()
                .set_fail_at(fail_op, std::io::ErrorKind::Other);
            let outcome = forest.compact_step();
            forest.grid().storage().clear_fail();

            match outcome {
                Ok(rep) => {
                    assert!(rep.compacted);
                    assert!(!forest.needs_recovery());
                    assert_no_block_leaks(&forest);
                    assert_eq!(forest.get(ops[0]).unwrap(), Some(c0));
                    assert_eq!(forest.get(ops[1]).unwrap(), Some(c1));
                }
                Err(super::ForestError::Checkpoint(crate::grid::GridCheckpointError::Io(_)))
                    if !forest.needs_recovery() =>
                {
                    saw_pre_sb_compact_fail = true;
                    assert_eq!(forest.manifest().level(0).len(), 2);
                    assert_no_block_leaks(&forest);
                    let retry = forest.compact_step().unwrap();
                    assert!(retry.compacted);
                    assert_no_block_leaks(&forest);
                    assert_eq!(forest.get(ops[0]).unwrap(), Some(c0));
                    assert_eq!(forest.get(ops[1]).unwrap(), Some(c1));
                }
                Err(_) if !forest.needs_recovery() => {
                    assert_eq!(forest.manifest().level(0).len(), 2);
                    assert_no_block_leaks(&forest);
                    let retry = forest.compact_step().unwrap();
                    assert!(retry.compacted);
                    assert_no_block_leaks(&forest);
                }
                Err(super::ForestError::Checkpoint(crate::grid::GridCheckpointError::Io(_))) => {
                    saw_needs_recovery_compact_fail = true;
                    assert!(forest.needs_recovery());
                    assert_eq!(
                        forest.compact_step(),
                        Err(super::ForestError::Checkpoint(
                            crate::grid::GridCheckpointError::NeedsRecovery
                        ))
                    );
                }
                Err(other) => panic!("unexpected compact error at op {fail_op}: {other}"),
            }
        }
        assert!(saw_pre_sb_compact_fail);
        assert!(saw_needs_recovery_compact_fail);
    }

    #[test]
    fn manifest_load_and_compaction_reject_freeset_and_indexed_chunk_corruption() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 64u64;

        let mut grid =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, capacity).unwrap();
        let single_table = make_sorted_table(850, 2, 10, false);
        let single_meta = super::write_table_meta_to_grid(&mut grid, 0, &single_table).unwrap();
        let indexed_table = make_sorted_table(900, 14, 6_000, false);
        let indexed_meta = super::write_table_meta_to_grid(&mut grid, 1, &indexed_table).unwrap();
        assert!(indexed_meta.is_indexed());

        let mut unallocated_addrs = (1..=capacity)
            .map(|raw| crate::grid::BlockAddress::new(raw).unwrap())
            .filter(|&addr| !grid.free_set().is_allocated(addr));
        let _manifest_addr = unallocated_addrs.next().unwrap();
        let next_free_set_addr = unallocated_addrs.next().unwrap();
        let mut freeset_collision = super::LevelManifest::empty();
        freeset_collision.next_table_id = 1;
        let mut fs_meta = clone_table_meta(&single_meta);
        fs_meta.storage = super::TableMetaStorage::SingleBlock {
            root: crate::grid::BlockPointer {
                address: next_free_set_addr,
                checksum: [0x33; 32],
            },
        };
        std::sync::Arc::make_mut(&mut freeset_collision.levels[0])
            .push(std::sync::Arc::new(fs_meta));
        let fs_payload = freeset_collision.encode_payload().unwrap();
        let (fs_root, _) = super::write_manifest_payload_to_grid(&mut grid, &fs_payload).unwrap();
        grid.checkpoint(Some(fs_root)).unwrap();
        assert_eq!(grid.free_set_pointers()[0].address, next_free_set_addr);
        assert_eq!(
            super::load_manifest_from_grid(&grid).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestDuplicateBlock
            ))
        );

        let idx_payload = grid
            .read_block(indexed_meta.root(), crate::grid::UserBlockKind::TableIndex)
            .unwrap();
        let decoded_idx = super::TableIndex::decode(&idx_payload).unwrap();
        let chunk0_ptr = decoded_idx.chunks[0].pointer;
        let chunk1_ptr = decoded_idx.chunks[1].pointer;

        let mut self_ref_idx = decoded_idx.clone();
        let fake_idx_ptr = grid
            .write_block(crate::grid::UserBlockKind::TableIndex, &idx_payload)
            .unwrap();
        grid.rollback();
        self_ref_idx.chunks[0].pointer = fake_idx_ptr;
        let self_ref_root = grid
            .write_block(
                crate::grid::UserBlockKind::TableIndex,
                &self_ref_idx.encode().unwrap(),
            )
            .unwrap();
        assert_eq!(self_ref_root.address, fake_idx_ptr.address);
        assert_eq!(
            super::read_verified_table_index(
                &grid,
                self_ref_root,
                indexed_meta.data_block_count(),
                indexed_meta.entry_count,
                indexed_meta.min_key(),
                indexed_meta.max_key(),
            )
            .err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableIndexDuplicateAddress
            ))
        );
        grid.rollback();

        let mut unalloc_chunk_idx = decoded_idx.clone();
        unalloc_chunk_idx.chunks[0].pointer = crate::grid::BlockPointer {
            address: crate::grid::BlockAddress::new(capacity).unwrap(),
            checksum: chunk0_ptr.checksum,
        };
        let unalloc_idx_root = grid
            .write_block(
                crate::grid::UserBlockKind::TableIndex,
                &unalloc_chunk_idx.encode().unwrap(),
            )
            .unwrap();
        let mut unalloc_chunk_meta = clone_table_meta(&indexed_meta);
        unalloc_chunk_meta.storage = super::TableMetaStorage::Indexed {
            index_root: unalloc_idx_root,
            index: std::sync::Arc::new(unalloc_chunk_idx),
        };
        let mut unalloc_chunk_manifest = super::LevelManifest::empty();
        unalloc_chunk_manifest.next_table_id = 2;
        std::sync::Arc::make_mut(&mut unalloc_chunk_manifest.levels[0])
            .push(std::sync::Arc::new(unalloc_chunk_meta));
        let ucm_payload = unalloc_chunk_manifest.encode_payload().unwrap();
        let (ucm_root, _) = super::write_manifest_payload_to_grid(&mut grid, &ucm_payload).unwrap();
        grid.checkpoint(Some(ucm_root)).unwrap();
        assert_eq!(
            super::load_manifest_from_grid(&grid).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestUnallocatedBlock
            ))
        );

        let mut shared_chunk_idx = decoded_idx;
        shared_chunk_idx.chunks[0].pointer = chunk0_ptr;
        shared_chunk_idx.chunks[1].pointer = chunk1_ptr;
        let second_idx_root = grid
            .write_block(
                crate::grid::UserBlockKind::TableIndex,
                &shared_chunk_idx.encode().unwrap(),
            )
            .unwrap();
        let (second_flen, second_fptrs) =
            super::write_filter_to_grid(&mut grid, indexed_meta.filter()).unwrap();
        let mut second_meta = clone_table_meta(&indexed_meta);
        second_meta.id = 0;
        second_meta.storage = super::TableMetaStorage::Indexed {
            index_root: second_idx_root,
            index: std::sync::Arc::new(shared_chunk_idx),
        };
        second_meta.filter_len = second_flen;
        second_meta.filter_blocks = second_fptrs;
        let mut shared_manifest = super::LevelManifest::empty();
        shared_manifest.next_table_id = 2;
        std::sync::Arc::make_mut(&mut shared_manifest.levels[0])
            .push(std::sync::Arc::new(second_meta));
        std::sync::Arc::make_mut(&mut shared_manifest.levels[0])
            .push(std::sync::Arc::clone(&indexed_meta));
        let sm_payload = shared_manifest.encode_payload().unwrap();
        let (sm_root, _) = super::write_manifest_payload_to_grid(&mut grid, &sm_payload).unwrap();
        grid.checkpoint(Some(sm_root)).unwrap();
        assert_eq!(
            super::load_manifest_from_grid(&grid).err(),
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestDuplicateBlock
            ))
        );

        let mut healthy_indexed_manifest = super::LevelManifest::empty();
        healthy_indexed_manifest.next_table_id = 2;
        std::sync::Arc::make_mut(&mut healthy_indexed_manifest.levels[0])
            .push(std::sync::Arc::clone(&indexed_meta));
        let him_payload = healthy_indexed_manifest.encode_payload().unwrap();
        let (him_root, _) = super::write_manifest_payload_to_grid(&mut grid, &him_payload).unwrap();
        grid.checkpoint(Some(him_root)).unwrap();
        let (loaded_indexed, _) = super::load_manifest_from_grid(&grid).unwrap();
        assert_eq!(loaded_indexed.level(0).len(), 1);
        assert!(loaded_indexed.level(0)[0].is_indexed());

        let mut encoded_meta = Vec::new();
        indexed_meta.encode_record(&mut encoded_meta).unwrap();

        let mut valid_min_indexed = encoded_meta.clone();
        valid_min_indexed[49..53].copy_from_slice(&2u32.to_le_bytes());
        valid_min_indexed[53..57].copy_from_slice(&2u32.to_le_bytes());
        valid_min_indexed[57..65].copy_from_slice(&74u64.to_le_bytes());
        assert!(super::decode_raw_table_meta(&mut valid_min_indexed.as_slice()).is_ok());

        let mut invalid_indexed_one_block = valid_min_indexed.clone();
        invalid_indexed_one_block[49..53].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut invalid_indexed_one_block.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );

        let mut invalid_indexed_lt_blocks = valid_min_indexed.clone();
        invalid_indexed_lt_blocks[49..53].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut invalid_indexed_lt_blocks.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );

        let max_entries_for_meta =
            u32::try_from(super::TABLE_DATA_ENTRIES_MAX).unwrap() * indexed_meta.data_block_count();
        let mut exact_max_entries_meta = encoded_meta.clone();
        exact_max_entries_meta[53..57].copy_from_slice(&max_entries_for_meta.to_le_bytes());
        let exact_min_bytes = u64::from(max_entries_for_meta)
            * u64::try_from(super::TABLE_ENTRY_ENCODED_SIZE_MIN).unwrap();
        exact_max_entries_meta[57..65].copy_from_slice(&exact_min_bytes.to_le_bytes());
        assert!(super::decode_raw_table_meta(&mut exact_max_entries_meta.as_slice()).is_ok());

        let mut over_entries_meta = exact_max_entries_meta;
        over_entries_meta[53..57].copy_from_slice(&(max_entries_for_meta + 1).to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut over_entries_meta.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );

        let mut single_entry_cap_ok = valid_min_indexed;
        single_entry_cap_ok[48] = 0;
        single_entry_cap_ok[49..53].copy_from_slice(&1u32.to_le_bytes());
        let two_entry_max_bytes =
            2u64 * u64::try_from(super::TABLE_ENTRY_ENCODED_SIZE_MAX).unwrap();
        single_entry_cap_ok[57..65].copy_from_slice(&two_entry_max_bytes.to_le_bytes());
        assert!(super::decode_raw_table_meta(&mut single_entry_cap_ok.as_slice()).is_ok());
        let mut single_entry_cap_over = single_entry_cap_ok;
        single_entry_cap_over[57..65].copy_from_slice(&(two_entry_max_bytes + 1).to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut single_entry_cap_over.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );

        let mut too_small_bytes_meta = encoded_meta.clone();
        let min_needed = u64::from(indexed_meta.entry_count())
            * u64::try_from(super::TABLE_ENTRY_ENCODED_SIZE_MIN).unwrap();
        too_small_bytes_meta[57..65].copy_from_slice(&(min_needed - 1).to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut too_small_bytes_meta.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut exact_max_bytes_meta = encoded_meta.clone();
        let max_allowed = (u64::from(indexed_meta.entry_count())
            * u64::try_from(super::TABLE_ENTRY_ENCODED_SIZE_MAX).unwrap())
        .min(
            u64::from(indexed_meta.data_block_count())
                * u64::try_from(super::TABLE_DATA_PAYLOAD_MAX).unwrap(),
        );
        exact_max_bytes_meta[57..65].copy_from_slice(&max_allowed.to_le_bytes());
        assert!(super::decode_raw_table_meta(&mut exact_max_bytes_meta.as_slice()).is_ok());
        let mut too_large_bytes_meta = exact_max_bytes_meta;
        too_large_bytes_meta[57..65].copy_from_slice(&(max_allowed + 1).to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut too_large_bytes_meta.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        let mut huge_filter_meta = encoded_meta;
        let over_filter_len = u32::try_from(super::FILTER_ENCODED_SIZE_MAX + 1).unwrap();
        let over_filter_blocks = u32::try_from(
            (super::FILTER_ENCODED_SIZE_MAX + 1).div_ceil(crate::grid::BLOCK_PAYLOAD_MAX),
        )
        .unwrap();
        huge_filter_meta[137..141].copy_from_slice(&over_filter_len.to_le_bytes());
        huge_filter_meta[141..145].copy_from_slice(&over_filter_blocks.to_le_bytes());
        assert_eq!(
            super::decode_raw_table_meta(&mut huge_filter_meta.as_slice()),
            Err(super::ForestCorruptReason::ManifestTableMeta)
        );
        assert_eq!(
            super::read_filter_from_grid(&grid, over_filter_len, indexed_meta.filter_blocks())
                .map_err(super::ForestError::from),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::FilterChunkLength
            ))
        );
        assert!(!super::is_valid_filter_grid_layout(0, 0));
        assert!(!super::is_valid_filter_grid_layout(
            u32::try_from(super::FILTER_HEADER_SIZE - 1).unwrap(),
            1
        ));
        assert!(!super::is_valid_filter_grid_layout(
            u32::try_from(super::FILTER_HEADER_SIZE).unwrap(),
            0
        ));
        assert!(super::is_valid_filter_grid_layout(
            u32::try_from(super::FILTER_HEADER_SIZE).unwrap(),
            1
        ));
        assert!(super::is_valid_filter_grid_layout(
            u32::try_from(super::FILTER_ENCODED_SIZE_MAX).unwrap(),
            super::FILTER_ENCODED_SIZE_MAX.div_ceil(crate::grid::BLOCK_PAYLOAD_MAX)
        ));
        assert!(!super::is_valid_filter_grid_layout(
            over_filter_len,
            (super::FILTER_ENCODED_SIZE_MAX + 1).div_ceil(crate::grid::BLOCK_PAYLOAD_MAX)
        ));
        let cfg_dup = super::ForestConfig {
            nursery_bytes_budget: 128,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 1_000_000,
            target_table_bytes: 1_000_000,
            l0_tables_max: 1,
            l1_bytes_max: 1_000_000,
            level_size_multiplier: 2,
        };
        let mut dup_forest =
            super::CoinForest::open(crate::grid::sim::SimStorage::new(), file, capacity, cfg_dup)
                .unwrap();
        let t_a = make_sorted_table(1_100, 2, 10, false);
        let meta_dup_a = super::write_table_meta_to_grid(&mut dup_forest.grid, 0, &t_a).unwrap();
        dup_forest.grid.checkpoint(None).unwrap();
        let mut meta_dup_b = clone_table_meta(&meta_dup_a);
        meta_dup_b.id = 1;
        dup_forest.manifest.next_table_id = 2;
        std::sync::Arc::make_mut(&mut dup_forest.manifest.levels[0])
            .push(std::sync::Arc::new(meta_dup_b));
        std::sync::Arc::make_mut(&mut dup_forest.manifest.levels[0])
            .push(std::sync::Arc::clone(&meta_dup_a));
        assert_eq!(
            dup_forest.compact_step(),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestDuplicateBlock
            ))
        );

        let mut uncomm_forest =
            super::CoinForest::open(crate::grid::sim::SimStorage::new(), file, capacity, cfg_dup)
                .unwrap();
        let meta_uncomm_a =
            super::write_table_meta_to_grid(&mut uncomm_forest.grid, 0, &t_a).unwrap();
        let meta_uncomm_b =
            super::write_table_meta_to_grid(&mut uncomm_forest.grid, 1, &t_a).unwrap();
        uncomm_forest.manifest.next_table_id = 2;
        std::sync::Arc::make_mut(&mut uncomm_forest.manifest.levels[0]).push(meta_uncomm_b);
        std::sync::Arc::make_mut(&mut uncomm_forest.manifest.levels[0]).push(meta_uncomm_a);
        assert_eq!(
            uncomm_forest.compact_step(),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestUnallocatedBlock
            ))
        );

        let mut fs_compact_forest =
            super::CoinForest::open(crate::grid::sim::SimStorage::new(), file, capacity, cfg_dup)
                .unwrap();
        let meta_fs_a_arc =
            super::write_table_meta_to_grid(&mut fs_compact_forest.grid, 0, &t_a).unwrap();
        let meta_fs_b =
            super::write_table_meta_to_grid(&mut fs_compact_forest.grid, 1, &t_a).unwrap();
        fs_compact_forest.grid.checkpoint(None).unwrap();
        let mut meta_fs_a = clone_table_meta(&meta_fs_a_arc);
        meta_fs_a.filter_blocks = vec![fs_compact_forest.grid.free_set_pointers()[0]];
        fs_compact_forest.manifest.next_table_id = 2;
        std::sync::Arc::make_mut(&mut fs_compact_forest.manifest.levels[0]).push(meta_fs_b);
        std::sync::Arc::make_mut(&mut fs_compact_forest.manifest.levels[0])
            .push(std::sync::Arc::new(meta_fs_a));
        assert_eq!(
            fs_compact_forest.compact_step(),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestDuplicateBlock
            ))
        );
    }

    #[derive(Debug)]
    struct ConcurrentCountingStorageInner {
        files: std::sync::RwLock<std::collections::BTreeMap<crate::storage::FileId, Vec<u8>>>,
        reader_requests: std::sync::atomic::AtomicUsize,
        active_reads: std::sync::atomic::AtomicUsize,
        peak_reads: std::sync::atomic::AtomicUsize,
        total_reads: std::sync::atomic::AtomicUsize,
        delay_us: std::sync::atomic::AtomicU64,
        fail_read_at: std::sync::atomic::AtomicUsize,
        reader_threads: std::sync::Mutex<std::collections::HashSet<std::thread::ThreadId>>,
    }

    #[derive(Clone, Debug)]
    struct ConcurrentCountingStorage {
        inner: std::sync::Arc<ConcurrentCountingStorageInner>,
    }

    impl ConcurrentCountingStorage {
        fn new() -> ConcurrentCountingStorage {
            ConcurrentCountingStorage {
                inner: std::sync::Arc::new(ConcurrentCountingStorageInner {
                    files: std::sync::RwLock::new(std::collections::BTreeMap::new()),
                    reader_requests: std::sync::atomic::AtomicUsize::new(0),
                    active_reads: std::sync::atomic::AtomicUsize::new(0),
                    peak_reads: std::sync::atomic::AtomicUsize::new(0),
                    total_reads: std::sync::atomic::AtomicUsize::new(0),
                    delay_us: std::sync::atomic::AtomicU64::new(0),
                    fail_read_at: std::sync::atomic::AtomicUsize::new(usize::MAX),
                    reader_threads: std::sync::Mutex::new(std::collections::HashSet::new()),
                }),
            }
        }

        fn reader_requests(&self) -> usize {
            self.inner
                .reader_requests
                .load(std::sync::atomic::Ordering::Relaxed)
        }

        fn reset_stats(&self) {
            self.inner
                .reader_requests
                .store(0, std::sync::atomic::Ordering::Relaxed);
            self.inner
                .active_reads
                .store(0, std::sync::atomic::Ordering::SeqCst);
            self.inner
                .peak_reads
                .store(0, std::sync::atomic::Ordering::SeqCst);
            self.inner
                .total_reads
                .store(0, std::sync::atomic::Ordering::SeqCst);
            self.inner.reader_threads.lock().unwrap().clear();
        }

        fn set_delay_us(&self, us: u64) {
            self.inner
                .delay_us
                .store(us, std::sync::atomic::Ordering::SeqCst);
        }

        fn set_fail_read_at(&self, n: usize) {
            self.inner
                .fail_read_at
                .store(n, std::sync::atomic::Ordering::SeqCst);
        }

        fn peak_reads(&self) -> usize {
            self.inner
                .peak_reads
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        fn total_reads(&self) -> usize {
            self.inner
                .total_reads
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        fn reader_threads(&self) -> std::collections::HashSet<std::thread::ThreadId> {
            self.inner.reader_threads.lock().unwrap().clone()
        }
    }

    #[derive(Debug)]
    struct ConcurrentCountingFileReader {
        storage: ConcurrentCountingStorage,
        file: crate::storage::FileId,
    }

    impl crate::storage::SectorReader for ConcurrentCountingFileReader {
        fn read_sectors(
            &self,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            <ConcurrentCountingStorage as crate::storage::Storage>::read_sectors(
                &self.storage,
                self.file,
                start_sector,
                out,
            )
        }
    }

    impl crate::storage::Storage for ConcurrentCountingStorage {
        fn sector_reader(
            &self,
            file: crate::storage::FileId,
        ) -> Option<std::sync::Arc<dyn crate::storage::SectorReader>> {
            self.inner
                .reader_requests
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(std::sync::Arc::new(ConcurrentCountingFileReader {
                storage: self.clone(),
                file,
            }))
        }

        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner
                .reader_threads
                .lock()
                .unwrap()
                .insert(std::thread::current().id());
            let read_idx = self
                .inner
                .total_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let fail_at = self
                .inner
                .fail_read_at
                .load(std::sync::atomic::Ordering::SeqCst);
            if read_idx == fail_at {
                let io = std::io::Error::other("injected prefetch read fault");
                return Err(crate::storage::StorageError::from_io(
                    file,
                    crate::storage::Operation::Read,
                    &io,
                ));
            }
            let current = self
                .inner
                .active_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.inner
                .peak_reads
                .fetch_max(current, std::sync::atomic::Ordering::SeqCst);
            let delay = self
                .inner
                .delay_us
                .load(std::sync::atomic::Ordering::SeqCst);
            if delay > 0 {
                std::thread::sleep(std::time::Duration::from_micros(delay));
            }
            let guard = self.inner.files.read().unwrap();
            let bytes = guard.get(&file).map(Vec::as_slice).unwrap_or(&[]);
            let start = (start_sector as usize) * crate::storage::SECTOR_SIZE;
            for (index, sector) in out.iter_mut().enumerate() {
                let offset = start + index * crate::storage::SECTOR_SIZE;
                if offset + crate::storage::SECTOR_SIZE <= bytes.len() {
                    sector
                        .as_bytes_mut()
                        .copy_from_slice(&bytes[offset..offset + crate::storage::SECTOR_SIZE]);
                } else {
                    *sector = crate::storage::Sector::ZERO;
                }
            }
            drop(guard);
            self.inner
                .active_reads
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            sectors: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            let mut guard = self.inner.files.write().unwrap();
            let buf = guard.entry(file).or_default();
            let start = (start_sector as usize) * crate::storage::SECTOR_SIZE;
            let end = start + sectors.len() * crate::storage::SECTOR_SIZE;
            if buf.len() < end {
                buf.resize(end, 0);
            }
            for (index, sector) in sectors.iter().enumerate() {
                let offset = start + index * crate::storage::SECTOR_SIZE;
                buf[offset..offset + crate::storage::SECTOR_SIZE]
                    .copy_from_slice(sector.as_bytes());
            }
            Ok(())
        }

        fn sync(
            &mut self,
            _file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            Ok(())
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            let mut guard = self.inner.files.write().unwrap();
            let buf = guard.entry(file).or_default();
            buf.resize((sector_count as usize) * crate::storage::SECTOR_SIZE, 0);
            Ok(())
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            let guard = self.inner.files.read().unwrap();
            let len = guard.get(&file).map_or(0, Vec::len);
            Ok(len as u64)
        }

        fn remove_segments_above(
            &mut self,
            _kind: crate::storage::SegmentKind,
            _max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            Ok(())
        }

        fn remove_segments_below(
            &mut self,
            _kind: crate::storage::SegmentKind,
            _min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            Ok(())
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            std::sync::Arc::new(self.clone())
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            std::sync::Arc::new(self.clone())
        }
    }

    #[test]
    fn prefetch_bounds_concurrent_reads_and_matches_sequential_get() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 256u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 8_192,
            target_table_bytes: 512,
            l0_tables_max: 2,
            l1_bytes_max: 1_024,
            level_size_multiplier: 2,
        };
        let mut storage = ConcurrentCountingStorage::new();
        let mut ext = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();
        let mut expected = std::collections::BTreeMap::new();
        let mut all_keys = Vec::new();

        for batch in 0..8u64 {
            let mut created = Vec::new();
            for j in 0..8u64 {
                let tag = batch * 100 + j + 1;
                let op = make_outpoint(tag, 0);
                let coin = make_coin(
                    ((tag as i64) + 1) * 1_000,
                    vec![0x51, (tag & 0xff) as u8],
                    (batch + 1) as u32,
                    j == 0,
                    batch * 8 + j,
                );
                created.push((op, coin.clone()));
                expected.insert(op, coin);
                all_keys.push(op);
            }
            let _ = ext.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            if batch < 7 {
                let prepared = ext.prepare_flush_all(&mut storage, true).unwrap().unwrap();
                let _ = ext.finish_flush(prepared);
                while let Some(comp) = ext.prepare_compact_step(&mut storage).unwrap() {
                    let _ = ext.finish_compact_step(comp);
                }
            }
        }

        let nursery_only_key = *all_keys.last().unwrap();
        let missing_keys: Vec<_> = (0..12u64).map(|i| make_outpoint(90_000 + i, 3)).collect();
        let mut query = all_keys.clone();
        query.extend_from_slice(&all_keys[..10]);
        query.extend_from_slice(&missing_keys);

        let empty = ext.prefetch(&storage, &[], 4).unwrap();
        assert_eq!(empty.len(), 0);

        storage.reset_stats();
        let nursery_pref = ext.prefetch(&storage, &[nursery_only_key], 4).unwrap();
        assert_eq!(nursery_pref.len(), 0);
        assert_eq!(storage.total_reads(), 0);

        storage.reset_stats();
        storage.set_delay_us(2_000);
        let prefetched = ext.prefetch(&storage, &query, 4).unwrap();
        let peak = storage.peak_reads();
        assert!(peak >= 2, "expected concurrent reads, got peak {peak}");
        assert!(peak <= 4, "peak reads {peak} exceeded bound 4");
        assert!(prefetched.len() > 0);
        storage.set_delay_us(0);

        for &op in &query {
            let seq = ext.get(&storage, op).unwrap();
            let via_pref = match ext.nursery().get(op) {
                super::NurseryLookup::Coin(coin) => Some(coin.clone()),
                super::NurseryLookup::Spent => None,
                super::NurseryLookup::Miss => prefetched.get(op).and_then(|v| v.cloned()),
            };
            assert_eq!(via_pref, seq);
            assert_eq!(via_pref.as_ref(), expected.get(&op));
        }

        storage.reset_stats();
        let pref_one = ext.prefetch(&storage, &query, 1).unwrap();
        assert!(storage.peak_reads() <= 1);
        assert_eq!(pref_one.len(), prefetched.len());

        storage.reset_stats();
        storage.set_fail_read_at(0);
        let err = ext.prefetch(&storage, &all_keys[..8], 4).unwrap_err();
        assert!(matches!(
            err,
            super::ForestError::Grid(crate::grid::GridError::Io(_))
        ));
        storage.set_fail_read_at(usize::MAX);

        let mut standalone =
            super::CoinForest::open(ConcurrentCountingStorage::new(), file, capacity, cfg).unwrap();
        let mut created = Vec::new();
        for i in 0..10u64 {
            let op = make_outpoint(5_000 + i, 0);
            let coin = make_coin(5_000 + i as i64, vec![0x51], 1, false, i);
            created.push((op, coin));
        }
        let _ = standalone.nursery.apply_block(super::BlockChanges {
            created: created.clone(),
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        standalone.flush_step().unwrap();
        let ops: Vec<_> = created.iter().map(|(op, _)| *op).collect();
        let standalone_pref = standalone.prefetch(&ops, 3).unwrap();
        assert_eq!(standalone_pref.len(), ops.len());
        for (op, coin) in &created {
            assert_eq!(standalone_pref.get(*op), Some(Some(coin)));
        }
    }

    #[test]
    fn external_coin_forest_flush_compact_for_each_coin_and_reset_empty() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 256u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 8_192,
            target_table_bytes: 512,
            l0_tables_max: 2,
            l1_bytes_max: 1_024,
            level_size_multiplier: 2,
        };
        let mut storage = ConcurrentCountingStorage::new();
        let mut forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();
        let mut model = std::collections::BTreeMap::new();

        for batch in 0..6u64 {
            let mut created = Vec::new();
            for j in 0..5u64 {
                let tag = batch * 10 + j + 1;
                let op = make_outpoint(tag, 0);
                let coin = make_coin(
                    (tag as i64) * 500,
                    vec![0x51, (tag & 0xff) as u8],
                    (batch + 1) as u32,
                    j == 0,
                    batch * 5 + j,
                );
                created.push((op, coin.clone()));
                model.insert(op, coin);
            }
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            if batch < 5 {
                let prepared = forest
                    .prepare_flush_all(&mut storage, true)
                    .unwrap()
                    .unwrap();
                let (flushes, bytes) = forest.finish_flush(prepared);
                assert!(flushes >= 1);
                assert!(bytes > 0);
                while let Some(comp) = forest.prepare_compact_step(&mut storage).unwrap() {
                    let report = forest.finish_compact_step(comp);
                    assert!(report.output_bytes > 0);
                }
            }
        }

        let spent_op = *model.keys().next().unwrap();
        let spent_coin = model.remove(&spent_op).unwrap();
        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: vec![(spent_op, spent_coin)],
            overwritten: Vec::new(),
        });

        let mut scanned = Vec::new();
        forest
            .for_each_coin(&storage, |op, coin| {
                scanned.push((op, coin.clone()));
            })
            .unwrap();
        let expected: Vec<_> = model.into_iter().collect();
        assert_eq!(scanned, expected);

        let prepared_reset = forest.prepare_reset_empty(&mut storage).unwrap().unwrap();
        let reset_cp = prepared_reset.grid_checkpoint().clone();
        forest.finish_reset_empty(prepared_reset);
        let reopened = super::ExternalCoinForest::open(&storage, file, &reset_cp, cfg).unwrap();
        let mut after_reset = Vec::new();
        reopened
            .for_each_coin(&storage, |op, coin| {
                after_reset.push((op, coin.clone()));
            })
            .unwrap();
        assert!(after_reset.is_empty());

        forest.mark_needs_recovery();
        assert!(forest.needs_recovery());
        assert!(matches!(
            forest.get(&storage, make_outpoint(1, 0)),
            Err(super::ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery
            ))
        ));
        assert!(matches!(
            forest.prefetch(&storage, &[make_outpoint(1, 0)], 1),
            Err(super::ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery
            ))
        ));
        assert!(matches!(
            forest.for_each_coin(&storage, |_, _| {}),
            Err(super::ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery
            ))
        ));
        assert!(matches!(
            forest.prepare_flush_all(&mut storage, true),
            Err(super::ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery
            ))
        ));
        assert!(matches!(
            forest.prepare_compact_step(&mut storage),
            Err(super::ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery
            ))
        ));
        assert!(matches!(
            forest.prepare_reset_empty(&mut storage),
            Err(super::ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery
            ))
        ));
    }

    #[test]
    fn forest_config_plan_flush_all_might_exist_and_split_compaction_boundaries() {
        assert_eq!(super::DEFAULT_NURSERY_BYTES_BUDGET.get(), 64 * 1024 * 1024);
        let cfg_chain = super::ForestConfig::for_chain(std::num::NonZeroUsize::new(4096).unwrap());
        assert_eq!(cfg_chain.nursery_bytes_budget, 4096);
        assert_eq!(cfg_chain.flush_bytes_max, super::FOREST_FLUSH_BYTES_MAX);
        assert_eq!(
            cfg_chain.compaction_bytes_max,
            super::FOREST_COMPACTION_BYTES_MAX
        );
        assert_eq!(cfg_chain.target_table_bytes, 8 * 1024 * 1024);
        assert_eq!(cfg_chain.l1_bytes_max, 256 * 1024 * 1024);

        let mut nursery = super::Nursery::new(1024);
        let op1 = make_outpoint(1, 0);
        let op2 = make_outpoint(2, 0);
        let op3 = make_outpoint(3, 0);
        let c1 = make_coin(100, vec![0x51; 10], 1, false, 0);
        let c2 = make_coin(200, vec![0x51; 10], 1, false, 1);
        let c3 = make_coin(300, vec![0x51; 10], 1, false, 2);
        let single_encoded = super::encoded_coin_entry_size(&c1);
        let _ = nursery.apply_block(super::BlockChanges {
            created: vec![(op1, c1), (op2, c2), (op3, c3)],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let total_encoded = single_encoded * 3;
        assert!(nursery.bytes_used() > total_encoded);
        let single_batch_by_encoded = nursery.plan_flush_all(total_encoded, 10);
        assert_eq!(single_batch_by_encoded.len(), 1);
        assert_eq!(single_batch_by_encoded[0].len(), 3);
        let tiny_batches = nursery.plan_flush_all(1, 10);
        assert_eq!(tiny_batches.len(), 3);
        let exact_two = nursery.plan_flush_all(single_encoded * 2, 10);
        assert_eq!(exact_two.len(), 2);
        assert_eq!(exact_two[0].len(), 2);
        assert_eq!(exact_two[1].len(), 1);
        let by_entries_max = nursery.plan_flush_all(total_encoded * 4, 2);
        assert_eq!(by_entries_max.len(), 2);
        assert_eq!(by_entries_max[0].len(), 2);

        let op4 = make_outpoint(4, 0);
        let op5 = make_outpoint(5, 0);
        let tomb_coin = make_coin(400, vec![0x51; 10], 1, false, 3);
        let mut tomb_nursery = super::Nursery::new(1024);
        let _ = tomb_nursery.apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: vec![(op4, tomb_coin.clone()), (op5, tomb_coin)],
            overwritten: Vec::new(),
        });
        assert!(tomb_nursery.bytes_used() > super::TABLE_ENTRY_ENCODED_SIZE_MIN * 2);
        let two_tombstones_fit =
            tomb_nursery.plan_flush_all(super::TABLE_ENTRY_ENCODED_SIZE_MIN * 2, 10);
        assert_eq!(two_tombstones_fit.len(), 1);
        assert_eq!(two_tombstones_fit[0].len(), 2);
        let split_tombstones =
            tomb_nursery.plan_flush_all(super::TABLE_ENTRY_ENCODED_SIZE_MIN * 2 - 1, 10);
        assert_eq!(split_tombstones.len(), 2);

        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 256u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 1_200,
            target_table_bytes: 200,
            l0_tables_max: 1,
            l1_bytes_max: 100_000,
            level_size_multiplier: 2,
        };
        let mut storage = ConcurrentCountingStorage::new();
        let mut forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();
        assert!(
            forest
                .prepare_flush_all(&mut storage, false)
                .unwrap()
                .is_none()
        );
        let init = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        let (flushes, bytes) = forest.finish_flush(init);
        assert_eq!((flushes, bytes), (0, 0));
        assert!(
            forest
                .prepare_flush_all(&mut storage, true)
                .unwrap()
                .is_none()
        );

        let make_ordered_op = |hi: u8, lo: u8| {
            let mut bytes = [0u8; 32];
            bytes[0] = hi;
            bytes[1] = lo;
            crate::transaction::NonNullOutPoint::from_txid_vout(
                bitcoin_hashes::sha256d::Hash::from_byte_array(bytes),
                0,
            )
        };
        let mid_a = make_ordered_op(0x40, 1);
        let mid_b = make_ordered_op(0x60, 1);
        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![
                (mid_a, make_coin(100, vec![0x51], 1, false, 0)),
                (mid_b, make_coin(200, vec![0x51], 1, false, 1)),
            ],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let p = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        forest.finish_flush(p);
        assert!(forest.might_exist_on_disk(mid_a));
        assert!(forest.might_exist_on_disk(mid_b));
        let below = make_ordered_op(0x10, 0);
        let above = make_ordered_op(0xF0, 0);
        assert!(!forest.might_exist_on_disk(below));
        assert!(!forest.might_exist_on_disk(above));
        let mut filter_miss = make_ordered_op(0x50, 0);
        for v in 0u8..=255 {
            let cand = make_ordered_op(0x50, v);
            if !forest.might_exist_on_disk(cand) {
                filter_miss = cand;
                break;
            }
        }
        assert!(!forest.might_exist_on_disk(filter_miss));
        storage.reset_stats();
        assert_eq!(forest.get(&storage, below).unwrap(), None);
        assert_eq!(forest.get(&storage, above).unwrap(), None);
        assert_eq!(storage.total_reads(), 0);

        let mut split_storage = ConcurrentCountingStorage::new();
        let mut split_forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();
        let mut next_out = 0u64;
        for group in 0..4u8 {
            let mut created = Vec::new();
            for item in 0..8u8 {
                let op = make_ordered_op(0x10 + group * 0x20, item);
                let coin = make_coin(1_000, vec![0x51; 20], 1, false, next_out);
                next_out += 1;
                created.push((op, coin));
            }
            let _ = split_forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let pf = split_forest
                .prepare_flush_all(&mut split_storage, true)
                .unwrap()
                .unwrap();
            split_forest.finish_flush(pf);
        }
        while let Some(comp) = split_forest
            .prepare_compact_step(&mut split_storage)
            .unwrap()
        {
            split_forest.finish_compact_step(comp);
        }
        assert!(split_forest.manifest.levels[1].len() >= 3);
        let mut wide_created = Vec::new();
        for hi in [0x30u8, 0x31, 0x50, 0x51, 0x70, 0x71] {
            for item in 0..4u8 {
                let op = make_ordered_op(hi, 0x80 + item);
                let coin = make_coin(2_000, vec![0x51; 20], 2, false, next_out);
                next_out += 1;
                wide_created.push((op, coin));
            }
        }
        let _ = split_forest.nursery_mut().apply_block(super::BlockChanges {
            created: wide_created,
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let pf = split_forest
            .prepare_flush_all(&mut split_storage, true)
            .unwrap()
            .unwrap();
        split_forest.finish_flush(pf);
        let _ = split_forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![(
                make_ordered_op(0x75, 0),
                make_coin(3_000, vec![0x51; 20], 3, false, next_out),
            )],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let pf2 = split_forest
            .prepare_flush_all(&mut split_storage, true)
            .unwrap()
            .unwrap();
        split_forest.finish_flush(pf2);
        let mut steps = 0usize;
        while let Some(comp) = split_forest
            .prepare_compact_step(&mut split_storage)
            .unwrap()
        {
            split_forest.finish_compact_step(comp);
            steps += 1;
            assert!(steps <= 16);
        }
        assert!(steps >= 2);
        let mut all_live = Vec::new();
        split_forest
            .for_each_coin(&split_storage, |op, c| all_live.push((op, c.clone())))
            .unwrap();
        assert_eq!(all_live.len() as u64, next_out + 1);

        let mut err_storage = ConcurrentCountingStorage::new();
        let mut err_forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();
        let k0 = make_ordered_op(0x10, 0);
        let k1 = make_ordered_op(0x90, 0);
        for (idx, k) in [k0, k1].into_iter().enumerate() {
            let _ = err_forest.nursery_mut().apply_block(super::BlockChanges {
                created: vec![(k, make_coin(500, vec![0x51], 1, false, idx as u64))],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let pf = err_forest
                .prepare_flush_all(&mut err_storage, true)
                .unwrap()
                .unwrap();
            err_forest.finish_flush(pf);
        }
        let t0_block = err_forest.manifest.levels[0][1].root().address;
        let t1_block = err_forest.manifest.levels[0][0].root().address;
        assert!(t1_block.get() > t0_block.get());
        {
            let mut guard = err_storage.inner.files.write().unwrap();
            let buf = guard.get_mut(&file).unwrap();
            let offset0 = (t0_block.get() as usize) * crate::grid::BLOCK_SIZE + 64;
            buf[offset0] ^= 0xFF;
            let offset1 = (t1_block.get() as usize) * crate::grid::BLOCK_SIZE;
            buf[offset1] ^= 0xFF;
        }
        assert!(k0 < k1);
        let err_a = err_forest.prefetch(&err_storage, &[k0, k1], 2).unwrap_err();
        assert_eq!(
            err_a,
            super::ForestError::Grid(crate::grid::GridError::Corrupt(
                crate::grid::GridCorruptReason::BlockChecksumMismatch
            ))
        );
        let err_b = err_forest.prefetch(&err_storage, &[k1, k0], 2).unwrap_err();
        assert_eq!(err_b, err_a);
        let err_k1 = err_forest.prefetch(&err_storage, &[k1], 2).unwrap_err();
        assert_eq!(
            err_k1,
            super::ForestError::Grid(crate::grid::GridError::Corrupt(
                crate::grid::GridCorruptReason::BlockHeader
            ))
        );

        let mut cmp_storage = crate::grid::sim::SimStorage::new();
        let cmp_cfg = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 4096,
            compaction_bytes_max: 4096,
            target_table_bytes: 4096,
            l0_tables_max: 1,
            l1_bytes_max: 128,
            level_size_multiplier: 2,
        };
        let mut cmp_forest = super::ExternalCoinForest::new_empty(file, 256, cmp_cfg).unwrap();
        assert_eq!(cmp_forest.needs_compaction(), None);

        let k_del = make_ordered_op(0x20, 0);
        let k_pad1 = make_ordered_op(0x21, 0);
        let k_pad2 = make_ordered_op(0x22, 0);
        let coin_del = make_coin(1000, vec![0x51; 40], 1, false, 0);
        let _ = cmp_forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![(k_del, coin_del.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let pf = cmp_forest
            .prepare_flush_all(&mut cmp_storage, true)
            .unwrap()
            .unwrap();
        cmp_forest.finish_flush(pf);
        assert_eq!(cmp_forest.needs_compaction(), None);

        let _ = cmp_forest.nursery_mut().apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: vec![(k_del, coin_del.clone())],
            overwritten: Vec::new(),
        });
        let pf = cmp_forest
            .prepare_flush_all(&mut cmp_storage, true)
            .unwrap()
            .unwrap();
        cmp_forest.finish_flush(pf);
        assert_eq!(cmp_forest.needs_compaction(), Some(0));

        let mut dup_fs_forest = cmp_forest.clone();
        dup_fs_forest.manifest_blocks[0].address =
            dup_fs_forest.grid.free_set_pointers()[0].address;
        assert!(matches!(
            dup_fs_forest.prepare_compact_step(&mut cmp_storage),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestDuplicateBlock
            ))
        ));

        let mut dup_mb_forest = cmp_forest.clone();
        let dup_ptr = dup_mb_forest.manifest_blocks[0];
        dup_mb_forest.manifest_blocks.push(dup_ptr);
        assert!(matches!(
            dup_mb_forest.prepare_compact_step(&mut cmp_storage),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestDuplicateBlock
            ))
        ));

        let prep_bottom = cmp_forest
            .prepare_compact_step(&mut cmp_storage)
            .unwrap()
            .unwrap();
        let rep_bottom = cmp_forest.finish_compact_step(prep_bottom);
        assert_eq!(rep_bottom.input_tables, 2);
        assert_eq!(cmp_forest.manifest.table_count(), 0);

        let mut l2_storage = crate::grid::sim::SimStorage::new();
        let mut l2_forest = super::ExternalCoinForest::new_empty(file, 256, cmp_cfg).unwrap();
        let coin_del_l2 = make_coin(1000, vec![0x51; 50], 1, false, 0);
        let coin_pad1 = make_coin(1000, vec![0x51; 50], 1, false, 1);
        for (k, coin) in [(k_del, coin_del_l2.clone()), (k_pad1, coin_pad1)] {
            let _ = l2_forest.nursery_mut().apply_block(super::BlockChanges {
                created: vec![(k, coin)],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let pf = l2_forest
                .prepare_flush_all(&mut l2_storage, true)
                .unwrap()
                .unwrap();
            l2_forest.finish_flush(pf);
        }
        while let Some(prep) = l2_forest.prepare_compact_step(&mut l2_storage).unwrap() {
            l2_forest.finish_compact_step(prep);
        }
        assert!(!l2_forest.manifest.levels[2].is_empty());

        let _ = l2_forest.nursery_mut().apply_block(super::BlockChanges {
            created: Vec::new(),
            spent: vec![(k_del, coin_del_l2)],
            overwritten: Vec::new(),
        });
        let pf = l2_forest
            .prepare_flush_all(&mut l2_storage, true)
            .unwrap()
            .unwrap();
        l2_forest.finish_flush(pf);
        let _ = l2_forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![(k_pad2, make_coin(500, vec![0x51], 2, false, 2))],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let pf = l2_forest
            .prepare_flush_all(&mut l2_storage, true)
            .unwrap()
            .unwrap();
        l2_forest.finish_flush(pf);
        assert_eq!(l2_forest.needs_compaction(), Some(0));
        let prep_inter = l2_forest
            .prepare_compact_step(&mut l2_storage)
            .unwrap()
            .unwrap();
        let rep_inter = l2_forest.finish_compact_step(prep_inter);
        assert_eq!(rep_inter.source_level, 0);
        assert_eq!(rep_inter.dest_level, 1);
        assert_eq!(rep_inter.input_tables, 2);
        assert!(l2_forest.get(&l2_storage, k_del).unwrap().is_none());
    }

    #[test]
    fn streaming_table_data_scanner_matches_full_decode_across_valid_and_corrupt_blocks() {
        let mut ops: Vec<_> = (1..=6u64).map(|tag| make_outpoint(tag, 0)).collect();
        ops.sort();
        let coin_a = make_coin(123_456, vec![0x51, 0x52, 0x53], 10, true, 1);
        let coin_b = make_coin(
            789_012,
            vec![0x51; crate::script::SCRIPT_SIZE_MAX],
            25,
            false,
            2,
        );
        let entries = vec![
            super::TableEntry::new(ops[0], super::TableValue::Coin(coin_a.clone())),
            super::TableEntry::new(ops[2], super::TableValue::Tombstone),
            super::TableEntry::new(ops[4], super::TableValue::Coin(coin_b.clone())),
        ];
        let valid_block = super::encode_table_data_block(&entries).unwrap();

        let reference_lookup = |bytes: &[u8], target: crate::transaction::NonNullOutPoint| {
            let decoded = super::decode_table_data_block(bytes)?;
            let Some(entry_count) = std::num::NonZeroUsize::new(decoded.len()) else {
                return Ok(super::ScannedTableDataBlock::Empty);
            };
            let last_entry_key = decoded.last().unwrap().outpoint();
            let (lookup, reached_end) =
                match decoded.binary_search_by_key(&target, super::TableEntry::outpoint) {
                    Ok(idx) => {
                        let value = match &decoded[idx].value {
                            super::TableValue::Coin(coin) => {
                                super::OwnedTableLookup::Coin(coin.clone())
                            }
                            super::TableValue::Tombstone => super::OwnedTableLookup::Tombstone,
                        };
                        (value, idx + 1 == decoded.len())
                    }
                    Err(idx) => (super::OwnedTableLookup::Miss, idx == decoded.len()),
                };
            Ok(super::ScannedTableDataBlock::NonEmpty {
                entry_count,
                first_key: decoded[0].outpoint(),
                last_key: reached_end.then_some(last_entry_key),
                lookup,
            })
        };

        for &probe in &ops {
            assert_eq!(
                super::lookup_in_table_data_block(&valid_block, probe),
                reference_lookup(&valid_block, probe)
            );
        }
        assert!(matches!(
            super::lookup_in_table_data_block(&valid_block, ops[0]).unwrap(),
            super::ScannedTableDataBlock::NonEmpty {
                last_key: None,
                lookup,
                ..
            } if lookup == super::OwnedTableLookup::Coin(coin_a.clone())
        ));
        assert!(matches!(
            super::lookup_in_table_data_block(&valid_block, ops[2]).unwrap(),
            super::ScannedTableDataBlock::NonEmpty {
                last_key: None,
                lookup: super::OwnedTableLookup::Tombstone,
                ..
            }
        ));
        assert!(matches!(
            super::lookup_in_table_data_block(&valid_block, ops[1]).unwrap(),
            super::ScannedTableDataBlock::NonEmpty {
                last_key: None,
                lookup: super::OwnedTableLookup::Miss,
                ..
            }
        ));
        assert!(matches!(
            super::lookup_in_table_data_block(&valid_block, ops[4]).unwrap(),
            super::ScannedTableDataBlock::NonEmpty {
                last_key: Some(last),
                lookup,
                ..
            } if last == ops[4] && lookup == super::OwnedTableLookup::Coin(coin_b.clone())
        ));

        let multi_early =
            super::scan_table_data_block_targets(&valid_block, &[ops[0], ops[1], ops[2]]).unwrap();
        assert_eq!(
            multi_early,
            super::ScannedTableDataBlockTargets::NonEmpty {
                entry_count: std::num::NonZeroUsize::new(3).unwrap(),
                first_key: ops[0],
                last_key: None,
                lookups: vec![
                    super::OwnedTableLookup::Coin(coin_a.clone()),
                    super::OwnedTableLookup::Miss,
                    super::OwnedTableLookup::Tombstone,
                ],
            }
        );
        let multi_full =
            super::scan_table_data_block_targets(&valid_block, &[ops[0], ops[2], ops[4], ops[5]])
                .unwrap();
        assert_eq!(
            multi_full,
            super::ScannedTableDataBlockTargets::NonEmpty {
                entry_count: std::num::NonZeroUsize::new(3).unwrap(),
                first_key: ops[0],
                last_key: Some(ops[4]),
                lookups: vec![
                    super::OwnedTableLookup::Coin(coin_a.clone()),
                    super::OwnedTableLookup::Tombstone,
                    super::OwnedTableLookup::Coin(coin_b.clone()),
                    super::OwnedTableLookup::Miss,
                ],
            }
        );

        let empty_block = super::encode_table_data_block(&[]).unwrap();
        assert_eq!(
            super::lookup_in_table_data_block(&empty_block, ops[0]),
            reference_lookup(&empty_block, ops[0])
        );

        let mut bad_magic = valid_block.clone();
        bad_magic[0] ^= 0xff;
        let mut bad_version = valid_block.clone();
        bad_version[4] ^= 0x01;
        let mut huge_count = valid_block.clone();
        huge_count[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut trailing = valid_block.clone();
        trailing.push(0xaa);

        let mut unsorted = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut unsorted);
        super::GRID_FORMAT_VERSION.encode(&mut unsorted);
        2u32.encode(&mut unsorted);
        super::encode_table_entry(
            &super::TableEntry::new(ops[2], super::TableValue::Tombstone),
            &mut unsorted,
        );
        super::encode_table_entry(
            &super::TableEntry::new(ops[0], super::TableValue::Tombstone),
            &mut unsorted,
        );

        let mut bad_tag = valid_block.clone();
        bad_tag[super::TABLE_DATA_HEADER_SIZE + super::OUTPOINT_ENCODED_SIZE] = 0x99;

        let mut bad_amount = valid_block.clone();
        let coin0_start = super::TABLE_DATA_HEADER_SIZE + super::OUTPOINT_ENCODED_SIZE + 1;
        bad_amount[coin0_start..coin0_start + 8].copy_from_slice(&(-1i64).to_le_bytes());

        let mut zero_height = valid_block.clone();
        zero_height[coin0_start + 8..coin0_start + 12].copy_from_slice(&0u32.to_le_bytes());

        let mut bad_cb_flag = valid_block.clone();
        bad_cb_flag[coin0_start + 12] = 2;

        let mut op_return_script = valid_block.clone();
        op_return_script[coin0_start + super::COIN_FIXED_ENCODED_SIZE + 1] =
            crate::script::OP_RETURN;

        let mut script_too_long = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut script_too_long);
        super::GRID_FORMAT_VERSION.encode(&mut script_too_long);
        1u32.encode(&mut script_too_long);
        ops[0].encode(&mut script_too_long);
        super::TABLE_TAG_COIN.encode(&mut script_too_long);
        100i64.encode(&mut script_too_long);
        1u32.encode(&mut script_too_long);
        0u8.encode(&mut script_too_long);
        [0u8; super::OUT_NUM_BYTES].encode(&mut script_too_long);
        crate::serialize::write_compact_size(
            &mut script_too_long,
            crate::script::SCRIPT_SIZE_MAX + 1,
        );

        let mut duplicate_key = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut duplicate_key);
        super::GRID_FORMAT_VERSION.encode(&mut duplicate_key);
        2u32.encode(&mut duplicate_key);
        super::encode_table_entry(
            &super::TableEntry::new(ops[0], super::TableValue::Tombstone),
            &mut duplicate_key,
        );
        super::encode_table_entry(
            &super::TableEntry::new(ops[0], super::TableValue::Tombstone),
            &mut duplicate_key,
        );

        let mut max_entries_ops: Vec<_> = (1..=super::TABLE_DATA_ENTRIES_MAX as u64)
            .map(|tag| make_outpoint(90_000 + tag, 0))
            .collect();
        max_entries_ops.sort();
        let mut max_entries_v1_block = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut max_entries_v1_block);
        super::GRID_FORMAT_VERSION.encode(&mut max_entries_v1_block);
        u32::try_from(super::TABLE_DATA_ENTRIES_MAX)
            .unwrap()
            .encode(&mut max_entries_v1_block);
        for &op in &max_entries_ops {
            super::encode_table_entry(
                &super::TableEntry::new(op, super::TableValue::Tombstone),
                &mut max_entries_v1_block,
            );
        }
        assert_eq!(
            super::lookup_in_table_data_block(&max_entries_v1_block, max_entries_ops[0]),
            reference_lookup(&max_entries_v1_block, max_entries_ops[0])
        );

        let mut over_max_count = max_entries_v1_block;
        let over_max = u32::try_from(super::TABLE_DATA_ENTRIES_MAX + 1).unwrap();
        over_max_count[8..12].copy_from_slice(&over_max.to_le_bytes());

        let mut trailing_before_trailer = valid_block.clone();
        let trailer_len = super::table_data_v2_trailer_len(entries.len());
        trailing_before_trailer.insert(valid_block.len() - trailer_len, 0xaa);

        let mut prefix_corrupt_cases: Vec<Vec<u8>> = vec![
            vec![0u8; 4],
            bad_magic,
            bad_version,
            huge_count,
            over_max_count,
            bad_tag,
            bad_amount,
            zero_height,
            bad_cb_flag,
            op_return_script,
            script_too_long,
            trailing,
        ];
        for cut in [
            super::TABLE_DATA_HEADER_SIZE + 10,
            super::TABLE_DATA_HEADER_SIZE + super::OUTPOINT_ENCODED_SIZE,
            coin0_start + 5,
            coin0_start + super::COIN_FIXED_ENCODED_SIZE,
            coin0_start + super::COIN_FIXED_ENCODED_SIZE + 2,
        ] {
            prefix_corrupt_cases.push(valid_block[..cut].to_vec());
        }
        let tail_corrupt_cases: Vec<Vec<u8>> = vec![
            trailing_before_trailer.clone(),
            valid_block[..valid_block.len() - 1].to_vec(),
            unsorted.clone(),
            duplicate_key.clone(),
        ];

        for case in &prefix_corrupt_cases {
            assert!(super::decode_table_data_block(case).is_err());
            for target in [ops[0], ops[4], ops[5]] {
                assert_eq!(
                    super::lookup_in_table_data_block(case, target),
                    reference_lookup(case, target)
                );
            }
        }
        for case in &tail_corrupt_cases {
            assert!(super::decode_table_data_block(case).is_err());
            for target in [ops[4], ops[5]] {
                assert_eq!(
                    super::lookup_in_table_data_block(case, target),
                    reference_lookup(case, target)
                );
            }
        }
        assert!(matches!(
            super::lookup_in_table_data_block(&trailing_before_trailer, ops[0]).unwrap(),
            super::ScannedTableDataBlock::NonEmpty {
                last_key: None,
                lookup,
                ..
            } if lookup == super::OwnedTableLookup::Coin(coin_a)
        ));
        assert!(matches!(
            super::lookup_in_table_data_block(&unsorted, ops[0]).unwrap(),
            super::ScannedTableDataBlock::NonEmpty {
                last_key: None,
                lookup: super::OwnedTableLookup::Miss,
                ..
            }
        ));
        assert!(matches!(
            super::lookup_in_table_data_block(&duplicate_key, ops[0]).unwrap(),
            super::ScannedTableDataBlock::NonEmpty {
                last_key: None,
                lookup: super::OwnedTableLookup::Tombstone,
                ..
            }
        ));
        let mut empty_trailing = empty_block;
        empty_trailing.insert(super::TABLE_DATA_HEADER_SIZE, 0x01);
        assert_eq!(
            super::lookup_in_table_data_block(&empty_trailing, ops[0]),
            Err(super::ForestCorruptReason::TableDataTrailingBytes)
        );
    }

    fn encode_v1_table_data_block_for_test(entries: &[super::TableEntry]) -> Vec<u8> {
        let mut payload = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut payload);
        super::GRID_FORMAT_VERSION.encode(&mut payload);
        u32::try_from(entries.len()).unwrap().encode(&mut payload);
        for entry in entries {
            super::encode_table_entry(entry, &mut payload);
        }
        payload
    }

    #[test]
    fn table_data_v1_backward_compatibility_and_v2_restart_point_lookups() {
        let mut ops: Vec<_> = (1..=85u64)
            .map(|tag| make_outpoint(70_000 + tag, 0))
            .collect();
        ops.sort();

        let mut entries = Vec::new();
        let mut present_ops = Vec::new();
        let mut missing_ops = Vec::new();
        for (idx, &op) in ops.iter().enumerate() {
            if idx % 5 == 0 {
                missing_ops.push(op);
            } else {
                present_ops.push(op);
                let value = if idx % 3 == 0 {
                    super::TableValue::Tombstone
                } else {
                    super::TableValue::Coin(make_coin(
                        i64::try_from(idx + 1).unwrap() * 10,
                        vec![0x51; 20 + (idx % 47)],
                        u32::try_from(idx + 1).unwrap(),
                        idx == 1,
                        u64::try_from(idx).unwrap(),
                    ))
                };
                entries.push(super::TableEntry::new(op, value));
            }
        }
        assert_eq!(entries.len(), 68);
        assert_eq!(super::table_data_v2_restart_count(entries.len()), 5);

        let v1_block = encode_v1_table_data_block_for_test(&entries);
        let v2_block = super::encode_table_data_block(&entries).unwrap();
        assert_eq!(
            super::decode_table_data_block(&v1_block),
            Ok(entries.clone())
        );
        assert_eq!(
            super::decode_table_data_block(&v2_block),
            Ok(entries.clone())
        );

        let parsed_v1 = super::parse_table_data_header(&v1_block).unwrap();
        assert!(matches!(parsed_v1.layout, super::TableDataLayout::V1));
        let parsed_v2 = super::parse_table_data_header(&v2_block).unwrap();
        let super::TableDataLayout::V2(restarts) = parsed_v2.layout else {
            panic!("encoder writes v2 blocks");
        };
        assert_eq!(restarts.count(), 5);
        assert_eq!(restarts.offset(0), 0);

        for &probe in &ops {
            assert_eq!(
                super::lookup_in_table_data_block(&v2_block, probe),
                super::lookup_in_table_data_block(&v1_block, probe)
            );
        }

        let before_first = missing_ops[0];
        assert!(before_first < present_ops[0]);
        assert!(matches!(
            super::lookup_in_table_data_block(&v2_block, before_first).unwrap(),
            super::ScannedTableDataBlock::NonEmpty {
                first_key,
                last_key: None,
                lookup: super::OwnedTableLookup::Miss,
                ..
            } if first_key == present_ops[0]
        ));

        let last_present = *present_ops.last().unwrap();
        assert!(matches!(
            super::lookup_in_table_data_block(&v2_block, last_present).unwrap(),
            super::ScannedTableDataBlock::NonEmpty {
                first_key,
                last_key: Some(last),
                ..
            } if first_key == present_ops[0] && last == last_present
        ));

        let multi_targets = vec![
            missing_ops[0],
            present_ops[0],
            present_ops[15],
            present_ops[16],
            present_ops[17],
            present_ops[31],
            present_ops[32],
            missing_ops[8],
            present_ops[48],
            present_ops[67],
        ];
        let mut sorted_multi = multi_targets;
        sorted_multi.sort();
        sorted_multi.dedup();
        assert_eq!(
            super::scan_table_data_block_targets(&v2_block, &sorted_multi),
            super::scan_table_data_block_targets(&v1_block, &sorted_multi)
        );

        let multi_without_last = vec![present_ops[0], present_ops[16], present_ops[47]];
        assert_eq!(
            super::scan_table_data_block_targets(&v2_block, &multi_without_last),
            super::scan_table_data_block_targets(&v1_block, &multi_without_last)
        );
        assert!(matches!(
            super::scan_table_data_block_targets(&v2_block, &multi_without_last).unwrap(),
            super::ScannedTableDataBlockTargets::NonEmpty { last_key: None, .. }
        ));
    }

    #[test]
    fn table_data_v2_malformed_trailers_and_bounds_checks() {
        let empty_v2 = super::encode_table_data_block(&[]).unwrap();
        assert_eq!(empty_v2.len(), super::TABLE_DATA_HEADER_SIZE + 2);
        assert_eq!(super::decode_table_data_block(&empty_v2), Ok(Vec::new()));

        let truncated_empty = empty_v2[..super::TABLE_DATA_HEADER_SIZE].to_vec();
        assert_eq!(
            super::decode_table_data_block(&truncated_empty),
            Err(super::ForestCorruptReason::TableDataTruncated)
        );

        let mut empty_trailing_before_count = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut empty_trailing_before_count);
        super::TABLE_DATA_FORMAT_VERSION_V2.encode(&mut empty_trailing_before_count);
        0u32.encode(&mut empty_trailing_before_count);
        empty_trailing_before_count.push(0x42);
        0u16.encode(&mut empty_trailing_before_count);
        assert_eq!(
            super::decode_table_data_block(&empty_trailing_before_count),
            Err(super::ForestCorruptReason::TableDataTrailingBytes)
        );
        assert_eq!(
            super::lookup_in_table_data_block(&empty_trailing_before_count, make_outpoint(1, 0)),
            Err(super::ForestCorruptReason::TableDataTrailingBytes)
        );

        let mut empty_bad_restart_count = empty_v2.clone();
        let len = empty_bad_restart_count.len();
        empty_bad_restart_count[len - 2..].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            super::decode_table_data_block(&empty_bad_restart_count),
            Err(super::ForestCorruptReason::TableDataHeader)
        );

        let table = make_sorted_table(80_000, 35, 25, true);
        let valid_v2 = super::encode_table_data_block(table.entries()).unwrap();
        let v2_len = valid_v2.len();
        let trailer_len = super::table_data_v2_trailer_len(table.entries().len());
        let restarts_start = v2_len - trailer_len;

        let mut wrong_count = valid_v2.clone();
        wrong_count[v2_len - 2..].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            super::decode_table_data_block(&wrong_count),
            Err(super::ForestCorruptReason::TableDataHeader)
        );
        assert_eq!(
            super::lookup_in_table_data_block(&wrong_count, table.entries()[0].outpoint()),
            Err(super::ForestCorruptReason::TableDataHeader)
        );

        let mut nonzero_first_offset = valid_v2.clone();
        nonzero_first_offset[restarts_start..restarts_start + 2]
            .copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            super::decode_table_data_block(&nonzero_first_offset),
            Err(super::ForestCorruptReason::TableDataHeader)
        );
        assert_eq!(
            super::lookup_in_table_data_block(&nonzero_first_offset, table.entries()[0].outpoint()),
            Err(super::ForestCorruptReason::TableDataHeader)
        );

        let mut non_monotonic_offsets = valid_v2.clone();
        let off1 = u16::from_le_bytes([
            non_monotonic_offsets[restarts_start + 2],
            non_monotonic_offsets[restarts_start + 3],
        ]);
        non_monotonic_offsets[restarts_start + 4..restarts_start + 6]
            .copy_from_slice(&off1.to_le_bytes());
        assert_eq!(
            super::decode_table_data_block(&non_monotonic_offsets),
            Err(super::ForestCorruptReason::TableDataHeader)
        );
        assert_eq!(
            super::lookup_in_table_data_block(
                &non_monotonic_offsets,
                table.entries()[20].outpoint()
            ),
            Err(super::ForestCorruptReason::TableDataHeader)
        );

        let mut oob_offset = valid_v2.clone();
        oob_offset[restarts_start + 4..restarts_start + 6].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(
            super::decode_table_data_block(&oob_offset),
            Err(super::ForestCorruptReason::TableDataTruncated)
        );
        assert_eq!(
            super::lookup_in_table_data_block(&oob_offset, table.entries()[20].outpoint()),
            Err(super::ForestCorruptReason::TableDataTruncated)
        );

        let mut shifted_mid_entry = valid_v2.clone();
        let shifted = off1 + 1;
        shifted_mid_entry[restarts_start + 2..restarts_start + 4]
            .copy_from_slice(&shifted.to_le_bytes());
        assert_eq!(
            super::decode_table_data_block(&shifted_mid_entry),
            Err(super::ForestCorruptReason::TableDataHeader)
        );

        let file = crate::storage::FileId::UtxoGrid;
        let mut grid =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, 64).unwrap();
        let meta = super::write_table_meta_to_grid(&mut grid, 1, &table).unwrap();
        let mut scratch = crate::storage::AlignedSectorBuf::new(crate::grid::BLOCK_SECTORS);
        let first_op = table.entries()[0].outpoint();
        let mid_op = table.entries()[18].outpoint();
        let last_op = table.entries().last().unwrap().outpoint();

        let good_exp = super::resolve_table_data_block_expectation(&meta, first_op)
            .unwrap()
            .unwrap();
        let found = super::lookup_targets_in_table_data_block_on_grid(
            &grid,
            good_exp,
            &[first_op, mid_op, last_op],
            &mut scratch,
        )
        .unwrap();
        assert_eq!(found.len(), 3);

        let mut bad_first_meta = clone_table_meta(&meta);
        bad_first_meta.min_key = mid_op;
        let bad_first_exp = super::resolve_table_data_block_expectation(&bad_first_meta, mid_op)
            .unwrap()
            .unwrap();
        assert_eq!(
            super::lookup_targets_in_table_data_block_on_grid(
                &grid,
                bad_first_exp,
                &[mid_op],
                &mut scratch
            ),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let mut bad_last_meta = clone_table_meta(&meta);
        bad_last_meta.max_key = mid_op;
        let bad_last_exp = super::resolve_table_data_block_expectation(&bad_last_meta, mid_op)
            .unwrap()
            .unwrap();
        assert_eq!(
            super::lookup_targets_in_table_data_block_on_grid(
                &grid,
                bad_last_exp,
                &[mid_op],
                &mut scratch
            ),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );
    }

    #[test]
    fn table_data_v2_lookup_rejects_unsorted_restart_keys() {
        let table = make_sorted_table(85_000, 64, 25, true);
        let entries = table.entries();
        let interval = super::TABLE_DATA_RESTART_INTERVAL;
        let block_with_buckets = |order: [usize; 4]| {
            let reordered: Vec<super::TableEntry> = order
                .iter()
                .flat_map(|&bucket| entries[bucket * interval..(bucket + 1) * interval].to_vec())
                .collect();
            super::encode_table_data_block(&reordered).unwrap()
        };
        assert_eq!(
            super::decode_table_data_block(&block_with_buckets([0, 1, 2, 3])).as_deref(),
            Ok(entries)
        );
        for (order, target_index) in [
            ([1, 2, 0, 3], 40),
            ([0, 2, 1, 3], 5),
            ([0, 1, 3, 2], 63),
            ([0, 2, 2, 3], 5),
            ([0, 1, 2, 2], 40),
        ] {
            let block = block_with_buckets(order);
            assert_eq!(
                super::lookup_in_table_data_block(&block, entries[target_index].outpoint()),
                Err(super::ForestCorruptReason::TableDataUnsorted),
                "{order:?}"
            );
        }
    }

    #[test]
    fn table_data_v2_block_boundary_counts_the_restart_of_the_next_entry() {
        let entry_count = super::TABLE_DATA_RESTART_INTERVAL + 1;
        let entries_with_last_script = |script_len: usize| {
            let mut entries = make_sorted_table(97_000, entry_count, 3_800, false)
                .entries()
                .to_vec();
            let last = entries.last_mut().unwrap();
            *last = super::TableEntry::new(
                last.outpoint(),
                super::TableValue::Coin(make_coin(1, vec![0x51; script_len], 1, false, 0)),
            );
            entries
        };
        let block_len = |entries: &[super::TableEntry]| {
            let bytes = entries.iter().map(super::encoded_table_entry_size).sum();
            super::table_data_v2_block_len(bytes, entries.len())
        };
        let base_script_len = 1_000;
        let slack =
            crate::grid::BLOCK_PAYLOAD_MAX - block_len(&entries_with_last_script(base_script_len));

        for (extra_bytes, expected_block_entries) in
            [(0, vec![entry_count]), (1, vec![entry_count - 1, 1])]
        {
            let entries = entries_with_last_script(base_script_len + slack + extra_bytes);
            assert_eq!(
                block_len(&entries),
                crate::grid::BLOCK_PAYLOAD_MAX + extra_bytes
            );
            let (ranges, _) = super::partition_entries_for_blocks(&entries);
            assert_eq!(
                ranges
                    .iter()
                    .map(std::iter::ExactSizeIterator::len)
                    .collect::<Vec<_>>(),
                expected_block_entries
            );

            let mut grid = crate::grid::Grid::open(
                crate::grid::sim::SimStorage::new(),
                crate::storage::FileId::UtxoGrid,
                64,
            )
            .unwrap();
            let mut writer = super::StreamingTableWriter::new(super::FOREST_TABLE_BYTES_MAX, 1);
            for entry in entries.iter().cloned() {
                writer.push_entry(&mut grid, entry).unwrap();
            }
            let (emitted, _, _) = writer.finish(&mut grid).unwrap();
            assert_eq!(emitted.len(), 1);
            assert_eq!(
                super::u32_to_usize(emitted[0].data_block_count()),
                expected_block_entries.len()
            );
            assert_eq!(
                super::read_table_from_grid(&grid, emitted[0].root())
                    .unwrap()
                    .entries(),
                entries
            );
        }
    }

    #[test]
    fn streaming_table_writer_v2_matches_partition_and_encode_block_boundaries() {
        let table = make_sorted_table(95_000, 1_800, 10, true);
        let (ranges, expected_bytes) = super::partition_entries_for_blocks(table.entries());
        assert!(ranges.len() >= 2);

        let file = crate::storage::FileId::UtxoGrid;
        let mut grid_direct =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, 128).unwrap();
        let meta_direct = super::write_table_meta_to_grid(&mut grid_direct, 1, &table).unwrap();

        let mut grid_stream =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, 128).unwrap();
        let mut writer = super::StreamingTableWriter::new(super::FOREST_TABLE_BYTES_MAX, 1);
        for entry in table.entries().iter().cloned() {
            writer.push_entry(&mut grid_stream, entry).unwrap();
        }
        let (emitted, _, output_bytes) = writer.finish(&mut grid_stream).unwrap();
        assert_eq!(emitted.len(), 1);
        assert_eq!(output_bytes, expected_bytes);
        let meta_stream = &emitted[0];

        let (
            super::TableMetaStorage::Indexed {
                index: idx_direct, ..
            },
            super::TableMetaStorage::Indexed {
                index: idx_stream, ..
            },
        ) = (&meta_direct.storage, &meta_stream.storage)
        else {
            panic!("expected indexed tables");
        };
        assert_eq!(idx_direct.chunks.len(), ranges.len());
        assert_eq!(idx_stream.chunks.len(), ranges.len());
        for (chunk_direct, chunk_stream) in idx_direct.chunks.iter().zip(&idx_stream.chunks) {
            assert_eq!(chunk_direct.last_key, chunk_stream.last_key);
            let payload_direct = grid_direct
                .read_block(chunk_direct.pointer, crate::grid::UserBlockKind::TableData)
                .unwrap();
            let payload_stream = grid_stream
                .read_block(chunk_stream.pointer, crate::grid::UserBlockKind::TableData)
                .unwrap();
            assert_eq!(payload_direct, payload_stream);
            let parsed = super::parse_table_data_header(&payload_stream).unwrap();
            assert!(matches!(parsed.layout, super::TableDataLayout::V2(_)));
        }
        assert_eq!(
            super::read_table_from_grid(&grid_stream, meta_stream.root()),
            Ok(table)
        );
    }

    #[test]
    fn write_flush_streams_multi_table_nursery_with_identical_entries_bounds_and_filters() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 256u64;
        let mut cfg =
            super::ForestConfig::for_chain(std::num::NonZeroUsize::new(4 * 1024 * 1024).unwrap());
        cfg.flush_bytes_max = 1_024;
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();

        let mut created = Vec::new();
        let mut spent = Vec::new();
        let mut expected_entries = Vec::new();
        for i in 0..48u64 {
            let op = make_outpoint(97_000 + i, 0);
            if i % 5 == 0 {
                let prev = make_coin(1_000 + i as i64, vec![0x51; 25], 1, false, i);
                spent.push((op, prev));
                expected_entries.push(super::TableEntry::new(op, super::TableValue::Tombstone));
            } else {
                let script_len = 25 + usize::try_from((i % 7) * 16).unwrap();
                let coin = make_coin(2_000 + i as i64, vec![0x51; script_len], 2, false, i);
                created.push((op, coin.clone()));
                expected_entries.push(super::TableEntry::new(op, super::TableValue::Coin(coin)));
            }
        }
        expected_entries.sort_unstable_by_key(super::TableEntry::outpoint);

        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: created.clone(),
            spent: spent.clone(),
            overwritten: Vec::new(),
        });

        let prep = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        let checkpoint = prep.grid_checkpoint().clone();
        let flushed_bytes = prep.flushed_table_bytes;
        forest.finish_flush(prep);

        let l0 = &forest.manifest.levels[0];
        assert!(l0.len() >= 3);
        let expected_total_bytes: u64 = expected_entries
            .iter()
            .map(|entry| super::usize_to_u64(super::encoded_table_entry_size(entry)))
            .sum();
        assert_eq!(flushed_bytes, expected_total_bytes);

        let mut collected_entries = Vec::new();
        let mut prev_max: Option<crate::transaction::NonNullOutPoint> = None;
        let mut expected_id = 0u64;
        for meta in l0.iter().rev() {
            assert_eq!(meta.id, expected_id);
            expected_id += 1;
            let table =
                super::read_table_from_grid(&forest.grid.as_reader(&storage), meta.root()).unwrap();
            let entries = table.entries();
            assert_eq!(entries.len(), super::u32_to_usize(meta.entry_count.get()));
            assert_eq!(entries.first().unwrap().outpoint(), meta.min_key);
            assert_eq!(entries.last().unwrap().outpoint(), meta.max_key);
            if let Some(prev) = prev_max {
                assert!(prev < meta.min_key);
            }
            prev_max = Some(meta.max_key);
            for entry in entries {
                assert!(
                    meta.filter
                        .contains(super::outpoint_key_hash(entry.outpoint()))
                );
            }
            collected_entries.extend_from_slice(entries);
        }
        assert_eq!(collected_entries, expected_entries);
        assert_eq!(forest.manifest.next_table_id, expected_id);

        let reopened = super::ExternalCoinForest::open(&storage, file, &checkpoint, cfg).unwrap();
        for (op, coin) in &created {
            assert_eq!(reopened.get(&storage, *op).unwrap(), Some(coin.clone()));
        }
        for (op, _) in &spent {
            assert_eq!(reopened.get(&storage, *op).unwrap(), None);
        }

        let first_flush_count = l0.len();
        let second_op = created[0].0;
        let replacement_coin = make_coin(9_999, vec![0x51; 25], 3, false, 9_999);
        let second_extra_op = make_outpoint(98_000, 0);
        let second_extra_coin = make_coin(8_888, vec![0x51; 64], 3, false, 10_000);
        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![(second_extra_op, second_extra_coin.clone())],
            spent: Vec::new(),
            overwritten: vec![super::OverwrittenCoin {
                outpoint: second_op,
                previous: created[0].1.clone(),
                replacement: replacement_coin.clone(),
            }],
        });
        let prep2 = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        forest.finish_flush(prep2);
        let l0_after = &forest.manifest.levels[0];
        assert!(l0_after.len() > first_flush_count);
        for [newer, older] in l0_after.array_windows() {
            assert!(newer.id > older.id);
        }
        assert_eq!(
            forest.get(&storage, second_op).unwrap(),
            Some(replacement_coin)
        );
        assert_eq!(
            forest.get(&storage, second_extra_op).unwrap(),
            Some(second_extra_coin)
        );
    }

    #[test]
    #[should_panic(expected = "outpoint > last_meta.max_key")]
    fn streaming_table_writer_rejects_duplicate_key_across_table_boundary() {
        let mut grid = crate::grid::Grid::open(
            crate::grid::sim::SimStorage::new(),
            crate::storage::FileId::UtxoGrid,
            64,
        )
        .unwrap();
        let mut writer = super::StreamingTableWriter::new(1, 1);
        let op = make_outpoint(99_001, 0);
        writer
            .push_entry_ref(&mut grid, op, super::TableValueRef::Tombstone)
            .unwrap();
        writer
            .push_entry_ref(&mut grid, op, super::TableValueRef::Tombstone)
            .unwrap();
    }

    #[test]
    #[should_panic(expected = "outpoint > last_meta.max_key")]
    fn streaming_table_writer_rejects_decreasing_key_across_table_boundary() {
        let mut grid = crate::grid::Grid::open(
            crate::grid::sim::SimStorage::new(),
            crate::storage::FileId::UtxoGrid,
            64,
        )
        .unwrap();
        let mut writer = super::StreamingTableWriter::new(1, 1);
        let mut ops = [make_outpoint(99_002, 0), make_outpoint(99_003, 0)];
        ops.sort();
        writer
            .push_entry_ref(&mut grid, ops[1], super::TableValueRef::Tombstone)
            .unwrap();
        writer
            .push_entry_ref(&mut grid, ops[0], super::TableValueRef::Tombstone)
            .unwrap();
    }

    #[test]
    fn external_coin_forest_reopen_retains_table_index_and_reuses_prefetch_worker_threads() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 256u64;
        let cfg =
            super::ForestConfig::for_chain(std::num::NonZeroUsize::new(4 * 1024 * 1024).unwrap());
        let mut storage = ConcurrentCountingStorage::new();
        let mut forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();

        let mut keys = Vec::new();
        let mut created = Vec::new();
        for i in 0..32u64 {
            let op = make_outpoint(30_000 + i, 0);
            let coin = make_coin(5_000 + i as i64, vec![0x51; 6_000], 1, false, i);
            keys.push(op);
            created.push((op, coin));
        }
        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: created.clone(),
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let prep = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        let checkpoint = prep.grid_checkpoint().clone();
        forest.finish_flush(prep);
        assert!(forest.manifest.levels[0][0].is_indexed());

        let reopened = super::ExternalCoinForest::open(&storage, file, &checkpoint, cfg).unwrap();
        assert!(reopened.manifest.levels[0][0].is_indexed());

        storage.reset_stats();
        let found = reopened.get(&storage, keys[12]).unwrap();
        assert_eq!(found, Some(created[12].1.clone()));
        assert_eq!(storage.total_reads(), 1);

        let pool_thread_ids = || -> std::collections::HashSet<std::thread::ThreadId> {
            super::lock_prefetch_workers(&reopened.prefetch_pool.workers)
                .iter()
                .map(|handle| handle.thread().id())
                .collect()
        };

        storage.reset_stats();
        storage.set_delay_us(1_500);
        let initial = reopened.prefetch(&storage, &keys, 2).unwrap();
        assert_eq!(initial.len(), keys.len());
        let initial_pool_threads = pool_thread_ids();
        assert_eq!(initial_pool_threads.len(), 2);
        let initial_threads = storage.reader_threads();
        assert!(!initial_threads.is_empty());
        assert!(initial_threads.is_subset(&initial_pool_threads));

        storage.reset_stats();
        let first = reopened.prefetch(&storage, &keys, 4).unwrap();
        assert_eq!(first, initial);
        let pool_threads = pool_thread_ids();
        assert_eq!(pool_threads.len(), 4);
        assert!(initial_pool_threads.is_subset(&pool_threads));
        let first_threads = storage.reader_threads();
        assert!(!first_threads.is_empty());
        assert!(first_threads.is_subset(&pool_threads));
        assert!(format!("{:?}", reopened.prefetch_pool).contains("PrefetchPool"));

        storage.reset_stats();
        let second = reopened.prefetch(&storage, &keys, 4).unwrap();
        assert_eq!(second, first);
        assert_eq!(std::sync::Arc::strong_count(&storage.inner), 1);
        assert_eq!(std::sync::Arc::strong_count(&reopened.manifest), 1);
        assert_eq!(pool_thread_ids(), pool_threads);
        let second_threads = storage.reader_threads();
        assert!(!second_threads.is_empty());
        assert!(second_threads.is_subset(&pool_threads));

        storage.reset_stats();
        let bounded = reopened.prefetch(&storage, &keys, 2).unwrap();
        assert_eq!(bounded, first);
        assert_eq!(std::sync::Arc::strong_count(&storage.inner), 1);
        assert_eq!(pool_thread_ids(), pool_threads);
        let bounded_threads = storage.reader_threads();
        assert!(!bounded_threads.is_empty());
        assert!(bounded_threads.len() <= 2);
        assert!(bounded_threads.is_subset(&pool_threads));

        storage.reset_stats();
        let single_key = reopened.prefetch(&storage, &keys[..1], 4).unwrap();
        assert_eq!(single_key.get(keys[0]), Some(Some(&created[0].1)));
        let single_thread = reopened.prefetch(&storage, &keys, 1).unwrap();
        assert_eq!(single_thread, first);
        storage.set_delay_us(0);

        let weak_pool = std::sync::Arc::downgrade(&reopened.prefetch_pool.shared);
        assert_eq!(weak_pool.strong_count(), 5);
        drop(reopened);
        assert_eq!(weak_pool.strong_count(), 0);

        let guard_pool = super::PrefetchPool::new();
        {
            let _unarmed = super::PrefetchPanicGuard {
                shared: &guard_pool.shared,
                armed: false,
            };
        }
        assert!(matches!(
            super::lock_prefetch_state(&guard_pool.shared.state).phase,
            super::PrefetchPoolPhase::Idle
        ));
        {
            let _armed = super::PrefetchPanicGuard {
                shared: &guard_pool.shared,
                armed: true,
            };
        }
        let guard_state = super::lock_prefetch_state(&guard_pool.shared.state);
        assert!(matches!(
            guard_state.phase,
            super::PrefetchPoolPhase::Panicked
        ));
        drop(guard_state);

        let exhausted_job = super::ActivePrefetchJob {
            grid: std::sync::Arc::new(forest.grid.block_reader(&storage).unwrap()),
            groups: vec![super::PrefetchBlockGroup {
                step_rank: 0,
                expectation: super::TableDataBlockExpectation {
                    pointer: forest.manifest.levels[0][0].root(),
                    expected_entry_count: None,
                    first_key_bound: super::TableDataFirstKeyBound::Exact(keys[0]),
                    expected_last_key: keys[0],
                },
                candidate_indices: vec![0],
                outpoints: vec![keys[0]],
            }],
            next_index: std::sync::atomic::AtomicUsize::new(1),
        };
        let mut scratch = crate::storage::AlignedSectorBuf::new(crate::grid::BLOCK_SECTORS);
        let exhausted_output = super::run_prefetch_job_worker(&exhausted_job, &mut scratch);
        assert!(exhausted_output.results.is_empty());
        assert_eq!(
            exhausted_job
                .next_index
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );
    }

    #[test]
    fn streaming_compaction_matches_reference_for_regular_and_split_paths_and_rolls_back() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 2048u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 2 * 1024 * 1024,
            flush_bytes_max: 2 * 1024 * 1024,
            compaction_bytes_max: 160 * 1024,
            target_table_bytes: 70 * 1024,
            l0_tables_max: 2,
            l1_bytes_max: 140 * 1024,
            level_size_multiplier: 2,
        };

        let mut ext_storage = crate::grid::sim::SimStorage::new();
        let mut ext_forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();
        let mut ref_forest =
            super::CoinForest::open(crate::grid::sim::SimStorage::new(), file, capacity, cfg)
                .unwrap();

        let mut all_ops = Vec::new();
        for batch in 0..8u64 {
            let mut created = Vec::new();
            let mut spent = Vec::new();
            for i in 0..24u64 {
                let op = make_outpoint(70_000 + batch * 100 + i, 0);
                let coin = make_coin(
                    1_000 + (batch * 100 + i) as i64,
                    vec![0x51; 2_500],
                    (batch as u32) + 1,
                    false,
                    batch * 100 + i,
                );
                all_ops.push(op);
                created.push((op, coin));
            }
            if batch >= 2 {
                for i in 0..8u64 {
                    let prev_batch = batch - 2;
                    let op = make_outpoint(70_000 + prev_batch * 100 + i, 0);
                    let coin = make_coin(
                        1_000 + (prev_batch * 100 + i) as i64,
                        vec![0x51; 2_500],
                        (prev_batch as u32) + 1,
                        false,
                        prev_batch * 100 + i,
                    );
                    spent.push((op, coin));
                }
            }
            let changes = super::BlockChanges {
                created,
                spent,
                overwritten: Vec::new(),
            };
            let _ = ext_forest.nursery_mut().apply_block(changes.clone());
            let _ = ref_forest.apply_block(changes);

            let prep = ext_forest
                .prepare_flush_all(&mut ext_storage, true)
                .unwrap()
                .unwrap();
            ext_forest.finish_flush(prep);
            ref_forest.flush_step().unwrap();

            while ext_forest.needs_compaction().is_some() || ref_forest.needs_compaction().is_some()
            {
                assert_eq!(ext_forest.needs_compaction(), ref_forest.needs_compaction());
                let ext_prep = ext_forest
                    .prepare_compact_step(&mut ext_storage)
                    .unwrap()
                    .unwrap();
                let ext_report = ext_forest.finish_compact_step(ext_prep);
                let ref_report = ref_forest.compact_step().unwrap();
                assert_eq!(ext_report, ref_report);

                assert_eq!(
                    ext_forest.manifest.next_table_id,
                    ref_forest.manifest().next_table_id
                );
                for level_idx in 0..super::FOREST_LEVELS_COUNT {
                    let ext_level = &ext_forest.manifest.levels[level_idx];
                    let ref_level = &ref_forest.manifest().levels[level_idx];
                    assert_eq!(ext_level.len(), ref_level.len());
                    for (em, rm) in ext_level.iter().zip(ref_level.iter()) {
                        assert_eq!(em.id, rm.id);
                        assert_eq!(em.entry_count, rm.entry_count);
                        assert_eq!(em.byte_size, rm.byte_size);
                        assert_eq!(em.min_key, rm.min_key);
                        assert_eq!(em.max_key, rm.max_key);
                        assert_eq!(em.filter_len, rm.filter_len);
                        assert_eq!(em.filter, rm.filter);
                        let (ext_entries, _) = super::read_table_entries_with_blocks(
                            &ext_forest.grid.as_reader(&ext_storage),
                            em,
                        )
                        .unwrap();
                        let (ref_entries, _) =
                            super::read_table_entries_with_blocks(ref_forest.grid(), rm).unwrap();
                        assert_eq!(ext_entries, ref_entries);
                    }
                }
            }
        }

        for &op in &all_ops {
            assert_eq!(
                ext_forest.get(&ext_storage, op).unwrap(),
                ref_forest.get(op).unwrap()
            );
        }

        let mut fail_storage = crate::grid::sim::SimStorage::new();
        let mut fail_forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();
        for batch in 0..3u64 {
            let created: Vec<_> = (0..18u64)
                .map(|i| {
                    let op = make_outpoint(80_000 + batch * 50 + i, 0);
                    let coin = make_coin(500 + i as i64, vec![0x51; 2_500], 1, false, i);
                    (op, coin)
                })
                .collect();
            let _ = fail_forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let prep = fail_forest
                .prepare_flush_all(&mut fail_storage, true)
                .unwrap()
                .unwrap();
            fail_forest.finish_flush(prep);
        }
        assert!(fail_forest.needs_compaction().is_some());
        let before_alloc = fail_forest.grid.free_set().allocated_count();
        let before_manifest = (*fail_forest.manifest).clone();
        let mut saw_write_err = false;
        let mut completed = None;
        for fail_at in 0..32 {
            fail_storage.set_fail_at(fail_at, std::io::ErrorKind::Other);
            match fail_forest.prepare_compact_step(&mut fail_storage) {
                Ok(Some(prep)) => {
                    completed = Some(prep);
                    break;
                }
                Ok(None) => panic!("expected compaction work"),
                Err(err) => {
                    if matches!(err, super::ForestError::GridWrite(_)) {
                        saw_write_err = true;
                    }
                    assert!(matches!(
                        err,
                        super::ForestError::Grid(_)
                            | super::ForestError::GridWrite(_)
                            | super::ForestError::Checkpoint(_)
                    ));
                    assert_eq!(fail_forest.grid.free_set().allocated_count(), before_alloc);
                    assert_eq!(*fail_forest.manifest, before_manifest);
                }
            }
        }
        assert!(saw_write_err);
        fail_storage.clear_fail();
        let ok_report = fail_forest.finish_compact_step(completed.unwrap());
        assert!(ok_report.compacted);
    }

    #[test]
    fn split_compaction_keeps_tombstones_that_hide_coins_in_deeper_levels() {
        let file = crate::storage::FileId::UtxoGrid;
        let mut ops: Vec<_> = (0..16u64)
            .map(|tag| make_outpoint(700_000 + tag, 0))
            .collect();
        ops.sort();
        let coin_at = |index: usize| {
            let coin = make_coin(1_000, vec![0x51; 20], 1, false, index as u64);
            super::TableEntry::new(ops[index], super::TableValue::Coin(coin))
        };
        let tombstone_at =
            |index: usize| super::TableEntry::new(ops[index], super::TableValue::Tombstone);

        for (deep_index, expected_left_entries) in [(0usize, 6u32), (6, 6), (13, 4)] {
            let mut storage = crate::grid::sim::SimStorage::new();
            let tables = [
                (1usize, [0, 6, 10, 14].map(tombstone_at).to_vec()),
                (2, [2, 4].map(coin_at).to_vec()),
                (2, [7, 8].map(coin_at).to_vec()),
                (2, [11, 12].map(coin_at).to_vec()),
                (3, vec![coin_at(deep_index)]),
            ];
            let left_bytes: usize = [&tables[1].1, &tables[2].1]
                .into_iter()
                .flatten()
                .map(super::encoded_table_entry_size)
                .sum::<usize>()
                + 4 * super::TABLE_ENTRY_ENCODED_SIZE_MIN;
            let cfg = super::ForestConfig {
                nursery_bytes_budget: 4_096,
                flush_bytes_max: 4_096,
                compaction_bytes_max: left_bytes as u64,
                target_table_bytes: 4_096,
                l0_tables_max: 1,
                l1_bytes_max: 100,
                level_size_multiplier: 1_000,
            };
            let mut forest = super::ExternalCoinForest::new_empty(file, 256, cfg).unwrap();
            let mut manifest = super::LevelManifest::empty();
            for (level, entries) in tables {
                let table = super::Table::build(entries).unwrap();
                let id = manifest.next_table_id;
                manifest.next_table_id += 1;
                let meta = super::write_table_meta_to_grid(
                    &mut forest.grid.as_writer(&mut storage),
                    id,
                    &table,
                )
                .unwrap();
                std::sync::Arc::make_mut(&mut manifest.levels[level]).push(meta);
            }
            forest.manifest = std::sync::Arc::new(manifest);
            let prepared_grid = forest.grid.prepare_checkpoint(&mut storage, None).unwrap();
            forest.grid.finish_checkpoint(prepared_grid);

            let prep = forest.prepare_compact_step(&mut storage).unwrap().unwrap();
            let report = forest.finish_compact_step(prep);
            assert_eq!((report.source_level, report.dest_level), (1, 2));
            assert_eq!(report.input_tables, 3);
            assert_eq!(report.output_tables, 1);
            assert_eq!(forest.manifest.levels[1].len(), 1);
            assert_eq!(forest.manifest.levels[1][0].entry_count.get(), 2);
            assert_eq!(forest.manifest.levels[2].len(), 2);
            assert_eq!(
                forest.manifest.levels[2][0].entry_count.get(),
                expected_left_entries
            );
            for hidden in [0usize, 6, 10, 14] {
                assert_eq!(forest.get(&storage, ops[hidden]).unwrap(), None);
            }
            for live in [2usize, 4, 7, 8, 11, 12] {
                assert!(forest.get(&storage, ops[live]).unwrap().is_some());
            }
        }
    }

    #[test]
    fn streaming_compaction_rolls_back_when_a_late_block_is_corrupt() {
        let file = crate::storage::FileId::UtxoGrid;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 8 * 1024 * 1024,
            flush_bytes_max: 8 * 1024 * 1024,
            compaction_bytes_max: 32 * 1024 * 1024,
            target_table_bytes: 128 * 1024,
            l0_tables_max: 1,
            l1_bytes_max: 16 * 1024 * 1024,
            level_size_multiplier: 10,
        };
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut forest = super::ExternalCoinForest::new_empty(file, 1024, cfg).unwrap();
        for batch in 0..2u64 {
            let created = (0..2_500u64)
                .map(|i| {
                    (
                        make_outpoint(600_000 + batch * 10_000 + i, 0),
                        make_coin(1_000, vec![0x51; 220], 1, false, i),
                    )
                })
                .collect();
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let prep = forest
                .prepare_flush_all(&mut storage, true)
                .unwrap()
                .unwrap();
            forest.finish_flush(prep);
        }
        let super::TableMetaStorage::Indexed { index, .. } = &forest.manifest.levels[0][0].storage
        else {
            panic!("expected an indexed table");
        };
        assert!(index.chunks.len() > 2 * crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
        let last_block = index.chunks.last().unwrap().pointer.address;
        let allocated_before = forest.grid.free_set().allocated_count();
        let manifest_before = (*forest.manifest).clone();

        storage.corrupt_block_bit(file, last_block, crate::grid::BLOCK_HEADER_SIZE, 0);
        storage.trace_block_writes();
        assert_eq!(
            forest.prepare_compact_step(&mut storage).unwrap_err(),
            super::ForestError::Grid(crate::grid::GridError::Corrupt(
                crate::grid::GridCorruptReason::BlockChecksumMismatch
            ))
        );
        assert!(!storage.block_writes().is_empty());
        assert_eq!(forest.grid.free_set().allocated_count(), allocated_before);
        assert_eq!(forest.grid.free_set().pending_release_count(), 0);
        assert_eq!(*forest.manifest, manifest_before);

        storage.corrupt_block_bit(file, last_block, crate::grid::BLOCK_HEADER_SIZE, 0);
        let prep = forest.prepare_compact_step(&mut storage).unwrap().unwrap();
        assert!(forest.finish_compact_step(prep).compacted);
        let mut coins = 0usize;
        forest.for_each_coin(&storage, |_, _| coins += 1).unwrap();
        assert_eq!(coins, 5_000);
    }

    #[test]
    fn streaming_compaction_batched_io_and_throughput_instrumentation() {
        #[derive(Debug)]
        struct CountingIoStorage {
            inner: crate::grid::sim::SimStorage,
            read_calls: std::sync::atomic::AtomicUsize,
            read_sectors_total: std::sync::atomic::AtomicUsize,
            read_multi_block_calls: std::sync::atomic::AtomicUsize,
            write_calls: usize,
            write_sectors_total: usize,
            write_multi_block_calls: usize,
        }

        impl CountingIoStorage {
            fn new() -> CountingIoStorage {
                CountingIoStorage {
                    inner: crate::grid::sim::SimStorage::new(),
                    read_calls: std::sync::atomic::AtomicUsize::new(0),
                    read_sectors_total: std::sync::atomic::AtomicUsize::new(0),
                    read_multi_block_calls: std::sync::atomic::AtomicUsize::new(0),
                    write_calls: 0,
                    write_sectors_total: 0,
                    write_multi_block_calls: 0,
                }
            }

            fn reset_counts(&mut self) {
                self.read_calls
                    .store(0, std::sync::atomic::Ordering::Relaxed);
                self.read_sectors_total
                    .store(0, std::sync::atomic::Ordering::Relaxed);
                self.read_multi_block_calls
                    .store(0, std::sync::atomic::Ordering::Relaxed);
                self.write_calls = 0;
                self.write_sectors_total = 0;
                self.write_multi_block_calls = 0;
            }
        }

        impl crate::storage::Storage for CountingIoStorage {
            fn read_sectors(
                &self,
                file: crate::storage::FileId,
                start_sector: u64,
                out: &mut [crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                self.read_calls
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.read_sectors_total
                    .fetch_add(out.len(), std::sync::atomic::Ordering::Relaxed);
                if out.len() > crate::grid::BLOCK_SECTORS {
                    self.read_multi_block_calls
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                self.inner.read_sectors(file, start_sector, out)
            }

            fn write_sectors(
                &mut self,
                file: crate::storage::FileId,
                start_sector: u64,
                data: &[crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                self.write_calls += 1;
                self.write_sectors_total += data.len();
                if data.len() > crate::grid::BLOCK_SECTORS {
                    self.write_multi_block_calls += 1;
                }
                self.inner.write_sectors(file, start_sector, data)
            }

            fn sync(
                &mut self,
                file: crate::storage::FileId,
            ) -> Result<(), crate::storage::StorageError> {
                self.inner.sync(file)
            }

            fn file_bytes(
                &self,
                file: crate::storage::FileId,
            ) -> Result<u64, crate::storage::StorageError> {
                self.inner.file_bytes(file)
            }

            fn truncate_sectors(
                &mut self,
                file: crate::storage::FileId,
                sector_count: u64,
            ) -> Result<(), crate::storage::StorageError> {
                self.inner.truncate_sectors(file, sector_count)
            }

            fn remove_segments_above(
                &mut self,
                kind: crate::storage::SegmentKind,
                max_segment: u32,
            ) -> Result<(), crate::storage::StorageError> {
                self.inner.remove_segments_above(kind, max_segment)
            }

            fn remove_segments_below(
                &mut self,
                kind: crate::storage::SegmentKind,
                min_segment: u32,
            ) -> Result<(), crate::storage::StorageError> {
                self.inner.remove_segments_below(kind, min_segment)
            }

            fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
                self.inner.block_sector_reader()
            }

            fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
                self.inner.index_sector_reader()
            }
        }

        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 4096u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 8 * 1024 * 1024,
            flush_bytes_max: 8 * 1024 * 1024,
            compaction_bytes_max: 32 * 1024 * 1024,
            target_table_bytes: 2 * 1024 * 1024,
            l0_tables_max: 4,
            l1_bytes_max: 16 * 1024 * 1024,
            level_size_multiplier: 10,
        };
        let mut storage = CountingIoStorage::new();
        let mut forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();

        for batch in 0..5u64 {
            let mut created = Vec::with_capacity(2_000);
            for i in 0..2_000u64 {
                let op = make_outpoint(900_000 + batch * 10_000 + i, 0);
                let coin = make_coin(
                    10_000 + i as i64,
                    vec![0x51; 220],
                    1 + batch as u32,
                    false,
                    i,
                );
                created.push((op, coin));
            }
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let prep = forest
                .prepare_flush_all(&mut storage, true)
                .unwrap()
                .unwrap();
            forest.finish_flush(prep);
        }

        assert_eq!(forest.needs_compaction(), Some(0));
        storage.reset_counts();
        let started = std::time::Instant::now();
        let prep = forest.prepare_compact_step(&mut storage).unwrap().unwrap();
        let elapsed = started.elapsed();
        let report = forest.finish_compact_step(prep);

        let read_calls = storage
            .read_calls
            .load(std::sync::atomic::Ordering::Relaxed);
        let read_blocks = storage
            .read_sectors_total
            .load(std::sync::atomic::Ordering::Relaxed)
            / crate::grid::BLOCK_SECTORS;
        let read_multi = storage
            .read_multi_block_calls
            .load(std::sync::atomic::Ordering::Relaxed);
        let write_calls = storage.write_calls;
        let write_blocks = storage.write_sectors_total / crate::grid::BLOCK_SECTORS;
        let write_multi = storage.write_multi_block_calls;

        eprintln!(
            "streaming_compaction_metrics: input_tables={} output_tables={} input_bytes={} output_bytes={} read_blocks={} read_calls={} read_multi={} write_blocks={} write_calls={} write_multi={} elapsed_ms={:.2}",
            report.input_tables,
            report.output_tables,
            report.input_bytes,
            report.output_bytes,
            read_blocks,
            read_calls,
            read_multi,
            write_blocks,
            write_calls,
            write_multi,
            elapsed.as_secs_f64() * 1000.0
        );

        assert!(report.compacted);
        assert!(read_multi > 0);
        assert!(write_multi > 0);
        assert!(read_calls * 2 < read_blocks);
        assert!(write_calls * 2 < write_blocks);
    }

    #[test]
    fn utxo_forest_manifest_shares_untouched_levels_and_tables_with_arc() {
        let mut storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let file = crate::storage::FileId::UtxoGrid;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 512,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 64 * 1024,
            target_table_bytes: 200,
            l0_tables_max: 2,
            l1_bytes_max: 300,
            level_size_multiplier: 2,
        };
        let mut forest = super::ExternalCoinForest::new_empty(file, 2048, cfg).unwrap();

        let assert_unique_refs = |manifest: &super::LevelManifest| {
            for level in &manifest.levels {
                assert_eq!(std::sync::Arc::strong_count(level), 1);
                for table in level.iter() {
                    assert_eq!(std::sync::Arc::strong_count(table), 1);
                }
            }
        };

        let mut next_tag = 1u64;
        for batch in 0..10u64 {
            let mut created = Vec::new();
            for _ in 0..4u64 {
                let op = make_outpoint(next_tag, 0);
                let coin = make_coin(
                    1_000 + i64::try_from(next_tag).unwrap(),
                    vec![0x51; 20],
                    1 + u32::try_from(batch).unwrap(),
                    false,
                    next_tag,
                );
                created.push((op, coin));
                next_tag += 1;
            }
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let prep = forest
                .prepare_flush_all(&mut storage, false)
                .unwrap()
                .unwrap();
            let _ = forest.finish_flush(prep);
            assert_eq!(std::sync::Arc::strong_count(&forest.manifest), 1);
            assert_unique_refs(&forest.manifest);
            let mut compacted_all = false;
            for _ in 0..64 {
                let Some(prep_compact) = forest.prepare_compact_step(&mut storage).unwrap() else {
                    compacted_all = true;
                    break;
                };
                let _ = forest.finish_compact_step(prep_compact);
                assert_eq!(std::sync::Arc::strong_count(&forest.manifest), 1);
                assert_unique_refs(&forest.manifest);
            }
            assert!(compacted_all);
        }
        assert!(!forest.manifest.levels[0].is_empty());
        assert!(!forest.manifest.levels[1].is_empty());
        assert!(!forest.manifest.levels[2].is_empty());

        let levels_before_flush: Vec<_> = forest
            .manifest
            .levels
            .iter()
            .map(std::sync::Arc::clone)
            .collect();
        let l0_tables_before_flush: Vec<_> = forest.manifest.levels[0]
            .iter()
            .map(std::sync::Arc::clone)
            .collect();
        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![(
                make_outpoint(next_tag, 0),
                make_coin(2_000, vec![0x51; 20], 20, false, next_tag),
            )],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        next_tag += 1;
        let prep_flush = forest
            .prepare_flush_all(&mut storage, false)
            .unwrap()
            .unwrap();
        assert!(!std::sync::Arc::ptr_eq(
            &levels_before_flush[0],
            &prep_flush.next_manifest.levels[0]
        ));
        for (before, after) in levels_before_flush[1..]
            .iter()
            .zip(&prep_flush.next_manifest.levels[1..])
        {
            assert!(std::sync::Arc::ptr_eq(before, after));
        }
        for (idx, table_before) in l0_tables_before_flush.iter().enumerate() {
            assert!(std::sync::Arc::ptr_eq(
                table_before,
                &prep_flush.next_manifest.levels[0][idx + 1]
            ));
        }
        let _ = forest.finish_flush(prep_flush);
        drop(levels_before_flush);
        drop(l0_tables_before_flush);
        assert_eq!(std::sync::Arc::strong_count(&forest.manifest), 1);
        assert_unique_refs(&forest.manifest);

        for _ in 0..=cfg.l0_tables_max {
            if forest.manifest.levels[0].len() > cfg.l0_tables_max {
                break;
            }
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created: vec![(
                    make_outpoint(next_tag, 0),
                    make_coin(2_000, vec![0x51; 20], 25, false, next_tag),
                )],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            next_tag += 1;
            let prep = forest
                .prepare_flush_all(&mut storage, false)
                .unwrap()
                .unwrap();
            let _ = forest.finish_flush(prep);
            assert_eq!(std::sync::Arc::strong_count(&forest.manifest), 1);
            assert_unique_refs(&forest.manifest);
        }
        assert!(forest.manifest.levels[0].len() > cfg.l0_tables_max);

        let levels_before_compact: Vec<_> = forest
            .manifest
            .levels
            .iter()
            .map(std::sync::Arc::clone)
            .collect();
        let prep_compact = forest.prepare_compact_step(&mut storage).unwrap().unwrap();
        let src = prep_compact.report.source_level;
        let dst = prep_compact.report.dest_level;
        assert!(!std::sync::Arc::ptr_eq(
            &levels_before_compact[src],
            &prep_compact.next_manifest.levels[src]
        ));
        assert!(!std::sync::Arc::ptr_eq(
            &levels_before_compact[dst],
            &prep_compact.next_manifest.levels[dst]
        ));
        for (level_idx, (before, after)) in levels_before_compact
            .iter()
            .zip(&prep_compact.next_manifest.levels)
            .enumerate()
        {
            if level_idx != src && level_idx != dst {
                assert!(std::sync::Arc::ptr_eq(before, after));
            }
        }
        for table_after in prep_compact.next_manifest.levels[dst].iter() {
            if let Some(table_before) = levels_before_compact[dst]
                .iter()
                .find(|t| t.id() == table_after.id())
            {
                assert!(std::sync::Arc::ptr_eq(table_before, table_after));
            }
        }
        let _ = forest.finish_compact_step(prep_compact);
        drop(levels_before_compact);
        assert_eq!(std::sync::Arc::strong_count(&forest.manifest), 1);
        assert_unique_refs(&forest.manifest);

        let levels_before_rb: Vec<_> = forest
            .manifest
            .levels
            .iter()
            .map(std::sync::Arc::clone)
            .collect();
        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![(
                make_outpoint(next_tag, 0),
                make_coin(3_000, vec![0x51; 20], 30, false, next_tag),
            )],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let prep_rb = forest
            .prepare_flush_all(&mut storage, false)
            .unwrap()
            .unwrap();
        assert!(!std::sync::Arc::ptr_eq(
            &levels_before_rb[0],
            &prep_rb.next_manifest.levels[0]
        ));
        for (before, after) in levels_before_rb[1..]
            .iter()
            .zip(&prep_rb.next_manifest.levels[1..])
        {
            assert!(std::sync::Arc::ptr_eq(before, after));
        }
        drop(prep_rb);
        forest.mark_needs_recovery();
        for (before, after) in levels_before_rb.iter().zip(&forest.manifest.levels) {
            assert!(std::sync::Arc::ptr_eq(before, after));
        }
        drop(levels_before_rb);
        assert_eq!(std::sync::Arc::strong_count(&forest.manifest), 1);
        assert_unique_refs(&forest.manifest);

        let mut compact_rb_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut compact_rb_forest = super::ExternalCoinForest::new_empty(file, 2048, cfg).unwrap();
        for i in 0..3u64 {
            let _ = compact_rb_forest
                .nursery_mut()
                .apply_block(super::BlockChanges {
                    created: vec![(
                        make_outpoint(50_000 + i, 0),
                        make_coin(
                            4_000,
                            vec![0x51; 20],
                            1 + u32::try_from(i).unwrap(),
                            false,
                            i,
                        ),
                    )],
                    spent: Vec::new(),
                    overwritten: Vec::new(),
                });
            let prep = compact_rb_forest
                .prepare_flush_all(&mut compact_rb_storage, false)
                .unwrap()
                .unwrap();
            let _ = compact_rb_forest.finish_flush(prep);
        }
        let compact_rb_levels_before: Vec<_> = compact_rb_forest
            .manifest
            .levels
            .iter()
            .map(std::sync::Arc::clone)
            .collect();
        let prep_compact_rb = compact_rb_forest
            .prepare_compact_step(&mut compact_rb_storage)
            .unwrap()
            .unwrap();
        drop(prep_compact_rb);
        compact_rb_forest.mark_needs_recovery();
        for (before, after) in compact_rb_levels_before
            .iter()
            .zip(&compact_rb_forest.manifest.levels)
        {
            assert!(std::sync::Arc::ptr_eq(before, after));
        }
        drop(compact_rb_levels_before);
        assert_eq!(std::sync::Arc::strong_count(&compact_rb_forest.manifest), 1);
        assert_unique_refs(&compact_rb_forest.manifest);

        let mut coin_forest =
            super::CoinForest::open(crate::grid::sim::SimStorage::new(), file, 2048, cfg).unwrap();
        for i in 0..4u64 {
            let _ = coin_forest.apply_block(super::BlockChanges {
                created: vec![(
                    make_outpoint(90_000 + i, 0),
                    make_coin(
                        5_000,
                        vec![0x51; 20],
                        1 + u32::try_from(i).unwrap(),
                        false,
                        i,
                    ),
                )],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let _ = coin_forest.flush_step().unwrap();
            assert_unique_refs(coin_forest.manifest());
        }
        let report = coin_forest.compact_step().unwrap();
        assert!(report.compacted);
        assert_unique_refs(coin_forest.manifest());

        let mut sorted_ops: Vec<_> = (0..64u64)
            .map(|tag| make_outpoint(200_000 + tag, 0))
            .collect();
        sorted_ops.sort();
        let partial_cfg = super::ForestConfig {
            nursery_bytes_budget: 512,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 64 * 1024,
            target_table_bytes: 120,
            l0_tables_max: 2,
            l1_bytes_max: 250,
            level_size_multiplier: 2,
        };
        let mut partial_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut partial_forest =
            super::ExternalCoinForest::new_empty(file, 2048, partial_cfg).unwrap();
        for batch in 0..3usize {
            let base = batch * 10;
            let created: Vec<_> = (0..3usize)
                .map(|offset| {
                    let index = base + offset;
                    (
                        sorted_ops[index],
                        make_coin(
                            6_000 + i64::try_from(index).unwrap(),
                            vec![0x51; 20],
                            1 + u32::try_from(batch).unwrap(),
                            false,
                            u64::try_from(index).unwrap(),
                        ),
                    )
                })
                .collect();
            let _ = partial_forest
                .nursery_mut()
                .apply_block(super::BlockChanges {
                    created,
                    spent: Vec::new(),
                    overwritten: Vec::new(),
                });
            let prep = partial_forest
                .prepare_flush_all(&mut partial_storage, false)
                .unwrap()
                .unwrap();
            let _ = partial_forest.finish_flush(prep);
        }
        let prep_l0_to_l1 = partial_forest
            .prepare_compact_step(&mut partial_storage)
            .unwrap()
            .unwrap();
        let _ = partial_forest.finish_compact_step(prep_l0_to_l1);
        assert!(partial_forest.manifest.levels[1].len() >= 3);

        let levels_before_l1_to_l2: Vec<_> = partial_forest
            .manifest
            .levels
            .iter()
            .map(std::sync::Arc::clone)
            .collect();
        let prep_l1_to_l2 = partial_forest
            .prepare_compact_step(&mut partial_storage)
            .unwrap()
            .unwrap();
        assert_eq!(prep_l1_to_l2.report.source_level, 1);
        assert_eq!(prep_l1_to_l2.report.dest_level, 2);
        let mut shared_src_tables = 0usize;
        for table_after in prep_l1_to_l2.next_manifest.levels[1].iter() {
            let table_before = levels_before_l1_to_l2[1]
                .iter()
                .find(|t| t.id() == table_after.id())
                .unwrap();
            assert!(std::sync::Arc::ptr_eq(table_before, table_after));
            shared_src_tables += 1;
        }
        assert!(shared_src_tables >= 2);
        let _ = partial_forest.finish_compact_step(prep_l1_to_l2);
        drop(levels_before_l1_to_l2);
        assert_unique_refs(&partial_forest.manifest);

        for offset in 0..3usize {
            let index = 40 + offset;
            let _ = partial_forest
                .nursery_mut()
                .apply_block(super::BlockChanges {
                    created: vec![(
                        sorted_ops[index],
                        make_coin(
                            7_000 + i64::try_from(offset).unwrap(),
                            vec![0x51; 20],
                            10 + u32::try_from(offset).unwrap(),
                            false,
                            u64::try_from(index).unwrap(),
                        ),
                    )],
                    spent: Vec::new(),
                    overwritten: Vec::new(),
                });
            let prep = partial_forest
                .prepare_flush_all(&mut partial_storage, false)
                .unwrap()
                .unwrap();
            let _ = partial_forest.finish_flush(prep);
        }
        let levels_before_partial_dst: Vec<_> = partial_forest
            .manifest
            .levels
            .iter()
            .map(std::sync::Arc::clone)
            .collect();
        let prep_partial_dst = partial_forest
            .prepare_compact_step(&mut partial_storage)
            .unwrap()
            .unwrap();
        assert_eq!(prep_partial_dst.report.source_level, 0);
        assert_eq!(prep_partial_dst.report.dest_level, 1);
        let mut shared_dst_tables = 0usize;
        for table_after in prep_partial_dst.next_manifest.levels[1].iter() {
            if let Some(table_before) = levels_before_partial_dst[1]
                .iter()
                .find(|t| t.id() == table_after.id())
            {
                assert!(std::sync::Arc::ptr_eq(table_before, table_after));
                shared_dst_tables += 1;
            }
        }
        assert!(shared_dst_tables >= 1);
        let _ = partial_forest.finish_compact_step(prep_partial_dst);
        drop(levels_before_partial_dst);
        assert_unique_refs(&partial_forest.manifest);

        let tombstone_cfg = super::ForestConfig {
            nursery_bytes_budget: 512,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 64 * 1024,
            target_table_bytes: 1_024,
            l0_tables_max: 2,
            l1_bytes_max: 64 * 1024,
            level_size_multiplier: 2,
        };
        let mut ext_tomb_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut ext_tomb_forest =
            super::ExternalCoinForest::new_empty(file, 2048, tombstone_cfg).unwrap();
        for (i, outpoint) in sorted_ops.iter().copied().enumerate().take(3) {
            let _ = ext_tomb_forest
                .nursery_mut()
                .apply_block(super::BlockChanges {
                    created: vec![(
                        outpoint,
                        make_coin(
                            8_000,
                            vec![0x51; 20],
                            1 + u32::try_from(i).unwrap(),
                            false,
                            u64::try_from(i).unwrap(),
                        ),
                    )],
                    spent: Vec::new(),
                    overwritten: Vec::new(),
                });
            let prep = ext_tomb_forest
                .prepare_flush_all(&mut ext_tomb_storage, false)
                .unwrap()
                .unwrap();
            let _ = ext_tomb_forest.finish_flush(prep);
        }
        let prep_seed = ext_tomb_forest
            .prepare_compact_step(&mut ext_tomb_storage)
            .unwrap()
            .unwrap();
        let _ = ext_tomb_forest.finish_compact_step(prep_seed);
        assert_eq!(ext_tomb_forest.manifest.levels[1].len(), 1);
        for i in 0..3usize {
            let _ = ext_tomb_forest
                .nursery_mut()
                .apply_block(super::BlockChanges {
                    created: Vec::new(),
                    spent: vec![(
                        sorted_ops[50 + i],
                        make_coin(
                            8_000,
                            vec![0x51; 20],
                            1,
                            false,
                            100 + u64::try_from(i).unwrap(),
                        ),
                    )],
                    overwritten: Vec::new(),
                });
            let prep = ext_tomb_forest
                .prepare_flush_all(&mut ext_tomb_storage, false)
                .unwrap()
                .unwrap();
            let _ = ext_tomb_forest.finish_flush(prep);
        }
        let l1_before_tomb = std::sync::Arc::clone(&ext_tomb_forest.manifest.levels[1]);
        let prep_tomb = ext_tomb_forest
            .prepare_compact_step(&mut ext_tomb_storage)
            .unwrap()
            .unwrap();
        assert_eq!(prep_tomb.report.source_level, 0);
        assert_eq!(prep_tomb.report.dest_level, 1);
        assert_eq!(prep_tomb.report.output_tables, 0);
        assert!(std::sync::Arc::ptr_eq(
            &l1_before_tomb,
            &prep_tomb.next_manifest.levels[1]
        ));
        let _ = ext_tomb_forest.finish_compact_step(prep_tomb);
        drop(l1_before_tomb);
        assert_unique_refs(&ext_tomb_forest.manifest);

        let mut coin_tomb_forest = super::CoinForest::open(
            crate::grid::sim::SimStorage::new(),
            file,
            2048,
            tombstone_cfg,
        )
        .unwrap();
        for (i, outpoint) in sorted_ops.iter().copied().enumerate().take(3) {
            let _ = coin_tomb_forest.apply_block(super::BlockChanges {
                created: vec![(
                    outpoint,
                    make_coin(
                        8_000,
                        vec![0x51; 20],
                        1 + u32::try_from(i).unwrap(),
                        false,
                        u64::try_from(i).unwrap(),
                    ),
                )],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let _ = coin_tomb_forest.flush_step().unwrap();
        }
        assert!(coin_tomb_forest.compact_step().unwrap().compacted);
        assert_eq!(coin_tomb_forest.manifest().levels()[1].len(), 1);
        for i in 0..3usize {
            let _ = coin_tomb_forest.apply_block(super::BlockChanges {
                created: Vec::new(),
                spent: vec![(
                    sorted_ops[50 + i],
                    make_coin(
                        8_000,
                        vec![0x51; 20],
                        1,
                        false,
                        100 + u64::try_from(i).unwrap(),
                    ),
                )],
                overwritten: Vec::new(),
            });
            let _ = coin_tomb_forest.flush_step().unwrap();
        }
        let coin_l1_before_tomb = std::sync::Arc::clone(&coin_tomb_forest.manifest().levels()[1]);
        let coin_tomb_report = coin_tomb_forest.compact_step().unwrap();
        assert!(coin_tomb_report.compacted);
        assert_eq!(coin_tomb_report.output_tables, 0);
        assert!(std::sync::Arc::ptr_eq(
            &coin_l1_before_tomb,
            &coin_tomb_forest.manifest().levels()[1]
        ));
        drop(coin_l1_before_tomb);
        assert_unique_refs(coin_tomb_forest.manifest());
    }

    #[test]
    fn prefetch_benchmark_colocated_outpoints() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 512u64;
        let cfg =
            super::ForestConfig::for_chain(std::num::NonZeroUsize::new(16 * 1024 * 1024).unwrap());
        let mut storage = ConcurrentCountingStorage::new();
        let mut forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();

        let mut created = Vec::with_capacity(4_000);
        let mut batch = Vec::with_capacity(400);
        for tx_idx in 0..400u64 {
            for vout in 0..10u32 {
                let op = make_outpoint(100_000 + tx_idx, vout);
                let coin = make_coin(
                    10_000 + i64::try_from(tx_idx * 10 + u64::from(vout)).unwrap(),
                    vec![0x51; 25],
                    1,
                    false,
                    tx_idx * 10 + u64::from(vout),
                );
                created.push((op, coin));
                if tx_idx % 10 == 0 {
                    batch.push(op);
                }
            }
        }
        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created,
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let prep = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        forest.finish_flush(prep);
        let data_blocks = forest.manifest.levels[0][0].data_block_count();
        assert!(data_blocks >= 4);

        let warmup = forest.prefetch(&storage, &batch, 4).unwrap();
        assert_eq!(warmup.len(), batch.len());

        let iterations = 50usize;
        storage.reset_stats();
        let start = std::time::Instant::now();
        for _ in 0..iterations {
            let prefetched = forest.prefetch(&storage, &batch, 4).unwrap();
            assert_eq!(prefetched.len(), batch.len());
        }
        let elapsed = start.elapsed();
        let total_reads = storage.total_reads();
        assert_eq!(total_reads % iterations, 0);
        let reads_per_batch = total_reads / iterations;
        eprintln!(
            "prefetch_benchmark_colocated_outpoints: data_blocks={data_blocks} batch_keys={} iterations={iterations} reads_per_batch={reads_per_batch} total_reads={total_reads} elapsed_ms={:.3}",
            batch.len(),
            elapsed.as_secs_f64() * 1000.0
        );
        assert_eq!(reads_per_batch, usize::try_from(data_blocks).unwrap());
    }

    #[test]
    fn table_data_v2_restart_point_and_buffer_reuse_benchmark() {
        let file = crate::storage::FileId::UtxoGrid;
        let mut grid =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, 64).unwrap();

        let coin_table = make_sorted_table(200_000, 790, 25, false);
        let coin_entries = coin_table.entries();
        let coin_v1 = encode_v1_table_data_block_for_test(coin_entries);
        let coin_v2 = super::encode_table_data_block(coin_entries).unwrap();
        assert!(coin_v2.len() > 60_000);
        assert!(coin_v2.len() <= crate::grid::BLOCK_PAYLOAD_MAX);

        let tombstone_table = make_sorted_table(300_000, 1_760, 0, true);
        let tombstone_entries: Vec<super::TableEntry> = tombstone_table
            .entries()
            .iter()
            .map(|entry| super::TableEntry::new(entry.outpoint(), super::TableValue::Tombstone))
            .collect();
        let tombstone_v1 = encode_v1_table_data_block_for_test(&tombstone_entries);
        let tombstone_v2 = super::encode_table_data_block(&tombstone_entries).unwrap();
        assert!(tombstone_v2.len() > 64_000);
        assert!(tombstone_v2.len() <= crate::grid::BLOCK_PAYLOAD_MAX);

        let coin_v1_ptr = grid
            .write_block(crate::grid::UserBlockKind::TableData, &coin_v1)
            .unwrap();
        let coin_v2_ptr = grid
            .write_block(crate::grid::UserBlockKind::TableData, &coin_v2)
            .unwrap();
        let tomb_v1_ptr = grid
            .write_block(crate::grid::UserBlockKind::TableData, &tombstone_v1)
            .unwrap();
        let tomb_v2_ptr = grid
            .write_block(crate::grid::UserBlockKind::TableData, &tombstone_v2)
            .unwrap();

        let coin_probes: Vec<_> = (0..64)
            .map(|i| coin_entries[(i * coin_entries.len()) / 64].outpoint())
            .collect();
        let tomb_probes: Vec<_> = (0..64)
            .map(|i| tombstone_entries[(i * tombstone_entries.len()) / 64].outpoint())
            .collect();

        let coin_exp = super::TableDataBlockExpectation {
            pointer: coin_v2_ptr,
            expected_entry_count: std::num::NonZeroU32::new(
                u32::try_from(coin_entries.len()).unwrap(),
            ),
            first_key_bound: super::TableDataFirstKeyBound::Exact(coin_entries[0].outpoint()),
            expected_last_key: coin_entries.last().unwrap().outpoint(),
        };
        let tomb_exp = super::TableDataBlockExpectation {
            pointer: tomb_v2_ptr,
            expected_entry_count: std::num::NonZeroU32::new(
                u32::try_from(tombstone_entries.len()).unwrap(),
            ),
            first_key_bound: super::TableDataFirstKeyBound::Exact(tombstone_entries[0].outpoint()),
            expected_last_key: tombstone_entries.last().unwrap().outpoint(),
        };

        let iterations = if cfg!(debug_assertions) {
            2usize
        } else {
            40usize
        };
        let mut scratch = crate::storage::AlignedSectorBuf::new(crate::grid::BLOCK_SECTORS);

        let start_coin_v1 = std::time::Instant::now();
        for _ in 0..iterations {
            for &target in &coin_probes {
                let payload = grid
                    .read_block(coin_v1_ptr, crate::grid::UserBlockKind::TableData)
                    .unwrap();
                let scanned = super::scan_table_data_block_targets(&payload, &[target]).unwrap();
                assert!(matches!(
                    scanned,
                    super::ScannedTableDataBlockTargets::NonEmpty { .. }
                ));
            }
        }
        let coin_v1_elapsed = start_coin_v1.elapsed();

        let start_coin_v2 = std::time::Instant::now();
        for _ in 0..iterations {
            for &target in &coin_probes {
                let lookups = super::lookup_targets_in_table_data_block_on_grid(
                    &grid,
                    coin_exp,
                    &[target],
                    &mut scratch,
                )
                .unwrap();
                assert_eq!(lookups.len(), 1);
            }
        }
        let coin_v2_elapsed = start_coin_v2.elapsed();

        let start_tomb_v1 = std::time::Instant::now();
        for _ in 0..iterations {
            for &target in &tomb_probes {
                let payload = grid
                    .read_block(tomb_v1_ptr, crate::grid::UserBlockKind::TableData)
                    .unwrap();
                let scanned = super::scan_table_data_block_targets(&payload, &[target]).unwrap();
                assert!(matches!(
                    scanned,
                    super::ScannedTableDataBlockTargets::NonEmpty { .. }
                ));
            }
        }
        let tomb_v1_elapsed = start_tomb_v1.elapsed();

        let start_tomb_v2 = std::time::Instant::now();
        for _ in 0..iterations {
            for &target in &tomb_probes {
                let lookups = super::lookup_targets_in_table_data_block_on_grid(
                    &grid,
                    tomb_exp,
                    &[target],
                    &mut scratch,
                )
                .unwrap();
                assert_eq!(lookups.len(), 1);
            }
        }
        let tomb_v2_elapsed = start_tomb_v2.elapsed();

        let total_lookups = (iterations * coin_probes.len()) as f64;
        eprintln!(
            "table_data_v2_benchmark: coin_block_bytes={} lookups={} v1_us={:.2} v2_us={:.2} speedup={:.2}x | tomb_block_bytes={} v1_us={:.2} v2_us={:.2} speedup={:.2}x",
            coin_v2.len(),
            iterations * coin_probes.len(),
            coin_v1_elapsed.as_secs_f64() * 1_000_000.0 / total_lookups,
            coin_v2_elapsed.as_secs_f64() * 1_000_000.0 / total_lookups,
            coin_v1_elapsed.as_secs_f64() / coin_v2_elapsed.as_secs_f64().max(1e-9),
            tombstone_v2.len(),
            tomb_v1_elapsed.as_secs_f64() * 1_000_000.0 / total_lookups,
            tomb_v2_elapsed.as_secs_f64() * 1_000_000.0 / total_lookups,
            tomb_v1_elapsed.as_secs_f64() / tomb_v2_elapsed.as_secs_f64().max(1e-9),
        );
    }

    #[test]
    fn prefetch_groups_colocated_outpoints_to_single_table_data_read() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 256u64;
        let cfg =
            super::ForestConfig::for_chain(std::num::NonZeroUsize::new(4 * 1024 * 1024).unwrap());
        let mut storage = ConcurrentCountingStorage::new();
        let mut single_block_forest =
            super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();

        let mut single_keys = Vec::new();
        let mut single_created = Vec::new();
        for vout in 0..16u32 {
            let op = make_outpoint(70_000, vout);
            let coin = make_coin(
                1_000 + i64::from(vout),
                vec![0x51; 25],
                1,
                false,
                u64::from(vout),
            );
            single_keys.push(op);
            single_created.push((op, coin));
        }
        let _ = single_block_forest
            .nursery_mut()
            .apply_block(super::BlockChanges {
                created: single_created.clone(),
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        let prep = single_block_forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        single_block_forest.finish_flush(prep);
        assert!(!single_block_forest.manifest.levels[0][0].is_indexed());

        for in_flight_max in [1usize, 4usize] {
            storage.reset_stats();
            let prefetched = single_block_forest
                .prefetch(&storage, &single_keys, in_flight_max)
                .unwrap();
            assert_eq!(storage.total_reads(), 1);
            assert_eq!(prefetched.len(), single_keys.len());
            for (op, coin) in &single_created {
                assert_eq!(prefetched.get(*op), Some(Some(coin)));
            }
        }

        storage.reset_stats();
        let reader = single_block_forest.grid.as_reader(&storage);
        let via_reader = super::prefetch_from_reader(
            &reader,
            single_block_forest.nursery(),
            &single_block_forest.manifest,
            &single_keys,
            4,
        )
        .unwrap();
        assert_eq!(storage.total_reads(), 1);
        assert_eq!(via_reader.len(), single_keys.len());

        let mut indexed_storage = ConcurrentCountingStorage::new();
        let mut indexed_forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();
        let mut indexed_keys = Vec::new();
        let mut indexed_created = Vec::new();
        for i in 0..32u64 {
            let op = make_outpoint(71_000 + (i / 8), u32::try_from(i % 8).unwrap());
            let coin = make_coin(
                5_000 + i64::try_from(i).unwrap(),
                vec![0x51; 6_000],
                1,
                false,
                i,
            );
            indexed_keys.push(op);
            indexed_created.push((op, coin));
        }
        let _ = indexed_forest
            .nursery_mut()
            .apply_block(super::BlockChanges {
                created: indexed_created.clone(),
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        let prep = indexed_forest
            .prepare_flush_all(&mut indexed_storage, true)
            .unwrap()
            .unwrap();
        indexed_forest.finish_flush(prep);
        let expected_blocks =
            usize::try_from(indexed_forest.manifest.levels[0][0].data_block_count()).unwrap();
        assert!(expected_blocks >= 4);

        for in_flight_max in [1usize, 4usize] {
            indexed_storage.reset_stats();
            let prefetched = indexed_forest
                .prefetch(&indexed_storage, &indexed_keys, in_flight_max)
                .unwrap();
            assert_eq!(indexed_storage.total_reads(), expected_blocks);
            assert_eq!(prefetched.len(), indexed_keys.len());
            for (op, coin) in &indexed_created {
                assert_eq!(prefetched.get(*op), Some(Some(coin)));
            }
        }
    }

    #[test]
    fn prefetch_l0_shadowing_tombstones_false_positives_and_deterministic_error_order() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 512u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 8_192,
            compaction_bytes_max: 16_384,
            target_table_bytes: 512,
            l0_tables_max: 2,
            l1_bytes_max: 1_024,
            level_size_multiplier: 2,
        };
        let mut storage = ConcurrentCountingStorage::new();
        let mut forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();

        let op_l1_keep = make_outpoint(10, 0);
        let op_shadow_coin = make_outpoint(20, 0);
        let op_shadow_tomb = make_outpoint(30, 0);
        let op_l0_old = make_outpoint(40, 0);
        let op_l0_new = make_outpoint(50, 0);

        let coin_l1 = make_coin(1_000, vec![0x51; 20], 1, false, 1);
        let coin_old_v1 = make_coin(2_000, vec![0x51; 20], 1, false, 2);
        let coin_tomb_base = make_coin(3_000, vec![0x51; 20], 1, false, 3);
        let coin_old_v2 = make_coin(2_500, vec![0x51; 20], 2, false, 4);
        let coin_l0_old = make_coin(4_000, vec![0x51; 20], 2, false, 5);
        let coin_new_v3 = make_coin(2_900, vec![0x51; 20], 3, false, 6);
        let coin_l0_new = make_coin(5_000, vec![0x51; 20], 3, false, 7);

        for batch in 0..3u64 {
            let mut created = Vec::new();
            if batch == 0 {
                created.push((op_l1_keep, coin_l1.clone()));
                created.push((op_shadow_coin, coin_old_v1.clone()));
                created.push((op_shadow_tomb, coin_tomb_base.clone()));
            }
            for j in 0..4u64 {
                let op = make_outpoint(100 + batch * 10 + j, 0);
                created.push((
                    op,
                    make_coin(500, vec![0x51; 20], 1, false, 100 + batch * 10 + j),
                ));
            }
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let prep = forest
                .prepare_flush_all(&mut storage, true)
                .unwrap()
                .unwrap();
            forest.finish_flush(prep);
        }
        while let Some(comp) = forest.prepare_compact_step(&mut storage).unwrap() {
            let _ = forest.finish_compact_step(comp);
        }
        assert!(!forest.manifest.levels[1].is_empty());

        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![
                (op_shadow_coin, coin_old_v2.clone()),
                (op_l0_old, coin_l0_old.clone()),
            ],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let prep = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        forest.finish_flush(prep);

        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![
                (op_shadow_coin, coin_new_v3.clone()),
                (op_l0_new, coin_l0_new.clone()),
            ],
            spent: vec![(op_shadow_tomb, coin_tomb_base.clone())],
            overwritten: Vec::new(),
        });
        let prep = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        forest.finish_flush(prep);
        assert_eq!(forest.manifest.levels[0].len(), 2);

        let mut false_positive = None;
        for probe_vout in 1..20_000u32 {
            let candidate = make_outpoint(25, probe_vout);
            if super::might_exist_in_manifest(&forest.manifest, candidate) {
                false_positive = Some(candidate);
                break;
            }
        }
        let fp_key = false_positive.unwrap();
        let out_of_range = make_outpoint(999_999, 0);
        let query = vec![
            op_shadow_tomb,
            fp_key,
            op_shadow_coin,
            op_l1_keep,
            op_l0_old,
            op_l0_new,
            out_of_range,
        ];

        for in_flight_max in [1usize, 4usize] {
            let prefetched = forest.prefetch(&storage, &query, in_flight_max).unwrap();
            let reader = forest.grid.as_reader(&storage);
            for &op in &query {
                let expected =
                    super::lookup_manifest_on_grid(&reader, &forest.manifest, op).unwrap();
                assert_eq!(prefetched.get(op), Some(expected.as_ref()));
            }
        }

        let reader = forest.grid.as_reader(&storage);
        let l1_tables = &forest.manifest.levels[1];
        assert!(l1_tables.len() >= 2);
        let table_a = l1_tables[0].as_ref();
        let table_b = l1_tables[1].as_ref();
        assert!(table_b.min_key < table_b.max_key);
        let key_a = table_a.min_key;
        let key_b = table_b.max_key;

        let corrupt_a = super::TableMeta {
            id: table_a.id,
            storage: table_a.storage.clone(),
            entry_count: std::num::NonZeroU32::new(table_a.entry_count.get() + 1).unwrap(),
            byte_size: table_a.byte_size,
            min_key: table_a.min_key,
            max_key: table_a.max_key,
            filter_len: table_a.filter_len,
            filter_blocks: table_a.filter_blocks.clone(),
            filter: table_a.filter.clone(),
        };
        let corrupt_b = super::TableMeta {
            id: table_b.id,
            storage: table_b.storage.clone(),
            entry_count: table_b.entry_count,
            byte_size: table_b.byte_size,
            min_key: table_b.max_key,
            max_key: table_b.max_key,
            filter_len: table_b.filter_len,
            filter_blocks: table_b.filter_blocks.clone(),
            filter: table_b.filter.clone(),
        };
        let corrupt_manifest = super::LevelManifest {
            next_table_id: forest.manifest.next_table_id,
            levels: std::array::from_fn(|lvl| {
                if lvl == 1 {
                    std::sync::Arc::new(vec![
                        std::sync::Arc::new(super::TableMeta {
                            id: corrupt_a.id,
                            storage: corrupt_a.storage.clone(),
                            entry_count: corrupt_a.entry_count,
                            byte_size: corrupt_a.byte_size,
                            min_key: corrupt_a.min_key,
                            max_key: corrupt_a.max_key,
                            filter_len: corrupt_a.filter_len,
                            filter_blocks: corrupt_a.filter_blocks.clone(),
                            filter: corrupt_a.filter.clone(),
                        }),
                        std::sync::Arc::new(super::TableMeta {
                            id: corrupt_b.id,
                            storage: corrupt_b.storage.clone(),
                            entry_count: corrupt_b.entry_count,
                            byte_size: corrupt_b.byte_size,
                            min_key: corrupt_b.min_key,
                            max_key: corrupt_b.max_key,
                            filter_len: corrupt_b.filter_len,
                            filter_blocks: corrupt_b.filter_blocks.clone(),
                            filter: corrupt_b.filter.clone(),
                        }),
                    ])
                } else {
                    std::sync::Arc::new(Vec::new())
                }
            }),
        };
        let err_a = super::lookup_manifest_on_grid(&reader, &corrupt_manifest, key_a).unwrap_err();
        let err_b = super::lookup_manifest_on_grid(&reader, &corrupt_manifest, key_b).unwrap_err();
        assert_ne!(err_a, err_b);

        assert!(key_a < key_b);
        let empty_nursery = super::Nursery::new(1024);
        let pref_ab = super::prefetch_from_reader(
            &reader,
            &empty_nursery,
            &corrupt_manifest,
            &[key_a, key_b],
            4,
        )
        .unwrap_err();
        assert_eq!(pref_ab, err_a);

        let pref_ba = super::prefetch_from_reader(
            &reader,
            &empty_nursery,
            &corrupt_manifest,
            &[key_b, key_a],
            4,
        )
        .unwrap_err();
        assert_eq!(pref_ba, err_a);
    }

    #[test]
    fn prefetch_with_sector_reader_matches_storage_prefetch_and_errors() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 256u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 4_096,
            compaction_bytes_max: 8_192,
            target_table_bytes: 512,
            l0_tables_max: 2,
            l1_bytes_max: 1_024,
            level_size_multiplier: 2,
        };
        let mut storage = ConcurrentCountingStorage::new();
        let mut ext = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();
        let mut all_keys = Vec::new();

        for batch in 0..6u64 {
            let mut created = Vec::new();
            for j in 0..8u64 {
                let tag = batch * 100 + j + 1;
                let op = make_outpoint(tag, 0);
                let coin = make_coin(
                    ((tag as i64) + 1) * 1_000,
                    vec![0x51, (tag & 0xff) as u8],
                    (batch + 1) as u32,
                    j == 0,
                    batch * 8 + j,
                );
                created.push((op, coin));
                all_keys.push(op);
            }
            let _ = ext.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            if batch < 5 {
                let prepared = ext.prepare_flush_all(&mut storage, true).unwrap().unwrap();
                let _ = ext.finish_flush(prepared);
                for _ in 0..capacity {
                    let Some(comp) = ext.prepare_compact_step(&mut storage).unwrap() else {
                        break;
                    };

                    let _ = ext.finish_compact_step(comp);
                }
                assert!(ext.prepare_compact_step(&mut storage).unwrap().is_none());
            }
        }

        let sector_reader = crate::storage::Storage::sector_reader(&storage, file).unwrap();
        let cached_reader =
            || super::PrefetchSource::SectorReader(std::sync::Arc::clone(&sector_reader));
        let nursery_only_key = *all_keys.last().unwrap();
        let disk_single_key = all_keys[0];
        let missing_key = make_outpoint(99_999, 7);
        let mut multi_query = all_keys.clone();
        multi_query.push(missing_key);

        let empty_storage = ext.prefetch(&storage, &[], 4).unwrap();
        let empty_reader = ext.prefetch_from_source(cached_reader(), &[], 4).unwrap();
        assert_eq!(empty_reader, empty_storage);
        assert_eq!(empty_reader.len(), 0);

        storage.reset_stats();
        let nursery_reader = ext
            .prefetch_from_source(cached_reader(), &[nursery_only_key], 4)
            .unwrap();
        assert_eq!(nursery_reader.len(), 0);
        assert_eq!(storage.total_reads(), 0);

        for in_flight_max in [1usize, 4usize] {
            storage.reset_stats();
            let single_storage = ext
                .prefetch(&storage, &[disk_single_key], in_flight_max)
                .unwrap();
            let single_reader = ext
                .prefetch_from_source(cached_reader(), &[disk_single_key], in_flight_max)
                .unwrap();
            assert_eq!(single_reader, single_storage);
            assert_eq!(storage.reader_requests(), 0);
            assert!(matches!(single_reader.get(disk_single_key), Some(Some(_))));

            let multi_storage = ext.prefetch(&storage, &multi_query, in_flight_max).unwrap();
            let multi_reader = ext
                .prefetch_from_source(cached_reader(), &multi_query, in_flight_max)
                .unwrap();
            assert_eq!(multi_reader, multi_storage);
            assert_eq!(storage.reader_requests(), usize::from(in_flight_max > 1));
            assert_eq!(multi_reader.get(missing_key), Some(None));
            assert_eq!(multi_reader.get(nursery_only_key), None);
            assert_eq!(multi_reader.len(), 5 * 8 + 1);
        }

        storage.reset_stats();
        storage.set_fail_read_at(0);
        let err_storage = ext.prefetch(&storage, &[disk_single_key], 4).unwrap_err();
        storage.reset_stats();
        storage.set_fail_read_at(0);
        let err_reader = ext
            .prefetch_from_source(cached_reader(), &[disk_single_key], 4)
            .unwrap_err();
        assert_eq!(err_storage, err_reader);

        storage.reset_stats();
        ext.mark_needs_recovery();
        let rec_storage = ext.prefetch(&storage, &[disk_single_key], 4).unwrap_err();
        let rec_reader = ext
            .prefetch_from_source(cached_reader(), &[disk_single_key], 4)
            .unwrap_err();
        assert_eq!(
            rec_storage,
            super::ForestError::Checkpoint(crate::grid::GridCheckpointError::NeedsRecovery)
        );
        assert_eq!(rec_storage, rec_reader);
    }

    #[test]
    fn external_forest_batched_compaction_releases_intermediate_blocks_respects_headroom_and_rolls_back()
     {
        let file = crate::storage::FileId::UtxoGrid;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 128,
            flush_bytes_max: super::FOREST_FLUSH_BYTES_MAX,
            compaction_bytes_max: super::FOREST_COMPACTION_BYTES_MAX,
            target_table_bytes: 1024,
            l0_tables_max: 2,
            l1_bytes_max: 512,
            level_size_multiplier: 2,
        };

        let mut base_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut base_forest = super::ExternalCoinForest::new_empty(file, 512, cfg).unwrap();
        let mut expected_coins = std::collections::BTreeMap::new();
        for batch in 0..8u32 {
            let mut created = Vec::new();
            for item in 0..6u32 {
                let key = make_outpoint(u64::from(batch * 10 + item + 1), item);
                let coin = make_coin(
                    i64::from(batch * 100 + item + 1),
                    vec![0x51; 40],
                    batch + 1,
                    false,
                    u64::from(batch * 10 + item),
                );
                expected_coins.insert(key, coin.clone());
                created.push((key, coin));
            }
            let _ = base_forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let flush = base_forest
                .prepare_flush_all(&mut base_storage, true)
                .unwrap()
                .unwrap();
            base_forest.finish_flush(flush);
        }
        assert_eq!(base_forest.needs_compaction(), Some(0));

        let mut step_storage =
            crate::storage::test_support::SharedSimStorage::new(base_storage.disk().reboot());
        let mut step_forest = base_forest.clone();
        step_storage.disk().clear_trace();
        let mut step_output_bytes = 0;
        let mut step_count = 0usize;
        while let Some(prep) = step_forest.prepare_compact_step(&mut step_storage).unwrap() {
            step_output_bytes += step_forest.finish_compact_step(prep).output_bytes;
            step_count += 1;
            assert!(step_count <= 16);
        }
        let step_syncs = step_storage
            .disk()
            .ops()
            .iter()
            .filter(|op| {
                matches!(
                    op,
                    crate::storage::test_support::RecordedOp::Sync {
                        file: crate::storage::FileId::UtxoGrid
                    }
                )
            })
            .count();
        assert!(step_count >= 3);
        assert_eq!(step_syncs, step_count);

        let mut batch_storage =
            crate::storage::test_support::SharedSimStorage::new(base_storage.disk().reboot());
        let mut batch_forest = base_forest.clone();
        batch_storage.disk().clear_trace();
        let prep_batch = batch_forest
            .prepare_compact_batch(&mut batch_storage, 16)
            .unwrap()
            .unwrap();
        let batch_cp = prep_batch.grid_checkpoint().clone();
        let batch_report = batch_forest.finish_compact_step(prep_batch);
        assert_eq!(batch_report.output_bytes, step_output_bytes);
        assert!(batch_report.compacted);
        assert_eq!(batch_forest.needs_compaction(), None);
        let batch_syncs = batch_storage
            .disk()
            .ops()
            .iter()
            .filter(|op| {
                matches!(
                    op,
                    crate::storage::test_support::RecordedOp::Sync {
                        file: crate::storage::FileId::UtxoGrid
                    }
                )
            })
            .count();
        assert_eq!(batch_syncs, 1);
        assert!(batch_syncs < step_syncs);

        let live_ptrs = super::collect_live_block_pointers(
            &batch_forest.grid.as_reader(&batch_storage),
            &batch_forest.manifest,
            &batch_forest.manifest_blocks,
        )
        .unwrap();
        let expected_allocated =
            u64::try_from(live_ptrs.len() + batch_forest.grid.free_set().chunk_count()).unwrap();
        assert_eq!(
            batch_forest.grid.free_set().allocated_count(),
            expected_allocated
        );
        assert_eq!(batch_cp.allocated_count, expected_allocated);

        let reopened_storage =
            crate::storage::test_support::SharedSimStorage::new(batch_storage.disk().reboot());
        let reopened =
            super::ExternalCoinForest::open(&reopened_storage, file, &batch_cp, cfg).unwrap();
        for (&key, coin) in &expected_coins {
            assert_eq!(
                reopened.get(&reopened_storage, key).unwrap(),
                Some(coin.clone())
            );
        }

        let mut err_storage =
            crate::storage::test_support::SharedSimStorage::new(base_storage.disk().reboot());
        let mut err_forest = base_forest.clone();
        let avail_before_err = err_forest.grid.free_set().available_count();
        err_storage.disk().clear_trace();
        let write_ops_to_fail = 4usize;
        err_storage
            .disk()
            .set_fail_at(write_ops_to_fail, std::io::ErrorKind::Other);
        assert!(
            err_forest
                .prepare_compact_batch(&mut err_storage, 16)
                .is_err()
        );
        err_storage.disk().clear_fail();
        assert_eq!(
            err_forest.grid.free_set().available_count(),
            avail_before_err
        );
        let prep_after_err = err_forest
            .prepare_compact_batch(&mut err_storage, 16)
            .unwrap()
            .unwrap();
        let _ = err_forest.finish_compact_step(prep_after_err);
        for (&key, coin) in &expected_coins {
            assert_eq!(
                err_forest.get(&err_storage, key).unwrap(),
                Some(coin.clone())
            );
        }

        let mut tight_storage = crate::grid::sim::SimStorage::new();
        let mut tight_forest = super::ExternalCoinForest::new_empty(file, 28, cfg).unwrap();
        let mut tight_expected = std::collections::BTreeMap::new();
        for batch in 0..5u32 {
            let mut created = Vec::new();
            for item in 0..5u32 {
                let key = make_outpoint(u64::from(batch * 10 + item + 1), item);
                let coin = make_coin(
                    i64::from(batch * 100 + item + 1),
                    vec![0x51; 40],
                    batch + 1,
                    false,
                    u64::from(batch * 10 + item),
                );
                tight_expected.insert(key, coin.clone());
                created.push((key, coin));
            }
            let _ = tight_forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let flush = tight_forest
                .prepare_flush_all(&mut tight_storage, true)
                .unwrap()
                .unwrap();
            tight_forest.finish_flush(flush);
        }
        assert!(tight_forest.needs_compaction().is_some());
        let mut batches_run = 0usize;
        while let Some(prep) = tight_forest
            .prepare_compact_batch(&mut tight_storage, 16)
            .unwrap()
        {
            let _ = tight_forest.finish_compact_step(prep);
            batches_run += 1;
            assert!(batches_run <= 8);
        }
        assert!(batches_run >= 2);
        for (&key, coin) in &tight_expected {
            assert_eq!(
                tight_forest.get(&tight_storage, key).unwrap(),
                Some(coin.clone())
            );
        }
    }

    fn build_multi_level_test_forest() -> (
        ConcurrentCountingStorage,
        super::ExternalCoinForest,
        Vec<crate::transaction::NonNullOutPoint>,
    ) {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 2048u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 8_192,
            compaction_bytes_max: 16_384,
            target_table_bytes: 512,
            l0_tables_max: 2,
            l1_bytes_max: 1_024,
            level_size_multiplier: 2,
        };
        let mut storage = ConcurrentCountingStorage::new();
        let mut forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();
        let mut next_out_num = 1u64;
        let mut batch_id = 0u64;

        while forest.manifest.levels[3].is_empty()
            || forest.manifest.levels[2].is_empty()
            || forest.manifest.levels[1].is_empty()
        {
            batch_id += 1;
            assert!(batch_id <= 64);
            let mut created = Vec::new();
            for j in 0..10u64 {
                let op = make_outpoint(batch_id * 100 + j + 1, 0);
                let coin = make_coin(
                    1_000 + i64::try_from(next_out_num).unwrap(),
                    vec![0x51; 40],
                    u32::try_from(batch_id).unwrap(),
                    false,
                    next_out_num,
                );
                next_out_num += 1;
                created.push((op, coin));
            }
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let prep = forest
                .prepare_flush_all(&mut storage, true)
                .unwrap()
                .unwrap();
            forest.finish_flush(prep);
            if forest.manifest.levels[3].is_empty()
                || forest.manifest.levels[2].is_empty()
                || forest.manifest.levels[1].is_empty()
            {
                while let Some(comp) = forest.prepare_compact_step(&mut storage).unwrap() {
                    let _ = forest.finish_compact_step(comp);
                }
            }
        }

        for extra_l0 in 0..3u64 {
            batch_id += 1;
            let mut created = Vec::new();
            for j in 0..4u64 {
                let op = make_outpoint(50_000 + extra_l0 * 100 + j + 1, 0);
                let coin = make_coin(
                    5_000 + i64::try_from(next_out_num).unwrap(),
                    vec![0x51; 40],
                    u32::try_from(batch_id).unwrap(),
                    false,
                    next_out_num,
                );
                next_out_num += 1;
                created.push((op, coin));
            }
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let prep = forest
                .prepare_flush_all(&mut storage, true)
                .unwrap()
                .unwrap();
            forest.finish_flush(prep);
        }

        assert!(forest.manifest.levels[0].len() >= 2);
        assert!(!forest.manifest.levels[1].is_empty());
        assert!(!forest.manifest.levels[2].is_empty());
        assert!(!forest.manifest.levels[3].is_empty());

        let mut per_step_keys = Vec::new();
        for table in forest.manifest.levels[0].iter() {
            per_step_keys.push(table.min_key);
        }
        for level in &forest.manifest.levels[1..=3] {
            per_step_keys.push(level[0].min_key);
        }
        (storage, forest, per_step_keys)
    }

    #[test]
    fn prefetch_cross_level_executes_in_single_concurrent_wave() {
        let (storage, forest, query) = build_multi_level_test_forest();
        assert!(query.len() >= 5);

        let sector_reader =
            crate::storage::Storage::sector_reader(&storage, crate::storage::FileId::UtxoGrid)
                .unwrap();
        let rounds_before = forest.prefetch_pool_rounds();
        storage.reset_stats();
        storage.set_delay_us(20_000);
        let prefetched = forest
            .prefetch_from_source(
                super::PrefetchSource::SectorReader(std::sync::Arc::clone(&sector_reader)),
                &query,
                8,
            )
            .unwrap();
        let rounds_used = forest.prefetch_pool_rounds() - rounds_before;
        assert_eq!(rounds_used, 1);
        assert!(
            storage.peak_reads() > 1,
            "expected cross-level concurrent wave, peak_reads={}",
            storage.peak_reads()
        );

        let reader = forest.grid.as_reader(&storage);
        storage.set_delay_us(0);
        for &op in &query {
            let expected = super::lookup_manifest_on_grid(&reader, &forest.manifest, op).unwrap();
            assert_eq!(prefetched.get(op), Some(expected.as_ref()));
        }

        storage.reset_stats();
        storage.set_delay_us(20_000);
        let via_reader =
            super::prefetch_from_reader(&reader, forest.nursery(), &forest.manifest, &query, 8)
                .unwrap();
        assert!(
            storage.peak_reads() > 1,
            "expected cross-level concurrent wave on fallback reader, peak_reads={}",
            storage.peak_reads()
        );
        assert_eq!(via_reader, prefetched);
    }

    #[test]
    fn prefetch_hashes_and_probes_each_unique_nursery_miss_once() {
        let (storage, mut forest, mut nursery_misses) = build_multi_level_test_forest();
        nursery_misses.push(make_outpoint(77_777, 3));
        let nursery_key = make_outpoint(88_888, 0);
        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![(nursery_key, make_coin(1, vec![0x51], 1, false, 1))],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let covering_tables = nursery_misses
            .iter()
            .flat_map(|&outpoint| {
                forest
                    .manifest
                    .levels
                    .iter()
                    .flat_map(|level| level.iter())
                    .filter(move |table| (table.min_key..=table.max_key).contains(&outpoint))
            })
            .count();
        assert!(covering_tables > nursery_misses.len());
        let expected_counters = super::FilterProbeCounters {
            key_hashes: nursery_misses.len(),
            filter_probes: covering_tables,
        };
        let mut unchecked = nursery_misses.clone();
        unchecked.push(nursery_key);
        unchecked.extend_from_slice(&nursery_misses);

        for in_flight_max in [1usize, 4usize] {
            super::take_filter_probe_counters();
            let deduplicated = forest
                .prefetch(&storage, &unchecked, in_flight_max)
                .unwrap();
            assert_eq!(super::take_filter_probe_counters(), expected_counters);

            let prechecked = forest
                .prefetch_nursery_misses(
                    super::PrefetchSource::Storage(&storage),
                    &nursery_misses,
                    in_flight_max,
                )
                .unwrap();
            assert_eq!(super::take_filter_probe_counters(), expected_counters);

            assert_eq!(prechecked, deduplicated);
            assert_eq!(prechecked.len(), nursery_misses.len());
            for &outpoint in &nursery_misses {
                let expected = forest.get(&storage, outpoint).unwrap();
                assert_eq!(prechecked.get(outpoint), Some(expected.as_ref()));
            }
        }
    }

    #[test]
    fn prefetch_without_a_matching_table_does_not_touch_storage() {
        let (storage, forest, _) = build_multi_level_test_forest();
        let absent: Vec<crate::transaction::NonNullOutPoint> = (0..1_000u32)
            .map(|vout| make_outpoint(101, vout + 1))
            .filter(|&outpoint| !forest.might_exist_on_disk(outpoint))
            .take(8)
            .collect();
        assert_eq!(absent.len(), 8);
        assert!(forest.manifest.levels.iter().any(|level| {
            level
                .iter()
                .any(|table| (table.min_key..=table.max_key).contains(&absent[0]))
        }));

        storage.reset_stats();
        for in_flight_max in [1usize, 4usize] {
            let prefetched = forest.prefetch(&storage, &absent, in_flight_max).unwrap();
            assert_eq!(prefetched.len(), absent.len());
            for &outpoint in &absent {
                assert_eq!(prefetched.get(outpoint), Some(None));
            }
        }
        assert_eq!(storage.reader_requests(), 0);
        assert_eq!(storage.total_reads(), 0);
        assert_eq!(forest.prefetch_pool_rounds(), 0);
    }

    #[test]
    fn prefetch_l0_resolution_ignores_corrupt_l1_table() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 512u64;
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 8_192,
            compaction_bytes_max: 16_384,
            target_table_bytes: 512,
            l0_tables_max: 2,
            l1_bytes_max: 1_024,
            level_size_multiplier: 2,
        };
        let mut storage = ConcurrentCountingStorage::new();
        let mut forest = super::ExternalCoinForest::new_empty(file, capacity, cfg).unwrap();

        let op_shadow_coin = make_outpoint(20, 0);
        let op_shadow_tomb = make_outpoint(30, 0);
        let coin_l1 = make_coin(1_000, vec![0x51; 20], 1, false, 1);
        let coin_tomb_base = make_coin(2_000, vec![0x51; 20], 1, false, 2);
        let coin_l0_override = make_coin(3_000, vec![0x51; 20], 2, false, 3);

        for batch in 0..3u64 {
            let mut created = Vec::new();
            if batch == 0 {
                created.push((op_shadow_coin, coin_l1.clone()));
                created.push((op_shadow_tomb, coin_tomb_base.clone()));
            }
            for j in 0..4u64 {
                let op = make_outpoint(100 + batch * 10 + j, 0);
                created.push((
                    op,
                    make_coin(500, vec![0x51; 20], 1, false, 100 + batch * 10 + j),
                ));
            }
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let prep = forest
                .prepare_flush_all(&mut storage, true)
                .unwrap()
                .unwrap();
            forest.finish_flush(prep);
        }
        while let Some(comp) = forest.prepare_compact_step(&mut storage).unwrap() {
            let _ = forest.finish_compact_step(comp);
        }
        assert!(!forest.manifest.levels[1].is_empty());

        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![(op_shadow_coin, coin_l0_override.clone())],
            spent: vec![(op_shadow_tomb, coin_tomb_base.clone())],
            overwritten: Vec::new(),
        });
        let prep = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        forest.finish_flush(prep);
        assert_eq!(forest.manifest.levels[0].len(), 1);

        let corrupt_l1: Vec<std::sync::Arc<super::TableMeta>> = forest.manifest.levels[1]
            .iter()
            .map(|table| {
                std::sync::Arc::new(super::TableMeta {
                    id: table.id,
                    storage: table.storage.clone(),
                    entry_count: std::num::NonZeroU32::new(table.entry_count.get() + 1).unwrap(),
                    byte_size: table.byte_size,
                    min_key: table.min_key,
                    max_key: table.max_key,
                    filter_len: table.filter_len,
                    filter_blocks: table.filter_blocks.clone(),
                    filter: table.filter.clone(),
                })
            })
            .collect();
        let corrupt_manifest = super::LevelManifest {
            next_table_id: forest.manifest.next_table_id,
            levels: std::array::from_fn(|lvl| {
                if lvl == 0 {
                    std::sync::Arc::clone(&forest.manifest.levels[0])
                } else if lvl == 1 {
                    std::sync::Arc::new(corrupt_l1.clone())
                } else {
                    std::sync::Arc::new(Vec::new())
                }
            }),
        };

        let reader = forest.grid.as_reader(&storage);
        let l1_only_key = make_outpoint(100, 0);
        assert!(super::lookup_manifest_on_grid(&reader, &corrupt_manifest, l1_only_key).is_err());

        let empty_nursery = super::Nursery::new(1024);
        let query = [op_shadow_coin, op_shadow_tomb];
        for in_flight_max in [1usize, 4usize] {
            let prefetched = super::prefetch_from_reader(
                &reader,
                &empty_nursery,
                &corrupt_manifest,
                &query,
                in_flight_max,
            )
            .unwrap();
            assert_eq!(
                prefetched.get(op_shadow_coin),
                Some(Some(&coin_l0_override))
            );
            assert_eq!(prefetched.get(op_shadow_tomb), Some(None));
        }

        let mut corrupt_forest = forest.clone();
        corrupt_forest.manifest = std::sync::Arc::new(corrupt_manifest);
        let sector_reader = crate::storage::Storage::sector_reader(&storage, file).unwrap();
        for in_flight_max in [1usize, 4usize] {
            let prefetched = corrupt_forest
                .prefetch_from_source(
                    super::PrefetchSource::SectorReader(std::sync::Arc::clone(&sector_reader)),
                    &query,
                    in_flight_max,
                )
                .unwrap();
            assert_eq!(
                prefetched.get(op_shadow_coin),
                Some(Some(&coin_l0_override))
            );
            assert_eq!(prefetched.get(op_shadow_tomb), Some(None));
        }
    }

    #[test]
    fn prefetch_benchmark_multi_level_cross_block() {
        let (storage, forest, per_step_keys) = build_multi_level_test_forest();
        let mut all_keys = Vec::new();
        for table in forest.manifest.levels[0].iter() {
            all_keys.push(table.min_key);
            all_keys.push(table.max_key);
        }
        for level in &forest.manifest.levels[1..=3] {
            for table in level.iter().take(2) {
                all_keys.push(table.min_key);
                all_keys.push(table.max_key);
            }
        }
        all_keys.sort_unstable();
        all_keys.dedup();
        assert!(all_keys.len() >= 12);
        let block_chunks: Vec<&[crate::transaction::NonNullOutPoint]> =
            all_keys.chunks(3).collect();
        assert!(block_chunks.len() >= 4);

        let sector_reader =
            crate::storage::Storage::sector_reader(&storage, crate::storage::FileId::UtxoGrid)
                .unwrap();
        let warmup = forest
            .prefetch_from_source(
                super::PrefetchSource::SectorReader(std::sync::Arc::clone(&sector_reader)),
                &per_step_keys,
                super::PREFETCH_IN_FLIGHT_MAX,
            )
            .unwrap();
        assert_eq!(warmup.len(), per_step_keys.len());

        storage.set_delay_us(3_000);

        storage.reset_stats();
        let baseline_start = std::time::Instant::now();
        for chunk in &block_chunks {
            let pref = forest
                .prefetch_from_source(
                    super::PrefetchSource::SectorReader(std::sync::Arc::clone(&sector_reader)),
                    chunk,
                    super::PREFETCH_IN_FLIGHT_MAX,
                )
                .unwrap();
            assert_eq!(pref.len(), chunk.len());
        }
        let baseline_elapsed = baseline_start.elapsed();
        let baseline_reads = storage.total_reads();
        let baseline_barriers = block_chunks.len();

        let rounds_before = forest.prefetch_pool_rounds();
        storage.reset_stats();
        let batch_start = std::time::Instant::now();
        let batch_pref = forest
            .prefetch_from_source(
                super::PrefetchSource::SectorReader(std::sync::Arc::clone(&sector_reader)),
                &all_keys,
                super::PREFETCH_IN_FLIGHT_MAX,
            )
            .unwrap();
        let batch_elapsed = batch_start.elapsed();
        let batch_reads = storage.total_reads();
        let batch_peak = storage.peak_reads();
        let batch_barriers = forest.prefetch_pool_rounds() - rounds_before;

        eprintln!(
            "prefetch_benchmark_multi_level_cross_block: keys={} blocks={} baseline_barriers={baseline_barriers} batch_barriers={batch_barriers} baseline_reads={baseline_reads} batch_reads={batch_reads} batch_peak={batch_peak} baseline_ms={:.3} batch_ms={:.3}",
            all_keys.len(),
            block_chunks.len(),
            baseline_elapsed.as_secs_f64() * 1000.0,
            batch_elapsed.as_secs_f64() * 1000.0,
        );

        assert_eq!(batch_pref.len(), all_keys.len());
        assert_eq!(batch_barriers, 1);
        assert!(batch_barriers < baseline_barriers);
        assert!(batch_peak >= 2);
        assert!(batch_reads <= baseline_reads);
    }

    struct ManifestFixture {
        storage: crate::grid::sim::SimStorage,
        grid: crate::grid::ExternalGrid,
        tables: Vec<super::TableMeta>,
    }

    impl ManifestFixture {
        const FILE: crate::storage::FileId = crate::storage::FileId::UtxoGrid;
        const CAPACITY: u64 = 512;
        const TABLES: usize = 72;
        const INDEXED_EVERY: usize = 6;

        fn new() -> ManifestFixture {
            let mut storage = crate::grid::sim::SimStorage::new();
            let mut grid = crate::grid::ExternalGrid::new_empty(Self::FILE, Self::CAPACITY);
            let mut tables: Vec<super::TableMeta> = Vec::new();
            for index in 0..Self::TABLES {
                let is_indexed = index % Self::INDEXED_EVERY == 0;
                let (count, script_len) = if is_indexed { (14, 6_000) } else { (4, 10) };
                let table =
                    make_sorted_table(700_000 + index as u64 * 100, count, script_len, false);
                let mut writer = grid.as_writer(&mut storage);
                let meta =
                    super::write_table_meta_to_grid(&mut writer, index as u64, &table).unwrap();
                assert_eq!(meta.is_indexed(), is_indexed);
                assert_eq!(meta.filter_blocks.len(), 1);
                if is_indexed && let Some(previous) = tables.last_mut() {
                    (previous.filter_len, previous.filter_blocks) =
                        super::write_filter_to_grid(&mut writer, &previous.filter).unwrap();
                }
                tables.push(clone_table_meta(&meta));
            }
            let prepared = grid.prepare_checkpoint(&mut storage, None).unwrap();
            grid.finish_checkpoint(prepared);
            ManifestFixture {
                storage,
                grid,
                tables,
            }
        }

        fn open(
            &mut self,
            change: impl FnOnce(&mut [super::TableMeta]),
        ) -> Result<(), super::ForestError> {
            let mut tables: Vec<_> = self.tables.iter().map(clone_table_meta).collect();
            change(&mut tables);
            let mut manifest = super::LevelManifest::empty();
            manifest.next_table_id = tables.len() as u64;
            manifest.levels[0] =
                std::sync::Arc::new(tables.into_iter().map(std::sync::Arc::new).collect());
            let payload = manifest.encode_payload().unwrap();
            let mut writer = self.grid.as_writer(&mut self.storage);
            let (root, _) = super::write_manifest_payload_to_grid(&mut writer, &payload).unwrap();
            let prepared = self
                .grid
                .prepare_checkpoint(&mut self.storage, Some(root))
                .unwrap();
            self.storage.trace_block_reads();
            let opened = super::ExternalCoinForest::open(
                &self.storage,
                Self::FILE,
                prepared.checkpoint(),
                super::ForestConfig::for_chain(super::DEFAULT_NURSERY_BYTES_BUDGET),
            );
            self.grid.rollback();
            opened.map(|forest| {
                assert_eq!(*forest.manifest, manifest);
            })
        }
    }

    fn block_pointer_at(raw: u64) -> crate::grid::BlockPointer {
        crate::grid::BlockPointer {
            address: crate::grid::BlockAddress::new(raw).unwrap(),
            checksum: [0x5a; 32],
        }
    }

    fn table_index(meta: &super::TableMeta) -> &super::TableIndex {
        let super::TableMetaStorage::Indexed { index, .. } = &meta.storage else {
            panic!("expected indexed table");
        };
        index
    }

    #[test]
    fn manifest_open_coalesces_blocks_of_neighbor_tables_with_one_buffer_per_worker() {
        let mut fixture = ManifestFixture::new();
        let indexed_count = ManifestFixture::TABLES / ManifestFixture::INDEXED_EVERY;
        let block_count = ManifestFixture::TABLES + indexed_count;
        assert!(block_count >= super::MANIFEST_READ_PARALLEL_BLOCKS_MIN);
        fixture.open(|_| {}).unwrap();
        let reads = fixture.storage.take_block_reads();

        let caller = std::thread::current().id();
        let caller_allocs: Vec<usize> = reads
            .iter()
            .filter(|read| read.thread == caller)
            .map(|read| read.thread_buf_allocs)
            .collect();
        let free_set_and_shared_bufs = 2;
        assert!(
            caller_allocs.iter().max().unwrap() - caller_allocs.iter().min().unwrap()
                < free_set_and_shared_bufs
        );
        assert!(
            reads
                .iter()
                .all(|read| read.thread == caller || read.thread_buf_allocs == 1)
        );
        let threads: std::collections::HashSet<_> = reads.iter().map(|read| read.thread).collect();
        assert!(threads.len() <= super::PREFETCH_IN_FLIGHT_MAX);

        for [previous, table] in fixture.tables.array_windows() {
            if !table.is_indexed() {
                continue;
            }
            let start = table.root().address;
            assert_eq!(table.filter_blocks[0].address.get(), start.get() + 1);
            assert_eq!(previous.filter_blocks[0].address.get(), start.get() + 2);
            assert!(
                reads
                    .iter()
                    .any(|read| read.start == start && read.blocks == 3)
            );
        }
        let free_set_and_manifest_reads = 2;
        let read_blocks: usize = reads.iter().map(|read| read.blocks).sum();
        assert_eq!(read_blocks, block_count + free_set_and_manifest_reads);
        let coalesced_away = 2 * (indexed_count - 1) + 1;
        assert_eq!(reads.len(), read_blocks - coalesced_away);
    }

    #[test]
    fn manifest_open_reports_the_first_fault_in_manifest_order() {
        type Change = fn(&mut [super::TableMeta]);
        let corrupt = super::ForestError::Corrupt;
        let checksum_mismatch = super::ForestError::Grid(crate::grid::GridError::Corrupt(
            crate::grid::GridCorruptReason::BlockChecksumMismatch,
        ));
        let duplicate = corrupt(super::ForestCorruptReason::ManifestDuplicateBlock);
        let unallocated = corrupt(super::ForestCorruptReason::ManifestUnallocatedBlock);
        let bounds_mismatch = corrupt(super::ForestCorruptReason::TableDataBoundsMismatch);
        let count_mismatch = corrupt(super::ForestCorruptReason::TableDataCountMismatch);
        let filter_mismatch = corrupt(super::ForestCorruptReason::FilterMismatch);

        let break_filter_checksum = |meta: &mut super::TableMeta| {
            meta.filter_blocks[0].checksum[0] ^= 1;
        };
        let break_index_bounds = |meta: &mut super::TableMeta| {
            meta.min_key = table_index(meta).chunks[0].last_key;
        };
        let set_root = |meta: &mut super::TableMeta, root| {
            meta.storage = super::TableMetaStorage::SingleBlock { root };
        };

        let mut fixture = ManifestFixture::new();
        fixture.open(|_| {}).unwrap();

        let single_faults: [(&str, super::ForestError, Change); 11] = [
            ("repeated filter block", duplicate, |tables| {
                tables[40].filter_blocks = tables[10].filter_blocks.clone();
            }),
            ("root repeats an earlier data block", duplicate, |tables| {
                let root = table_index(&tables[6]).chunks[1].pointer;
                tables[41].storage = super::TableMetaStorage::SingleBlock { root };
            }),
            ("data block repeats an earlier root", duplicate, |tables| {
                let root = table_index(&tables[6]).chunks[1].pointer;
                tables[5].storage = super::TableMetaStorage::SingleBlock { root };
            }),
            ("unallocated root", unallocated, |tables| {
                let root = block_pointer_at(ManifestFixture::CAPACITY);
                tables[31].storage = super::TableMetaStorage::SingleBlock { root };
            }),
            ("unallocated filter block", unallocated, |tables| {
                tables[31].filter_blocks[0] = block_pointer_at(ManifestFixture::CAPACITY);
            }),
            ("filter block past the grid", unallocated, |tables| {
                tables[31].filter_blocks[0] = block_pointer_at(ManifestFixture::CAPACITY + 1);
            }),
            ("index bounds", bounds_mismatch, |tables| {
                tables[12].min_key = table_index(&tables[12]).chunks[0].last_key;
            }),
            ("index entry count", count_mismatch, |tables| {
                tables[12].entry_count = tables[12].entry_count.checked_add(1).unwrap();
            }),
            ("index checksum", checksum_mismatch, |tables| {
                let super::TableMetaStorage::Indexed { index_root, .. } = &mut tables[12].storage
                else {
                    panic!("expected indexed table");
                };
                index_root.checksum[0] ^= 1;
            }),
            ("filter checksum", checksum_mismatch, |tables| {
                tables[20].filter_blocks[0].checksum[0] ^= 1;
            }),
            ("filter of another table", filter_mismatch, |tables| {
                let other = tables[21].filter_blocks.clone();
                tables[21].filter_blocks = std::mem::replace(&mut tables[20].filter_blocks, other);
            }),
        ];
        for (name, expected, change) in single_faults {
            assert_eq!(fixture.open(change), Err(expected), "{name}");
        }

        for _ in 0..4 {
            assert_eq!(
                fixture.open(|tables| {
                    break_filter_checksum(&mut tables[20]);
                    set_root(&mut tables[31], block_pointer_at(ManifestFixture::CAPACITY));
                }),
                Err(checksum_mismatch)
            );
            assert_eq!(
                fixture.open(|tables| {
                    set_root(&mut tables[19], block_pointer_at(ManifestFixture::CAPACITY));
                    break_filter_checksum(&mut tables[20]);
                }),
                Err(unallocated)
            );
            assert_eq!(
                fixture.open(|tables| {
                    break_filter_checksum(&mut tables[11]);
                    break_index_bounds(&mut tables[12]);
                }),
                Err(checksum_mismatch)
            );
            assert_eq!(
                fixture.open(|tables| {
                    break_index_bounds(&mut tables[12]);
                    break_filter_checksum(&mut tables[12]);
                }),
                Err(bounds_mismatch)
            );
            assert_eq!(
                fixture.open(|tables| {
                    break_index_bounds(&mut tables[12]);
                    tables[12].filter_blocks = tables[10].filter_blocks.clone();
                }),
                Err(bounds_mismatch)
            );
        }
        fixture.open(|_| {}).unwrap();
    }

    #[test]
    fn manifest_blocks_are_claimed_once_up_to_the_last_grid_address() {
        let capacity = 3;
        let mut free_set = crate::grid::FreeSet::new(capacity);
        while free_set.acquire().is_some() {}
        let mut claimed = crate::grid::BlockAddressSet::new(capacity);
        let mut claim = |raw| {
            let address = crate::grid::BlockAddress::new(raw).unwrap();
            super::claim_manifest_block(&free_set, &mut claimed, address)
        };
        assert_eq!(claim(capacity), Ok(()));
        assert_eq!(
            claim(capacity),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestDuplicateBlock
            ))
        );
        assert_eq!(
            claim(capacity + 1),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestUnallocatedBlock
            ))
        );
    }

    #[test]
    fn manifest_chunks_are_read_in_runs_and_report_the_first_fault() {
        let file = crate::storage::FileId::UtxoGrid;
        let kind = crate::grid::UserBlockKind::Manifest;
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 16);
        let mut payload = vec![0x5a; super::MANIFEST_CHUNK_DATA_MAX * 5 + 1];
        payload[..4].copy_from_slice(&super::MANIFEST_MAGIC);
        let mut writer = grid.as_writer(&mut storage);
        let (root, blocks) = super::write_manifest_payload_to_grid(&mut writer, &payload).unwrap();

        storage.trace_block_reads();
        assert_eq!(
            super::read_manifest_payload_from_grid(&grid.as_reader(&storage), root),
            Ok((payload, blocks.clone()))
        );
        let runs: Vec<(u64, usize)> = storage
            .take_block_reads()
            .iter()
            .map(|read| (read.start.get(), read.blocks))
            .collect();
        assert_eq!(runs, [(7, 1), (1, 4), (5, 2)]);

        let mut swapped = grid.read_block(&storage, root, kind).unwrap();
        let pointers = &mut swapped[super::MANIFEST_INDEX_HEADER_SIZE..];
        let (first, rest) = pointers.split_at_mut(super::BLOCK_POINTER_ENCODED_SIZE);
        first.swap_with_slice(&mut rest[..super::BLOCK_POINTER_ENCODED_SIZE]);
        let swapped_root = grid.write_block(&mut storage, kind, &swapped).unwrap();
        crate::storage::Storage::sync(&mut storage, file).unwrap();
        storage.corrupt_block_bit(file, blocks[1].address, crate::grid::BLOCK_HEADER_SIZE, 0);
        let reader = grid.as_reader(&storage);
        assert_eq!(
            super::read_manifest_payload_from_grid(&reader, swapped_root),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::ManifestChunkHeader
            ))
        );
        assert_eq!(
            super::read_manifest_payload_from_grid(&reader, root),
            Err(super::ForestError::Grid(crate::grid::GridError::Corrupt(
                crate::grid::GridCorruptReason::BlockChecksumMismatch
            )))
        );
    }

    #[test]
    fn manifest_read_workers_are_bounded_and_skip_small_manifests() {
        let min = super::MANIFEST_READ_PARALLEL_BLOCKS_MIN;
        for (block_count, parallelism, expected) in [
            (0, 8, 1),
            (min - 1, 8, 1),
            (min, 0, 1),
            (min, 1, 1),
            (min, 8, 8),
            (min, 1_000, super::PREFETCH_IN_FLIGHT_MAX),
        ] {
            assert_eq!(
                super::manifest_read_worker_count(block_count, parallelism),
                expected,
                "{block_count} blocks, parallelism {parallelism}"
            );
        }
    }

    #[test]
    fn manifest_reads_hold_at_most_one_window_of_payloads() {
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(crate::storage::FileId::UtxoGrid, 8);
        let kind = crate::grid::UserBlockKind::Filter;
        let pointer = grid.write_block(&mut storage, kind, b"window").unwrap();
        let window = super::MANIFEST_READ_WINDOW_BLOCKS_MAX;
        let reads = vec![crate::grid::BlockRead { pointer, kind }; window + 1];

        let reader = grid.as_reader(&storage);
        let mut scratch = crate::grid::RunScratch::new();
        let mut payloads = super::read_manifest_blocks(&reader, &reads, &mut scratch);
        storage.trace_block_reads();
        for _ in 0..window {
            assert_eq!(payloads.next(), Some(Ok(b"window".to_vec())));
        }
        assert_eq!(storage.take_block_reads().len(), window);
        storage.trace_block_reads();
        assert_eq!(payloads.next(), Some(Ok(b"window".to_vec())));
        assert_eq!(storage.take_block_reads().len(), 1);
        assert_eq!(payloads.next(), None);
    }

    #[test]
    #[ignore]
    fn benchmark_posix_forest_open_against_sequential_reads() {
        let file = crate::storage::FileId::UtxoGrid;
        let table_count = 512u64;
        let rounds = 7;
        let dir = std::env::temp_dir().join(format!("elo-forest-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut storage = crate::storage::PosixStorage::open(&dir).unwrap();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 1 << 14);
        let mut manifest = super::LevelManifest::empty();
        manifest.next_table_id = table_count;
        for id in 0..table_count {
            let table = make_sorted_table(1_000_000 + id * 10_000, 1_000, 120, false);
            let mut writer = grid.as_writer(&mut storage);
            let meta = super::write_table_meta_to_grid(&mut writer, id, &table).unwrap();
            assert!(meta.is_indexed());
            std::sync::Arc::make_mut(&mut manifest.levels[0]).push(meta);
        }
        let payload = manifest.encode_payload().unwrap();
        let mut writer = grid.as_writer(&mut storage);
        let (root, _) = super::write_manifest_payload_to_grid(&mut writer, &payload).unwrap();
        let prepared = grid.prepare_checkpoint(&mut storage, Some(root)).unwrap();
        crate::storage::Storage::sync(&mut storage, file).unwrap();

        let reader = grid.as_reader(&storage);
        let mut sequential_times = Vec::new();
        let mut open_times = Vec::new();
        for _ in 0..rounds {
            let start = std::time::Instant::now();
            for meta in manifest.levels[0].iter() {
                let index = super::read_verified_table_index(
                    &reader,
                    meta.root(),
                    meta.data_block_count(),
                    meta.entry_count,
                    meta.min_key,
                    meta.max_key,
                )
                .unwrap();
                assert_eq!(&index, table_index(meta));
                let mut bytes = Vec::new();
                for batch in meta
                    .filter_blocks
                    .chunks(crate::grid::GRID_IO_BATCH_BLOCKS_MAX)
                {
                    let kind = crate::grid::UserBlockKind::Filter;
                    let payloads = grid.read_blocks(&storage, batch, kind).unwrap();
                    bytes.extend(payloads.concat());
                }
                assert_eq!(super::BinaryFuse8::decode(&bytes).unwrap(), meta.filter);
            }
            sequential_times.push(start.elapsed());

            let start = std::time::Instant::now();
            let opened = super::ExternalCoinForest::open(
                &storage,
                file,
                prepared.checkpoint(),
                super::ForestConfig::for_chain(super::DEFAULT_NURSERY_BYTES_BUDGET),
            )
            .unwrap();
            open_times.push(start.elapsed());
            assert_eq!(opened.manifest.table_count() as u64, table_count);
        }
        drop(storage);
        std::fs::remove_dir_all(&dir).unwrap();
        sequential_times.sort_unstable();
        open_times.sort_unstable();
        eprintln!(
            "forest open: tables={table_count} parallelism={:?} sequential min={:?} median={:?} | open min={:?} median={:?}",
            std::thread::available_parallelism(),
            sequential_times[0],
            sequential_times[rounds / 2],
            open_times[0],
            open_times[rounds / 2],
        );
        assert!(open_times[rounds / 2] < sequential_times[rounds / 2]);
    }

    #[test]
    fn ingest_snapshot_bottom_level_writes_to_deepest_level_and_reopens() {
        let mut storage = crate::grid::sim::SimStorage::new();
        let file = crate::storage::FileId::SnapshotUtxoGrid;
        let config = super::ForestConfig {
            target_table_bytes: 512,
            ..super::ForestConfig::for_chain(std::num::NonZeroUsize::new(1024).unwrap())
        };
        let mut ops: Vec<_> = (1_u64..=40)
            .map(|i| make_outpoint(i, (i % 3) as u32))
            .collect();
        ops.sort();
        let coins: Vec<_> = ops
            .iter()
            .enumerate()
            .map(|(i, &op)| {
                let coin = make_coin(
                    1_000 + i as i64,
                    vec![0x51; 16 + (i % 7)],
                    (i as u32) + 1,
                    i == 0,
                    i as u64,
                );
                (op, coin)
            })
            .collect();

        let (forest, checkpoint) = super::ExternalCoinForest::ingest_snapshot_bottom_level(
            &mut storage,
            file,
            1024,
            config,
            |push| -> Result<(), ()> {
                for (op, coin) in &coins {
                    push(super::TableEntry::new(
                        *op,
                        super::TableValue::Coin(coin.clone()),
                    ))
                    .unwrap();
                }
                Ok(())
            },
        )
        .unwrap();

        let bottom = super::FOREST_LEVELS_COUNT - 1;
        for level in 0..bottom {
            assert_eq!(forest.manifest.level(level).len(), 0);
        }
        assert!(forest.manifest.level(bottom).len() >= 2);
        assert!(forest.nursery().is_empty());

        for (op, expected) in &coins {
            assert_eq!(forest.get(&storage, *op).unwrap(), Some(expected.clone()));
        }
        assert_eq!(forest.get(&storage, make_outpoint(999, 0)).unwrap(), None);

        let reopened =
            super::ExternalCoinForest::open(&storage, file, &checkpoint, config).unwrap();
        assert_eq!(
            reopened.manifest.level(bottom).len(),
            forest.manifest.level(bottom).len()
        );
        for (op, expected) in &coins {
            assert_eq!(reopened.get(&storage, *op).unwrap(), Some(expected.clone()));
        }

        let mut unsorted_storage = crate::grid::sim::SimStorage::new();
        let err = super::ExternalCoinForest::ingest_snapshot_bottom_level(
            &mut unsorted_storage,
            file,
            1024,
            config,
            |push| -> Result<(), ()> {
                push(super::TableEntry::new(
                    coins[1].0,
                    super::TableValue::Coin(coins[1].1.clone()),
                ))
                .unwrap();
                let res = push(super::TableEntry::new(
                    coins[0].0,
                    super::TableValue::Coin(coins[0].1.clone()),
                ));
                assert!(res.is_err());
                Err(())
            },
        );
        assert!(matches!(
            err,
            Err(super::SnapshotIngestError::Forest(
                super::ForestError::Table(super::TableError::UnsortedOrDuplicateEntries)
            ))
        ));
    }

    struct CountingBlockReader<'a, G> {
        inner: &'a G,
        table_index_reads: std::cell::Cell<usize>,
        table_data_reads: std::cell::Cell<usize>,
        read_blocks_calls: std::cell::Cell<usize>,
        max_batch_len: std::cell::Cell<usize>,
    }

    impl<'a, G> CountingBlockReader<'a, G> {
        fn new(inner: &'a G) -> CountingBlockReader<'a, G> {
            CountingBlockReader {
                inner,
                table_index_reads: std::cell::Cell::new(0),
                table_data_reads: std::cell::Cell::new(0),
                read_blocks_calls: std::cell::Cell::new(0),
                max_batch_len: std::cell::Cell::new(0),
            }
        }

        fn record_kind(&self, kind: crate::grid::UserBlockKind, count: usize) {
            match kind {
                crate::grid::UserBlockKind::TableIndex => {
                    self.table_index_reads
                        .set(self.table_index_reads.get() + count);
                }
                crate::grid::UserBlockKind::TableData => {
                    self.table_data_reads
                        .set(self.table_data_reads.get() + count);
                }
                crate::grid::UserBlockKind::Manifest
                | crate::grid::UserBlockKind::Filter
                | crate::grid::UserBlockKind::Forest => {}
            }
        }
    }

    impl<G: crate::grid::GridBlockReader> crate::grid::GridBlockReader for CountingBlockReader<'_, G> {
        fn read_block_into<'a>(
            &self,
            pointer: crate::grid::BlockPointer,
            expected_kind: crate::grid::UserBlockKind,
            scratch: &'a mut crate::storage::AlignedSectorBuf,
        ) -> Result<&'a [u8], crate::grid::GridError> {
            self.record_kind(expected_kind, 1);
            self.inner.read_block_into(pointer, expected_kind, scratch)
        }

        fn read_blocks_into(
            &self,
            pointers: &[crate::grid::BlockPointer],
            expected_kind: crate::grid::UserBlockKind,
            scratch: &mut crate::grid::RunScratch,
        ) -> Result<Vec<Vec<u8>>, crate::grid::GridError> {
            self.read_blocks_calls.set(self.read_blocks_calls.get() + 1);
            self.max_batch_len
                .set(self.max_batch_len.get().max(pointers.len()));
            self.record_kind(expected_kind, pointers.len());
            self.inner
                .read_blocks_into(pointers, expected_kind, scratch)
        }

        fn read_blocks_pooled(
            &self,
            pointers: &[crate::grid::BlockPointer],
            expected_kind: crate::grid::UserBlockKind,
            scratch: &mut crate::grid::RunScratch,
            free_bufs: &mut Vec<Vec<u8>>,
            out: &mut std::collections::VecDeque<Vec<u8>>,
        ) -> Result<(), crate::grid::GridError> {
            self.read_blocks_calls.set(self.read_blocks_calls.get() + 1);
            self.max_batch_len
                .set(self.max_batch_len.get().max(pointers.len()));
            self.record_kind(expected_kind, pointers.len());
            self.inner
                .read_blocks_pooled(pointers, expected_kind, scratch, free_bufs, out)
        }
    }

    #[test]
    fn scan_streams_indexed_and_single_block_tables_without_table_index_reads() {
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(crate::storage::FileId::UtxoGrid, 2048);

        let l0_indexed_table = make_sorted_table(10_000, 1_500, 220, false);
        let l1_combined = make_sorted_table(20_000, 1_516, 220, false);
        let l1_all_entries = l1_combined.entries().to_vec();
        let l1_indexed_table = super::Table::build(l1_all_entries[..1_500].to_vec()).unwrap();
        let l1_single_table = super::Table::build(l1_all_entries[1_500..].to_vec()).unwrap();

        let shadowed_l0_op = l0_indexed_table.entries()[0].outpoint();
        let tombstoned_l0_op = l0_indexed_table.entries()[1].outpoint();
        let nursery_tombstoned_op = l0_indexed_table.entries()[2].outpoint();
        let shadowed_coin = make_coin(77_777, vec![0x51, 0x52], 99, true, 999_999);
        let nursery_coin_op = make_outpoint(999_999, 0);
        let nursery_coin = make_coin(88_888, vec![0x51; 20], 100, false, 1_000_000);

        let mut l0_override_entries = vec![
            super::TableEntry::new(
                shadowed_l0_op,
                super::TableValue::Coin(shadowed_coin.clone()),
            ),
            super::TableEntry::new(tombstoned_l0_op, super::TableValue::Tombstone),
        ];
        l0_override_entries.sort_by_key(super::TableEntry::outpoint);
        let l0_single_table = super::Table::build(l0_override_entries).unwrap();

        let (l0_single_meta, l0_indexed_meta, l1_indexed_meta, l1_single_meta) = {
            let mut writer = grid.as_writer(&mut storage);
            (
                super::write_table_meta_to_grid(&mut writer, 1, &l0_single_table).unwrap(),
                super::write_table_meta_to_grid(&mut writer, 2, &l0_indexed_table).unwrap(),
                super::write_table_meta_to_grid(&mut writer, 3, &l1_indexed_table).unwrap(),
                super::write_table_meta_to_grid(&mut writer, 4, &l1_single_table).unwrap(),
            )
        };
        assert!(!l0_single_meta.is_indexed());
        assert!(l0_indexed_meta.is_indexed());
        assert!(l1_indexed_meta.is_indexed());
        assert!(!l1_single_meta.is_indexed());

        let expected_data_blocks = usize::try_from(
            l0_single_meta.data_block_count()
                + l0_indexed_meta.data_block_count()
                + l1_indexed_meta.data_block_count()
                + l1_single_meta.data_block_count(),
        )
        .unwrap();

        let mut manifest = super::LevelManifest::empty();
        manifest.next_table_id = 5;
        std::sync::Arc::make_mut(&mut manifest.levels[0]).push(l0_single_meta);
        std::sync::Arc::make_mut(&mut manifest.levels[0]).push(l0_indexed_meta);
        std::sync::Arc::make_mut(&mut manifest.levels[1]).push(l1_indexed_meta);
        std::sync::Arc::make_mut(&mut manifest.levels[1]).push(l1_single_meta);

        let mut nursery_entries = vec![
            super::TableEntry::new(nursery_tombstoned_op, super::TableValue::Tombstone),
            super::TableEntry::new(
                nursery_coin_op,
                super::TableValue::Coin(nursery_coin.clone()),
            ),
        ];
        nursery_entries.sort_by_key(super::TableEntry::outpoint);

        let mut expected_map = std::collections::BTreeMap::new();
        for entry in l1_single_table
            .entries()
            .iter()
            .chain(l1_indexed_table.entries().iter())
            .chain(l0_indexed_table.entries().iter())
            .chain(l0_single_table.entries().iter())
            .chain(nursery_entries.iter())
        {
            match &entry.value {
                super::TableValue::Coin(coin) => {
                    expected_map.insert(entry.outpoint(), coin.clone());
                }
                super::TableValue::Tombstone => {
                    expected_map.remove(&entry.outpoint());
                }
            }
        }
        let expected: Vec<_> = expected_map.into_iter().collect();

        let grid_reader = grid.as_reader(&storage);
        let counting_reader = CountingBlockReader::new(&grid_reader);
        let mut scanned = Vec::new();
        super::for_each_coin_from_reader(
            &counting_reader,
            nursery_entries,
            &manifest,
            |op, coin| {
                scanned.push((op, coin.clone()));
            },
        )
        .unwrap();

        assert_eq!(counting_reader.table_index_reads.get(), 0);
        assert!(counting_reader.read_blocks_calls.get() > 0);
        assert!(counting_reader.max_batch_len.get() <= crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
        assert_eq!(counting_reader.table_data_reads.get(), expected_data_blocks);
        assert_eq!(scanned, expected);
    }

    #[test]
    fn scan_first_coin_reads_at_most_one_batch_per_active_cursor() {
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(crate::storage::FileId::UtxoGrid, 4096);

        let l0_a = make_sorted_table(1_000, 3_000, 220, false);
        let l0_b = make_sorted_table(50_000, 3_000, 220, false);
        let l1_a = make_sorted_table(100_000, 3_000, 220, false);
        let l1_b = make_sorted_table(200_000, 3_000, 220, false);

        let (l0_a_meta, l0_b_meta, l1_a_meta, l1_b_meta) = {
            let mut writer = grid.as_writer(&mut storage);
            (
                super::write_table_meta_to_grid(&mut writer, 1, &l0_a).unwrap(),
                super::write_table_meta_to_grid(&mut writer, 2, &l0_b).unwrap(),
                super::write_table_meta_to_grid(&mut writer, 3, &l1_a).unwrap(),
                super::write_table_meta_to_grid(&mut writer, 4, &l1_b).unwrap(),
            )
        };
        for meta in [&l0_a_meta, &l0_b_meta, &l1_a_meta, &l1_b_meta] {
            assert!(
                usize::try_from(meta.data_block_count()).unwrap()
                    > 2 * crate::grid::GRID_IO_BATCH_BLOCKS_MAX
            );
        }

        let initial_tables_blocks = usize::try_from(
            l0_a_meta.data_block_count()
                + l0_b_meta.data_block_count()
                + l1_a_meta.data_block_count(),
        )
        .unwrap();

        let mut manifest = super::LevelManifest::empty();
        manifest.next_table_id = 5;
        std::sync::Arc::make_mut(&mut manifest.levels[0]).push(l0_a_meta);
        std::sync::Arc::make_mut(&mut manifest.levels[0]).push(l0_b_meta);
        std::sync::Arc::make_mut(&mut manifest.levels[1]).push(l1_a_meta);
        std::sync::Arc::make_mut(&mut manifest.levels[1]).push(l1_b_meta);

        let grid_reader = grid.as_reader(&storage);
        let counting_reader = CountingBlockReader::new(&grid_reader);
        let mut yielded = 0usize;
        let result = super::try_for_each_coin_from_reader(
            &counting_reader,
            Vec::new(),
            &manifest,
            |_, _| -> Result<(), ()> {
                yielded += 1;
                Err(())
            },
        );
        assert!(matches!(result, Err(super::CoinVisitError::Visit(()))));
        assert_eq!(yielded, 1);
        assert_eq!(counting_reader.table_index_reads.get(), 0);
        assert_eq!(counting_reader.read_blocks_calls.get(), 3);
        assert_eq!(
            counting_reader.max_batch_len.get(),
            crate::grid::GRID_IO_BATCH_BLOCKS_MAX
        );
        assert_eq!(
            counting_reader.table_data_reads.get(),
            3 * crate::grid::GRID_IO_BATCH_BLOCKS_MAX
        );
        assert!(counting_reader.table_data_reads.get() < initial_tables_blocks);
    }

    #[test]
    fn scan_streaming_rejects_corrupt_counts_unsorted_keys_and_mismatched_bounds() {
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(crate::storage::FileId::UtxoGrid, 2048);

        let indexed_table = make_sorted_table(10_000, 1_500, 220, false);
        let single_table = make_sorted_table(50_000, 16, 40, false);
        let (indexed_meta, single_meta) = {
            let mut writer = grid.as_writer(&mut storage);
            (
                super::write_table_meta_to_grid(&mut writer, 1, &indexed_table).unwrap(),
                super::write_table_meta_to_grid(&mut writer, 2, &single_table).unwrap(),
            )
        };
        let super::TableMetaStorage::Indexed { index_root, index } = &indexed_meta.storage else {
            panic!("expected indexed table");
        };
        assert!(index.chunks.len() >= 3);

        let overlap_table = super::Table::build(vec![
            super::TableEntry::new(index.chunks[0].last_key, super::TableValue::Tombstone),
            super::TableEntry::new(index.chunks[1].last_key, super::TableValue::Tombstone),
        ])
        .unwrap();
        let overlap_pointer = {
            let mut writer = grid.as_writer(&mut storage);
            let written = super::write_table_to_grid(&mut writer, &overlap_table).unwrap();
            match written.storage {
                super::TableMetaStorage::SingleBlock { root } => root,
                super::TableMetaStorage::Indexed { .. } => panic!("expected single block"),
            }
        };

        let make_indexed_meta = |mut_index: super::TableIndex,
                                 entry_count: std::num::NonZeroU32,
                                 min_key: crate::transaction::NonNullOutPoint,
                                 max_key: crate::transaction::NonNullOutPoint|
         -> std::sync::Arc<super::TableMeta> {
            std::sync::Arc::new(super::TableMeta {
                id: indexed_meta.id,
                storage: super::TableMetaStorage::Indexed {
                    index_root: *index_root,
                    index: std::sync::Arc::new(mut_index),
                },
                entry_count,
                byte_size: indexed_meta.byte_size,
                min_key,
                max_key,
                filter_len: indexed_meta.filter_len,
                filter_blocks: indexed_meta.filter_blocks.clone(),
                filter: indexed_meta.filter.clone(),
            })
        };

        let run_scan =
            |meta: std::sync::Arc<super::TableMeta>| -> (Result<(), super::ForestError>, usize, usize) {
                let mut manifest = super::LevelManifest::empty();
                manifest.next_table_id = 3;
                std::sync::Arc::make_mut(&mut manifest.levels[0]).push(meta);
                let reader = grid.as_reader(&storage);
                let counting_reader = CountingBlockReader::new(&reader);
                let result = super::for_each_coin_from_reader(
                    &counting_reader,
                    Vec::new(),
                    &manifest,
                    |_, _| {},
                );
                (
                    result,
                    counting_reader.table_index_reads.get(),
                    counting_reader.table_data_reads.get(),
                )
            };

        let mut too_many_index = (**index).clone();
        too_many_index.total_entries -= 1;
        let too_many_meta = make_indexed_meta(
            too_many_index,
            std::num::NonZeroU32::new(indexed_meta.entry_count.get() - 1).unwrap(),
            indexed_meta.min_key,
            indexed_meta.max_key,
        );
        let (res, idx_reads, _) = run_scan(too_many_meta);
        assert_eq!(idx_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let mut too_few_index = (**index).clone();
        too_few_index.total_entries += 1;
        let too_few_meta = make_indexed_meta(
            too_few_index,
            std::num::NonZeroU32::new(indexed_meta.entry_count.get() + 1).unwrap(),
            indexed_meta.min_key,
            indexed_meta.max_key,
        );
        let (res, idx_reads, _) = run_scan(too_few_meta);
        assert_eq!(idx_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let mut empty_chunks_index = (**index).clone();
        empty_chunks_index.chunks.clear();
        let (res, idx_reads, data_reads) = run_scan(make_indexed_meta(
            empty_chunks_index,
            indexed_meta.entry_count,
            indexed_meta.min_key,
            indexed_meta.max_key,
        ));
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let mut one_chunk_index = (**index).clone();
        one_chunk_index.chunks.truncate(1);
        let (res, idx_reads, data_reads) = run_scan(make_indexed_meta(
            one_chunk_index,
            indexed_meta.entry_count,
            indexed_meta.min_key,
            indexed_meta.max_key,
        ));
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let mut too_many_chunks_index = (**index).clone();
        let extra_chunks = super::TABLE_INDEX_CHUNKS_MAX + 1 - too_many_chunks_index.chunks.len();
        for _ in 0..extra_chunks {
            too_many_chunks_index.chunks.push(index.chunks[0].clone());
        }
        let (res, idx_reads, data_reads) = run_scan(make_indexed_meta(
            too_many_chunks_index,
            indexed_meta.entry_count,
            indexed_meta.min_key,
            indexed_meta.max_key,
        ));
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let mismatched_meta_count = make_indexed_meta(
            (**index).clone(),
            std::num::NonZeroU32::new(indexed_meta.entry_count.get() + 1).unwrap(),
            indexed_meta.min_key,
            indexed_meta.max_key,
        );
        let (res, idx_reads, data_reads) = run_scan(mismatched_meta_count);
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let mut below_chunk_count_index = (**index).clone();
        let below_count = u32::try_from(index.chunks.len() - 1).unwrap();
        below_chunk_count_index.total_entries = below_count;
        let (res, idx_reads, data_reads) = run_scan(make_indexed_meta(
            below_chunk_count_index,
            std::num::NonZeroU32::new(below_count).unwrap(),
            indexed_meta.min_key,
            indexed_meta.max_key,
        ));
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let mut above_chunk_cap_index = (**index).clone();
        let above_cap =
            u32::try_from(index.chunks.len() * super::TABLE_DATA_ENTRIES_MAX + 1).unwrap();
        above_chunk_cap_index.total_entries = above_cap;
        let (res, idx_reads, data_reads) = run_scan(make_indexed_meta(
            above_chunk_cap_index,
            std::num::NonZeroU32::new(above_cap).unwrap(),
            indexed_meta.min_key,
            indexed_meta.max_key,
        ));
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let mismatched_meta_min_bounds = make_indexed_meta(
            (**index).clone(),
            indexed_meta.entry_count,
            make_outpoint(1, 0),
            indexed_meta.max_key,
        );
        let (res, idx_reads, data_reads) = run_scan(mismatched_meta_min_bounds);
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let mismatched_meta_max_bounds = make_indexed_meta(
            (**index).clone(),
            indexed_meta.entry_count,
            indexed_meta.min_key,
            make_outpoint(1, 0),
        );
        let (res, idx_reads, data_reads) = run_scan(mismatched_meta_max_bounds);
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let smallest_key = crate::transaction::NonNullOutPoint::from_txid_vout(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0u8; 32]),
            0,
        );
        assert!(smallest_key < indexed_meta.min_key);
        assert!(smallest_key < single_meta.min_key);

        let mut first_before_min_index = (**index).clone();
        first_before_min_index.chunks[0].last_key = smallest_key;
        let (res, idx_reads, data_reads) = run_scan(make_indexed_meta(
            first_before_min_index,
            indexed_meta.entry_count,
            indexed_meta.min_key,
            indexed_meta.max_key,
        ));
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableIndexUnsorted
            ))
        );

        let mut unsorted_chunks_index = (**index).clone();
        unsorted_chunks_index.chunks[0].last_key = unsorted_chunks_index.chunks[1].last_key;
        let (res, idx_reads, data_reads) = run_scan(make_indexed_meta(
            unsorted_chunks_index,
            indexed_meta.entry_count,
            indexed_meta.min_key,
            indexed_meta.max_key,
        ));
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableIndexUnsorted
            ))
        );

        let mut inverted_bounds_index = (**index).clone();
        inverted_bounds_index.chunks.last_mut().unwrap().last_key = smallest_key;
        let (res, idx_reads, data_reads) = run_scan(make_indexed_meta(
            inverted_bounds_index,
            indexed_meta.entry_count,
            indexed_meta.min_key,
            smallest_key,
        ));
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableIndexUnsorted
            ))
        );

        let mut dup_chunk_addr_index = (**index).clone();
        dup_chunk_addr_index.chunks[1].pointer = dup_chunk_addr_index.chunks[0].pointer;
        let (res, idx_reads, data_reads) = run_scan(make_indexed_meta(
            dup_chunk_addr_index,
            indexed_meta.entry_count,
            indexed_meta.min_key,
            indexed_meta.max_key,
        ));
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableIndexDuplicateAddress
            ))
        );

        let mut bad_chunk_bound_index = (**index).clone();
        bad_chunk_bound_index.chunks[0].last_key = bad_chunk_bound_index.min_key;
        let bad_chunk_bound_meta = make_indexed_meta(
            bad_chunk_bound_index,
            indexed_meta.entry_count,
            indexed_meta.min_key,
            indexed_meta.max_key,
        );
        let (res, idx_reads, _) = run_scan(bad_chunk_bound_meta);
        assert_eq!(idx_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let mut unsorted_data_index = (**index).clone();
        unsorted_data_index.chunks[1].pointer = overlap_pointer;
        let (res, idx_reads, data_reads) = run_scan(make_indexed_meta(
            unsorted_data_index,
            indexed_meta.entry_count,
            indexed_meta.min_key,
            indexed_meta.max_key,
        ));
        assert_eq!(idx_reads, 0);
        assert!(data_reads > 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataUnsorted
            ))
        );

        let mut dup_addr_index = (**index).clone();
        dup_addr_index.chunks[0].pointer.address = index_root.address;
        let dup_addr_meta = make_indexed_meta(
            dup_addr_index,
            indexed_meta.entry_count,
            indexed_meta.min_key,
            indexed_meta.max_key,
        );
        let (res, idx_reads, data_reads) = run_scan(dup_addr_meta);
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableIndexDuplicateAddress
            ))
        );

        let single_bad_count = std::sync::Arc::new(super::TableMeta {
            id: single_meta.id,
            storage: single_meta.storage.clone(),
            entry_count: std::num::NonZeroU32::new(single_meta.entry_count.get() + 1).unwrap(),
            byte_size: single_meta.byte_size,
            min_key: single_meta.min_key,
            max_key: single_meta.max_key,
            filter_len: single_meta.filter_len,
            filter_blocks: single_meta.filter_blocks.clone(),
            filter: single_meta.filter.clone(),
        });
        let (res, idx_reads, _) = run_scan(single_bad_count);
        assert_eq!(idx_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let single_over_max_entries = std::sync::Arc::new(super::TableMeta {
            id: single_meta.id,
            storage: single_meta.storage.clone(),
            entry_count: std::num::NonZeroU32::new(
                u32::try_from(super::TABLE_DATA_ENTRIES_MAX + 1).unwrap(),
            )
            .unwrap(),
            byte_size: single_meta.byte_size,
            min_key: single_meta.min_key,
            max_key: single_meta.max_key,
            filter_len: single_meta.filter_len,
            filter_blocks: single_meta.filter_blocks.clone(),
            filter: single_meta.filter.clone(),
        });
        let (res, idx_reads, data_reads) = run_scan(single_over_max_entries);
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );

        let single_bad_min_bounds = std::sync::Arc::new(super::TableMeta {
            id: single_meta.id,
            storage: single_meta.storage.clone(),
            entry_count: single_meta.entry_count,
            byte_size: single_meta.byte_size,
            min_key: smallest_key,
            max_key: single_meta.max_key,
            filter_len: single_meta.filter_len,
            filter_blocks: single_meta.filter_blocks.clone(),
            filter: single_meta.filter.clone(),
        });
        let (res, idx_reads, data_reads) = run_scan(single_bad_min_bounds);
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 1);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let single_inverted_bounds = std::sync::Arc::new(super::TableMeta {
            id: single_meta.id,
            storage: single_meta.storage.clone(),
            entry_count: single_meta.entry_count,
            byte_size: single_meta.byte_size,
            min_key: single_meta.min_key,
            max_key: smallest_key,
            filter_len: single_meta.filter_len,
            filter_blocks: single_meta.filter_blocks.clone(),
            filter: single_meta.filter.clone(),
        });
        let (res, idx_reads, data_reads) = run_scan(single_inverted_bounds);
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let largest_key = crate::transaction::NonNullOutPoint::from_txid_vout(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0xffu8; 32]),
            0,
        );
        assert!(largest_key > single_meta.max_key);
        let single_bad_max_bounds = std::sync::Arc::new(super::TableMeta {
            id: single_meta.id,
            storage: single_meta.storage.clone(),
            entry_count: single_meta.entry_count,
            byte_size: single_meta.byte_size,
            min_key: single_meta.min_key,
            max_key: largest_key,
            filter_len: single_meta.filter_len,
            filter_blocks: single_meta.filter_blocks.clone(),
            filter: single_meta.filter.clone(),
        });
        let (res, idx_reads, data_reads) = run_scan(single_bad_max_bounds);
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 1);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let single_equal_bounds_multi_entry = std::sync::Arc::new(super::TableMeta {
            id: single_meta.id,
            storage: single_meta.storage.clone(),
            entry_count: single_meta.entry_count,
            byte_size: single_meta.byte_size,
            min_key: single_meta.min_key,
            max_key: single_meta.min_key,
            filter_len: single_meta.filter_len,
            filter_blocks: single_meta.filter_blocks.clone(),
            filter: single_meta.filter.clone(),
        });
        let (res, idx_reads, data_reads) = run_scan(single_equal_bounds_multi_entry);
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );

        let single_mismatched_one_entry = std::sync::Arc::new(super::TableMeta {
            id: single_meta.id,
            storage: single_meta.storage.clone(),
            entry_count: std::num::NonZeroU32::new(1).unwrap(),
            byte_size: single_meta.byte_size,
            min_key: single_meta.min_key,
            max_key: single_meta.max_key,
            filter_len: single_meta.filter_len,
            filter_blocks: single_meta.filter_blocks.clone(),
            filter: single_meta.filter.clone(),
        });
        let (res, idx_reads, data_reads) = run_scan(single_mismatched_one_entry);
        assert_eq!(idx_reads, 0);
        assert_eq!(data_reads, 0);
        assert_eq!(
            res,
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        );
    }

    #[test]
    fn scan_streaming_bounds_peak_decoded_entries_to_single_chunk_with_identical_stats() {
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(crate::storage::FileId::UtxoGrid, 2048);

        let indexed_table = make_sorted_table(10_000, 3_000, 220, false);
        let meta = {
            let mut writer = grid.as_writer(&mut storage);
            super::write_table_meta_to_grid(&mut writer, 1, &indexed_table).unwrap()
        };
        assert!(
            usize::try_from(meta.data_block_count()).unwrap()
                > 2 * crate::grid::GRID_IO_BATCH_BLOCKS_MAX
        );

        let reader = grid.as_reader(&storage);
        let (baseline_entries, _) = super::read_table_entries_with_blocks(&reader, &meta).unwrap();
        let baseline_count = baseline_entries.len();
        let baseline_bytes: u64 = baseline_entries
            .iter()
            .map(|entry| u64::try_from(super::encoded_table_entry_size(entry)).unwrap())
            .sum();
        let baseline_amount: i64 = baseline_entries
            .iter()
            .filter_map(|entry| match &entry.value {
                super::TableValue::Coin(coin) => Some(coin.value().satoshis()),
                super::TableValue::Tombstone => None,
            })
            .sum();

        let mut read_scratch = crate::grid::RunScratch::new();
        let mut cursor = super::LevelCursor::from_tables(
            &reader,
            std::slice::from_ref(&meta),
            &mut read_scratch,
        )
        .unwrap();
        let mut peak_decoded_entries = 0usize;
        let mut peak_pending_payloads = 0usize;
        let mut streamed_count = 0usize;
        let mut streamed_amount = 0i64;
        let mut last_yielded_bytes = 0u64;

        for _ in 0..=baseline_count {
            let Some(entry) = cursor.current() else {
                break;
            };
            if let super::LevelCursor::Table { reader: active, .. } = &cursor {
                peak_decoded_entries = peak_decoded_entries.max(active.buffered_entry_count());
                peak_pending_payloads = peak_pending_payloads.max(active.pending_payload_count());
                assert!(active.yielded_bytes() >= last_yielded_bytes);
                last_yielded_bytes = active.yielded_bytes();
            }
            streamed_count += 1;
            if let super::TableValue::Coin(coin) = &entry.value {
                streamed_amount += coin.value().satoshis();
            }
            cursor.advance(&reader, &mut read_scratch).unwrap();
        }

        assert!(cursor.current().is_none());
        assert_eq!(streamed_count, baseline_count);
        assert_eq!(streamed_amount, baseline_amount);
        assert!(last_yielded_bytes > 0);
        assert!(last_yielded_bytes < baseline_bytes);
        assert!(peak_decoded_entries <= super::TABLE_DATA_ENTRIES_MAX);
        assert!(peak_decoded_entries < baseline_count / 4);
        assert!(peak_pending_payloads < crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
    }

    #[derive(Debug, Default)]
    struct BlockKindReadStats {
        total_blocks: std::sync::atomic::AtomicUsize,
        table_index_blocks: std::sync::atomic::AtomicUsize,
        table_data_blocks: std::sync::atomic::AtomicUsize,
        table_data_by_address: std::sync::Mutex<std::collections::BTreeMap<u64, usize>>,
    }

    impl BlockKindReadStats {
        fn reset(&self) {
            self.total_blocks
                .store(0, std::sync::atomic::Ordering::SeqCst);
            self.table_index_blocks
                .store(0, std::sync::atomic::Ordering::SeqCst);
            self.table_data_blocks
                .store(0, std::sync::atomic::Ordering::SeqCst);
            self.table_data_by_address.lock().unwrap().clear();
        }

        fn total_blocks(&self) -> usize {
            self.total_blocks.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn table_index_blocks(&self) -> usize {
            self.table_index_blocks
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        fn table_data_blocks(&self) -> usize {
            self.table_data_blocks
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        fn table_data_reads_for(&self, address: u64) -> usize {
            self.table_data_by_address
                .lock()
                .unwrap()
                .get(&address)
                .copied()
                .unwrap_or(0)
        }
    }

    #[derive(Debug)]
    struct BlockKindCountingStorage<S> {
        inner: S,
        stats: std::sync::Arc<BlockKindReadStats>,
    }

    impl<S> BlockKindCountingStorage<S> {
        fn new(
            inner: S,
        ) -> (
            BlockKindCountingStorage<S>,
            std::sync::Arc<BlockKindReadStats>,
        ) {
            let stats = std::sync::Arc::new(BlockKindReadStats::default());
            (
                BlockKindCountingStorage {
                    inner,
                    stats: std::sync::Arc::clone(&stats),
                },
                stats,
            )
        }
    }

    impl<S: crate::storage::Storage> crate::storage::Storage for BlockKindCountingStorage<S> {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.read_sectors(file, start_sector, out)?;
            let (blocks, _) = out.as_chunks::<{ crate::grid::BLOCK_SECTORS }>();
            for block_sectors in blocks {
                let header = block_sectors[0].as_bytes();
                if &header[0..4] == b"ELOB" {
                    self.stats
                        .total_blocks
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let kind = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
                    if kind == 3 {
                        self.stats
                            .table_index_blocks
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    } else if kind == 4 {
                        self.stats
                            .table_data_blocks
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let addr = u64::from_le_bytes([
                            header[16], header[17], header[18], header[19], header[20], header[21],
                            header[22], header[23],
                        ]);
                        let mut by_addr = self.stats.table_data_by_address.lock().unwrap();
                        *by_addr.entry(addr).or_insert(0) += 1;
                    }
                }
            }
            Ok(())
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.write_sectors(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.truncate_sectors(file, sector_count)
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            self.inner.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            kind: crate::storage::SegmentKind,
            max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_above(kind, max_segment)
        }

        fn remove_segments_below(
            &mut self,
            kind: crate::storage::SegmentKind,
            min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_below(kind, min_segment)
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            self.inner.block_sector_reader()
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            self.inner.index_sector_reader()
        }
    }

    #[test]
    fn compaction_reuses_cached_table_indexes_with_zero_index_reads() {
        let file = crate::storage::FileId::UtxoGrid;
        let script = vec![0xcd; 8_000];
        let coin = make_coin(2_000, script, 1, false, 0);
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256 * 1024,
            flush_bytes_max: 256 * 1024,
            compaction_bytes_max: 128 * 1024 * 1024,
            target_table_bytes: 32 * 1024 * 1024,
            l0_tables_max: 2,
            l1_bytes_max: 128 * 1024 * 1024,
            level_size_multiplier: 10,
        };
        let (mut storage, stats) =
            BlockKindCountingStorage::new(crate::grid::sim::SimStorage::new());
        let mut forest = super::ExternalCoinForest::new_empty(file, 1024, cfg).unwrap();
        let mut manifest = (*forest.manifest).clone();
        let mut expected = Vec::new();
        let mut expected_data_blocks = 0usize;
        {
            let mut writer = forest.grid.as_writer(&mut storage);
            for table_idx in 0..3usize {
                let mut entries = Vec::with_capacity(20);
                for j in 0..20usize {
                    let key = make_outpoint(0, u32::try_from(table_idx * 100 + j * 2).unwrap());
                    expected.push(key);
                    entries.push(super::TableEntry::new(
                        key,
                        super::TableValue::Coin(coin.clone()),
                    ));
                }
                let table = super::Table::build(entries).unwrap();
                let id = manifest.next_table_id;
                manifest.next_table_id += 1;
                let meta = super::write_table_meta_to_grid(&mut writer, id, &table).unwrap();
                assert!(meta.is_indexed());
                expected_data_blocks += usize::try_from(meta.data_block_count()).unwrap();
                std::sync::Arc::make_mut(&mut manifest.levels[0]).push(meta);
            }
            for dest_idx in 0..2usize {
                let mut entries = Vec::with_capacity(20);
                for j in 0..20usize {
                    let key = make_outpoint(0, u32::try_from(dest_idx * 150 + j * 2 + 1).unwrap());
                    expected.push(key);
                    entries.push(super::TableEntry::new(
                        key,
                        super::TableValue::Coin(coin.clone()),
                    ));
                }
                let table = super::Table::build(entries).unwrap();
                let id = manifest.next_table_id;
                manifest.next_table_id += 1;
                let meta = super::write_table_meta_to_grid(&mut writer, id, &table).unwrap();
                assert!(meta.is_indexed());
                expected_data_blocks += usize::try_from(meta.data_block_count()).unwrap();
                std::sync::Arc::make_mut(&mut manifest.levels[1]).push(meta);
            }
            let manifest_payload = manifest.encode_payload().unwrap();
            let (manifest_root, manifest_blocks) =
                super::write_manifest_payload_to_grid(&mut writer, &manifest_payload).unwrap();
            let cp = forest
                .grid
                .prepare_checkpoint(&mut storage, Some(manifest_root))
                .unwrap();
            forest.grid.finish_checkpoint(cp);
            forest.manifest = std::sync::Arc::new(manifest);
            forest.manifest_blocks = manifest_blocks;
        }

        stats.reset();
        let prep = forest.prepare_compact_step(&mut storage).unwrap().unwrap();
        let report = forest.finish_compact_step(prep);
        assert!(report.compacted);
        assert_eq!(report.input_tables, 5);
        assert_eq!(stats.table_index_blocks(), 0);
        assert_eq!(stats.table_data_blocks(), expected_data_blocks);
        for key in expected {
            assert_eq!(forest.get(&storage, key).unwrap(), Some(coin.clone()));
        }
    }

    #[test]
    fn split_compaction_reads_each_source_data_block_once() {
        let file = crate::storage::FileId::UtxoGrid;
        let script = vec![0xef; 8_000];
        let coin = make_coin(3_000, script, 1, false, 0);
        let cfg = super::ForestConfig {
            nursery_bytes_budget: 256 * 1024,
            flush_bytes_max: 256 * 1024,
            compaction_bytes_max: 450 * 1024,
            target_table_bytes: 32 * 1024 * 1024,
            l0_tables_max: 4,
            l1_bytes_max: 1_024,
            level_size_multiplier: 10,
        };
        let (mut storage, stats) =
            BlockKindCountingStorage::new(crate::grid::sim::SimStorage::new());
        let mut forest = super::ExternalCoinForest::new_empty(file, 2048, cfg).unwrap();
        let mut manifest = (*forest.manifest).clone();
        let mut expected = Vec::new();
        let source_chunk_addrs: Vec<u64>;
        {
            let mut writer = forest.grid.as_writer(&mut storage);
            let mut source_entries = Vec::with_capacity(48);
            for i in 0..48usize {
                let key = make_outpoint(0, u32::try_from(i * 10 + 1).unwrap());
                expected.push(key);
                source_entries.push(super::TableEntry::new(
                    key,
                    super::TableValue::Coin(coin.clone()),
                ));
            }
            let source_table = super::Table::build(source_entries).unwrap();
            let source_id = manifest.next_table_id;
            manifest.next_table_id += 1;
            let source_meta =
                super::write_table_meta_to_grid(&mut writer, source_id, &source_table).unwrap();
            assert!(source_meta.is_indexed());
            source_chunk_addrs = match &source_meta.storage {
                super::TableMetaStorage::Indexed { index, .. } => index
                    .chunks
                    .iter()
                    .map(|c| c.pointer.address.get())
                    .collect(),
                super::TableMetaStorage::SingleBlock { .. } => unreachable!(),
            };
            assert!(source_chunk_addrs.len() >= 4);
            std::sync::Arc::make_mut(&mut manifest.levels[1]).push(source_meta);

            for d in 0..4usize {
                let mut dest_entries = Vec::with_capacity(16);
                let base = d * 120;
                for j in 0..16usize {
                    let key = make_outpoint(0, u32::try_from(base + j * 5 + 2).unwrap());
                    expected.push(key);
                    dest_entries.push(super::TableEntry::new(
                        key,
                        super::TableValue::Coin(coin.clone()),
                    ));
                }
                let dest_table = super::Table::build(dest_entries).unwrap();
                let id = manifest.next_table_id;
                manifest.next_table_id += 1;
                let meta = super::write_table_meta_to_grid(&mut writer, id, &dest_table).unwrap();
                assert!(meta.is_indexed());
                std::sync::Arc::make_mut(&mut manifest.levels[2]).push(meta);
            }
            let manifest_payload = manifest.encode_payload().unwrap();
            let (manifest_root, manifest_blocks) =
                super::write_manifest_payload_to_grid(&mut writer, &manifest_payload).unwrap();
            let cp = forest
                .grid
                .prepare_checkpoint(&mut storage, Some(manifest_root))
                .unwrap();
            forest.grid.finish_checkpoint(cp);
            forest.manifest = std::sync::Arc::new(manifest);
            forest.manifest_blocks = manifest_blocks;
        }

        stats.reset();
        let prep = forest.prepare_compact_step(&mut storage).unwrap().unwrap();
        let report = forest.finish_compact_step(prep);
        assert!(report.compacted);
        assert_eq!((report.source_level, report.dest_level), (1, 2));
        assert_eq!(forest.manifest.levels[1].len(), 1);
        assert_eq!(stats.table_index_blocks(), 0);
        for &addr in &source_chunk_addrs {
            assert_eq!(stats.table_data_reads_for(addr), 1);
        }
        for &key in &expected {
            assert_eq!(forest.get(&storage, key).unwrap(), Some(coin.clone()));
        }

        stats.reset();
        while let Some(step_prep) = forest.prepare_compact_step(&mut storage).unwrap() {
            let _ = forest.finish_compact_step(step_prep);
        }
        assert_eq!(stats.table_index_blocks(), 0);
        assert!(forest.manifest.levels[1].is_empty());
        for &key in &expected {
            assert_eq!(forest.get(&storage, key).unwrap(), Some(coin.clone()));
        }
    }

    #[test]
    fn plan_source_split_from_prepared_covers_multi_chunk_and_single_block_boundaries() {
        let file = crate::storage::FileId::UtxoGrid;
        let script = vec![0x42; 8_000];
        let coin = make_coin(500, script, 1, false, 0);
        let (counting, stats) = BlockKindCountingStorage::new(crate::grid::sim::SimStorage::new());
        let mut grid = crate::grid::Grid::open(counting, file, 256).unwrap();

        let mut entries = Vec::with_capacity(32);
        for i in 0..32u32 {
            entries.push(super::TableEntry::new(
                make_outpoint(0, i * 10 + 10),
                super::TableValue::Coin(coin.clone()),
            ));
        }
        let table = super::Table::build(entries).unwrap();
        let meta = super::write_table_meta_to_grid(&mut grid, 1, &table).unwrap();
        assert!(meta.is_indexed());
        let chunks = match &meta.storage {
            super::TableMetaStorage::Indexed { index, .. } => index.chunks.clone(),
            super::TableMetaStorage::SingleBlock { .. } => unreachable!(),
        };
        assert_eq!(chunks.len(), 4);

        stats.reset();
        let prepared = super::prepare_input_table(&meta).unwrap();
        assert_eq!(stats.total_blocks(), 0);

        let mid_chunk_0 = make_outpoint(0, 15);
        let exact_chunk_0 = chunks[0].last_key;
        let mid_chunk_1 = make_outpoint(0, exact_chunk_0.outpoint().vout + 5);
        let past_max = make_outpoint(0, meta.max_key.outpoint().vout + 10);

        let make_dest_meta = |id: u64,
                              min_key: crate::transaction::NonNullOutPoint,
                              max_key: crate::transaction::NonNullOutPoint,
                              byte_size: u64| {
            let filter = super::BinaryFuse8::build(&[
                super::outpoint_key_hash(min_key),
                super::outpoint_key_hash(max_key),
            ])
            .unwrap();
            let mut filter_bytes = Vec::new();
            filter.encode(&mut filter_bytes);
            let filter_len = u32::try_from(filter_bytes.len()).unwrap();
            std::sync::Arc::new(super::TableMeta {
                id,
                storage: super::TableMetaStorage::SingleBlock {
                    root: crate::grid::BlockPointer {
                        address: crate::grid::BlockAddress::new(id + 1).unwrap(),
                        checksum: [0u8; 32],
                    },
                },
                entry_count: std::num::NonZeroU32::new(2).unwrap(),
                byte_size,
                min_key,
                max_key,
                filter_len,
                filter_blocks: vec![crate::grid::BlockPointer {
                    address: crate::grid::BlockAddress::new(id + 100).unwrap(),
                    checksum: [0u8; 32],
                }],
                filter,
            })
        };

        let dests = vec![
            make_dest_meta(10, make_outpoint(0, 1), mid_chunk_0, 100_000),
            make_dest_meta(11, make_outpoint(0, 16), exact_chunk_0, 100_000),
            make_dest_meta(
                12,
                make_outpoint(0, exact_chunk_0.outpoint().vout + 1),
                mid_chunk_1,
                100_000,
            ),
            make_dest_meta(
                13,
                make_outpoint(0, mid_chunk_1.outpoint().vout + 1),
                past_max,
                100_000,
            ),
        ];

        let est_1 = super::estimate_indexed_source_bytes(meta.byte_size, 1, 4);
        let est_2 = super::estimate_indexed_source_bytes(meta.byte_size, 2, 4);
        let est_4 = super::estimate_indexed_source_bytes(meta.byte_size, 4, 4);
        assert_eq!(est_4, meta.byte_size);

        let plan_min_budget = super::plan_source_split_from_prepared(&prepared, &dests, 1, 4);
        assert_eq!(plan_min_budget.dest_count, 1);
        assert_eq!(plan_min_budget.max_key_limit, mid_chunk_0);
        let min_rem = plan_min_budget.remainder.unwrap();
        assert!(min_rem.entries_upper > 0);
        assert!(min_rem.bytes_upper > 0);

        let exact_two_budget = est_1 + 200_000;
        let plan_exact_two =
            super::plan_source_split_from_prepared(&prepared, &dests, exact_two_budget, 4);
        assert_eq!(plan_exact_two.dest_count, 2);
        assert_eq!(plan_exact_two.max_key_limit, exact_chunk_0);
        assert_eq!(
            plan_exact_two.merge_source_bytes_upper,
            u64::try_from(super::TABLE_DATA_PAYLOAD_MAX)
                .unwrap()
                .min(meta.byte_size)
        );
        assert_eq!(plan_exact_two.remainder.unwrap().entries_upper, 31);

        let plan_under_two =
            super::plan_source_split_from_prepared(&prepared, &dests, exact_two_budget - 1, 4);
        assert_eq!(plan_under_two.dest_count, 1);

        let exact_three_budget = est_2 + 300_000;
        let plan_three =
            super::plan_source_split_from_prepared(&prepared, &dests, exact_three_budget, 4);
        assert_eq!(plan_three.dest_count, 3);
        assert_eq!(plan_three.max_key_limit, mid_chunk_1);
        assert_eq!(
            plan_three.merge_source_bytes_upper,
            u64::try_from(2 * super::TABLE_DATA_PAYLOAD_MAX)
                .unwrap()
                .min(meta.byte_size)
        );

        let plan_all = super::plan_source_split_from_prepared(&prepared, &dests, u64::MAX, 4);
        assert_eq!(plan_all.dest_count, 4);
        assert_eq!(plan_all.max_key_limit, past_max);
        assert_eq!(plan_all.merge_source_bytes_upper, meta.byte_size);
        assert_eq!(plan_all.merge_source_entries_upper, 32);
        assert_eq!(plan_all.remainder, None);

        let plan_capped = super::plan_source_split_from_prepared(&prepared, &dests, u64::MAX, 2);
        assert_eq!(plan_capped.dest_count, 2);
        assert_eq!(stats.total_blocks(), 0);
    }

    #[test]
    fn streaming_table_reader_max_key_limit_cutoff_and_resumption() {
        let file = crate::storage::FileId::UtxoGrid;
        let script = vec![0x33; 8_000];
        let coin = make_coin(700, script, 1, false, 0);
        let (counting, stats) = BlockKindCountingStorage::new(crate::grid::sim::SimStorage::new());
        let mut grid = crate::grid::Grid::open(counting, file, 256).unwrap();

        let mut entries = Vec::with_capacity(24);
        for i in 0..24u32 {
            entries.push(super::TableEntry::new(
                make_outpoint(0, i * 10 + 10),
                super::TableValue::Coin(coin.clone()),
            ));
        }
        let table = super::Table::build(entries.clone()).unwrap();
        let meta = super::write_table_meta_to_grid(&mut grid, 1, &table).unwrap();
        assert!(meta.is_indexed());
        let (chunk_addrs, chunk_0_last) = match &meta.storage {
            super::TableMetaStorage::Indexed { index, .. } => (
                index
                    .chunks
                    .iter()
                    .map(|c| c.pointer.address.get())
                    .collect::<Vec<_>>(),
                index.chunks[0].last_key,
            ),
            super::TableMetaStorage::SingleBlock { .. } => unreachable!(),
        };
        let prepared = super::prepare_input_table(&meta).unwrap();

        let limits = [
            make_outpoint(0, 5),
            chunk_0_last,
            make_outpoint(0, chunk_0_last.outpoint().vout + 25),
            make_outpoint(0, 1_000),
        ];
        let mut read_scratch = crate::grid::RunScratch::new();
        for limit in limits {
            stats.reset();
            let mut reader = super::StreamingTableReader::new(&prepared, Some(limit));
            let mut collected = Vec::new();
            while let Some(op) = reader.peek_outpoint(&grid, &mut read_scratch).unwrap() {
                assert!(op <= limit);
                let entry = reader
                    .take_entry(&grid, &mut read_scratch)
                    .unwrap()
                    .unwrap();
                assert_eq!(entry.outpoint(), op);
                collected.push(entry);
            }
            assert!(
                reader
                    .take_entry(&grid, &mut read_scratch)
                    .unwrap()
                    .is_none()
            );
            let expected_prefix = entries.iter().filter(|e| e.outpoint() <= limit).count();
            assert_eq!(collected.len(), expected_prefix);
            assert_eq!(reader.yielded_entries(), expected_prefix);
            let expected_prefix_bytes: u64 = collected
                .iter()
                .map(|e| u64::try_from(super::encoded_table_entry_size(e)).unwrap())
                .sum();
            assert_eq!(reader.yielded_bytes(), expected_prefix_bytes);

            reader.clear_max_key_limit();
            while let Some(entry) = reader.take_entry(&grid, &mut read_scratch).unwrap() {
                collected.push(entry);
            }
            reader.verify_exhausted(&grid, &mut read_scratch).unwrap();
            assert_eq!(collected, entries);
            assert_eq!(stats.table_index_blocks(), 0);
            for &addr in &chunk_addrs {
                assert_eq!(stats.table_data_reads_for(addr), 1);
            }
        }
    }

    #[test]
    fn prepare_input_table_validates_cached_index_corruption_without_disk_reads() {
        let file = crate::storage::FileId::UtxoGrid;
        let script = vec![0x77; 8_000];
        let coin = make_coin(900, script, 1, false, 0);
        let (counting, stats) = BlockKindCountingStorage::new(crate::grid::sim::SimStorage::new());
        let mut grid = crate::grid::Grid::open(counting, file, 256).unwrap();

        let mut entries = Vec::with_capacity(20);
        for i in 0..20u32 {
            entries.push(super::TableEntry::new(
                make_outpoint(0, i * 10 + 10),
                super::TableValue::Coin(coin.clone()),
            ));
        }
        let table = super::Table::build(entries).unwrap();
        let meta = super::write_table_meta_to_grid(&mut grid, 1, &table).unwrap();
        let (index_root, base_index) = match &meta.storage {
            super::TableMetaStorage::Indexed { index_root, index } => {
                (*index_root, (**index).clone())
            }
            super::TableMetaStorage::SingleBlock { .. } => unreachable!(),
        };

        let make_corrupt_meta = |bad_index: super::TableIndex| super::TableMeta {
            id: meta.id,
            storage: super::TableMetaStorage::Indexed {
                index_root,
                index: std::sync::Arc::new(bad_index),
            },
            entry_count: meta.entry_count,
            byte_size: meta.byte_size,
            min_key: meta.min_key,
            max_key: meta.max_key,
            filter_len: meta.filter_len,
            filter_blocks: meta.filter_blocks.clone(),
            filter: meta.filter.clone(),
        };

        stats.reset();
        let valid = super::prepare_input_table(&meta).unwrap();
        assert_eq!(valid.byte_size, meta.byte_size);
        assert_eq!(
            valid.release_blocks.len(),
            1 + base_index.chunks.len() + meta.filter_blocks.len()
        );

        let mut empty_chunks = base_index.clone();
        empty_chunks.chunks.clear();
        assert!(matches!(
            super::prepare_input_table(&make_corrupt_meta(empty_chunks)),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        ));

        let mut one_chunk = base_index.clone();
        one_chunk.chunks.truncate(1);
        assert!(matches!(
            super::prepare_input_table(&make_corrupt_meta(one_chunk)),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        ));

        let mut too_many_chunks = base_index.clone();
        while too_many_chunks.chunks.len() <= super::TABLE_INDEX_CHUNKS_MAX {
            too_many_chunks.chunks.push(base_index.chunks[0].clone());
        }
        assert!(matches!(
            super::prepare_input_table(&make_corrupt_meta(too_many_chunks)),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        ));

        let mut dup_root = base_index.clone();
        dup_root.chunks[0].pointer.address = index_root.address;
        assert!(matches!(
            super::prepare_input_table(&make_corrupt_meta(dup_root)),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableIndexDuplicateAddress
            ))
        ));

        let mut bad_total = base_index.clone();
        bad_total.total_entries += 1;
        assert!(matches!(
            super::prepare_input_table(&make_corrupt_meta(bad_total)),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        ));

        let mut bad_min = base_index.clone();
        bad_min.min_key = make_outpoint(0, 1);
        assert!(matches!(
            super::prepare_input_table(&make_corrupt_meta(bad_min)),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        ));

        let mut bad_max = base_index.clone();
        bad_max.chunks.last_mut().unwrap().last_key = make_outpoint(0, 99_999);
        assert!(matches!(
            super::prepare_input_table(&make_corrupt_meta(bad_max)),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataBoundsMismatch
            ))
        ));

        let mut too_few_entries_index = base_index.clone();
        too_few_entries_index.total_entries =
            u32::try_from(too_few_entries_index.chunks.len() - 1).unwrap();
        let mut too_few_entries_meta = make_corrupt_meta(too_few_entries_index);
        too_few_entries_meta.entry_count =
            std::num::NonZeroU32::new(u32::try_from(base_index.chunks.len() - 1).unwrap()).unwrap();
        assert!(matches!(
            super::prepare_input_table(&too_few_entries_meta),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        ));

        let over_capacity_entries =
            u32::try_from(base_index.chunks.len() * super::TABLE_DATA_ENTRIES_MAX + 1).unwrap();
        let mut too_many_entries_index = base_index.clone();
        too_many_entries_index.total_entries = over_capacity_entries;
        let mut too_many_entries_meta = make_corrupt_meta(too_many_entries_index);
        too_many_entries_meta.entry_count =
            std::num::NonZeroU32::new(over_capacity_entries).unwrap();
        assert!(matches!(
            super::prepare_input_table(&too_many_entries_meta),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        ));

        let mut first_before_min = base_index.clone();
        first_before_min.chunks[0].last_key = make_outpoint(0, 5);
        assert!(matches!(
            super::prepare_input_table(&make_corrupt_meta(first_before_min)),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableIndexUnsorted
            ))
        ));

        let mut unsorted_chunks = base_index.clone();
        unsorted_chunks.chunks[0].last_key = unsorted_chunks.chunks[1].last_key;
        assert!(matches!(
            super::prepare_input_table(&make_corrupt_meta(unsorted_chunks)),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableIndexUnsorted
            ))
        ));

        let mut dup_chunk_addr = base_index;
        dup_chunk_addr.chunks[1].pointer.address = dup_chunk_addr.chunks[0].pointer.address;
        assert!(matches!(
            super::prepare_input_table(&make_corrupt_meta(dup_chunk_addr)),
            Err(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableIndexDuplicateAddress
            ))
        ));

        assert_eq!(stats.total_blocks(), 0);
    }

    #[test]
    #[ignore]
    fn bench_write_compaction_cached_index_and_split() {
        let file = crate::storage::FileId::UtxoGrid;
        let script = vec![0xab; 8_000];
        let coin = make_coin(1_000, script, 1, false, 0);

        let unsplit_cfg = super::ForestConfig {
            nursery_bytes_budget: 256 * 1024,
            flush_bytes_max: 256 * 1024,
            compaction_bytes_max: 128 * 1024 * 1024,
            target_table_bytes: 32 * 1024 * 1024,
            l0_tables_max: 4,
            l1_bytes_max: 128 * 1024 * 1024,
            level_size_multiplier: 10,
        };
        let (mut unsplit_storage, unsplit_stats) =
            BlockKindCountingStorage::new(crate::grid::sim::SimStorage::new());
        let mut unsplit_forest =
            super::ExternalCoinForest::new_empty(file, 4096, unsplit_cfg).unwrap();
        let mut manifest = (*unsplit_forest.manifest).clone();
        let mut writer = unsplit_forest.grid.as_writer(&mut unsplit_storage);
        for table_idx in 0..super::COMPACTION_TABLES_MAX {
            let mut entries = Vec::with_capacity(20);
            for entry_idx in 0..20usize {
                let key = make_outpoint(0, u32::try_from(table_idx * 1_000 + entry_idx).unwrap());
                entries.push(super::TableEntry::new(
                    key,
                    super::TableValue::Coin(coin.clone()),
                ));
            }
            let table = super::Table::build(entries).unwrap();
            let id = manifest.next_table_id;
            manifest.next_table_id += 1;
            let meta = super::write_table_meta_to_grid(&mut writer, id, &table).unwrap();
            assert!(meta.is_indexed());
            std::sync::Arc::make_mut(&mut manifest.levels[0]).push(meta);
        }
        let manifest_payload = manifest.encode_payload().unwrap();
        let (manifest_root, manifest_blocks) =
            super::write_manifest_payload_to_grid(&mut writer, &manifest_payload).unwrap();
        let cp = unsplit_forest
            .grid
            .prepare_checkpoint(&mut unsplit_storage, Some(manifest_root))
            .unwrap();
        unsplit_forest.grid.finish_checkpoint(cp);
        unsplit_forest.manifest = std::sync::Arc::new(manifest);
        unsplit_forest.manifest_blocks = manifest_blocks;

        unsplit_stats.reset();
        let start_unsplit = std::time::Instant::now();
        let prep = unsplit_forest
            .prepare_compact_step(&mut unsplit_storage)
            .unwrap()
            .unwrap();
        let elapsed_unsplit = start_unsplit.elapsed();
        let _report = unsplit_forest.finish_compact_step(prep);
        eprintln!(
            "BENCH unsplit_64_tables: elapsed_ms={:.2} total_blocks={} table_index_blocks={} table_data_blocks={}",
            elapsed_unsplit.as_secs_f64() * 1000.0,
            unsplit_stats.total_blocks(),
            unsplit_stats.table_index_blocks(),
            unsplit_stats.table_data_blocks(),
        );

        let split_cfg = super::ForestConfig {
            nursery_bytes_budget: 256 * 1024,
            flush_bytes_max: 32 * 1024 * 1024,
            compaction_bytes_max: 128 * 1024 * 1024,
            target_table_bytes: 32 * 1024 * 1024,
            l0_tables_max: 4,
            l1_bytes_max: 1024,
            level_size_multiplier: 10,
        };
        let (mut split_storage, split_stats) =
            BlockKindCountingStorage::new(crate::grid::sim::SimStorage::new());
        let mut split_forest = super::ExternalCoinForest::new_empty(file, 8192, split_cfg).unwrap();
        let mut split_manifest = (*split_forest.manifest).clone();
        let mut split_writer = split_forest.grid.as_writer(&mut split_storage);

        let source_entry_count = 4_160usize;
        let mut source_entries = Vec::with_capacity(source_entry_count);
        for i in 0..source_entry_count {
            let key = make_outpoint(0, u32::try_from(i * 10 + 1).unwrap());
            source_entries.push(super::TableEntry::new(
                key,
                super::TableValue::Coin(coin.clone()),
            ));
        }
        let source_table = super::Table::build(source_entries).unwrap();
        let source_id = split_manifest.next_table_id;
        split_manifest.next_table_id += 1;
        let source_meta =
            super::write_table_meta_to_grid(&mut split_writer, source_id, &source_table).unwrap();
        assert!(source_meta.is_indexed());
        let source_chunk_addrs: Vec<u64> = match &source_meta.storage {
            super::TableMetaStorage::Indexed { index, .. } => index
                .chunks
                .iter()
                .map(|c| c.pointer.address.get())
                .collect(),
            super::TableMetaStorage::SingleBlock { .. } => unreachable!(),
        };
        std::sync::Arc::make_mut(&mut split_manifest.levels[1]).push(source_meta);

        let dest_table_count = 64usize;
        let entries_per_dest = 20usize;
        for d in 0..dest_table_count {
            let mut dest_entries = Vec::with_capacity(entries_per_dest);
            let base = d * 650;
            for j in 0..entries_per_dest {
                let key = make_outpoint(0, u32::try_from(base + j * 10 + 2).unwrap());
                dest_entries.push(super::TableEntry::new(
                    key,
                    super::TableValue::Coin(coin.clone()),
                ));
            }
            let dest_table = super::Table::build(dest_entries).unwrap();
            let id = split_manifest.next_table_id;
            split_manifest.next_table_id += 1;
            let meta = super::write_table_meta_to_grid(&mut split_writer, id, &dest_table).unwrap();
            assert!(meta.is_indexed());
            std::sync::Arc::make_mut(&mut split_manifest.levels[2]).push(meta);
        }
        let split_manifest_payload = split_manifest.encode_payload().unwrap();
        let (split_manifest_root, split_manifest_blocks) =
            super::write_manifest_payload_to_grid(&mut split_writer, &split_manifest_payload)
                .unwrap();
        let split_cp = split_forest
            .grid
            .prepare_checkpoint(&mut split_storage, Some(split_manifest_root))
            .unwrap();
        split_forest.grid.finish_checkpoint(split_cp);
        split_forest.manifest = std::sync::Arc::new(split_manifest);
        split_forest.manifest_blocks = split_manifest_blocks;

        split_stats.reset();
        let start_split = std::time::Instant::now();
        let split_prep = split_forest
            .prepare_compact_step(&mut split_storage)
            .unwrap()
            .unwrap();
        let elapsed_split = start_split.elapsed();
        let _split_report = split_forest.finish_compact_step(split_prep);
        let source_data_reads: usize = source_chunk_addrs
            .iter()
            .map(|&addr| split_stats.table_data_reads_for(addr))
            .sum();
        let max_reads_per_source_block = source_chunk_addrs
            .iter()
            .map(|&addr| split_stats.table_data_reads_for(addr))
            .max()
            .unwrap_or(0);
        eprintln!(
            "BENCH split_32mib_source: elapsed_ms={:.2} total_blocks={} table_index_blocks={} table_data_blocks={} source_chunks={} source_data_reads={} max_reads_per_source_block={}",
            elapsed_split.as_secs_f64() * 1000.0,
            split_stats.total_blocks(),
            split_stats.table_index_blocks(),
            split_stats.table_data_blocks(),
            source_chunk_addrs.len(),
            source_data_reads,
            max_reads_per_source_block,
        );
    }

    #[test]
    fn prefetch_stats_count_lookups_grid_reads_and_filter_false_positives() {
        let mut storage = crate::grid::sim::SimStorage::new();
        let config = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 64 * 1024,
            l0_tables_max: 4,
            l1_bytes_max: 16 * 1024 * 1024,
            level_size_multiplier: 10,
            target_table_bytes: 2 * 1024 * 1024,
            compaction_bytes_max: 32 * 1024 * 1024,
        };
        let mut forest =
            super::ExternalCoinForest::new_empty(crate::storage::FileId::UtxoGrid, 256, config)
                .unwrap();
        let mut present = Vec::new();
        for idx in 1..=40u32 {
            let op = make_outpoint(100, idx * 10_000);
            present.push(op);
            let coin = make_coin(
                1_000 + i64::from(idx),
                vec![0x51; 22],
                idx,
                false,
                u64::from(idx),
            );
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created: vec![(op, coin)],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        }
        let prep = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        forest.finish_flush(prep);

        let hit_batch = forest
            .prefetch(&storage, &[present[0], present[1], present[2]], 2)
            .unwrap();
        assert_eq!(
            hit_batch.stats(),
            super::ForestLookupStats {
                lookups: 3,
                grid_reads: 1,
                filter_false_positives: 0,
            }
        );

        let false_positive = (0..100_000u32)
            .map(|i| make_outpoint(100, 10_001 + i * 2))
            .find(|&op| {
                op > present[0] && op < *present.last().unwrap() && forest.might_exist_on_disk(op)
            })
            .expect("binary fuse filter has a false positive within 100,000 odd keys");
        let fp_batch = forest.prefetch(&storage, &[false_positive], 1).unwrap();
        assert_eq!(fp_batch.get(false_positive), Some(None));
        assert_eq!(
            fp_batch.stats(),
            super::ForestLookupStats {
                lookups: 1,
                grid_reads: 1,
                filter_false_positives: 1,
            }
        );

        for round in 0..5u32 {
            let op = make_outpoint(200 + u64::from(round), 0);
            let coin = make_coin(
                2_000,
                vec![0x51; 22],
                100 + round,
                false,
                100 + u64::from(round),
            );
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created: vec![(op, coin)],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let prep = forest
                .prepare_flush_all(&mut storage, true)
                .unwrap()
                .unwrap();
            forest.finish_flush(prep);
        }
        let compact_prep = forest
            .prepare_compact_batch(&mut storage, 16)
            .unwrap()
            .unwrap();
        let report = forest.finish_compact_step(compact_prep);
        assert!(report.compacted);
        assert_eq!(report.steps, 1);
    }

    #[test]
    fn raw_compaction_accepts_the_entry_limit_and_rejects_the_next_entry() {
        let limit = super::u32_to_usize(super::TABLE_ENTRIES_MAX);
        assert_eq!(super::validate_merged_entry_count(limit - 1), Ok(()));
        assert_eq!(super::validate_merged_entry_count(limit), Ok(()));
        assert_eq!(
            super::validate_merged_entry_count(limit + 1),
            Err(super::TableError::TooManyEntries(limit + 1))
        );
    }

    #[test]
    fn raw_compaction_matches_decoded_compaction_across_v1_v2_shadows_tombstones_and_split_remainders()
     {
        fn encode_v1_block(entries: &[super::TableEntry]) -> Vec<u8> {
            let mut buf = Vec::new();
            super::TABLE_DATA_MAGIC.encode(&mut buf);
            super::GRID_FORMAT_VERSION.encode(&mut buf);
            u32::try_from(entries.len()).unwrap().encode(&mut buf);
            for entry in entries {
                super::encode_table_entry(entry, &mut buf);
            }
            buf
        }

        fn write_v1_table_meta(
            grid: &mut crate::grid::Grid<crate::grid::sim::SimStorage>,
            id: u64,
            entries: &[super::TableEntry],
            max_entries_per_chunk: usize,
        ) -> std::sync::Arc<super::TableMeta> {
            assert!(!entries.is_empty());
            let mut chunks = Vec::new();
            for slice in entries.chunks(max_entries_per_chunk) {
                let payload = encode_v1_block(slice);
                assert!(payload.len() <= crate::grid::BLOCK_PAYLOAD_MAX);
                let pointer = grid
                    .write_block(crate::grid::UserBlockKind::TableData, &payload)
                    .unwrap();
                chunks.push(super::TableIndexChunk {
                    last_key: slice.last().unwrap().outpoint(),
                    pointer,
                });
            }
            let min_key = entries.first().unwrap().outpoint();
            let max_key = entries.last().unwrap().outpoint();
            let entry_count = std::num::NonZeroU32::new(u32::try_from(entries.len()).unwrap())
                .expect("non-empty entries");
            let byte_size: u64 = entries
                .iter()
                .map(|e| u64::try_from(super::encoded_table_entry_size(e)).unwrap())
                .sum();
            let storage = if chunks.len() == 1 {
                super::TableMetaStorage::SingleBlock {
                    root: chunks[0].pointer,
                }
            } else {
                let index = super::TableIndex {
                    total_entries: entry_count.get(),
                    min_key,
                    chunks,
                };
                let index_payload = index.encode().unwrap();
                let index_root = grid
                    .write_block(crate::grid::UserBlockKind::TableIndex, &index_payload)
                    .unwrap();
                super::TableMetaStorage::Indexed {
                    index_root,
                    index: std::sync::Arc::new(index),
                }
            };
            let filter_keys: Vec<u64> = entries
                .iter()
                .map(|e| super::outpoint_key_hash(e.outpoint()))
                .collect();
            let filter = super::BinaryFuse8::build(&filter_keys).unwrap();
            let (filter_len, filter_blocks) = super::write_filter_to_grid(grid, &filter).unwrap();
            std::sync::Arc::new(super::TableMeta {
                id,
                storage,
                entry_count,
                byte_size,
                min_key,
                max_key,
                filter_len,
                filter_blocks,
                filter,
            })
        }

        fn assert_metas_and_blocks_identical(
            grid_raw: &crate::grid::Grid<crate::grid::sim::SimStorage>,
            metas_raw: &[std::sync::Arc<super::TableMeta>],
            grid_dec: &crate::grid::Grid<crate::grid::sim::SimStorage>,
            metas_dec: &[std::sync::Arc<super::TableMeta>],
        ) {
            assert_eq!(metas_raw.len(), metas_dec.len());
            for (raw_meta, dec_meta) in metas_raw.iter().zip(metas_dec.iter()) {
                assert_eq!(raw_meta.id, dec_meta.id);
                assert_eq!(raw_meta.entry_count, dec_meta.entry_count);
                assert_eq!(raw_meta.byte_size, dec_meta.byte_size);
                assert_eq!(raw_meta.min_key, dec_meta.min_key);
                assert_eq!(raw_meta.max_key, dec_meta.max_key);
                assert_eq!(raw_meta.filter_len, dec_meta.filter_len);
                assert_eq!(raw_meta.filter, dec_meta.filter);
                assert_eq!(raw_meta.filter_blocks.len(), dec_meta.filter_blocks.len());
                for (rf, df) in raw_meta
                    .filter_blocks
                    .iter()
                    .zip(dec_meta.filter_blocks.iter())
                {
                    assert_eq!(rf.checksum, df.checksum);
                }
                match (&raw_meta.storage, &dec_meta.storage) {
                    (
                        super::TableMetaStorage::SingleBlock { root: raw_root },
                        super::TableMetaStorage::SingleBlock { root: dec_root },
                    ) => {
                        assert_eq!(raw_root.checksum, dec_root.checksum);
                        let raw_bytes = grid_raw
                            .read_block(*raw_root, crate::grid::UserBlockKind::TableData)
                            .unwrap();
                        let dec_bytes = grid_dec
                            .read_block(*dec_root, crate::grid::UserBlockKind::TableData)
                            .unwrap();
                        assert_eq!(raw_bytes, dec_bytes);
                    }
                    (
                        super::TableMetaStorage::Indexed {
                            index_root: raw_idx_root,
                            index: raw_idx,
                        },
                        super::TableMetaStorage::Indexed {
                            index_root: dec_idx_root,
                            index: dec_idx,
                        },
                    ) => {
                        assert_eq!(raw_idx_root.checksum, dec_idx_root.checksum);
                        assert_eq!(raw_idx.total_entries, dec_idx.total_entries);
                        assert_eq!(raw_idx.min_key, dec_idx.min_key);
                        assert_eq!(raw_idx.chunks.len(), dec_idx.chunks.len());
                        for (rc, dc) in raw_idx.chunks.iter().zip(dec_idx.chunks.iter()) {
                            assert_eq!(rc.last_key, dc.last_key);
                            assert_eq!(rc.pointer.checksum, dc.pointer.checksum);
                            let raw_bytes = grid_raw
                                .read_block(rc.pointer, crate::grid::UserBlockKind::TableData)
                                .unwrap();
                            let dec_bytes = grid_dec
                                .read_block(dc.pointer, crate::grid::UserBlockKind::TableData)
                                .unwrap();
                            assert_eq!(raw_bytes, dec_bytes);
                        }
                    }
                    _ => panic!("mismatched storage variants between raw and decoded compaction"),
                }
            }
        }

        fn run_decoded_reference(
            grid: &mut crate::grid::Grid<crate::grid::sim::SimStorage>,
            prepared: &[super::PreparedInputTable],
            first_limit: Option<crate::transaction::NonNullOutPoint>,
            mode: super::CompactionMode,
            target_table_bytes: usize,
        ) -> (
            Vec<std::sync::Arc<super::TableMeta>>,
            Option<std::sync::Arc<super::TableMeta>>,
            usize,
            u64,
        ) {
            let mut readers: Vec<super::StreamingTableReader<'_>> = prepared
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    super::StreamingTableReader::new(p, if i == 0 { first_limit } else { None })
                })
                .collect();
            let mut writer = super::StreamingTableWriter::new(target_table_bytes, 100);
            let mut read_scratch = crate::grid::RunScratch::new();
            let mut heap: std::collections::BinaryHeap<
                std::cmp::Reverse<(crate::transaction::NonNullOutPoint, usize)>,
            > = std::collections::BinaryHeap::new();
            for (i, r) in readers.iter_mut().enumerate() {
                if let Some(op) = r.peek_outpoint(&*grid, &mut read_scratch).unwrap() {
                    heap.push(std::cmp::Reverse((op, i)));
                }
            }
            let mut popped = 0usize;
            while let Some(std::cmp::Reverse((op, winner))) = heap.pop() {
                popped += 1;
                let entry = readers[winner]
                    .take_entry(&*grid, &mut read_scratch)
                    .unwrap()
                    .unwrap();
                assert_eq!(entry.outpoint(), op);
                if let Some(next) = readers[winner]
                    .peek_outpoint(&*grid, &mut read_scratch)
                    .unwrap()
                {
                    heap.push(std::cmp::Reverse((next, winner)));
                }
                while let Some(std::cmp::Reverse((peek_op, dup))) = heap.peek().copied() {
                    if peek_op != op {
                        break;
                    }
                    heap.pop();
                    popped += 1;
                    let discarded = readers[dup]
                        .take_entry(&*grid, &mut read_scratch)
                        .unwrap()
                        .unwrap();
                    assert_eq!(discarded.outpoint(), op);
                    if let Some(next) = readers[dup]
                        .peek_outpoint(&*grid, &mut read_scratch)
                        .unwrap()
                    {
                        heap.push(std::cmp::Reverse((next, dup)));
                    }
                }
                match &entry.value {
                    super::TableValue::Coin(_) => writer.push_entry(grid, entry).unwrap(),
                    super::TableValue::Tombstone => {
                        if matches!(mode, super::CompactionMode::Intermediate) {
                            writer.push_entry(grid, entry).unwrap();
                        }
                    }
                }
            }
            let first_yielded_bytes = readers[0].yielded_bytes();
            let (metas, next_id, _) = writer.finish(grid).unwrap();
            for r in readers.iter_mut().skip(1) {
                r.verify_exhausted(&*grid, &mut read_scratch).unwrap();
            }
            let remainder = if first_limit.is_some() {
                readers[0].clear_max_key_limit();
                let mut rem_writer = super::StreamingTableWriter::new(usize::MAX, next_id);
                let mut has_rem = false;
                while let Some(entry) = readers[0].take_entry(&*grid, &mut read_scratch).unwrap() {
                    has_rem = true;
                    rem_writer.push_entry(grid, entry).unwrap();
                }
                readers[0]
                    .verify_exhausted(&*grid, &mut read_scratch)
                    .unwrap();
                if has_rem {
                    let (mut rem_metas, _, _) = rem_writer.finish(grid).unwrap();
                    assert_eq!(rem_metas.len(), 1);
                    rem_metas.pop()
                } else {
                    None
                }
            } else {
                readers[0]
                    .verify_exhausted(&*grid, &mut read_scratch)
                    .unwrap();
                None
            };
            (metas, remainder, popped, first_yielded_bytes)
        }

        let file = crate::storage::FileId::UtxoGrid;
        let script_a = vec![0x51; 22];
        let script_b = vec![0x52; 34];
        let script_big = vec![0x53; 4_500];

        let mut source_entries = Vec::new();
        let mut dest_a_entries = Vec::new();
        let mut dest_b_entries = Vec::new();
        const GROUPS: u32 = 20;
        for i in 0..6 * GROUPS {
            let op = make_outpoint(0, i * 2 + 1);
            let coin_src = make_coin(
                10_000 + i64::from(i),
                if i % 3 == 0 {
                    script_big.clone()
                } else {
                    script_a.clone()
                },
                10 + i,
                i % 7 == 0,
                u64::from(i),
            );
            let coin_dst = make_coin(
                5_000 + i64::from(i),
                script_b.clone(),
                5 + i,
                false,
                1_000 + u64::from(i),
            );
            match i % 6 {
                0 => {
                    source_entries.push(super::TableEntry::new(
                        op,
                        super::TableValue::Coin(coin_src),
                    ));
                    dest_a_entries.push(super::TableEntry::new(
                        op,
                        super::TableValue::Coin(coin_dst),
                    ));
                }
                1 => {
                    source_entries.push(super::TableEntry::new(op, super::TableValue::Tombstone));
                    dest_a_entries.push(super::TableEntry::new(
                        op,
                        super::TableValue::Coin(coin_dst.clone()),
                    ));
                    dest_b_entries.push(super::TableEntry::new(
                        op,
                        super::TableValue::Coin(coin_dst),
                    ));
                }
                2 => {
                    source_entries.push(super::TableEntry::new(
                        op,
                        super::TableValue::Coin(coin_src),
                    ));
                    dest_b_entries.push(super::TableEntry::new(op, super::TableValue::Tombstone));
                }
                3 => {
                    source_entries.push(super::TableEntry::new(op, super::TableValue::Tombstone));
                    dest_b_entries.push(super::TableEntry::new(op, super::TableValue::Tombstone));
                }
                4 => {
                    source_entries.push(super::TableEntry::new(
                        op,
                        super::TableValue::Coin(coin_src),
                    ));
                }
                _ => {
                    dest_a_entries.push(super::TableEntry::new(
                        op,
                        super::TableValue::Coin(coin_dst),
                    ));
                }
            }
        }
        source_entries.sort_by_key(super::TableEntry::outpoint);
        dest_a_entries.sort_by_key(super::TableEntry::outpoint);
        dest_b_entries.sort_by_key(super::TableEntry::outpoint);

        let split_limit = source_entries[source_entries.len() / 2].outpoint();

        for use_v1 in [false, true] {
            for mode in [
                super::CompactionMode::Intermediate,
                super::CompactionMode::BottomLevel,
            ] {
                for first_limit in [None, Some(split_limit)] {
                    let mut grid_raw =
                        crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, 512)
                            .unwrap();
                    let mut grid_dec =
                        crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, 512)
                            .unwrap();

                    let (raw_metas_in, dec_metas_in) = if use_v1 {
                        let r0 = write_v1_table_meta(&mut grid_raw, 1, &source_entries, 10);
                        let r1 = write_v1_table_meta(&mut grid_raw, 2, &dest_a_entries, 64);
                        let r2 = write_v1_table_meta(&mut grid_raw, 3, &dest_b_entries, 5);
                        let d0 = write_v1_table_meta(&mut grid_dec, 1, &source_entries, 10);
                        let d1 = write_v1_table_meta(&mut grid_dec, 2, &dest_a_entries, 64);
                        let d2 = write_v1_table_meta(&mut grid_dec, 3, &dest_b_entries, 5);
                        (vec![r0, r1, r2], vec![d0, d1, d2])
                    } else {
                        let t0 = super::Table::build(source_entries.clone()).unwrap();
                        let t1 = super::Table::build(dest_a_entries.clone()).unwrap();
                        let t2 = super::Table::build(dest_b_entries.clone()).unwrap();
                        let r0 = super::write_table_meta_to_grid(&mut grid_raw, 1, &t0).unwrap();
                        let r1 = super::write_table_meta_to_grid(&mut grid_raw, 2, &t1).unwrap();
                        let r2 = super::write_table_meta_to_grid(&mut grid_raw, 3, &t2).unwrap();
                        let d0 = super::write_table_meta_to_grid(&mut grid_dec, 1, &t0).unwrap();
                        let d1 = super::write_table_meta_to_grid(&mut grid_dec, 2, &t1).unwrap();
                        let d2 = super::write_table_meta_to_grid(&mut grid_dec, 3, &t2).unwrap();
                        (vec![r0, r1, r2], vec![d0, d1, d2])
                    };

                    let raw_prepared: Vec<super::PreparedInputTable> = raw_metas_in
                        .iter()
                        .map(|m| super::prepare_input_table(m).unwrap())
                        .collect();
                    let dec_prepared: Vec<super::PreparedInputTable> = dec_metas_in
                        .iter()
                        .map(|m| super::prepare_input_table(m).unwrap())
                        .collect();

                    let target_table_bytes = 80 * 1024;
                    let (dec_out, dec_rem, dec_popped, dec_first_bytes) = run_decoded_reference(
                        &mut grid_dec,
                        &dec_prepared,
                        first_limit,
                        mode,
                        target_table_bytes,
                    );

                    let max_entries: usize = raw_prepared.iter().map(|p| p.entry_count).sum();
                    let mut raw_readers: Vec<super::StreamingRawTableReader<'_>> = raw_prepared
                        .iter()
                        .enumerate()
                        .map(|(i, p)| {
                            super::StreamingRawTableReader::new(
                                p,
                                if i == 0 { first_limit } else { None },
                            )
                        })
                        .collect();
                    let mut read_scratch = crate::grid::RunScratch::new();
                    let mut raw_writer = super::StreamingTableWriter::new(target_table_bytes, 100);
                    let raw_outcome = super::stream_kway_merge(
                        &mut grid_raw,
                        &mut raw_readers,
                        max_entries,
                        mode,
                        &mut raw_writer,
                        &mut read_scratch,
                    )
                    .unwrap();
                    let raw_popped = raw_outcome.popped;
                    let raw_first_bytes = raw_readers[0].yielded_bytes();
                    let (raw_out, raw_next_id, _) = raw_writer.finish(&mut grid_raw).unwrap();
                    for r in raw_readers.iter_mut().skip(1) {
                        r.verify_exhausted(&grid_raw, &mut read_scratch).unwrap();
                    }
                    let raw_rem = if first_limit.is_some() {
                        raw_readers[0].clear_max_key_limit();
                        let mut rem_writer =
                            super::StreamingTableWriter::new(usize::MAX, raw_next_id);
                        let remaining =
                            raw_prepared[0].entry_count - raw_readers[0].yielded_entries();
                        for _ in 0..remaining {
                            let entry = raw_readers[0]
                                .take_raw_entry(&grid_raw, &mut read_scratch)
                                .unwrap()
                                .unwrap();
                            rem_writer.push_raw_entry(&mut grid_raw, entry).unwrap();
                        }
                        raw_readers[0]
                            .verify_exhausted(&grid_raw, &mut read_scratch)
                            .unwrap();
                        if remaining > 0 {
                            let (mut rem_metas, _, _) = rem_writer.finish(&mut grid_raw).unwrap();
                            assert_eq!(rem_metas.len(), 1);
                            rem_metas.pop()
                        } else {
                            None
                        }
                    } else {
                        raw_readers[0]
                            .verify_exhausted(&grid_raw, &mut read_scratch)
                            .unwrap();
                        None
                    };

                    if first_limit.is_none() {
                        assert_eq!(raw_outcome.coins_annihilated, 2 * u64::from(GROUPS));
                        let dropped = match mode {
                            super::CompactionMode::Intermediate => 0,
                            super::CompactionMode::BottomLevel => 2 * u64::from(GROUPS),
                        };
                        assert_eq!(raw_outcome.tombstones_dropped, dropped);
                        assert!(raw_out.iter().any(|meta| meta.is_indexed()));
                        assert!(raw_out.iter().any(|meta| !meta.is_indexed()));
                    }
                    assert_eq!(raw_popped, dec_popped);
                    assert_eq!(raw_first_bytes, dec_first_bytes);
                    assert_metas_and_blocks_identical(&grid_raw, &raw_out, &grid_dec, &dec_out);
                    match (raw_rem, dec_rem) {
                        (Some(r), Some(d)) => {
                            assert_metas_and_blocks_identical(&grid_raw, &[r], &grid_dec, &[d]);
                        }
                        (None, None) => {}
                        _ => panic!("mismatched remainder presence"),
                    }
                }
            }
        }
    }

    #[test]
    fn raw_table_data_validator_matches_decode_on_every_corrupt_case() {
        let mut ops = [
            make_outpoint(1, 0),
            make_outpoint(2, 0),
            make_outpoint(3, 0),
        ];
        ops.sort();

        let mut cases: Vec<Vec<u8>> = Vec::new();
        cases.push(vec![0u8; 11]);

        let mut bad_magic = Vec::new();
        (*b"XXXX").encode(&mut bad_magic);
        super::GRID_FORMAT_VERSION.encode(&mut bad_magic);
        0u32.encode(&mut bad_magic);
        cases.push(bad_magic);

        let mut bad_ver = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut bad_ver);
        (super::TABLE_DATA_FORMAT_VERSION_V2 + 1).encode(&mut bad_ver);
        0u32.encode(&mut bad_ver);
        cases.push(bad_ver);

        let mut too_many = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut too_many);
        super::GRID_FORMAT_VERSION.encode(&mut too_many);
        (super::TABLE_ENTRIES_MAX + 1).encode(&mut too_many);
        cases.push(too_many);

        let mut truncated_entry = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut truncated_entry);
        super::GRID_FORMAT_VERSION.encode(&mut truncated_entry);
        1u32.encode(&mut truncated_entry);
        truncated_entry.extend_from_slice(&[0u8; 10]);
        cases.push(truncated_entry);

        let mut null_entry = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut null_entry);
        super::GRID_FORMAT_VERSION.encode(&mut null_entry);
        1u32.encode(&mut null_entry);
        let null_op = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
            vout: u32::MAX,
        };
        null_op.encode(&mut null_entry);
        super::TABLE_TAG_TOMBSTONE.encode(&mut null_entry);
        cases.push(null_entry);

        let mut unsorted = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut unsorted);
        super::GRID_FORMAT_VERSION.encode(&mut unsorted);
        2u32.encode(&mut unsorted);
        ops[1].encode(&mut unsorted);
        super::TABLE_TAG_TOMBSTONE.encode(&mut unsorted);
        ops[0].encode(&mut unsorted);
        super::TABLE_TAG_TOMBSTONE.encode(&mut unsorted);
        cases.push(unsorted);

        let mut duplicate = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut duplicate);
        super::GRID_FORMAT_VERSION.encode(&mut duplicate);
        2u32.encode(&mut duplicate);
        ops[0].encode(&mut duplicate);
        super::TABLE_TAG_TOMBSTONE.encode(&mut duplicate);
        ops[0].encode(&mut duplicate);
        super::TABLE_TAG_TOMBSTONE.encode(&mut duplicate);
        cases.push(duplicate);

        let mut missing_tag = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut missing_tag);
        super::GRID_FORMAT_VERSION.encode(&mut missing_tag);
        1u32.encode(&mut missing_tag);
        ops[0].encode(&mut missing_tag);
        cases.push(missing_tag);

        let mut bad_tag = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut bad_tag);
        super::GRID_FORMAT_VERSION.encode(&mut bad_tag);
        1u32.encode(&mut bad_tag);
        ops[0].encode(&mut bad_tag);
        9u8.encode(&mut bad_tag);
        cases.push(bad_tag);

        let mut bad_amount = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut bad_amount);
        super::GRID_FORMAT_VERSION.encode(&mut bad_amount);
        1u32.encode(&mut bad_amount);
        ops[0].encode(&mut bad_amount);
        super::TABLE_TAG_COIN.encode(&mut bad_amount);
        (-1i64).encode(&mut bad_amount);
        cases.push(bad_amount);

        let mut zero_height = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut zero_height);
        super::GRID_FORMAT_VERSION.encode(&mut zero_height);
        1u32.encode(&mut zero_height);
        ops[0].encode(&mut zero_height);
        super::TABLE_TAG_COIN.encode(&mut zero_height);
        100i64.encode(&mut zero_height);
        0u32.encode(&mut zero_height);
        cases.push(zero_height);

        let mut bad_coinbase = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut bad_coinbase);
        super::GRID_FORMAT_VERSION.encode(&mut bad_coinbase);
        1u32.encode(&mut bad_coinbase);
        ops[0].encode(&mut bad_coinbase);
        super::TABLE_TAG_COIN.encode(&mut bad_coinbase);
        100i64.encode(&mut bad_coinbase);
        1u32.encode(&mut bad_coinbase);
        2u8.encode(&mut bad_coinbase);
        cases.push(bad_coinbase);

        let mut unspendable_script = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut unspendable_script);
        super::GRID_FORMAT_VERSION.encode(&mut unspendable_script);
        1u32.encode(&mut unspendable_script);
        ops[0].encode(&mut unspendable_script);
        super::TABLE_TAG_COIN.encode(&mut unspendable_script);
        100i64.encode(&mut unspendable_script);
        1u32.encode(&mut unspendable_script);
        0u8.encode(&mut unspendable_script);
        [0u8; super::OUT_NUM_BYTES].encode(&mut unspendable_script);
        crate::serialize::write_compact_size(&mut unspendable_script, 1);
        unspendable_script.push(0x6a);
        cases.push(unspendable_script);

        let mut trailing_v1 = Vec::new();
        super::TABLE_DATA_MAGIC.encode(&mut trailing_v1);
        super::GRID_FORMAT_VERSION.encode(&mut trailing_v1);
        0u32.encode(&mut trailing_v1);
        trailing_v1.push(0xff);
        cases.push(trailing_v1);

        let mut valid_entries = Vec::new();
        for i in 0..20u32 {
            valid_entries.push(super::TableEntry::new(
                make_outpoint(10, i),
                super::TableValue::Tombstone,
            ));
        }
        valid_entries.sort_by_key(super::TableEntry::outpoint);
        let valid_v2 = super::encode_table_data_block(&valid_entries).unwrap();
        let validated_ok = super::validate_raw_table_data_block(&valid_v2).unwrap();
        assert_eq!(validated_ok.entry_count, valid_entries.len());
        assert_eq!(
            validated_ok.bounds,
            Some((
                valid_entries.first().unwrap().outpoint(),
                valid_entries.last().unwrap().outpoint()
            ))
        );

        let mut bad_restart_count = valid_v2.clone();
        let len = bad_restart_count.len();
        bad_restart_count[len - 2..len].copy_from_slice(&99u16.to_le_bytes());
        cases.push(bad_restart_count);

        let mut nonzero_first_restart = valid_v2.clone();
        let first_restart_pos = len - 2 - 2 * 2;
        nonzero_first_restart[first_restart_pos..first_restart_pos + 2]
            .copy_from_slice(&1u16.to_le_bytes());
        cases.push(nonzero_first_restart);

        let mut shifted_second_restart = valid_v2.clone();
        let second_restart_pos = len - 2 - 2;
        let orig_second = u16::from_le_bytes([
            shifted_second_restart[second_restart_pos],
            shifted_second_restart[second_restart_pos + 1],
        ]);
        shifted_second_restart[second_restart_pos..second_restart_pos + 2]
            .copy_from_slice(&(orig_second + 1).to_le_bytes());
        cases.push(shifted_second_restart);

        let mut oob_restart = valid_v2.clone();
        oob_restart[second_restart_pos..second_restart_pos + 2]
            .copy_from_slice(&u16::MAX.to_le_bytes());
        cases.push(oob_restart);

        let mut trailing_v2 = valid_v2.clone();
        trailing_v2.insert(len - 6, 0xaa);
        cases.push(trailing_v2);

        for case in &cases {
            let expected_err = super::decode_table_data_block(case)
                .expect_err("corrupt test case must fail decode_table_data_block");
            assert_eq!(
                super::validate_raw_table_data_block(case),
                Err(expected_err)
            );
        }

        let file = crate::storage::FileId::UtxoGrid;
        let mut grid =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, 64).unwrap();
        let ptr = grid
            .write_block(crate::grid::UserBlockKind::TableData, &valid_v2)
            .unwrap();
        let first_key = valid_entries.first().unwrap().outpoint();
        let last_key = valid_entries.last().unwrap().outpoint();
        let mut scratch = crate::grid::RunScratch::new();
        assert_eq!(
            super::read_verified_raw_single_block(
                &grid,
                ptr,
                valid_entries.len() - 1,
                first_key,
                last_key,
                &mut scratch,
            )
            .unwrap_err(),
            super::read_verified_single_block(
                &grid,
                ptr,
                valid_entries.len() - 1,
                first_key,
                last_key,
                &mut scratch,
            )
            .unwrap_err()
        );
        assert_eq!(
            super::read_verified_raw_single_block(
                &grid,
                ptr,
                valid_entries.len(),
                last_key,
                first_key,
                &mut scratch,
            )
            .unwrap_err(),
            super::read_verified_single_block(
                &grid,
                ptr,
                valid_entries.len(),
                last_key,
                first_key,
                &mut scratch,
            )
            .unwrap_err()
        );
        assert_eq!(
            super::read_verified_raw_single_block(
                &grid,
                ptr,
                valid_entries.len(),
                first_key,
                ops[0],
                &mut scratch,
            )
            .unwrap_err(),
            super::read_verified_single_block(
                &grid,
                ptr,
                valid_entries.len(),
                first_key,
                ops[0],
                &mut scratch,
            )
            .unwrap_err()
        );

        let bad_index = super::TableIndex {
            total_entries: u32::try_from(valid_entries.len() * 2).unwrap(),
            min_key: ops[0],
            chunks: vec![
                super::TableIndexChunk {
                    last_key,
                    pointer: ptr,
                },
                super::TableIndexChunk {
                    last_key,
                    pointer: ptr,
                },
            ],
        };
        assert_eq!(
            super::validate_verified_indexed_chunk_payload(&bad_index, 0, &valid_v2).unwrap_err(),
            super::decode_verified_indexed_chunk_payload(&bad_index, 0, &valid_v2).unwrap_err()
        );
        assert_eq!(
            super::validate_verified_indexed_chunk_payload(&bad_index, 1, &valid_v2).unwrap_err(),
            super::decode_verified_indexed_chunk_payload(&bad_index, 1, &valid_v2).unwrap_err()
        );
    }

    #[test]
    fn streaming_readers_do_not_advance_past_rejected_blocks() {
        let file = crate::storage::FileId::UtxoGrid;
        let mut grid =
            crate::grid::Grid::open(crate::grid::sim::SimStorage::new(), file, 64).unwrap();
        let mut scratch = crate::grid::RunScratch::new();
        for count in [16, 1_500] {
            let table = make_sorted_table(10_000, count, 220, false);
            let meta = super::write_table_meta_to_grid(&mut grid, 1, &table).unwrap();
            assert_eq!(meta.is_indexed(), count == 1_500);
            let mut wrong_bounds = clone_table_meta(&meta);
            wrong_bounds.min_key = table.entries()[1].outpoint();
            if let super::TableMetaStorage::Indexed { index, .. } = &mut wrong_bounds.storage {
                std::sync::Arc::make_mut(index).min_key = wrong_bounds.min_key;
            }
            let mut wrong_count = clone_table_meta(&meta);
            wrong_count.entry_count =
                std::num::NonZeroU32::new(meta.data_block_count().max(2)).unwrap();
            if let super::TableMetaStorage::Indexed { index, .. } = &mut wrong_count.storage {
                std::sync::Arc::make_mut(index).total_entries = wrong_count.entry_count.get();
            }
            for (invalid, reason) in [
                (
                    wrong_bounds,
                    super::ForestCorruptReason::TableDataBoundsMismatch,
                ),
                (
                    wrong_count,
                    super::ForestCorruptReason::TableDataCountMismatch,
                ),
            ] {
                let prepared = super::prepare_input_table(&invalid).unwrap();
                let mut decoded = super::StreamingTableReader::new(&prepared, None);
                let mut raw = super::StreamingRawTableReader::new(&prepared, None);
                for _ in 0..2 {
                    assert_eq!(
                        decoded.peek_outpoint(&grid, &mut scratch),
                        Err(super::ForestError::Corrupt(reason))
                    );
                    assert_eq!(
                        raw.peek_outpoint(&grid, &mut scratch),
                        Err(super::ForestError::Corrupt(reason))
                    );
                    assert_eq!(decoded.yielded_entries(), 0);
                    assert_eq!(raw.yielded_entries(), 0);
                }
            }
        }
    }

    #[test]
    fn streaming_table_reader_and_indexed_batch_read_reuse_aligned_scratch_buffers() {
        let file = crate::storage::FileId::UtxoGrid;
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 256);

        let table = make_sorted_table(50_000, 3_000, 220, false);
        let meta = {
            let mut writer = grid.as_writer(&mut storage);
            super::write_table_meta_to_grid(&mut writer, 1, &table).unwrap()
        };
        let super::TableMetaStorage::Indexed { index_root, index } = &meta.storage else {
            panic!("expected multi-chunk indexed table");
        };
        assert!(index.chunks.len() >= 9);
        let index_root = *index_root;

        let reader = grid.as_reader(&storage);
        let allocs_before_stream = crate::storage::aligned_buf_allocs();
        let mut read_scratch = crate::grid::RunScratch::new();
        let mut streaming = super::StreamingTableReader::from_table_meta(&meta).unwrap();
        let mut streamed_entries = Vec::with_capacity(table.entries().len());
        while let Some(entry) = streaming.take_entry(&reader, &mut read_scratch).unwrap() {
            streamed_entries.push(entry);
        }
        assert_eq!(
            crate::storage::aligned_buf_allocs() - allocs_before_stream,
            1
        );
        assert_eq!(streamed_entries.as_slice(), table.entries());

        let index_payload = grid
            .read_block(&storage, index_root, crate::grid::UserBlockKind::TableIndex)
            .unwrap();
        let allocs_before_batch = crate::storage::aligned_buf_allocs();
        let (batch_entries, _, _) = super::read_indexed_table_entries_from_grid(
            &reader,
            index_root.address,
            &index_payload,
        )
        .unwrap();
        assert_eq!(
            crate::storage::aligned_buf_allocs() - allocs_before_batch,
            1
        );
        assert_eq!(batch_entries.as_slice(), table.entries());

        let mut forest_storage = crate::grid::sim::SimStorage::new();
        let config = super::ForestConfig {
            nursery_bytes_budget: 1 << 20,
            flush_bytes_max: 1 << 20,
            compaction_bytes_max: 8 << 20,
            target_table_bytes: 512 << 10,
            l0_tables_max: 3,
            l1_bytes_max: 16 << 20,
            level_size_multiplier: 10,
        };
        let mut forest = super::ExternalCoinForest::new_empty(file, 1024, config).unwrap();
        let allocs_before_flushes = crate::storage::aligned_buf_allocs();
        for round in 0..4u32 {
            let base = 100_000u64 + u64::from(round) * 4_000;
            let created: Vec<_> = (0..1_500u32)
                .map(|i| {
                    let op = make_outpoint(base + u64::from(i), 0);
                    let coin = make_coin(i64::from(i + 1), vec![0xaa; 220], round + 1, false, 0);
                    (op, coin)
                })
                .collect();
            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            let allocs_before_flush = crate::storage::aligned_buf_allocs();
            let prep = forest
                .prepare_flush_all(&mut forest_storage, false)
                .unwrap()
                .unwrap();
            let flush_allocs = crate::storage::aligned_buf_allocs() - allocs_before_flush;
            forest.finish_flush(prep);
            if round == 3 {
                assert_eq!(flush_allocs, 0);
            }
        }
        assert!(
            crate::storage::aligned_buf_allocs() - allocs_before_flushes
                <= crate::grid::WRITE_BATCH_BLOCKS_MAX
        );
        assert_eq!(forest.manifest.levels[0].len(), 4);
        for meta in forest.manifest.levels[0].iter() {
            assert!(matches!(
                meta.storage,
                super::TableMetaStorage::Indexed { .. }
            ));
        }

        let allocs_before_scan = crate::storage::aligned_buf_allocs();
        let mut scanned = 0usize;
        forest
            .for_each_coin(&forest_storage, |_, _| {
                scanned += 1;
            })
            .unwrap();
        assert_eq!(scanned, 6_000);
        assert_eq!(crate::storage::aligned_buf_allocs() - allocs_before_scan, 1);

        let allocs_before_compact = crate::storage::aligned_buf_allocs();
        let compact_prep = forest
            .prepare_compact_step(&mut forest_storage)
            .unwrap()
            .unwrap();
        let compact_allocs = crate::storage::aligned_buf_allocs() - allocs_before_compact;
        let report = forest.finish_compact_step(compact_prep);
        assert!(report.compacted);
        assert_eq!(report.input_tables, 4);
        assert_eq!(compact_allocs, 1);
    }

    fn bitcoin_workload_scaled_config(scale_divisor: usize) -> super::ForestConfig {
        assert!(scale_divisor >= 1);
        let base = super::ForestConfig::for_chain(super::DEFAULT_NURSERY_BYTES_BUDGET);
        let divisor_u64 = super::usize_to_u64(scale_divisor);
        assert!(base.nursery_bytes_budget.is_multiple_of(scale_divisor));
        assert!(base.flush_bytes_max.is_multiple_of(scale_divisor));
        assert!(base.compaction_bytes_max.is_multiple_of(divisor_u64));
        assert!(base.target_table_bytes.is_multiple_of(scale_divisor));
        assert!(base.l1_bytes_max.is_multiple_of(divisor_u64));
        let config = super::ForestConfig {
            nursery_bytes_budget: base.nursery_bytes_budget / scale_divisor,
            flush_bytes_max: base.flush_bytes_max / scale_divisor,
            compaction_bytes_max: base.compaction_bytes_max / divisor_u64,
            target_table_bytes: base.target_table_bytes / scale_divisor,
            l0_tables_max: base.l0_tables_max,
            l1_bytes_max: base.l1_bytes_max / divisor_u64,
            level_size_multiplier: base.level_size_multiplier,
        };
        assert!(config.is_valid());
        config
    }

    struct WriteAmpWorkloadReport {
        flushes: u64,
        flush_bytes_total: u64,
        compaction_bytes_total: u64,
        compaction_steps_total: u64,
        created_coins: u64,
        spent_coins: u64,
        live_coins: usize,
        level_stats: [super::CompactionLevelStats; super::COMPACTION_SOURCE_LEVELS_COUNT],
        level_table_counts: [usize; super::FOREST_LEVELS_COUNT],
        level_bytes: [u64; super::FOREST_LEVELS_COUNT],
        hit_lookup_stats: super::ForestLookupStats,
        miss_lookup_stats: super::ForestLookupStats,
    }

    fn run_bitcoin_lifetime_workload(
        config: super::ForestConfig,
        seed: u64,
        nursery_windows: usize,
        blocks_per_window: usize,
    ) -> WriteAmpWorkloadReport {
        assert!(config.is_valid());
        assert!(nursery_windows >= 1);
        assert!(blocks_per_window >= 1);
        let _ = super::take_compaction_level_stats();
        let l2_bytes_max = super::manifest_level_bytes_max(&config, 2);
        let approx_coin_nursery_bytes = super::NURSERY_COIN_FIXED_BYTES + 26;
        let coins_per_window = (config.nursery_bytes_budget / approx_coin_nursery_bytes).max(1);
        let coins_per_block = (coins_per_window / blocks_per_window).max(1);
        let max_blocks = nursery_windows
            .checked_mul(blocks_per_window)
            .expect("workload block count fits in usize");
        let tables_upper = (l2_bytes_max / super::usize_to_u64(config.target_table_bytes).max(1))
            .saturating_mul(16)
            .max(4_096);
        let block_count_max = ((l2_bytes_max * 8)
            / super::usize_to_u64(crate::grid::BLOCK_PAYLOAD_MAX))
        .max(tables_upper)
        .clamp(crate::grid::GRID_BLOCKS_MIN, crate::grid::GRID_BLOCKS_MAX);

        let mut storage = crate::grid::sim::SimStorage::new();
        let mut forest = super::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            block_count_max,
            config,
        )
        .unwrap();

        let mut rng = DeterministicRng::new(seed);
        let mut scheduled_spends: std::collections::BTreeMap<
            usize,
            Vec<(crate::transaction::NonNullOutPoint, super::ForestCoin)>,
        > = std::collections::BTreeMap::new();
        let mut sample_live: Vec<crate::transaction::NonNullOutPoint> = Vec::new();
        let mut sample_spent: Vec<crate::transaction::NonNullOutPoint> = Vec::new();

        let mut next_out_num: u64 = 0;
        let mut flushes: u64 = 0;
        let mut flush_bytes_total: u64 = 0;
        let mut compaction_bytes_total: u64 = 0;
        let mut compaction_steps_total: u64 = 0;
        let mut created_coins: u64 = 0;
        let mut spent_coins: u64 = 0;
        let mut live_coins: usize = 0;

        let t0 = (blocks_per_window as f64) * 0.1;
        let inv_alpha = 1.0 / 0.28;

        for block_idx in 1..=max_blocks {
            let spent = scheduled_spends.remove(&block_idx).unwrap_or_default();
            spent_coins = spent_coins.saturating_add(super::usize_to_u64(spent.len()));
            live_coins = live_coins
                .checked_sub(spent.len())
                .expect("spent coins cannot exceed live coins");
            for (op, _) in &spent {
                if sample_spent.len() < 1_000 {
                    sample_spent.push(*op);
                }
            }

            let mut created = Vec::with_capacity(coins_per_block);
            let mut remaining = coins_per_block;
            while remaining > 0 {
                let tx_outputs = (1 + rng.next_usize(3)).min(remaining);
                let mut txid_bytes = [0u8; 32];
                for chunk in txid_bytes.as_chunks_mut::<8>().0 {
                    *chunk = rng.next_u64().to_le_bytes();
                }
                let txid = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
                for vout in 0..tx_outputs {
                    let outpoint =
                        crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint {
                            txid,
                            vout: super::usize_to_u32(vout),
                        })
                        .unwrap();
                    let script_len = match rng.next_usize(10) {
                        0..=4 => 22,
                        5..=6 => 25,
                        _ => 34,
                    };
                    let mut script = vec![0x51u8; script_len];
                    script[script_len - 1] = next_out_num.to_le_bytes()[0];
                    let coin = make_coin(
                        10_000 + i64::try_from(next_out_num % 1_000_000).unwrap(),
                        script,
                        super::usize_to_u32(block_idx),
                        vout == 0 && remaining == coins_per_block,
                        next_out_num,
                    );
                    next_out_num += 1;

                    let u_raw = rng.next_u64() >> 11;
                    let u = ((u_raw as f64) + 0.5) / ((1u64 << 53) as f64);
                    let lifetime_f = t0 * (u.powf(-inv_alpha) - 1.0);
                    let spend_block = if lifetime_f.is_finite() && lifetime_f < (max_blocks as f64)
                    {
                        assert!(lifetime_f >= 0.0);
                        let delta = (lifetime_f.ceil() as usize).max(1);
                        block_idx.checked_add(delta).filter(|&b| b <= max_blocks)
                    } else {
                        None
                    };
                    if let Some(spend_block) = spend_block {
                        scheduled_spends
                            .entry(spend_block)
                            .or_default()
                            .push((outpoint, coin.clone()));
                    } else if sample_live.len() < 2_000 {
                        sample_live.push(outpoint);
                    }
                    created.push((outpoint, coin));
                }
                remaining -= tx_outputs;
            }
            created_coins = created_coins.saturating_add(super::usize_to_u64(created.len()));
            live_coins += created.len();

            let _ = forest.nursery_mut().apply_block(super::BlockChanges {
                created,
                spent,
                overwritten: Vec::new(),
            });

            if forest.needs_flush() {
                if let Some(prep) = forest.prepare_flush_all(&mut storage, true).unwrap() {
                    let (f_count, f_bytes) = forest.finish_flush(prep);
                    flushes = flushes.saturating_add(f_count);
                    flush_bytes_total = flush_bytes_total.saturating_add(f_bytes);
                }
                if let Some(compact_prep) = forest.prepare_compact_batch(&mut storage, 16).unwrap()
                {
                    let report = forest.finish_compact_step(compact_prep);
                    compaction_bytes_total =
                        compaction_bytes_total.saturating_add(report.output_bytes);
                    compaction_steps_total = compaction_steps_total.saturating_add(report.steps);
                }
            }
        }

        if let Some(prep) = forest.prepare_flush_all(&mut storage, true).unwrap() {
            let (f_count, f_bytes) = forest.finish_flush(prep);
            flushes = flushes.saturating_add(f_count);
            flush_bytes_total = flush_bytes_total.saturating_add(f_bytes);
        }
        let drain_batches_max = nursery_windows.max(256);
        for _ in 0..drain_batches_max {
            let Some(compact_prep) = forest.prepare_compact_batch(&mut storage, 16).unwrap() else {
                break;
            };
            let report = forest.finish_compact_step(compact_prep);
            compaction_bytes_total = compaction_bytes_total.saturating_add(report.output_bytes);
            compaction_steps_total = compaction_steps_total.saturating_add(report.steps);
        }
        assert!(forest.needs_compaction().is_none());

        let level_stats = super::take_compaction_level_stats();
        let level_table_counts = forest.level_table_counts();
        let level_bytes =
            std::array::from_fn(|level| super::sum_table_bytes(&forest.manifest.levels[level]));

        let hit_sample_count = sample_live.len().min(500);
        let mut hit_lookup_stats = super::ForestLookupStats::default();
        for &op in &sample_live[..hit_sample_count] {
            let batch = forest.prefetch(&storage, &[op], 1).unwrap();
            assert!(batch.get(op).unwrap().is_some());
            let s = batch.stats();
            hit_lookup_stats.lookups += s.lookups;
            hit_lookup_stats.grid_reads += s.grid_reads;
            hit_lookup_stats.filter_false_positives += s.filter_false_positives;
        }

        let miss_sample_count = sample_spent.len().min(500);
        let mut miss_lookup_stats = super::ForestLookupStats::default();
        for &op in &sample_spent[..miss_sample_count] {
            let batch = forest.prefetch(&storage, &[op], 1).unwrap();
            assert!(batch.get(op).unwrap().is_none());
            let s = batch.stats();
            miss_lookup_stats.lookups += s.lookups;
            miss_lookup_stats.grid_reads += s.grid_reads;
            miss_lookup_stats.filter_false_positives += s.filter_false_positives;
        }

        WriteAmpWorkloadReport {
            flushes,
            flush_bytes_total,
            compaction_bytes_total,
            compaction_steps_total,
            created_coins,
            spent_coins,
            live_coins,
            level_stats,
            level_table_counts,
            level_bytes,
            hit_lookup_stats,
            miss_lookup_stats,
        }
    }

    fn print_and_check_write_amp_report(
        scale: usize,
        config: super::ForestConfig,
        report: &WriteAmpWorkloadReport,
    ) {
        assert!(scale >= 1);
        assert!(config.is_valid());
        assert!(report.flush_bytes_total > 0);
        assert!(report.hit_lookup_stats.lookups > 0);
        assert!(report.miss_lookup_stats.lookups > 0);
        let l2_max = super::manifest_level_bytes_max(&config, 2);
        let wa_counter = report.compaction_bytes_total as f64 / report.flush_bytes_total as f64;
        let total_steps_all: u64 = report.level_stats.iter().map(|s| s.steps).sum();
        let total_dest_written_all: u64 = report
            .level_stats
            .iter()
            .map(|s| s.dest_bytes_written)
            .sum();
        let total_written_all: u64 = report.level_stats.iter().map(|s| s.bytes_written()).sum();
        let total_rem_all: u64 = report
            .level_stats
            .iter()
            .map(|s| s.remainder_bytes_written)
            .sum();
        let total_tombstones_dropped: u64 = report
            .level_stats
            .iter()
            .map(|s| s.tombstones_dropped)
            .sum();
        assert_eq!(report.compaction_steps_total, total_steps_all);
        assert_eq!(report.compaction_bytes_total, total_dest_written_all);
        let wa_including_rem = total_written_all as f64 / report.flush_bytes_total as f64;
        let total_wa =
            (report.flush_bytes_total + total_written_all) as f64 / report.flush_bytes_total as f64;
        eprintln!(
            "WORKLOAD scale=1/{scale} flushes={} created={} spent={} live={} flush_bytes={} compaction_bytes={} rem_bytes={} steps={} wa_counter={:.2}x wa_with_rem={:.2}x total_wa={:.2}x",
            report.flushes,
            report.created_coins,
            report.spent_coins,
            report.live_coins,
            report.flush_bytes_total,
            report.compaction_bytes_total,
            total_rem_all,
            report.compaction_steps_total,
            wa_counter,
            wa_including_rem,
            total_wa,
        );
        for level in 0..super::COMPACTION_SOURCE_LEVELS_COUNT {
            let s = report.level_stats[level];
            if s.steps > 0 || report.level_table_counts[level] > 0 {
                eprintln!(
                    "  L{}->L{}: steps={} splits={} src_tbls={} dst_tbls={} read={} (src={} overlap={}) written={} (dest={} rem={}) tomb_dropped={} coins_annih={} | end_L{}: {} tbls {} B",
                    level,
                    level + 1,
                    s.steps,
                    s.split_steps,
                    s.source_tables_total,
                    s.dest_tables_total,
                    s.bytes_read(),
                    s.source_bytes_read,
                    s.overlap_bytes_rewritten,
                    s.bytes_written(),
                    s.dest_bytes_written,
                    s.remainder_bytes_written,
                    s.tombstones_dropped,
                    s.coins_annihilated,
                    level,
                    report.level_table_counts[level],
                    report.level_bytes[level],
                );
            }
        }
        eprintln!(
            "  end_L{}: {} tbls {} B | hit_reads/lookup={:.4} (fp={}/{}) miss_reads/lookup={:.4} (fp={}/{})",
            super::FOREST_LEVELS_COUNT - 1,
            report.level_table_counts[super::FOREST_LEVELS_COUNT - 1],
            report.level_bytes[super::FOREST_LEVELS_COUNT - 1],
            report.hit_lookup_stats.grid_reads as f64 / report.hit_lookup_stats.lookups as f64,
            report.hit_lookup_stats.filter_false_positives,
            report.hit_lookup_stats.lookups,
            report.miss_lookup_stats.grid_reads as f64 / report.miss_lookup_stats.lookups as f64,
            report.miss_lookup_stats.filter_false_positives,
            report.miss_lookup_stats.lookups,
        );
        assert!(report.level_bytes[2] >= (l2_max * 9) / 10);
        assert!(report.level_bytes[3] > 0);
        assert!(report.level_stats[2].steps > 0);
        assert!(total_tombstones_dropped > 0);
        assert_eq!(report.level_stats[0].split_steps, 0);
        assert_eq!(total_rem_all, 0);
        assert!(
            u128::from(report.compaction_bytes_total) * 10
                <= u128::from(report.flush_bytes_total) * 50,
            "compaction write amplification exceeded 5.0x: {wa_counter:.2}x ({}/{})",
            report.compaction_bytes_total,
            report.flush_bytes_total
        );
        assert!(
            u128::from(total_written_all) * 10 <= u128::from(report.flush_bytes_total) * 50,
            "total compaction writes including remainders exceeded 5.0x: {wa_including_rem:.2}x"
        );
        assert!(
            u128::from(report.hit_lookup_stats.grid_reads) * 100
                <= u128::from(report.hit_lookup_stats.lookups) * 105,
            "single-key hit lookups exceeded 1.05 grid reads: {:?}",
            report.hit_lookup_stats
        );
        assert!(
            u128::from(report.miss_lookup_stats.grid_reads) * 100
                <= u128::from(report.miss_lookup_stats.lookups) * 5,
            "single-key miss lookups exceeded 0.05 grid reads: {:?}",
            report.miss_lookup_stats
        );
    }

    #[test]
    fn coin_store_compaction_write_amplification_measurement() {
        let config = bitcoin_workload_scaled_config(4096);
        let report = run_bitcoin_lifetime_workload(config, 0x0765_0001, 550, 16);
        print_and_check_write_amp_report(4096, config, &report);
    }

    #[test]
    fn prefetch_nursery_misses_handles_sorted_unsorted_and_duplicate_from_source() {
        let (storage, mut forest, mut misses) = build_multi_level_test_forest();
        misses.push(make_outpoint(900_000, 7));
        misses.sort_unstable();
        misses.dedup();
        assert!(misses.len() >= 6);

        let nursery_key = make_outpoint(900_001, 0);
        let _ = forest.nursery_mut().apply_block(super::BlockChanges {
            created: vec![(nursery_key, make_coin(77, vec![0x51], 1, false, 1))],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let unqueried_key = make_outpoint(900_002, 0);

        let mut unsorted_misses = misses.clone();
        unsorted_misses.reverse();
        assert_ne!(unsorted_misses, misses);

        let mut duplicated_query = unsorted_misses.clone();
        duplicated_query.push(nursery_key);
        duplicated_query.push(misses[0]);
        duplicated_query.extend_from_slice(&misses);
        duplicated_query.push(nursery_key);

        for in_flight_max in [1usize, 4usize] {
            let sorted_result = forest
                .prefetch_nursery_misses(
                    super::PrefetchSource::Storage(&storage),
                    &misses,
                    in_flight_max,
                )
                .unwrap();
            let unsorted_result = forest
                .prefetch_nursery_misses(
                    super::PrefetchSource::Storage(&storage),
                    &unsorted_misses,
                    in_flight_max,
                )
                .unwrap();
            let from_source_result = forest
                .prefetch_from_source(
                    super::PrefetchSource::Storage(&storage),
                    &duplicated_query,
                    in_flight_max,
                )
                .unwrap();

            assert_eq!(sorted_result, unsorted_result);
            assert_eq!(sorted_result, from_source_result);
            assert_eq!(sorted_result.len(), misses.len());
            assert_eq!(sorted_result.get(nursery_key), None);
            assert_eq!(sorted_result.get(unqueried_key), None);

            for &outpoint in &misses {
                let expected = forest.get(&storage, outpoint).unwrap();
                assert_eq!(sorted_result.get(outpoint), Some(expected.as_ref()));
            }
        }
    }

    #[test]
    #[should_panic(expected = "is_strictly_ascending(&sorted)")]
    fn prefetch_nursery_misses_rejects_sorted_duplicate_keys() {
        let (storage, forest, mut misses) = build_multi_level_test_forest();
        misses.sort_unstable();
        misses.dedup();
        assert!(misses.len() >= 2);
        let duplicate_sorted = [misses[0], misses[0], misses[1]];
        let _ = forest.prefetch_nursery_misses(
            super::PrefetchSource::Storage(&storage),
            &duplicate_sorted,
            1,
        );
    }

    #[test]
    #[should_panic(expected = "is_strictly_ascending(&sorted)")]
    fn prefetch_nursery_misses_rejects_unsorted_duplicate_keys() {
        let (storage, forest, mut misses) = build_multi_level_test_forest();
        misses.sort_unstable();
        misses.dedup();
        assert!(misses.len() >= 2);
        let duplicate_unsorted = [misses[1], misses[0], misses[1]];
        let _ = forest.prefetch_nursery_misses(
            super::PrefetchSource::Storage(&storage),
            &duplicate_unsorted,
            1,
        );
    }

    #[test]
    fn prefetch_multi_level_shadowing_across_l0_to_l6_matches_point_lookups() {
        let mut storage = crate::grid::sim::SimStorage::new();
        let config = super::ForestConfig {
            nursery_bytes_budget: 256,
            flush_bytes_max: 64 * 1024,
            l0_tables_max: 4,
            l1_bytes_max: 16 * 1024 * 1024,
            level_size_multiplier: 10,
            target_table_bytes: 2 * 1024 * 1024,
            compaction_bytes_max: 32 * 1024 * 1024,
        };
        let mut forest =
            super::ExternalCoinForest::new_empty(crate::storage::FileId::UtxoGrid, 256, config)
                .unwrap();

        let mut next_table_id = 1u64;
        let mut levels: [Vec<std::sync::Arc<super::TableMeta>>; super::FOREST_LEVELS_COUNT] =
            std::array::from_fn(|_| Vec::new());

        let mut all_keys: Vec<crate::transaction::NonNullOutPoint> = (0..18u32)
            .map(|i| make_outpoint(10, (i + 1) * 10))
            .collect();
        all_keys.sort_unstable();
        all_keys.dedup();
        assert_eq!(all_keys.len(), 18);

        {
            let mut writer = forest.grid.as_writer(&mut storage);
            let mut write_entries = |entries: Vec<super::TableEntry>| {
                let table = super::Table::build(entries).unwrap();
                let id = next_table_id;
                next_table_id += 1;
                super::write_table_meta_to_grid(&mut writer, id, &table).unwrap()
            };

            let l0_newer = write_entries(vec![
                super::TableEntry::new(
                    all_keys[1],
                    super::TableValue::Coin(make_coin(1_000, vec![0x51], 10, false, 10)),
                ),
                super::TableEntry::new(all_keys[2], super::TableValue::Tombstone),
            ]);
            let l0_older = write_entries(vec![
                super::TableEntry::new(
                    all_keys[1],
                    super::TableValue::Coin(make_coin(999, vec![0x52], 9, false, 9)),
                ),
                super::TableEntry::new(
                    all_keys[3],
                    super::TableValue::Coin(make_coin(1_003, vec![0x53], 11, false, 11)),
                ),
            ]);
            levels[0].push(l0_newer);
            levels[0].push(l0_older);

            for (level, level_tables) in levels.iter_mut().enumerate().skip(1) {
                let level_i64 = i64::try_from(level).unwrap();
                let level_u32 = u32::try_from(level).unwrap();
                let level_u64 = u64::try_from(level).unwrap();
                for chunk_index in 0..3usize {
                    let base = chunk_index * 6;
                    let k0 = all_keys[base + 1];
                    let k1 = all_keys[base + 2];
                    let k2 = all_keys[base + 3];
                    let k3 = all_keys[base + 4];
                    let mut entries = Vec::new();
                    if chunk_index == 0 && level == 2 {
                        entries.push(super::TableEntry::new(k0, super::TableValue::Tombstone));
                    } else {
                        entries.push(super::TableEntry::new(
                            k0,
                            super::TableValue::Coin(make_coin(
                                level_i64 * 100 + 1,
                                vec![0x61],
                                level_u32,
                                false,
                                level_u64,
                            )),
                        ));
                    }
                    if chunk_index == 1 && level == 3 {
                        entries.push(super::TableEntry::new(k1, super::TableValue::Tombstone));
                    } else if level >= 3 {
                        entries.push(super::TableEntry::new(
                            k1,
                            super::TableValue::Coin(make_coin(
                                level_i64 * 100 + 2,
                                vec![0x62],
                                level_u32,
                                false,
                                level_u64,
                            )),
                        ));
                    }
                    if chunk_index == 2 && level == 5 {
                        entries.push(super::TableEntry::new(k2, super::TableValue::Tombstone));
                    } else if level >= 5 {
                        entries.push(super::TableEntry::new(
                            k2,
                            super::TableValue::Coin(make_coin(
                                level_i64 * 100 + 3,
                                vec![0x63],
                                level_u32,
                                false,
                                level_u64,
                            )),
                        ));
                    }
                    if level == 6 {
                        entries.push(super::TableEntry::new(
                            k3,
                            super::TableValue::Coin(make_coin(
                                604 + i64::try_from(chunk_index).unwrap(),
                                vec![0x64],
                                6,
                                false,
                                6,
                            )),
                        ));
                    }
                    level_tables.push(write_entries(entries));
                }
            }
        }

        forest.manifest = std::sync::Arc::new(super::LevelManifest {
            next_table_id,
            levels: levels.map(std::sync::Arc::new),
        });
        assert!(forest.manifest.levels.iter().all(|level| !level.is_empty()));

        let mut sorted_query = all_keys.clone();
        sorted_query.push(make_outpoint(10, 5));
        sorted_query.push(make_outpoint(10, 999));
        sorted_query.sort_unstable();
        sorted_query.dedup();

        let mut unsorted_query = sorted_query.clone();
        unsorted_query.reverse();

        let mut duplicated_query = unsorted_query.clone();
        duplicated_query.extend_from_slice(&sorted_query[..5]);

        let reader = forest.grid.as_reader(&storage);
        for in_flight_max in [1usize, 4usize] {
            let sorted_prefetched = forest
                .prefetch_nursery_misses(
                    super::PrefetchSource::Storage(&storage),
                    &sorted_query,
                    in_flight_max,
                )
                .unwrap();
            let unsorted_prefetched = forest
                .prefetch_nursery_misses(
                    super::PrefetchSource::Storage(&storage),
                    &unsorted_query,
                    in_flight_max,
                )
                .unwrap();
            let from_source_prefetched = forest
                .prefetch_from_source(
                    super::PrefetchSource::Storage(&storage),
                    &duplicated_query,
                    in_flight_max,
                )
                .unwrap();

            assert_eq!(sorted_prefetched, unsorted_prefetched);
            assert_eq!(sorted_prefetched, from_source_prefetched);
            assert_eq!(sorted_prefetched.len(), sorted_query.len());

            for &outpoint in &sorted_query {
                let expected =
                    super::lookup_manifest_on_grid(&reader, &forest.manifest, outpoint).unwrap();
                assert_eq!(sorted_prefetched.get(outpoint), Some(expected.as_ref()));
                let single_prefetched = forest
                    .prefetch_nursery_misses(
                        super::PrefetchSource::Storage(&storage),
                        &[outpoint],
                        in_flight_max,
                    )
                    .unwrap();
                assert_eq!(single_prefetched.get(outpoint), Some(expected.as_ref()));
            }
        }
    }

    #[test]
    fn streaming_raw_table_reader_pools_buffers_and_bounds_retention() {
        let file = crate::storage::FileId::UtxoGrid;
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 256);

        let table = make_sorted_table(70_000, 3_000, 220, false);
        let meta = {
            let mut writer = grid.as_writer(&mut storage);
            super::write_table_meta_to_grid(&mut writer, 1, &table).unwrap()
        };
        let super::TableMetaStorage::Indexed { index, .. } = &meta.storage else {
            panic!("expected multi-chunk indexed table");
        };
        assert!(index.chunks.len() > crate::grid::GRID_IO_BATCH_BLOCKS_MAX * 2);

        let reader = grid.as_reader(&storage);
        let prepared = super::prepare_input_table(&meta).unwrap();
        let mut raw_reader = super::StreamingRawTableReader::new(&prepared, None);
        let mut scratch = crate::grid::RunScratch::new();
        let mut seen_ptrs = std::collections::BTreeSet::new();
        let mut decoded_entries = Vec::with_capacity(table.entries().len());
        while let Some(raw_entry) = raw_reader.take_raw_entry(&reader, &mut scratch).unwrap() {
            let mut slice = raw_entry.raw_bytes;
            let op = super::decode_outpoint(
                &mut slice,
                super::ForestCorruptReason::TableDataTruncated,
                super::ForestCorruptReason::TableDecode(super::TableError::NullOutPoint),
            )
            .unwrap();
            assert_eq!(op, raw_entry.outpoint);
            let tag =
                super::decode_u8_byte(&mut slice, super::ForestCorruptReason::TableDataTruncated)
                    .unwrap();
            let value = match tag {
                super::TABLE_TAG_TOMBSTONE => {
                    assert_eq!(raw_entry.kind, super::RawEntryKind::Tombstone);
                    super::TableValue::Tombstone
                }
                super::TABLE_TAG_COIN => {
                    assert_eq!(raw_entry.kind, super::RawEntryKind::Coin);
                    super::TableValue::Coin(super::ForestCoin::decode_coin(&mut slice).unwrap())
                }
                other => panic!("unexpected tag {other}"),
            };
            assert!(slice.is_empty());
            decoded_entries.push(super::TableEntry::new(op, value));
            seen_ptrs.insert(
                raw_reader
                    .active_payload
                    .as_ref()
                    .expect("active payload while yielding")
                    .as_ptr() as usize,
            );
            assert!(raw_reader.free_payload_buf_count() <= crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
            assert!(raw_reader.validated_entries.capacity() <= super::TABLE_DATA_ENTRIES_MAX);
        }
        raw_reader.verify_exhausted(&reader, &mut scratch).unwrap();
        assert_eq!(decoded_entries.as_slice(), table.entries());
        assert_eq!(seen_ptrs.len(), crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
        assert_eq!(
            raw_reader.free_payload_buf_count(),
            crate::grid::GRID_IO_BATCH_BLOCKS_MAX
        );

        let mut decoded_reader = super::StreamingTableReader::new(&prepared, None);
        let mut streamed_decoded = Vec::with_capacity(table.entries().len());
        while let Some(entry) = decoded_reader.take_entry(&reader, &mut scratch).unwrap() {
            assert!(
                decoded_reader.free_payload_buf_count() <= crate::grid::GRID_IO_BATCH_BLOCKS_MAX
            );
            streamed_decoded.push(entry);
        }
        decoded_reader
            .verify_exhausted(&reader, &mut scratch)
            .unwrap();
        assert_eq!(streamed_decoded.as_slice(), table.entries());
        assert_eq!(
            decoded_reader.free_payload_buf_count(),
            crate::grid::GRID_IO_BATCH_BLOCKS_MAX
        );

        let mut bad_index = (**index).clone();
        bad_index.total_entries += 1;
        let bad_entry_count = super::u32_to_usize(bad_index.total_entries);
        let bad_source = super::StreamingTableSource {
            storage: super::StreamingTableStorage::Indexed { index: &bad_index },
            entry_count: bad_entry_count,
            min_key: bad_index.min_key,
            max_key: bad_index.max_key(),
        };
        let mut bad_reader = super::StreamingRawTableReader::from_source(bad_source, None);
        let mut err = None;
        for _ in 0..=table.entries().len() {
            match bad_reader.take_raw_entry(&reader, &mut scratch) {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(error) => {
                    err = Some(error);
                    break;
                }
            }
        }
        assert_eq!(
            err,
            Some(super::ForestError::Corrupt(
                super::ForestCorruptReason::TableDataCountMismatch
            ))
        );
        assert!(bad_reader.active_payload.is_none());
        assert!(bad_reader.validated_entries.is_empty());
        assert_eq!(bad_reader.validated_cursor, 0);
        assert!(bad_reader.peeked.is_none());
    }

    #[test]
    fn validate_raw_table_data_block_into_clears_entries_on_error() {
        let mut valid_entries = Vec::new();
        for i in 0..20u32 {
            let value = if i % 2 == 0 {
                super::TableValue::Tombstone
            } else {
                super::TableValue::Coin(make_coin(
                    i64::from(i + 1),
                    vec![0xab; 32],
                    i + 1,
                    false,
                    0,
                ))
            };
            valid_entries.push(super::TableEntry::new(make_outpoint(90, i), value));
        }
        valid_entries.sort_by_key(super::TableEntry::outpoint);
        let valid_v2 = super::encode_table_data_block(&valid_entries).unwrap();

        let mut spans = Vec::new();
        let validated = super::validate_raw_table_data_block_into(&valid_v2, &mut spans).unwrap();
        assert_eq!(validated.entry_count, valid_entries.len());
        assert_eq!(spans.len(), valid_entries.len());
        for (span, entry) in spans.iter().zip(&valid_entries) {
            assert_eq!(span.outpoint, entry.outpoint());
            let mut expected_bytes = Vec::new();
            super::encode_table_entry(entry, &mut expected_bytes);
            assert_eq!(span.span.slice(&valid_v2), expected_bytes.as_slice());
        }

        let mut corrupt_trailing = valid_v2.clone();
        corrupt_trailing.insert(corrupt_trailing.len() - 6, 0xdd);
        let err =
            super::validate_raw_table_data_block_into(&corrupt_trailing, &mut spans).unwrap_err();
        assert_eq!(
            err,
            super::decode_table_data_block(&corrupt_trailing).unwrap_err()
        );
        assert!(spans.is_empty());

        let mut corrupt_truncated = valid_v2[..valid_v2.len() - 10].to_vec();
        corrupt_truncated[4..8].copy_from_slice(&super::GRID_FORMAT_VERSION.to_le_bytes());
        let err =
            super::validate_raw_table_data_block_into(&corrupt_truncated, &mut spans).unwrap_err();
        assert_eq!(
            err,
            super::decode_table_data_block(&corrupt_truncated).unwrap_err()
        );
        assert!(spans.is_empty());
    }

    #[test]
    fn stream_kway_merge_preserves_byte_identical_outputs_with_pooled_readers() {
        let file = crate::storage::FileId::UtxoGrid;
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 512);

        let mut entries_a = Vec::new();
        let mut entries_b = Vec::new();
        for i in 0..2_400u32 {
            let op = make_outpoint(80_000 + u64::from(i), 0);
            if i % 3 == 0 {
                entries_a.push(super::TableEntry::new(op, super::TableValue::Tombstone));
                entries_b.push(super::TableEntry::new(
                    op,
                    super::TableValue::Coin(make_coin(
                        i64::from(i + 1),
                        vec![0x11; 200],
                        1,
                        false,
                        0,
                    )),
                ));
            } else if i % 2 == 0 {
                entries_a.push(super::TableEntry::new(
                    op,
                    super::TableValue::Coin(make_coin(
                        i64::from(i + 10),
                        vec![0x22; 200],
                        2,
                        false,
                        0,
                    )),
                ));
            } else {
                entries_b.push(super::TableEntry::new(
                    op,
                    super::TableValue::Coin(make_coin(
                        i64::from(i + 20),
                        vec![0x33; 200],
                        1,
                        false,
                        0,
                    )),
                ));
            }
        }
        entries_a.sort_by_key(super::TableEntry::outpoint);
        entries_b.sort_by_key(super::TableEntry::outpoint);
        let table_a = super::Table::build(entries_a).unwrap();
        let table_b = super::Table::build(entries_b).unwrap();

        let (meta_a, meta_b) = {
            let mut writer = grid.as_writer(&mut storage);
            (
                super::write_table_meta_to_grid(&mut writer, 1, &table_a).unwrap(),
                super::write_table_meta_to_grid(&mut writer, 2, &table_b).unwrap(),
            )
        };
        assert!(matches!(
            meta_a.storage,
            super::TableMetaStorage::Indexed { .. }
        ));
        assert!(matches!(
            meta_b.storage,
            super::TableMetaStorage::Indexed { .. }
        ));

        let prepared = [
            super::prepare_input_table(&meta_a).unwrap(),
            super::prepare_input_table(&meta_b).unwrap(),
        ];
        let max_entries = table_a.entries().len() + table_b.entries().len();
        let mut readers: Vec<super::StreamingRawTableReader<'_>> = prepared
            .iter()
            .map(|table| super::StreamingRawTableReader::new(table, None))
            .collect();
        let mut writer = super::StreamingTableWriter::new(512 << 10, 10);
        let mut read_scratch = crate::grid::RunScratch::new();
        let emitted = {
            let mut rw = grid.as_writer(&mut storage);
            super::stream_kway_merge(
                &mut rw,
                &mut readers,
                max_entries,
                super::CompactionMode::BottomLevel,
                &mut writer,
                &mut read_scratch,
            )
            .unwrap();
            let (emitted, _, _) = writer.finish(&mut rw).unwrap();
            emitted
        };

        let mut expected_map = std::collections::BTreeMap::new();
        for entry in table_b.entries() {
            expected_map.insert(entry.outpoint(), entry.value.clone());
        }
        for entry in table_a.entries() {
            expected_map.insert(entry.outpoint(), entry.value.clone());
        }
        let expected_merged: Vec<super::TableEntry> = expected_map
            .into_iter()
            .filter(|(_, value)| !matches!(value, super::TableValue::Tombstone))
            .map(|(op, value)| super::TableEntry::new(op, value))
            .collect();

        let reader = grid.as_reader(&storage);
        let mut actual_entries = Vec::new();
        for meta in &emitted {
            actual_entries.extend(
                super::read_table_from_grid(&reader, meta.root())
                    .unwrap()
                    .entries()
                    .iter()
                    .cloned(),
            );
        }
        assert_eq!(actual_entries, expected_merged);
        for raw_reader in &mut readers {
            raw_reader
                .verify_exhausted(&reader, &mut read_scratch)
                .unwrap();
        }
    }
}

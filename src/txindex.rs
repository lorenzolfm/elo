use crate::grid::{GridBlockReader, GridReader, GridWriter};
use crate::serialize::{Decode, Encode};
use crate::transaction::SizeMin;

pub(crate) const TX_NUM_BYTES: usize = 5;

pub(crate) const TX_NUM_MAX: u64 = (1u64 << 40) - 1;

pub(crate) const TX_NUM_COUNT_MAX: u64 = TX_NUM_MAX + 1;

pub(crate) const TXPOS_CHUNK_TXS: usize = 64;

pub(crate) const TXPOS_CHUNK_BYTES_MAX: usize = 1024;

pub(crate) const TXID_PREFIX_BYTES: usize = 8;

pub(crate) const TXID_KEY_BYTES: usize = TXID_PREFIX_BYTES + TX_NUM_BYTES;

pub(crate) const TXID_GRID_FREE_SET_POINTERS_MAX: usize = 8;

pub(crate) const TXID_GRID_BLOCKS_MAX: u64 = 2 * crate::grid::FREE_SET_CHUNK_BITS_MAX;

pub(crate) const ELECTRUM_GRID_BLOCKS_MAX: u64 =
    (TXID_GRID_FREE_SET_POINTERS_MAX as u64) * crate::grid::FREE_SET_CHUNK_BITS_MAX;

const TXID_LSM_LEVELS: usize = 7;

const TXID_LSM_LAST_LEVEL: usize = TXID_LSM_LEVELS - 1;

const TXID_GRID_VERSION: u32 = 1;

const TXID_DATA_MAGIC: [u8; 4] = *b"ELXD";

const TXID_INDEX_MAGIC: [u8; 4] = *b"ELXI";

const TXID_MANIFEST_MAGIC: [u8; 4] = *b"ELXM";

const TXID_MANIFEST_INDEX_MAGIC: [u8; 4] = *b"ELXN";

const TXID_MANIFEST_CHUNK_MAGIC: [u8; 4] = *b"ELXC";

const TXID_DATA_HEADER_SIZE: usize = 12;

const TXID_DATA_PAYLOAD_MAX: usize = crate::grid::BLOCK_PAYLOAD_MAX - TXID_DATA_HEADER_SIZE;

const TXID_DATA_KEYS_MAX: usize = TXID_DATA_PAYLOAD_MAX / TXID_KEY_BYTES;

const TXID_INDEX_HEADER_SIZE: usize = 16 + TXID_KEY_BYTES;

const TXID_INDEX_ENTRY_SIZE: usize = TXID_KEY_BYTES + crate::grid::BLOCK_POINTER_SIZE;

const TXID_INDEX_CHUNKS_MAX: usize =
    (crate::grid::BLOCK_PAYLOAD_MAX - TXID_INDEX_HEADER_SIZE) / TXID_INDEX_ENTRY_SIZE;

const TXID_MANIFEST_INDEX_HEADER_SIZE: usize = 20;

const TXID_MANIFEST_INDEX_CHUNKS_MAX: usize = (crate::grid::BLOCK_PAYLOAD_MAX
    - TXID_MANIFEST_INDEX_HEADER_SIZE)
    / crate::grid::BLOCK_POINTER_SIZE;

const TXID_MANIFEST_CHUNK_HEADER_SIZE: usize = 16;

const TXID_MANIFEST_CHUNK_DATA_MAX: usize =
    crate::grid::BLOCK_PAYLOAD_MAX - TXID_MANIFEST_CHUNK_HEADER_SIZE;

pub(crate) const TXID_TABLE_KEYS_TARGET_DEFAULT: usize = 524_288;

const TXID_TABLE_KEYS_MAX: usize = 1_048_576;

const TXID_L0_COMPACTION_TRIGGER_DEFAULT: usize = 4;

const TXID_LEVEL_FANOUT: usize = 10;

const TXID_COMPACTION_STEPS_MAX: usize = 8;

pub(crate) const TXID_PREFIX_CANDIDATES_MAX: usize = 4096;

pub(crate) const ELECTRUM_PREFIX_CANDIDATES_MAX: usize = 1_048_576;

const TX_OFFSET_MIN: u32 = (crate::block::BLOCK_HEADER_SIZE + 1) as u32;

const TX_LEN_MIN: u32 = crate::transaction::Transaction::SIZE_MIN as u32;

const TX_LEN_MAX: u32 = crate::transaction::BLOCK_WEIGHT_MAX as u32;

const VARINT_U32_BYTES_MAX: usize = 5;

const _: () = {
    assert!(usize::BITS >= u32::BITS);
    assert!(TXID_GRID_BLOCKS_MAX == 2 * crate::grid::FREE_SET_CHUNK_BITS_MAX);
    assert!(TXID_GRID_BLOCKS_MAX > crate::grid::FREE_SET_CHUNK_BITS_MAX + 2);
    assert!(
        TXID_MANIFEST_INDEX_CHUNKS_MAX
            == (crate::grid::BLOCK_PAYLOAD_MAX - TXID_MANIFEST_INDEX_HEADER_SIZE)
                / crate::grid::BLOCK_POINTER_SIZE
    );
    assert!(TXID_MANIFEST_INDEX_CHUNKS_MAX == 1636);
    assert!(TXID_MANIFEST_CHUNK_DATA_MAX == crate::grid::BLOCK_PAYLOAD_MAX - 16);
    assert!(TXID_MANIFEST_CHUNK_DATA_MAX == 65_456);
    assert!(TX_OFFSET_MIN == 81);
    assert!(TXID_LSM_LAST_LEVEL == 6);
};
const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(TX_NUM_BYTES == 5);
const _: () = assert!(TX_NUM_MAX == 0x00ff_ffff_ffff);
const _: () = assert!(TX_NUM_COUNT_MAX == 1u64 << 40);
const _: () = assert!(TXPOS_CHUNK_TXS == 64);
const _: () = assert!(
    1 + 4 + 4 + VARINT_U32_BYTES_MAX + (TXPOS_CHUNK_TXS - 1) * (3 * VARINT_U32_BYTES_MAX)
        <= TXPOS_CHUNK_BYTES_MAX
);
const _: () = assert!(TXID_PREFIX_BYTES == 8);
const _: () = assert!(TXID_KEY_BYTES == 13);
const _: () = assert!(TXID_GRID_FREE_SET_POINTERS_MAX <= crate::grid::FREE_SET_POINTERS_MAX);
const _: () = assert!(TXID_GRID_BLOCKS_MAX >= crate::grid::GRID_BLOCKS_MIN);
const _: () = assert!(TXID_GRID_BLOCKS_MAX <= crate::grid::GRID_BLOCKS_MAX);
const _: () = assert!(ELECTRUM_GRID_BLOCKS_MAX == 4 * TXID_GRID_BLOCKS_MAX);
const _: () = assert!(ELECTRUM_GRID_BLOCKS_MAX <= crate::grid::GRID_BLOCKS_MAX);
const _: () = assert!(
    TXID_GRID_BLOCKS_MAX
        <= (TXID_GRID_FREE_SET_POINTERS_MAX as u64) * crate::grid::FREE_SET_CHUNK_BITS_MAX
);
const _: () = assert!(TXID_DATA_HEADER_SIZE == 12);
const _: () = assert!(TXID_DATA_KEYS_MAX == 5_035);
const _: () = assert!(TXID_INDEX_HEADER_SIZE == 29);
const _: () = assert!(TXID_INDEX_ENTRY_SIZE == 53);
const _: () = assert!(TXID_INDEX_CHUNKS_MAX == 1_234);
const _: () = assert!(TXID_TABLE_KEYS_TARGET_DEFAULT <= TXID_TABLE_KEYS_MAX);
const _: () = assert!(TXID_TABLE_KEYS_MAX <= crate::utxo_forest::FILTER_KEYS_MAX as usize);
const _: () = assert!(TXID_TABLE_KEYS_MAX <= TXID_DATA_KEYS_MAX * TXID_INDEX_CHUNKS_MAX);
const _: () = assert!(TXID_LSM_LEVELS >= 2);
const _: () = assert!(TXID_L0_COMPACTION_TRIGGER_DEFAULT >= 2);
const _: () = assert!(TXID_COMPACTION_STEPS_MAX >= 1);
const _: () = assert!(ELECTRUM_PREFIX_CANDIDATES_MAX > TXID_PREFIX_CANDIDATES_MAX);

fn u32_to_usize(value: u32) -> usize {
    usize::try_from(value).expect("u32 fits in usize")
}

fn usize_to_u32(value: usize) -> u32 {
    u32::try_from(value).expect("usize fits in u32")
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).expect("usize fits in u64")
}

fn read_array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    assert_eq!(bytes.len(), N);
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct TxNum(u64);

impl TxNum {
    pub(crate) const MIN: TxNum = TxNum(0);
    pub(crate) const MAX: TxNum = TxNum(TX_NUM_MAX);

    pub(crate) const fn new(value: u64) -> Option<TxNum> {
        if value <= TX_NUM_MAX {
            Some(TxNum(value))
        } else {
            None
        }
    }

    pub(crate) fn get(self) -> u64 {
        assert!(self.0 <= TX_NUM_MAX);
        self.0
    }

    pub(crate) fn to_be_bytes(self) -> [u8; TX_NUM_BYTES] {
        assert!(self.0 <= TX_NUM_MAX);
        let bytes = self.0.to_be_bytes();
        assert_eq!(bytes[0], 0);
        assert_eq!(bytes[1], 0);
        assert_eq!(bytes[2], 0);
        [bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]
    }

    pub(crate) fn from_be_bytes(bytes: [u8; TX_NUM_BYTES]) -> TxNum {
        let value = u64::from_be_bytes([0, 0, 0, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4]]);
        assert!(value <= TX_NUM_MAX);
        TxNum(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TxPos {
    pub(crate) block_height: u32,
    pub(crate) offset: u32,
    pub(crate) len: u32,
}

impl TxPos {
    pub(crate) fn is_valid(self) -> bool {
        self.offset >= TX_OFFSET_MIN
            && self.len >= TX_LEN_MIN
            && self.len <= TX_LEN_MAX
            && self
                .offset
                .checked_add(self.len)
                .is_some_and(|end| end <= TX_LEN_MAX)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxposCodecError {
    Empty,
    InvalidCount(u8),
    UnexpectedEnd,
    VarintOverflow,
    NonCanonicalVarint,
    InvalidEntry,
    TrailingBytes,
}

fn encode_varint_u32(mut value: u32, out: &mut Vec<u8>) {
    let start = out.len();
    for _ in 0..VARINT_U32_BYTES_MAX {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            assert!(out.len() - start >= 1);
            assert!(out.len() - start <= VARINT_U32_BYTES_MAX);
            return;
        }
        out.push(byte + 0x80);
    }
    unreachable!("u32 varint encodes in at most 5 bytes");
}

fn decode_varint_u32(input: &mut &[u8]) -> Result<u32, TxposCodecError> {
    let mut value = 0u32;
    for index in 0..VARINT_U32_BYTES_MAX {
        let Some((&byte, rest)) = input.split_first() else {
            return Err(TxposCodecError::UnexpectedEnd);
        };
        *input = rest;
        let payload = u32::from(byte & 0x7f);
        let shift = (index as u32) * 7;
        if index == VARINT_U32_BYTES_MAX - 1 && byte >= 0x10 {
            return Err(TxposCodecError::VarintOverflow);
        }
        if index > 0 && byte == 0 {
            return Err(TxposCodecError::NonCanonicalVarint);
        }
        value |= payload << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
    }
    Err(TxposCodecError::VarintOverflow)
}

pub(crate) fn encode_txpos_chunk(entries: &[TxPos]) -> Vec<u8> {
    assert!(!entries.is_empty());
    assert!(entries.len() <= TXPOS_CHUNK_TXS);
    let count = u8::try_from(entries.len()).expect("chunk len fits u8");
    let first = entries[0];
    assert!(first.is_valid());
    let mut out = Vec::with_capacity(9 + entries.len() * 4);
    out.push(count);
    out.extend_from_slice(&first.block_height.to_le_bytes());
    out.extend_from_slice(&first.offset.to_le_bytes());
    encode_varint_u32(first.len, &mut out);
    let mut prev = first;
    for &entry in &entries[1..] {
        assert!(entry.is_valid());
        assert!(entry.block_height >= prev.block_height);
        let block_delta = entry.block_height - prev.block_height;
        encode_varint_u32(block_delta, &mut out);
        if block_delta == 0 {
            assert_eq!(entry.offset, prev.offset + prev.len);
        } else {
            encode_varint_u32(entry.offset, &mut out);
        }
        encode_varint_u32(entry.len, &mut out);
        prev = entry;
    }
    assert!(out.len() <= TXPOS_CHUNK_BYTES_MAX);
    out
}

pub(crate) fn decode_txpos_chunk(bytes: &[u8]) -> Result<Vec<TxPos>, TxposCodecError> {
    let Some((&raw_count, mut input)) = bytes.split_first() else {
        return Err(TxposCodecError::Empty);
    };
    let count = usize::from(raw_count);
    if count == 0 || count > TXPOS_CHUNK_TXS {
        return Err(TxposCodecError::InvalidCount(raw_count));
    }
    let Some((header_bytes, rest)) = input.split_at_checked(8) else {
        return Err(TxposCodecError::UnexpectedEnd);
    };
    input = rest;
    let base_block = u32::from_le_bytes(read_array(&header_bytes[0..4]));
    let base_offset = u32::from_le_bytes(read_array(&header_bytes[4..8]));
    let first_len = decode_varint_u32(&mut input)?;
    let first = TxPos {
        block_height: base_block,
        offset: base_offset,
        len: first_len,
    };
    if !first.is_valid() {
        return Err(TxposCodecError::InvalidEntry);
    }
    let mut entries = Vec::with_capacity(count);
    entries.push(first);
    let mut prev = first;
    for _ in 1..count {
        let block_delta = decode_varint_u32(&mut input)?;
        let Some(block_height) = prev.block_height.checked_add(block_delta) else {
            return Err(TxposCodecError::InvalidEntry);
        };
        let offset = if block_delta == 0 {
            let Some(next_offset) = prev.offset.checked_add(prev.len) else {
                return Err(TxposCodecError::InvalidEntry);
            };
            next_offset
        } else {
            decode_varint_u32(&mut input)?
        };
        let len = decode_varint_u32(&mut input)?;
        let entry = TxPos {
            block_height,
            offset,
            len,
        };
        if !entry.is_valid() {
            return Err(TxposCodecError::InvalidEntry);
        }
        entries.push(entry);
        prev = entry;
    }
    if !input.is_empty() {
        return Err(TxposCodecError::TrailingBytes);
    }
    assert_eq!(entries.len(), count);
    Ok(entries)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RawBlockFrame<'a> {
    header: crate::block::BlockHeader,
    tx_count: usize,
    transactions: &'a [u8],
    raw_block_size: usize,
}

impl<'a> RawBlockFrame<'a> {
    pub(crate) fn open(raw_block: &'a [u8]) -> Option<RawBlockFrame<'a>> {
        if raw_block.len() > crate::transaction::BLOCK_WEIGHT_MAX {
            return None;
        }
        let mut transactions = raw_block;
        let header = crate::block::BlockHeader::decode(&mut transactions).ok()?;
        let tx_count = crate::serialize::read_compact_size(&mut transactions).ok()?;
        if !(1..=crate::block::BLOCK_TRANSACTIONS_COUNT_MAX).contains(&tx_count) {
            return None;
        }
        if tx_count > transactions.len() / crate::transaction::Transaction::SIZE_MIN {
            return None;
        }
        Some(RawBlockFrame {
            header,
            tx_count,
            transactions,
            raw_block_size: raw_block.len(),
        })
    }

    pub(crate) fn header(&self) -> crate::block::BlockHeader {
        self.header
    }

    pub(crate) fn tx_count(&self) -> usize {
        self.tx_count
    }

    pub(crate) fn scan(
        self,
        mut scan_transaction: impl FnMut(
            &mut &'a [u8],
        ) -> Result<
            crate::transaction::RawTransactionSpan<'a>,
            crate::serialize::Error,
        >,
    ) -> Option<Vec<(u32, u32)>> {
        let mut input = self.transactions;
        let mut spans = Vec::with_capacity(self.tx_count);
        for _ in 0..self.tx_count {
            let start = self.raw_block_size - input.len();
            let span = scan_transaction(&mut input).ok()?;
            assert_eq!(start + span.raw().len(), self.raw_block_size - input.len());
            let offset = usize_to_u32(start);
            let len = usize_to_u32(span.raw().len());
            assert!(
                TxPos {
                    block_height: 0,
                    offset,
                    len
                }
                .is_valid()
            );
            spans.push((offset, len));
        }
        if !input.is_empty() {
            return None;
        }
        assert_eq!(spans.len(), self.tx_count);
        Some(spans)
    }
}

pub(crate) fn tx_spans_from_raw_block(raw_block: &[u8]) -> Option<Vec<(u32, u32)>> {
    RawBlockFrame::open(raw_block)?.scan(crate::transaction::scan_raw)
}

pub(crate) fn script_hash(script_pubkey: &[u8]) -> bitcoin_hashes::sha256::Hash {
    bitcoin_hashes::sha256::Hash::hash(script_pubkey)
}

pub(crate) fn script_hash_prefix(hash: bitcoin_hashes::sha256::Hash) -> [u8; TXID_PREFIX_BYTES] {
    read_array::<TXID_PREFIX_BYTES>(&hash.as_byte_array()[..TXID_PREFIX_BYTES])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct TxidKey([u8; TXID_KEY_BYTES]);

impl TxidKey {
    pub(crate) fn new(prefix: [u8; TXID_PREFIX_BYTES], tx_num: TxNum) -> TxidKey {
        let mut bytes = [0u8; TXID_KEY_BYTES];
        bytes[..TXID_PREFIX_BYTES].copy_from_slice(&prefix);
        bytes[TXID_PREFIX_BYTES..].copy_from_slice(&tx_num.to_be_bytes());
        TxidKey(bytes)
    }

    pub(crate) fn from_txid(txid: bitcoin_hashes::sha256d::Hash, tx_num: TxNum) -> TxidKey {
        let prefix = read_array::<TXID_PREFIX_BYTES>(&txid.as_byte_array()[..TXID_PREFIX_BYTES]);
        TxidKey::new(prefix, tx_num)
    }

    pub(crate) fn from_script_hash(hash: bitcoin_hashes::sha256::Hash, tx_num: TxNum) -> TxidKey {
        TxidKey::new(script_hash_prefix(hash), tx_num)
    }

    pub(crate) fn from_script_pubkey(script_pubkey: &[u8], tx_num: TxNum) -> TxidKey {
        TxidKey::from_script_hash(script_hash(script_pubkey), tx_num)
    }

    pub(crate) const fn from_bytes(bytes: [u8; TXID_KEY_BYTES]) -> TxidKey {
        TxidKey(bytes)
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; TXID_KEY_BYTES] {
        &self.0
    }

    pub(crate) fn prefix(&self) -> [u8; TXID_PREFIX_BYTES] {
        read_array::<TXID_PREFIX_BYTES>(&self.0[..TXID_PREFIX_BYTES])
    }

    pub(crate) fn prefix_u64(&self) -> u64 {
        u64::from_le_bytes(self.prefix())
    }

    pub(crate) fn tx_num(&self) -> TxNum {
        TxNum::from_be_bytes(read_array::<TX_NUM_BYTES>(&self.0[TXID_PREFIX_BYTES..]))
    }

    pub(crate) fn prefix_min(prefix: [u8; TXID_PREFIX_BYTES]) -> TxidKey {
        TxidKey::new(prefix, TxNum::MIN)
    }

    pub(crate) fn prefix_max(prefix: [u8; TXID_PREFIX_BYTES]) -> TxidKey {
        TxidKey::new(prefix, TxNum::MAX)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TxidLsmConfig {
    pub(crate) l0_compaction_trigger: usize,
    pub(crate) target_table_keys: usize,
}

impl TxidLsmConfig {
    pub(crate) const DEFAULT: TxidLsmConfig = TxidLsmConfig {
        l0_compaction_trigger: TXID_L0_COMPACTION_TRIGGER_DEFAULT,
        target_table_keys: TXID_TABLE_KEYS_TARGET_DEFAULT,
    };

    pub(crate) fn is_valid(self) -> bool {
        self.l0_compaction_trigger >= 2
            && self.target_table_keys >= 1
            && self.target_table_keys <= TXID_TABLE_KEYS_MAX
    }

    fn level_keys_limit(self, level: usize) -> usize {
        assert!(level >= 1);
        assert!(level < TXID_LSM_LEVELS);
        let mut limit = self.target_table_keys.saturating_mul(2);
        for _ in 1..level {
            limit = limit.saturating_mul(TXID_LEVEL_FANOUT);
        }
        limit
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxidCorruptReason {
    ManifestHeader,
    ManifestTruncated,
    ManifestTrailingBytes,
    ManifestTableMeta,
    ManifestLevelOrder,
    #[cfg(test)]
    ManifestBlockLeak,
    DataBlockHeader,
    DataBlockOrder,
    IndexBlockHeader,
    IndexBlockOrder,
    FilterChunkLength,
    FilterDecode(crate::utxo_forest::FilterError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxidError {
    Grid(crate::grid::GridError),
    GridWrite(crate::grid::GridWriteError),
    Checkpoint(crate::grid::GridCheckpointError),
    Filter(crate::utxo_forest::FilterError),
    Corrupt(TxidCorruptReason),
    TooManyCandidates,
    ManifestTooLarge,
}

impl From<crate::grid::GridError> for TxidError {
    fn from(error: crate::grid::GridError) -> TxidError {
        TxidError::Grid(error)
    }
}

impl From<crate::grid::GridWriteError> for TxidError {
    fn from(error: crate::grid::GridWriteError) -> TxidError {
        TxidError::GridWrite(error)
    }
}

impl From<crate::grid::GridCheckpointError> for TxidError {
    fn from(error: crate::grid::GridCheckpointError) -> TxidError {
        TxidError::Checkpoint(error)
    }
}

impl From<crate::utxo_forest::FilterError> for TxidError {
    fn from(error: crate::utxo_forest::FilterError) -> TxidError {
        TxidError::Filter(error)
    }
}

impl From<TxidCorruptReason> for TxidError {
    fn from(reason: TxidCorruptReason) -> TxidError {
        TxidError::Corrupt(reason)
    }
}

impl From<crate::utxo_forest::FilterGridReadError> for TxidError {
    fn from(error: crate::utxo_forest::FilterGridReadError) -> TxidError {
        match error {
            crate::utxo_forest::FilterGridReadError::Grid(error) => TxidError::Grid(error),
            crate::utxo_forest::FilterGridReadError::ChunkLength => {
                TxidError::Corrupt(TxidCorruptReason::FilterChunkLength)
            }
            crate::utxo_forest::FilterGridReadError::Decode(error) => {
                TxidError::Corrupt(TxidCorruptReason::FilterDecode(error))
            }
        }
    }
}

fn encode_block_pointer(pointer: crate::grid::BlockPointer, out: &mut Vec<u8>) {
    pointer.address.get().encode(out);
    out.extend_from_slice(&pointer.checksum);
}

fn decode_block_pointer(
    input: &mut &[u8],
    truncated: TxidCorruptReason,
    invalid: TxidCorruptReason,
) -> Result<crate::grid::BlockPointer, TxidCorruptReason> {
    let Some((raw, rest)) = input.split_at_checked(crate::grid::BLOCK_POINTER_SIZE) else {
        return Err(truncated);
    };
    *input = rest;
    let raw_addr = u64::from_le_bytes(read_array(&raw[0..8]));
    let Some(address) = crate::grid::BlockAddress::new(raw_addr) else {
        return Err(invalid);
    };
    let checksum = read_array::<32>(&raw[8..crate::grid::BLOCK_POINTER_SIZE]);
    Ok(crate::grid::BlockPointer { address, checksum })
}

fn decode_u8(input: &mut &[u8], truncated: TxidCorruptReason) -> Result<u8, TxidCorruptReason> {
    let Some((&byte, rest)) = input.split_first() else {
        return Err(truncated);
    };
    *input = rest;
    Ok(byte)
}

fn decode_u32(input: &mut &[u8], truncated: TxidCorruptReason) -> Result<u32, TxidCorruptReason> {
    let Some((raw, rest)) = input.split_at_checked(4) else {
        return Err(truncated);
    };
    *input = rest;
    Ok(u32::from_le_bytes(read_array(raw)))
}

fn decode_u64(input: &mut &[u8], truncated: TxidCorruptReason) -> Result<u64, TxidCorruptReason> {
    let Some((raw, rest)) = input.split_at_checked(8) else {
        return Err(truncated);
    };
    *input = rest;
    Ok(u64::from_le_bytes(read_array(raw)))
}

fn decode_txid_key(
    input: &mut &[u8],
    truncated: TxidCorruptReason,
) -> Result<TxidKey, TxidCorruptReason> {
    let Some((raw, rest)) = input.split_at_checked(TXID_KEY_BYTES) else {
        return Err(truncated);
    };
    *input = rest;
    Ok(TxidKey::from_bytes(read_array(raw)))
}

fn encode_data_block_into(keys: &[TxidKey], out: &mut Vec<u8>) {
    assert!(!keys.is_empty());
    assert!(keys.len() <= TXID_DATA_KEYS_MAX);
    let encoded_len = TXID_DATA_HEADER_SIZE + keys.len() * TXID_KEY_BYTES;
    out.clear();
    out.reserve(encoded_len);
    out.extend_from_slice(&TXID_DATA_MAGIC);
    TXID_GRID_VERSION.encode(out);
    usize_to_u32(keys.len()).encode(out);
    let mut prev: Option<TxidKey> = None;
    for &key in keys {
        if let Some(previous) = prev {
            assert!(previous < key);
        }
        out.extend_from_slice(key.as_bytes());
        prev = Some(key);
    }
    assert_eq!(out.len(), encoded_len);
    assert!(out.len() <= crate::grid::BLOCK_PAYLOAD_MAX);
}

fn encode_data_block(keys: &[TxidKey]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_data_block_into(keys, &mut out);
    out
}

fn parse_data_block_entries(bytes: &[u8]) -> Result<&[[u8; TXID_KEY_BYTES]], TxidCorruptReason> {
    let Some((header, body)) = bytes.split_at_checked(TXID_DATA_HEADER_SIZE) else {
        return Err(TxidCorruptReason::DataBlockHeader);
    };
    if header[0..4] != TXID_DATA_MAGIC {
        return Err(TxidCorruptReason::DataBlockHeader);
    }
    let version = u32::from_le_bytes(read_array(&header[4..8]));
    if version != TXID_GRID_VERSION {
        return Err(TxidCorruptReason::DataBlockHeader);
    }
    let count = u32_to_usize(u32::from_le_bytes(read_array(&header[8..12])));
    if count == 0 || count > TXID_DATA_KEYS_MAX || body.len() != count * TXID_KEY_BYTES {
        return Err(TxidCorruptReason::DataBlockHeader);
    }
    let (chunks, remainder) = body.as_chunks::<TXID_KEY_BYTES>();
    assert!(remainder.is_empty());
    assert_eq!(chunks.len(), count);
    Ok(chunks)
}

#[cfg(any(test, fuzzing))]
fn decode_data_block(bytes: &[u8]) -> Result<Vec<TxidKey>, TxidCorruptReason> {
    let chunks = parse_data_block_entries(bytes)?;
    let mut keys = Vec::with_capacity(chunks.len());
    let mut prev: Option<TxidKey> = None;
    for &raw in chunks {
        let key = TxidKey::from_bytes(raw);
        if let Some(previous) = prev
            && previous >= key
        {
            return Err(TxidCorruptReason::DataBlockOrder);
        }
        keys.push(key);
        prev = Some(key);
    }
    assert_eq!(keys.len(), chunks.len());
    Ok(keys)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TxidIndexEntry {
    first_key: TxidKey,
    pointer: crate::grid::BlockPointer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TxidIndexBlock {
    entry_count: u32,
    max_key: TxidKey,
    chunks: Vec<TxidIndexEntry>,
}

fn encode_index_block(index: &TxidIndexBlock) -> Vec<u8> {
    assert!(index.chunks.len() >= 2);
    assert!(index.chunks.len() <= TXID_INDEX_CHUNKS_MAX);
    let mut out =
        Vec::with_capacity(TXID_INDEX_HEADER_SIZE + index.chunks.len() * TXID_INDEX_ENTRY_SIZE);
    out.extend_from_slice(&TXID_INDEX_MAGIC);
    TXID_GRID_VERSION.encode(&mut out);
    usize_to_u32(index.chunks.len()).encode(&mut out);
    index.entry_count.encode(&mut out);
    out.extend_from_slice(index.max_key.as_bytes());
    let mut prev: Option<TxidKey> = None;
    for entry in &index.chunks {
        if let Some(previous) = prev {
            assert!(previous < entry.first_key);
        }
        assert!(entry.first_key <= index.max_key);
        out.extend_from_slice(entry.first_key.as_bytes());
        encode_block_pointer(entry.pointer, &mut out);
        prev = Some(entry.first_key);
    }
    assert!(out.len() <= crate::grid::BLOCK_PAYLOAD_MAX);
    out
}

fn decode_index_block(bytes: &[u8]) -> Result<TxidIndexBlock, TxidCorruptReason> {
    let mut input = bytes;
    let Some((magic, rest)) = input.split_at_checked(4) else {
        return Err(TxidCorruptReason::IndexBlockHeader);
    };
    input = rest;
    if magic != TXID_INDEX_MAGIC {
        return Err(TxidCorruptReason::IndexBlockHeader);
    }
    let version = decode_u32(&mut input, TxidCorruptReason::IndexBlockHeader)?;
    if version != TXID_GRID_VERSION {
        return Err(TxidCorruptReason::IndexBlockHeader);
    }
    let chunk_count_u32 = decode_u32(&mut input, TxidCorruptReason::IndexBlockHeader)?;
    let chunk_count = u32_to_usize(chunk_count_u32);
    let entry_count = decode_u32(&mut input, TxidCorruptReason::IndexBlockHeader)?;
    let max_key = decode_txid_key(&mut input, TxidCorruptReason::IndexBlockHeader)?;
    let max_entries = u64::from(chunk_count_u32) * usize_to_u64(TXID_DATA_KEYS_MAX);
    if !(2..=TXID_INDEX_CHUNKS_MAX).contains(&chunk_count)
        || u32_to_usize(entry_count) < chunk_count
        || u32_to_usize(entry_count) > TXID_TABLE_KEYS_MAX
        || u64::from(entry_count) > max_entries
        || input.len() != chunk_count * TXID_INDEX_ENTRY_SIZE
    {
        return Err(TxidCorruptReason::IndexBlockHeader);
    }
    let mut chunks = Vec::with_capacity(chunk_count);
    let mut prev: Option<TxidKey> = None;
    for _ in 0..chunk_count {
        let first_key = decode_txid_key(&mut input, TxidCorruptReason::IndexBlockHeader)?;
        let pointer = decode_block_pointer(
            &mut input,
            TxidCorruptReason::IndexBlockHeader,
            TxidCorruptReason::IndexBlockHeader,
        )?;
        if let Some(previous) = prev
            && previous >= first_key
        {
            return Err(TxidCorruptReason::IndexBlockOrder);
        }
        if first_key > max_key {
            return Err(TxidCorruptReason::IndexBlockOrder);
        }
        chunks.push(TxidIndexEntry { first_key, pointer });
        prev = Some(first_key);
    }
    assert!(input.is_empty());
    Ok(TxidIndexBlock {
        entry_count,
        max_key,
        chunks,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RawTxidTableStorage {
    SingleBlock {
        root: crate::grid::BlockPointer,
    },
    Indexed {
        index_root: crate::grid::BlockPointer,
        data_block_count: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TxidTableStorage {
    SingleBlock {
        root: crate::grid::BlockPointer,
    },
    Indexed {
        index_root: crate::grid::BlockPointer,
        chunks: Vec<TxidIndexEntry>,
    },
}

impl TxidTableStorage {
    fn root(&self) -> crate::grid::BlockPointer {
        match self {
            TxidTableStorage::SingleBlock { root } => *root,
            TxidTableStorage::Indexed { index_root, .. } => *index_root,
        }
    }

    fn is_indexed(&self) -> bool {
        matches!(self, TxidTableStorage::Indexed { .. })
    }

    fn data_block_count(&self) -> u32 {
        match self {
            TxidTableStorage::SingleBlock { .. } => 1,
            TxidTableStorage::Indexed { chunks, .. } => {
                assert!(chunks.len() >= 2);
                assert!(chunks.len() <= TXID_INDEX_CHUNKS_MAX);
                usize_to_u32(chunks.len())
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct TxidTableMeta {
    id: u64,
    storage: TxidTableStorage,
    entry_count: std::num::NonZeroU32,
    min_key: TxidKey,
    max_key: TxidKey,
    min_tx_num: u64,
    max_tx_num: u64,
    filter_len: u32,
    filter_blocks: Vec<crate::grid::BlockPointer>,
    filter: crate::utxo_forest::BinaryFuse8,
}

impl TxidTableMeta {
    fn encode_record(&self, out: &mut Vec<u8>) -> Result<(), TxidError> {
        assert!(!self.filter_blocks.is_empty());
        assert!(self.min_key <= self.max_key);
        assert!(self.min_tx_num <= self.max_tx_num);
        assert!(self.max_tx_num <= TX_NUM_MAX);
        self.id.encode(out);
        encode_block_pointer(self.storage.root(), out);
        u8::from(self.storage.is_indexed()).encode(out);
        self.storage.data_block_count().encode(out);
        self.entry_count.get().encode(out);
        out.extend_from_slice(self.min_key.as_bytes());
        out.extend_from_slice(self.max_key.as_bytes());
        self.min_tx_num.encode(out);
        self.max_tx_num.encode(out);
        self.filter_len.encode(out);
        let filter_block_count =
            u32::try_from(self.filter_blocks.len()).map_err(|_| TxidError::ManifestTooLarge)?;
        filter_block_count.encode(out);
        for &pointer in &self.filter_blocks {
            encode_block_pointer(pointer, out);
        }
        Ok(())
    }

    fn overlaps_prefix(&self, prefix: [u8; TXID_PREFIX_BYTES]) -> bool {
        let low = TxidKey::prefix_min(prefix);
        let high = TxidKey::prefix_max(prefix);
        self.min_key <= high && self.max_key >= low
    }
}

struct RawTxidTableMeta {
    id: u64,
    storage: RawTxidTableStorage,
    entry_count: std::num::NonZeroU32,
    min_key: TxidKey,
    max_key: TxidKey,
    min_tx_num: u64,
    max_tx_num: u64,
    filter_len: u32,
    filter_blocks: Vec<crate::grid::BlockPointer>,
}

#[cfg(any(test, fuzzing))]
fn decode_raw_table_meta(input: &mut &[u8]) -> Result<RawTxidTableMeta, TxidCorruptReason> {
    decode_raw_table_meta_with_multiplicity(input, true)
}

fn decode_raw_table_meta_with_multiplicity(
    input: &mut &[u8],
    unique_tx_nums: bool,
) -> Result<RawTxidTableMeta, TxidCorruptReason> {
    let id = decode_u64(input, TxidCorruptReason::ManifestTruncated)?;
    let root = decode_block_pointer(
        input,
        TxidCorruptReason::ManifestTruncated,
        TxidCorruptReason::ManifestTableMeta,
    )?;
    let raw_indexed = decode_u8(input, TxidCorruptReason::ManifestTruncated)?;
    let is_indexed = match raw_indexed {
        0 => false,
        1 => true,
        _ => return Err(TxidCorruptReason::ManifestTableMeta),
    };
    let data_block_count = decode_u32(input, TxidCorruptReason::ManifestTruncated)?;
    let entry_count_u32 = decode_u32(input, TxidCorruptReason::ManifestTruncated)?;
    let min_key = decode_txid_key(input, TxidCorruptReason::ManifestTruncated)?;
    let max_key = decode_txid_key(input, TxidCorruptReason::ManifestTruncated)?;
    let min_tx_num = decode_u64(input, TxidCorruptReason::ManifestTruncated)?;
    let max_tx_num = decode_u64(input, TxidCorruptReason::ManifestTruncated)?;
    let filter_len = decode_u32(input, TxidCorruptReason::ManifestTruncated)?;
    let filter_block_count_u32 = decode_u32(input, TxidCorruptReason::ManifestTruncated)?;

    let storage = if is_indexed {
        let count = u32_to_usize(data_block_count);
        if !(2..=TXID_INDEX_CHUNKS_MAX).contains(&count) || entry_count_u32 < data_block_count {
            return Err(TxidCorruptReason::ManifestTableMeta);
        }
        RawTxidTableStorage::Indexed {
            index_root: root,
            data_block_count,
        }
    } else {
        if data_block_count != 1 {
            return Err(TxidCorruptReason::ManifestTableMeta);
        }
        RawTxidTableStorage::SingleBlock { root }
    };
    let Some(entry_count) = std::num::NonZeroU32::new(entry_count_u32) else {
        return Err(TxidCorruptReason::ManifestTableMeta);
    };
    let max_entries = u64::from(data_block_count) * usize_to_u64(TXID_DATA_KEYS_MAX);
    let valid_entries = u32_to_usize(entry_count_u32) <= TXID_TABLE_KEYS_MAX
        && u64::from(entry_count_u32) <= max_entries;
    let valid_keys = if entry_count_u32 == 1 {
        min_key == max_key && min_tx_num == max_tx_num && min_tx_num == min_key.tx_num().get()
    } else if unique_tx_nums {
        min_key < max_key
            && max_tx_num
                .checked_sub(min_tx_num)
                .is_some_and(|span| span >= u64::from(entry_count_u32 - 1))
    } else {
        min_key < max_key && min_tx_num <= max_tx_num
    };
    let valid_tx_nums = max_tx_num <= TX_NUM_MAX
        && min_key.tx_num().get() >= min_tx_num
        && min_key.tx_num().get() <= max_tx_num
        && max_key.tx_num().get() >= min_tx_num
        && max_key.tx_num().get() <= max_tx_num;
    let filter_block_count = u32_to_usize(filter_block_count_u32);
    let valid_filter =
        crate::utxo_forest::is_valid_filter_grid_layout(filter_len, filter_block_count);
    if !valid_entries || !valid_keys || !valid_tx_nums || !valid_filter {
        return Err(TxidCorruptReason::ManifestTableMeta);
    }
    let mut filter_blocks = Vec::with_capacity(filter_block_count);
    for _ in 0..filter_block_count {
        let pointer = decode_block_pointer(
            input,
            TxidCorruptReason::ManifestTruncated,
            TxidCorruptReason::ManifestTableMeta,
        )?;
        filter_blocks.push(pointer);
    }
    Ok(RawTxidTableMeta {
        id,
        storage,
        entry_count,
        min_key,
        max_key,
        min_tx_num,
        max_tx_num,
        filter_len,
        filter_blocks,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TxidManifest {
    next_table_id: u64,
    levels: [std::sync::Arc<Vec<std::sync::Arc<TxidTableMeta>>>; TXID_LSM_LEVELS],
}

impl TxidManifest {
    fn empty() -> TxidManifest {
        TxidManifest {
            next_table_id: 0,
            levels: std::array::from_fn(|_| std::sync::Arc::new(Vec::new())),
        }
    }

    fn table_count(&self) -> usize {
        self.levels.iter().map(|level| level.len()).sum()
    }

    fn level_keys(&self, level: usize) -> usize {
        assert!(level < TXID_LSM_LEVELS);
        self.levels[level].iter().fold(0usize, |acc, meta| {
            acc.saturating_add(u32_to_usize(meta.entry_count.get()))
        })
    }

    fn encode_payload(&self) -> Result<Vec<u8>, TxidError> {
        let mut out = Vec::new();
        out.extend_from_slice(&TXID_MANIFEST_MAGIC);
        TXID_GRID_VERSION.encode(&mut out);
        self.next_table_id.encode(&mut out);
        usize_to_u32(TXID_LSM_LEVELS).encode(&mut out);
        for (level_index, level) in self.levels.iter().enumerate() {
            if level_index >= 1 {
                assert!(level.is_sorted_by(|a, b| a.max_key < b.min_key));
            }
            usize_to_u32(level.len()).encode(&mut out);
            for table in level.iter() {
                assert!(table.id < self.next_table_id);
                table.encode_record(&mut out)?;
            }
        }
        Ok(out)
    }
}

fn write_manifest_to_grid<G: GridWriter>(
    grid: &mut G,
    payload: &[u8],
) -> Result<(crate::grid::BlockPointer, Vec<crate::grid::BlockPointer>), TxidError> {
    assert!(!payload.is_empty());
    if payload.len() <= crate::grid::BLOCK_PAYLOAD_MAX {
        let pointer = grid.write_block(crate::grid::UserBlockKind::Manifest, payload)?;
        return Ok((pointer, vec![pointer]));
    }
    let chunk_count = payload.len().div_ceil(TXID_MANIFEST_CHUNK_DATA_MAX);
    if chunk_count > TXID_MANIFEST_INDEX_CHUNKS_MAX {
        return Err(TxidError::ManifestTooLarge);
    }
    let chunk_count_u32 = usize_to_u32(chunk_count);
    let mut chunk_pointers = Vec::with_capacity(chunk_count);
    let mut all_blocks = Vec::with_capacity(chunk_count + 1);
    for (chunk_index, slice) in payload.chunks(TXID_MANIFEST_CHUNK_DATA_MAX).enumerate() {
        let mut block = Vec::with_capacity(TXID_MANIFEST_CHUNK_HEADER_SIZE + slice.len());
        block.extend_from_slice(&TXID_MANIFEST_CHUNK_MAGIC);
        TXID_GRID_VERSION.encode(&mut block);
        usize_to_u32(chunk_index).encode(&mut block);
        chunk_count_u32.encode(&mut block);
        block.extend_from_slice(slice);
        let pointer = grid.write_block(crate::grid::UserBlockKind::Manifest, &block)?;
        chunk_pointers.push(pointer);
        all_blocks.push(pointer);
    }
    let payload_len_u32 = u32::try_from(payload.len()).map_err(|_| TxidError::ManifestTooLarge)?;
    let mut index_block = Vec::with_capacity(
        TXID_MANIFEST_INDEX_HEADER_SIZE + chunk_pointers.len() * crate::grid::BLOCK_POINTER_SIZE,
    );
    index_block.extend_from_slice(&TXID_MANIFEST_INDEX_MAGIC);
    TXID_GRID_VERSION.encode(&mut index_block);
    chunk_count_u32.encode(&mut index_block);
    payload_len_u32.encode(&mut index_block);
    0u32.encode(&mut index_block);
    for &pointer in &chunk_pointers {
        encode_block_pointer(pointer, &mut index_block);
    }
    let root = grid.write_block(crate::grid::UserBlockKind::Manifest, &index_block)?;
    all_blocks.push(root);
    Ok((root, all_blocks))
}

#[cfg(test)]
fn read_manifest_payload_from_grid<G: GridReader + Sync>(
    grid: &G,
    root: crate::grid::BlockPointer,
) -> Result<(Vec<u8>, Vec<crate::grid::BlockPointer>), TxidError> {
    read_manifest_payload_from_grid_into(grid, root, &mut crate::grid::RunScratch::new())
}

fn read_manifest_payload_from_grid_into<G: GridReader + Sync>(
    grid: &G,
    root: crate::grid::BlockPointer,
    scratch: &mut crate::grid::RunScratch,
) -> Result<(Vec<u8>, Vec<crate::grid::BlockPointer>), TxidError> {
    let raw = scratch
        .read_block(grid, root, crate::grid::UserBlockKind::Manifest)?
        .to_vec();
    if raw.len() < 4 {
        return Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader));
    }
    if raw[0..4] == TXID_MANIFEST_MAGIC {
        return Ok((raw, vec![root]));
    }
    if raw[0..4] != TXID_MANIFEST_INDEX_MAGIC {
        return Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader));
    }
    let mut input = &raw[4..];
    let version = decode_u32(&mut input, TxidCorruptReason::ManifestHeader)?;
    let chunk_count = u32_to_usize(decode_u32(&mut input, TxidCorruptReason::ManifestHeader)?);
    let payload_len = u32_to_usize(decode_u32(&mut input, TxidCorruptReason::ManifestHeader)?);
    let reserved = decode_u32(&mut input, TxidCorruptReason::ManifestHeader)?;
    if version != TXID_GRID_VERSION
        || reserved != 0
        || !(2..=TXID_MANIFEST_INDEX_CHUNKS_MAX).contains(&chunk_count)
        || payload_len <= crate::grid::BLOCK_PAYLOAD_MAX
        || input.len() != chunk_count * crate::grid::BLOCK_POINTER_SIZE
    {
        return Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader));
    }
    let min_payload_len = (chunk_count - 1) * TXID_MANIFEST_CHUNK_DATA_MAX + 1;
    let max_payload_len = chunk_count * TXID_MANIFEST_CHUNK_DATA_MAX;
    if !(min_payload_len..=max_payload_len).contains(&payload_len) {
        return Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader));
    }
    let mut chunk_pointers = Vec::with_capacity(chunk_count);
    for _ in 0..chunk_count {
        chunk_pointers.push(decode_block_pointer(
            &mut input,
            TxidCorruptReason::ManifestTruncated,
            TxidCorruptReason::ManifestHeader,
        )?);
    }
    let mut payload = Vec::with_capacity(payload_len.min(TXID_MANIFEST_CHUNK_DATA_MAX * 4));
    let mut all_blocks = Vec::with_capacity(chunk_count + 1);
    let chunks = crate::utxo_forest::read_manifest_chunks(grid, &chunk_pointers, scratch);
    for (chunk_index, (&pointer, chunk_raw)) in chunk_pointers.iter().zip(chunks).enumerate() {
        let chunk_raw = chunk_raw?;
        let Some((header, data)) = chunk_raw.split_at_checked(TXID_MANIFEST_CHUNK_HEADER_SIZE)
        else {
            return Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader));
        };
        if header[0..4] != TXID_MANIFEST_CHUNK_MAGIC
            || u32::from_le_bytes(read_array(&header[4..8])) != TXID_GRID_VERSION
            || u32_to_usize(u32::from_le_bytes(read_array(&header[8..12]))) != chunk_index
            || u32_to_usize(u32::from_le_bytes(read_array(&header[12..16]))) != chunk_count
        {
            return Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader));
        }
        let is_last = chunk_index + 1 == chunk_count;
        if (!is_last && data.len() != TXID_MANIFEST_CHUNK_DATA_MAX) || (is_last && data.is_empty())
        {
            return Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader));
        }
        payload.extend_from_slice(data);
        all_blocks.push(pointer);
    }
    if payload.len() != payload_len {
        return Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader));
    }
    all_blocks.push(root);
    Ok((payload, all_blocks))
}

fn decode_raw_levels(
    input: &mut &[u8],
    next_table_id: u64,
    unique_tx_nums: bool,
    levels: &mut [Vec<RawTxidTableMeta>; TXID_LSM_LEVELS],
) -> Result<(), TxidCorruptReason> {
    let mut seen_ids = std::collections::BTreeSet::new();
    for (level_index, level) in levels.iter_mut().enumerate() {
        let table_count = decode_u32(input, TxidCorruptReason::ManifestTruncated)?;
        let mut prev_max: Option<TxidKey> = None;
        for _ in 0..table_count {
            let raw = decode_raw_table_meta_with_multiplicity(input, unique_tx_nums)?;
            if raw.id >= next_table_id || !seen_ids.insert(raw.id) {
                return Err(TxidCorruptReason::ManifestTableMeta);
            }
            if level_index >= 1
                && let Some(previous) = prev_max
                && previous >= raw.min_key
            {
                return Err(TxidCorruptReason::ManifestLevelOrder);
            }
            prev_max = Some(raw.max_key);
            level.push(raw);
        }
    }
    if !input.is_empty() {
        return Err(TxidCorruptReason::ManifestTrailingBytes);
    }
    if levels.iter().all(Vec::is_empty) {
        return Err(TxidCorruptReason::ManifestHeader);
    }
    Ok(())
}

fn plan_manifest_reads(
    levels: &[Vec<RawTxidTableMeta>; TXID_LSM_LEVELS],
) -> Vec<crate::grid::BlockRead> {
    let mut reads = Vec::new();
    for raw in levels.iter().flatten() {
        if let RawTxidTableStorage::Indexed { index_root, .. } = raw.storage {
            reads.push(crate::grid::BlockRead {
                pointer: index_root,
                kind: crate::grid::UserBlockKind::TableIndex,
            });
        }
        reads.extend(crate::utxo_forest::filter_block_reads(&raw.filter_blocks));
    }
    reads
}

fn decode_table_storage(
    raw: &RawTxidTableMeta,
    payloads: &mut impl Iterator<Item = Result<Vec<u8>, crate::grid::GridError>>,
) -> Result<TxidTableStorage, TxidError> {
    match raw.storage {
        RawTxidTableStorage::SingleBlock { root } => Ok(TxidTableStorage::SingleBlock { root }),
        RawTxidTableStorage::Indexed {
            index_root,
            data_block_count,
        } => {
            let raw_index = payloads.next().expect("index root has a planned read")?;
            let index = decode_index_block(&raw_index).map_err(TxidError::Corrupt)?;
            if index.chunks.len() != u32_to_usize(data_block_count)
                || index.entry_count != raw.entry_count.get()
                || index.max_key != raw.max_key
            {
                return Err(TxidError::Corrupt(TxidCorruptReason::IndexBlockHeader));
            }
            if index.chunks[0].first_key != raw.min_key {
                return Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder));
            }
            Ok(TxidTableStorage::Indexed {
                index_root,
                chunks: index.chunks,
            })
        }
    }
}

#[cfg(test)]
fn load_manifest_from_grid<G: GridReader + Sync>(
    grid: &G,
) -> Result<(TxidManifest, Vec<crate::grid::BlockPointer>), TxidError> {
    load_manifest_from_grid_with_multiplicity(grid, true)
}

fn load_manifest_from_grid_with_multiplicity<G: GridReader + Sync>(
    grid: &G,
    unique_tx_nums: bool,
) -> Result<(TxidManifest, Vec<crate::grid::BlockPointer>), TxidError> {
    let Some(root) = grid.user_root() else {
        return Ok((TxidManifest::empty(), Vec::new()));
    };
    let mut scratch = crate::grid::RunScratch::new();
    let (payload, manifest_blocks) =
        read_manifest_payload_from_grid_into(grid, root, &mut scratch)?;
    let mut input = payload.as_slice();
    let Some((magic, rest)) = input.split_at_checked(4) else {
        return Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader));
    };
    input = rest;
    if magic != TXID_MANIFEST_MAGIC {
        return Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader));
    }
    let version = decode_u32(&mut input, TxidCorruptReason::ManifestHeader)?;
    let next_table_id = decode_u64(&mut input, TxidCorruptReason::ManifestHeader)?;
    let level_count = u32_to_usize(decode_u32(&mut input, TxidCorruptReason::ManifestHeader)?);
    if version != TXID_GRID_VERSION || level_count != TXID_LSM_LEVELS {
        return Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader));
    }
    let mut raw_levels: [Vec<RawTxidTableMeta>; TXID_LSM_LEVELS] =
        std::array::from_fn(|_| Vec::new());
    let decoded = decode_raw_levels(&mut input, next_table_id, unique_tx_nums, &mut raw_levels);

    let reads = plan_manifest_reads(&raw_levels);
    let mut payloads = crate::utxo_forest::read_manifest_blocks(grid, &reads, &mut scratch);

    let mut levels: [Vec<std::sync::Arc<TxidTableMeta>>; TXID_LSM_LEVELS] =
        std::array::from_fn(|_| Vec::new());
    for (level, raw_level) in levels.iter_mut().zip(raw_levels) {
        level.reserve(raw_level.len());
        for raw in raw_level {
            let storage = decode_table_storage(&raw, &mut payloads)?;
            let filter = crate::utxo_forest::decode_filter_payloads(
                raw.filter_len,
                raw.filter_blocks.len(),
                &mut payloads,
            )?;
            level.push(std::sync::Arc::new(TxidTableMeta {
                id: raw.id,
                storage,
                entry_count: raw.entry_count,
                min_key: raw.min_key,
                max_key: raw.max_key,
                min_tx_num: raw.min_tx_num,
                max_tx_num: raw.max_tx_num,
                filter_len: raw.filter_len,
                filter_blocks: raw.filter_blocks,
                filter,
            }));
        }
    }
    decoded.map_err(TxidError::Corrupt)?;
    Ok((
        TxidManifest {
            next_table_id,
            levels: levels.map(std::sync::Arc::new),
        },
        manifest_blocks,
    ))
}

#[cfg(test)]
fn write_table_to_grid<G: GridWriter>(
    grid: &mut G,
    id: u64,
    keys: &[TxidKey],
) -> Result<std::sync::Arc<TxidTableMeta>, TxidError> {
    write_table_to_grid_with_multiplicity(grid, id, keys, true)
}

fn write_table_to_grid_with_multiplicity<G: GridWriter>(
    grid: &mut G,
    id: u64,
    keys: &[TxidKey],
    unique_tx_nums: bool,
) -> Result<std::sync::Arc<TxidTableMeta>, TxidError> {
    assert!(!keys.is_empty());
    assert!(keys.len() <= TXID_TABLE_KEYS_MAX);
    let mut min_tx_num = u64::MAX;
    let mut max_tx_num = 0u64;
    let mut prefix_hashes =
        crate::utxo_forest::OrderedPrefixFilterKeys::with_capacity(if unique_tx_nums {
            keys.len()
        } else {
            0
        });
    let mut prev: Option<TxidKey> = None;
    for &key in keys {
        if let Some(previous) = prev {
            assert!(previous < key);
        }
        let tx_num = key.tx_num().get();
        min_tx_num = min_tx_num.min(tx_num);
        max_tx_num = max_tx_num.max(tx_num);
        prefix_hashes.push_le_bytes(key.prefix());
        prev = Some(key);
    }
    let prefix_hashes = prefix_hashes.finish();
    assert!(!prefix_hashes.is_empty());
    assert!(prefix_hashes.len() <= keys.len());
    assert!(min_tx_num <= max_tx_num);
    if unique_tx_nums && max_tx_num - min_tx_num < usize_to_u64(keys.len() - 1) {
        return Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder));
    }
    let min_key = *keys.first().expect("keys non-empty");
    let max_key = *keys.last().expect("keys non-empty");
    let filter = crate::utxo_forest::BinaryFuse8::build_unique(&prefix_hashes)?;
    drop(prefix_hashes);
    assert!(!filter.is_empty());
    assert!(filter.contains(min_key.prefix_u64()));
    assert!(filter.contains(max_key.prefix_u64()));
    let (filter_len, filter_blocks) = crate::utxo_forest::write_filter_to_grid(grid, &filter)?;
    let entry_count = std::num::NonZeroU32::new(usize_to_u32(keys.len()))
        .expect("non-empty keys count is nonzero");

    let storage = if keys.len() <= TXID_DATA_KEYS_MAX {
        let payload = encode_data_block(keys);
        let pointers =
            grid.write_blocks(&[(crate::grid::UserBlockKind::TableData, payload.as_slice())])?;
        assert_eq!(pointers.len(), 1);
        TxidTableStorage::SingleBlock { root: pointers[0] }
    } else {
        let chunk_count = keys.len().div_ceil(TXID_DATA_KEYS_MAX);
        assert!(chunk_count >= 2);
        assert!(chunk_count <= TXID_INDEX_CHUNKS_MAX);
        let mut chunks = Vec::with_capacity(chunk_count);
        let batch_keys_max = TXID_DATA_KEYS_MAX * crate::grid::WRITE_BATCH_BLOCKS_MAX;
        let mut encoded_blocks = [const { Vec::new() }; crate::grid::WRITE_BATCH_BLOCKS_MAX];
        for group in keys.chunks(batch_keys_max) {
            let slices = group.chunks(TXID_DATA_KEYS_MAX);
            let batch_len = slices.len();
            assert!(batch_len >= 1);
            assert!(batch_len <= crate::grid::WRITE_BATCH_BLOCKS_MAX);
            for (slice, payload) in slices.clone().zip(encoded_blocks.iter_mut()) {
                encode_data_block_into(slice, payload);
            }
            let batch: [(crate::grid::UserBlockKind, &[u8]); crate::grid::WRITE_BATCH_BLOCKS_MAX] =
                std::array::from_fn(|index| {
                    (
                        crate::grid::UserBlockKind::TableData,
                        encoded_blocks[index].as_slice(),
                    )
                });
            let pointers = grid.write_blocks(&batch[..batch_len])?;
            assert_eq!(pointers.len(), batch_len);
            for (slice, pointer) in slices.zip(pointers) {
                chunks.push(TxidIndexEntry {
                    first_key: slice[0],
                    pointer,
                });
            }
        }
        assert_eq!(chunks.len(), chunk_count);
        let index = TxidIndexBlock {
            entry_count: entry_count.get(),
            max_key,
            chunks,
        };
        let index_payload = encode_index_block(&index);
        let index_pointers = grid.write_blocks(&[(
            crate::grid::UserBlockKind::TableIndex,
            index_payload.as_slice(),
        )])?;
        assert_eq!(index_pointers.len(), 1);
        TxidTableStorage::Indexed {
            index_root: index_pointers[0],
            chunks: index.chunks,
        }
    };

    Ok(std::sync::Arc::new(TxidTableMeta {
        id,
        storage,
        entry_count,
        min_key,
        max_key,
        min_tx_num,
        max_tx_num,
        filter_len,
        filter_blocks,
        filter,
    }))
}

fn collect_table_block_addresses(meta: &TxidTableMeta, out: &mut Vec<crate::grid::BlockAddress>) {
    match &meta.storage {
        TxidTableStorage::SingleBlock { root } => {
            out.push(root.address);
        }
        TxidTableStorage::Indexed { index_root, chunks } => {
            out.push(index_root.address);
            for chunk in chunks {
                out.push(chunk.pointer.address);
            }
        }
    }
    for pointer in &meta.filter_blocks {
        out.push(pointer.address);
    }
}

enum TableCursorChunks<'a> {
    Single([TxidIndexEntry; 1]),
    Indexed(&'a [TxidIndexEntry]),
}

impl TableCursorChunks<'_> {
    fn as_slice(&self) -> &[TxidIndexEntry] {
        match self {
            TableCursorChunks::Single(entries) => entries,
            TableCursorChunks::Indexed(entries) => entries,
        }
    }
}

struct TableKeyCursor<'a> {
    meta: &'a TxidTableMeta,
    chunks: TableCursorChunks<'a>,
    next_chunk: usize,
    pending_payloads: std::vec::IntoIter<Vec<u8>>,
    current_block: Vec<u8>,
    next_key_offset: usize,
    remaining_entries: usize,
    min_tx_num: TxNum,
    max_tx_num: TxNum,
}

impl<'a> TableKeyCursor<'a> {
    fn open(
        meta: &'a TxidTableMeta,
        release_addresses: &mut Vec<crate::grid::BlockAddress>,
    ) -> Self {
        let chunks = match &meta.storage {
            TxidTableStorage::SingleBlock { root } => TableCursorChunks::Single([TxidIndexEntry {
                first_key: meta.min_key,
                pointer: *root,
            }]),
            TxidTableStorage::Indexed { chunks, .. } => TableCursorChunks::Indexed(chunks),
        };
        let chunk_slice = chunks.as_slice();
        assert!(!chunk_slice.is_empty());
        assert_eq!(chunk_slice[0].first_key, meta.min_key);
        collect_table_block_addresses(meta, release_addresses);
        Self {
            meta,
            chunks,
            next_chunk: 0,
            pending_payloads: Vec::new().into_iter(),
            current_block: Vec::new(),
            next_key_offset: 0,
            remaining_entries: u32_to_usize(meta.entry_count.get()),
            min_tx_num: meta.min_key.tx_num(),
            max_tx_num: meta.min_key.tx_num(),
        }
    }

    fn next_key<G: GridReader>(
        &mut self,
        grid: &G,
        scratch: &mut crate::grid::RunScratch,
    ) -> Result<Option<TxidKey>, TxidError> {
        let unread = &self.current_block[self.next_key_offset..];
        if let Some(raw) = unread.first_chunk() {
            self.next_key_offset += TXID_KEY_BYTES;
            return Ok(Some(TxidKey::from_bytes(*raw)));
        }
        assert!(unread.is_empty());
        let chunk_slice = self.chunks.as_slice();
        if self.next_chunk >= chunk_slice.len() {
            assert_eq!(self.pending_payloads.len(), 0);
            assert_eq!(self.remaining_entries, 0);
            return Ok(None);
        }
        if self.pending_payloads.len() == 0 {
            let batch_end =
                (self.next_chunk + crate::grid::GRID_IO_BATCH_BLOCKS_MAX).min(chunk_slice.len());
            let batch_len = batch_end - self.next_chunk;
            let mut pointers =
                [chunk_slice[self.next_chunk].pointer; crate::grid::GRID_IO_BATCH_BLOCKS_MAX];
            for (slot, chunk) in pointers
                .iter_mut()
                .zip(&chunk_slice[self.next_chunk..batch_end])
            {
                *slot = chunk.pointer;
            }
            let batch = &pointers[..batch_len];
            let payloads =
                grid.read_blocks_into(batch, crate::grid::UserBlockKind::TableData, scratch)?;
            assert_eq!(payloads.len(), batch.len());
            self.pending_payloads = payloads.into_iter();
        }
        let chunk = chunk_slice[self.next_chunk];
        let raw = self
            .pending_payloads
            .as_slice()
            .first()
            .expect("non-empty batch produces payload");
        let entries = parse_data_block_entries(raw)?;
        let first = TxidKey::from_bytes(entries[0]);
        if first != chunk.first_key {
            return Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder));
        }
        let remaining = self
            .remaining_entries
            .checked_sub(entries.len())
            .ok_or(TxidCorruptReason::DataBlockOrder)?;
        let next_chunk = self.next_chunk + 1;
        let remaining_chunks = chunk_slice.len() - next_chunk;
        if !(remaining_chunks..=remaining_chunks * TXID_DATA_KEYS_MAX).contains(&remaining) {
            return Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder));
        }
        let mut last = first;
        let mut min_tx_num = self.min_tx_num.min(first.tx_num());
        let mut max_tx_num = self.max_tx_num.max(first.tx_num());
        for &entry in &entries[1..] {
            let key = TxidKey::from_bytes(entry);
            if last >= key {
                return Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder));
            }
            let tx_num = key.tx_num();
            min_tx_num = min_tx_num.min(tx_num);
            max_tx_num = max_tx_num.max(tx_num);
            last = key;
        }
        if let Some(next) = chunk_slice.get(next_chunk) {
            if last >= next.first_key
                || min_tx_num.get() < self.meta.min_tx_num
                || max_tx_num.get() > self.meta.max_tx_num
            {
                return Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder));
            }
        } else if last != self.meta.max_key
            || min_tx_num.get() != self.meta.min_tx_num
            || max_tx_num.get() != self.meta.max_tx_num
        {
            return Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder));
        }
        self.min_tx_num = min_tx_num;
        self.max_tx_num = max_tx_num;
        self.remaining_entries = remaining;
        self.next_chunk = next_chunk;
        self.current_block = self.pending_payloads.next().expect("validated payload");
        self.next_key_offset = TXID_DATA_HEADER_SIZE + TXID_KEY_BYTES;
        assert!(self.pending_payloads.len() <= remaining_chunks);
        Ok(Some(first))
    }
}

fn read_table_keys_and_blocks<G: GridReader>(
    grid: &G,
    meta: &TxidTableMeta,
) -> Result<(Vec<TxidKey>, Vec<crate::grid::BlockAddress>), TxidError> {
    let mut keys = Vec::with_capacity(u32_to_usize(meta.entry_count.get()));
    let mut blocks = Vec::new();
    let mut read_scratch = crate::grid::RunScratch::new();
    let mut cursor = TableKeyCursor::open(meta, &mut blocks);
    while let Some(key) = cursor.next_key(grid, &mut read_scratch)? {
        keys.push(key);
    }
    assert_eq!(keys.len(), u32_to_usize(meta.entry_count.get()));
    Ok((keys, blocks))
}

fn scan_data_block_for_prefix(
    entries: &[[u8; TXID_KEY_BYTES]],
    prefix: [u8; TXID_PREFIX_BYTES],
    candidates_max: usize,
    out: &mut Vec<TxNum>,
) -> Result<(), TxidError> {
    assert!(candidates_max >= 1);
    assert!(!entries.is_empty());
    assert!(entries.len() <= TXID_DATA_KEYS_MAX);
    let low = TxidKey::prefix_min(prefix);
    let start = entries.partition_point(|raw| raw < low.as_bytes());
    let (below, rest) = entries.split_at(start);
    let mut prev = below.last();
    for raw in rest {
        if let Some(previous) = prev
            && previous >= raw
        {
            return Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder));
        }
        prev = Some(raw);
        let key = TxidKey::from_bytes(*raw);
        if key.prefix() != prefix {
            break;
        }
        if out.len() >= candidates_max {
            return Err(TxidError::TooManyCandidates);
        }
        out.push(key.tx_num());
    }
    Ok(())
}

fn collect_overlapping_table_pointers(
    meta: &TxidTableMeta,
    prefix: [u8; TXID_PREFIX_BYTES],
    out: &mut Vec<crate::grid::BlockPointer>,
) {
    assert!(meta.overlaps_prefix(prefix));
    let prefix_u64 = u64::from_le_bytes(prefix);
    if !meta.filter.contains(prefix_u64) {
        return;
    }
    let low = TxidKey::prefix_min(prefix);
    let high = TxidKey::prefix_max(prefix);
    match &meta.storage {
        TxidTableStorage::SingleBlock { root } => {
            out.push(*root);
        }
        TxidTableStorage::Indexed { chunks, .. } => {
            assert!(chunks.len() >= 2);
            assert!(chunks.len() <= TXID_INDEX_CHUNKS_MAX);
            assert_eq!(chunks[0].first_key, meta.min_key);
            let first_after_low = chunks.partition_point(|chunk| chunk.first_key <= low);
            let start_chunk = first_after_low.saturating_sub(1);
            let end_chunk = first_after_low
                + chunks[first_after_low..].partition_point(|chunk| chunk.first_key <= high);
            assert!(start_chunk < end_chunk);
            assert!(end_chunk <= chunks.len());
            for chunk in &chunks[start_chunk..end_chunk] {
                out.push(chunk.pointer);
            }
        }
    }
}

fn scan_candidate_blocks_for_prefix<G: GridBlockReader>(
    grid: &G,
    pointers: &[crate::grid::BlockPointer],
    prefix: [u8; TXID_PREFIX_BYTES],
    candidates_max: usize,
    out: &mut Vec<TxNum>,
    read_scratch: &mut Option<crate::grid::RunScratch>,
) -> Result<(), TxidError> {
    assert!(candidates_max >= 1);
    assert!(!pointers.is_empty());
    match pointers {
        [] => unreachable!("candidate pointer list is non-empty"),
        [pointer] => {
            let mut single_buf;
            let raw = if let Some(scratch) = read_scratch.as_mut() {
                scratch.read_block(grid, *pointer, crate::grid::UserBlockKind::TableData)?
            } else {
                single_buf = crate::storage::AlignedSectorBuf::new(crate::grid::BLOCK_SECTORS);
                grid.read_block_into(
                    *pointer,
                    crate::grid::UserBlockKind::TableData,
                    &mut single_buf,
                )?
            };
            let entries = parse_data_block_entries(raw).map_err(TxidError::Corrupt)?;
            scan_data_block_for_prefix(entries, prefix, candidates_max, out)?;
        }
        [_, _, ..] => {
            let scratch = read_scratch.get_or_insert_with(crate::grid::RunScratch::new);
            for batch in pointers.chunks(crate::grid::GRID_IO_BATCH_BLOCKS_MAX) {
                assert!(!batch.is_empty());
                assert!(batch.len() <= crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
                let payloads =
                    grid.read_blocks_into(batch, crate::grid::UserBlockKind::TableData, scratch)?;
                assert_eq!(payloads.len(), batch.len());
                for raw in &payloads {
                    let entries = parse_data_block_entries(raw).map_err(TxidError::Corrupt)?;
                    scan_data_block_for_prefix(entries, prefix, candidates_max, out)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
fn find_prefix_in_table<G: GridBlockReader>(
    grid: &G,
    meta: &TxidTableMeta,
    prefix: [u8; TXID_PREFIX_BYTES],
    candidates_max: usize,
    out: &mut Vec<TxNum>,
) -> Result<(), TxidError> {
    let mut read_scratch = None;
    find_prefix_in_table_with_scratch(grid, meta, prefix, candidates_max, out, &mut read_scratch)
}

#[cfg(test)]
fn find_prefix_in_table_with_scratch<G: GridBlockReader>(
    grid: &G,
    meta: &TxidTableMeta,
    prefix: [u8; TXID_PREFIX_BYTES],
    candidates_max: usize,
    out: &mut Vec<TxNum>,
    read_scratch: &mut Option<crate::grid::RunScratch>,
) -> Result<(), TxidError> {
    if !meta.overlaps_prefix(prefix) {
        return Ok(());
    }
    find_prefix_in_overlapping_table_with_scratch(
        grid,
        meta,
        prefix,
        candidates_max,
        out,
        read_scratch,
    )
}

#[cfg(test)]
fn find_prefix_in_overlapping_table<G: GridBlockReader>(
    grid: &G,
    meta: &TxidTableMeta,
    prefix: [u8; TXID_PREFIX_BYTES],
    candidates_max: usize,
    out: &mut Vec<TxNum>,
) -> Result<(), TxidError> {
    let mut read_scratch = None;
    find_prefix_in_overlapping_table_with_scratch(
        grid,
        meta,
        prefix,
        candidates_max,
        out,
        &mut read_scratch,
    )
}

#[cfg(test)]
fn find_prefix_in_overlapping_table_with_scratch<G: GridBlockReader>(
    grid: &G,
    meta: &TxidTableMeta,
    prefix: [u8; TXID_PREFIX_BYTES],
    candidates_max: usize,
    out: &mut Vec<TxNum>,
    read_scratch: &mut Option<crate::grid::RunScratch>,
) -> Result<(), TxidError> {
    assert!(candidates_max >= 1);
    assert!(meta.overlaps_prefix(prefix));
    let mut pointers = Vec::new();
    collect_overlapping_table_pointers(meta, prefix, &mut pointers);
    if pointers.is_empty() {
        return Ok(());
    }
    scan_candidate_blocks_for_prefix(grid, &pointers, prefix, candidates_max, out, read_scratch)
}

fn overlapping_dest_range(
    dest_tables: &[std::sync::Arc<TxidTableMeta>],
    min_key: TxidKey,
    max_key: TxidKey,
) -> std::ops::Range<usize> {
    assert!(min_key <= max_key);
    let dest_start = dest_tables.partition_point(|table| table.max_key.prefix() < min_key.prefix());
    let dest_end = dest_tables.partition_point(|table| table.min_key <= max_key);
    assert!(dest_start <= dest_end);
    dest_start..dest_end
}

fn min_overlap_victim(
    source_tables: &[std::sync::Arc<TxidTableMeta>],
    dest_tables: &[std::sync::Arc<TxidTableMeta>],
) -> (usize, std::ops::Range<usize>) {
    assert!(!source_tables.is_empty());
    let groups = source_tables.chunk_by(|a, b| a.min_key.prefix() == b.min_key.prefix());
    let mut best = None;
    let mut index = 0;
    for group in groups {
        let table = &group[0];
        let range = overlapping_dest_range(dest_tables, table.min_key, table.max_key);
        if range.is_empty() {
            return (index, range);
        }
        let entries = dest_tables[range.clone()]
            .iter()
            .map(|table| u64::from(table.entry_count.get()))
            .sum::<u64>();
        if best.as_ref().is_none_or(|(cost, _, _)| entries < *cost) {
            best = Some((entries, index, range));
        }
        index += group.len();
    }
    assert_eq!(index, source_tables.len());
    let (_, index, range) = best.expect("first source table is always a candidate");
    (index, range)
}

fn compact_manifest_once(
    grid: &mut crate::grid::ExternalGrid,
    storage: &mut dyn crate::storage::Storage,
    manifest: &mut TxidManifest,
    config: TxidLsmConfig,
    unique_tx_nums: bool,
    release_addresses: &mut Vec<crate::grid::BlockAddress>,
) -> Result<bool, TxidError> {
    let source_level = if manifest.levels[0].len() >= config.l0_compaction_trigger {
        0
    } else {
        let mut chosen = None;
        for level in 1..TXID_LSM_LAST_LEVEL {
            if manifest.level_keys(level) > config.level_keys_limit(level) {
                chosen = Some(level);
                break;
            }
        }
        let Some(level) = chosen else {
            return Ok(false);
        };
        level
    };
    let dest_level = source_level + 1;
    assert!(dest_level < TXID_LSM_LEVELS);

    let source_tables = &manifest.levels[source_level];
    let dest_tables = &manifest.levels[dest_level];
    let (source_range, dest_range) = if source_level == 0 {
        assert!(!source_tables.is_empty());
        let mut min_key = source_tables[0].min_key;
        let mut max_key = source_tables[0].max_key;
        for meta in &source_tables[1..] {
            min_key = min_key.min(meta.min_key);
            max_key = max_key.max(meta.max_key);
        }
        let dest_range = overlapping_dest_range(dest_tables, min_key, max_key);
        (0..source_tables.len(), dest_range)
    } else {
        let (index, range) = min_overlap_victim(source_tables, dest_tables);
        (index..index + 1, range)
    };

    let table_count = source_range.len() + dest_range.len();
    assert!(table_count >= 1);
    let mut read_scratch = crate::grid::RunScratch::new();
    let mut cursors = Vec::with_capacity(table_count);
    let mut heap = std::collections::BinaryHeap::with_capacity(table_count);
    {
        let reader = grid.as_reader(storage);
        for meta in source_tables[source_range.clone()]
            .iter()
            .chain(&dest_tables[dest_range.clone()])
        {
            let mut cursor = TableKeyCursor::open(meta, release_addresses);
            let first_key = cursor
                .next_key(&reader, &mut read_scratch)?
                .expect("non-empty table yields at least one key");
            let cursor_index = cursors.len();
            cursors.push(cursor);
            heap.push(std::cmp::Reverse((first_key, cursor_index)));
        }
    }

    assert_eq!(cursors.len(), table_count);
    assert_eq!(heap.len(), table_count);
    let mut out_keys = Vec::with_capacity(config.target_table_keys);
    let mut new_dest_tables = Vec::new();
    let mut last_emitted: Option<TxidKey> = None;

    while let Some(std::cmp::Reverse((key, cursor_index))) = heap.pop() {
        if let Some(next_key) =
            cursors[cursor_index].next_key(&grid.as_reader(storage), &mut read_scratch)?
        {
            assert!(key < next_key);
            heap.push(std::cmp::Reverse((next_key, cursor_index)));
        }
        if last_emitted != Some(key) {
            if let Some(previous) = last_emitted {
                assert!(previous < key);
            }
            last_emitted = Some(key);
            out_keys.push(key);
        }
        if out_keys.len() == config.target_table_keys || (heap.is_empty() && !out_keys.is_empty()) {
            let id = manifest.next_table_id;
            manifest.next_table_id = id.checked_add(1).ok_or(TxidError::ManifestTooLarge)?;
            let mut writer = grid.as_writer(storage);
            new_dest_tables.push(write_table_to_grid_with_multiplicity(
                &mut writer,
                id,
                &out_keys,
                unique_tx_nums,
            )?);
            out_keys.clear();
        }
    }
    assert!(out_keys.is_empty());
    assert!(!new_dest_tables.is_empty());
    for cursor in &cursors {
        assert_eq!(cursor.next_chunk, cursor.chunks.as_slice().len());
        assert_eq!(cursor.pending_payloads.len(), 0);
        assert_eq!(cursor.next_key_offset, cursor.current_block.len());
    }

    std::sync::Arc::make_mut(&mut manifest.levels[source_level]).drain(source_range);
    std::sync::Arc::make_mut(&mut manifest.levels[dest_level]).splice(dest_range, new_dest_tables);
    assert!(manifest.levels[dest_level].is_sorted_by(|a, b| a.max_key < b.min_key));
    Ok(true)
}

#[must_use]
#[derive(Debug)]
pub(crate) struct PreparedTxidUpdate {
    prepared_grid: crate::grid::PreparedGridCheckpoint,
    next_manifest: TxidManifest,
    new_manifest_blocks: Vec<crate::grid::BlockPointer>,
}

impl PreparedTxidUpdate {
    pub(crate) fn grid_checkpoint(&self) -> &crate::grid::GridCheckpoint {
        self.prepared_grid.checkpoint()
    }
}

fn find_candidates_with_reader<G: GridBlockReader>(
    manifest: &TxidManifest,
    reader: &G,
    prefix: [u8; TXID_PREFIX_BYTES],
    candidates_max: usize,
) -> Result<Vec<TxNum>, TxidError> {
    assert!(candidates_max >= 1);
    let mut pointers = Vec::new();
    for meta in manifest.levels[0].iter() {
        if meta.overlaps_prefix(prefix) {
            collect_overlapping_table_pointers(meta, prefix, &mut pointers);
        }
    }
    let low = TxidKey::prefix_min(prefix);
    let high = TxidKey::prefix_max(prefix);
    for level in &manifest.levels[1..] {
        let start = level.partition_point(|table| table.max_key < low);
        for meta in &level[start..] {
            if meta.min_key > high {
                break;
            }
            collect_overlapping_table_pointers(meta, prefix, &mut pointers);
        }
    }
    if pointers.is_empty() {
        return Ok(Vec::new());
    }
    pointers.sort_unstable_by_key(|pointer| pointer.address);
    let mut candidates = Vec::new();
    let mut read_scratch = None;
    scan_candidate_blocks_for_prefix(
        reader,
        &pointers,
        prefix,
        candidates_max,
        &mut candidates,
        &mut read_scratch,
    )?;
    candidates.sort_unstable();
    candidates.dedup();
    Ok(candidates)
}

#[derive(Debug)]
pub(crate) struct TxidLsmReadPlan {
    manifest: TxidManifest,
    reader: crate::grid::OwnedGridBlockReader,
}

impl TxidLsmReadPlan {
    pub(crate) fn find_candidates_with_limit(
        &self,
        prefix: [u8; TXID_PREFIX_BYTES],
        candidates_max: usize,
    ) -> Result<Vec<TxNum>, TxidError> {
        find_candidates_with_reader(&self.manifest, &self.reader, prefix, candidates_max)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TxidLsm {
    grid: crate::grid::ExternalGrid,
    manifest: TxidManifest,
    manifest_blocks: Vec<crate::grid::BlockPointer>,
    config: TxidLsmConfig,
    unique_tx_nums: bool,
    has_pending_checkpoint: bool,
}

impl TxidLsm {
    pub(crate) fn new_empty(
        file: crate::storage::FileId,
        block_count_max: u64,
        config: TxidLsmConfig,
    ) -> TxidLsm {
        assert!(config.is_valid());
        assert!(block_count_max >= crate::grid::GRID_BLOCKS_MIN);
        assert!(block_count_max <= crate::grid::GRID_BLOCKS_MAX);
        assert!(
            crate::grid::free_set_chunk_count(block_count_max) <= TXID_GRID_FREE_SET_POINTERS_MAX
        );
        TxidLsm {
            grid: crate::grid::ExternalGrid::new_empty(file, block_count_max),
            manifest: TxidManifest::empty(),
            manifest_blocks: Vec::new(),
            config,
            unique_tx_nums: file != crate::storage::FileId::ElectrumGrid,
            has_pending_checkpoint: false,
        }
    }

    pub(crate) fn open(
        storage: &dyn crate::storage::Storage,
        file: crate::storage::FileId,
        checkpoint: &crate::grid::GridCheckpoint,
        config: TxidLsmConfig,
    ) -> Result<TxidLsm, TxidError> {
        assert!(config.is_valid());
        assert!(checkpoint.free_set_pointers.len() <= TXID_GRID_FREE_SET_POINTERS_MAX);
        let unique_tx_nums = file != crate::storage::FileId::ElectrumGrid;
        let grid = crate::grid::ExternalGrid::open(storage, file, checkpoint)?;
        let (manifest, manifest_blocks) =
            load_manifest_from_grid_with_multiplicity(&grid.as_reader(storage), unique_tx_nums)?;
        assert_eq!(manifest.table_count() == 0, manifest_blocks.is_empty());
        Ok(TxidLsm {
            grid,
            manifest,
            manifest_blocks,
            config,
            unique_tx_nums,
            has_pending_checkpoint: false,
        })
    }

    pub(crate) fn needs_recovery(&self) -> bool {
        self.grid.needs_recovery()
    }

    pub(crate) fn tx_num_bounds(&self) -> Option<(u64, u64)> {
        let mut min_tx_num = u64::MAX;
        let mut max_tx_num = 0u64;
        let mut found = false;
        for level in &self.manifest.levels {
            for table in level.iter() {
                min_tx_num = min_tx_num.min(table.min_tx_num);
                max_tx_num = max_tx_num.max(table.max_tx_num);
                found = true;
            }
        }
        found.then_some((min_tx_num, max_tx_num))
    }

    pub(crate) fn mark_needs_recovery(&mut self) {
        self.has_pending_checkpoint = false;
        self.grid.mark_needs_recovery();
    }

    pub(crate) fn rollback_prepared(&mut self) {
        if self.has_pending_checkpoint {
            self.has_pending_checkpoint = false;
            self.grid.rollback();
        }
    }

    pub(crate) fn read_plan(
        &self,
        reader: std::sync::Arc<dyn crate::storage::SectorReader>,
    ) -> TxidLsmReadPlan {
        assert!(!self.grid.needs_recovery());
        let reader = self.grid.block_reader_with_sector_reader(reader);
        TxidLsmReadPlan {
            manifest: self.manifest.clone(),
            reader,
        }
    }

    #[cfg(test)]
    pub(crate) fn find_candidates(
        &self,
        storage: &dyn crate::storage::Storage,
        prefix: [u8; TXID_PREFIX_BYTES],
    ) -> Result<Vec<TxNum>, TxidError> {
        self.find_candidates_with_limit(storage, prefix, TXID_PREFIX_CANDIDATES_MAX)
    }

    pub(crate) fn find_candidates_with_limit(
        &self,
        storage: &dyn crate::storage::Storage,
        prefix: [u8; TXID_PREFIX_BYTES],
        candidates_max: usize,
    ) -> Result<Vec<TxNum>, TxidError> {
        if self.grid.needs_recovery() {
            return Err(TxidError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            ));
        }
        let reader = self.grid.as_reader(storage);
        find_candidates_with_reader(&self.manifest, &reader, prefix, candidates_max)
    }

    fn prepare_update(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        build: impl FnOnce(
            &mut crate::grid::ExternalGrid,
            &mut dyn crate::storage::Storage,
            &mut TxidManifest,
            &mut Vec<crate::grid::BlockAddress>,
        ) -> Result<(), TxidError>,
    ) -> Result<PreparedTxidUpdate, TxidError> {
        if self.grid.needs_recovery() {
            return Err(TxidError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            ));
        }
        assert!(!self.has_pending_checkpoint);

        let mut next_manifest = self.manifest.clone();
        let mut release_addresses = Vec::new();

        let outcome = (|| -> Result<
            (
                Option<crate::grid::BlockPointer>,
                Vec<crate::grid::BlockPointer>,
            ),
            TxidError,
        > {
            build(
                &mut self.grid,
                storage,
                &mut next_manifest,
                &mut release_addresses,
            )?;

            if next_manifest.table_count() == 0 {
                return Ok((None, Vec::new()));
            }
            let manifest_payload = next_manifest.encode_payload()?;
            let mut writer = self.grid.as_writer(storage);
            let (root, blocks) = write_manifest_to_grid(&mut writer, &manifest_payload)?;
            Ok((Some(root), blocks))
        })();

        let (new_manifest_root, new_manifest_blocks) = match outcome {
            Ok(result) => result,
            Err(error) => {
                self.grid.rollback();
                return Err(error);
            }
        };

        for old_ptr in &self.manifest_blocks {
            release_addresses.push(old_ptr.address);
        }
        let mut seen_release = std::collections::BTreeSet::new();
        for address in release_addresses {
            if seen_release.insert(address) {
                self.grid.release_block(address);
            }
        }

        let prepared_grid = match self.grid.prepare_checkpoint(storage, new_manifest_root) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.grid.rollback();
                return Err(TxidError::Checkpoint(error));
            }
        };
        self.has_pending_checkpoint = true;
        Ok(PreparedTxidUpdate {
            prepared_grid,
            next_manifest,
            new_manifest_blocks,
        })
    }

    pub(crate) fn prepare_append(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        mut keys: Vec<TxidKey>,
    ) -> Result<PreparedTxidUpdate, TxidError> {
        let config = self.config;
        let unique_tx_nums = self.unique_tx_nums;
        self.prepare_update(
            storage,
            |grid, storage, next_manifest, release_addresses| {
                assert!(!keys.is_empty());
                keys.sort_unstable();
                keys.dedup();
                {
                    let mut writer = grid.as_writer(storage);
                    for batch in keys.chunks(config.target_table_keys) {
                        let table_id = next_manifest.next_table_id;
                        next_manifest.next_table_id =
                            table_id.checked_add(1).ok_or(TxidError::ManifestTooLarge)?;
                        let meta = write_table_to_grid_with_multiplicity(
                            &mut writer,
                            table_id,
                            batch,
                            unique_tx_nums,
                        )?;
                        std::sync::Arc::make_mut(&mut next_manifest.levels[0]).insert(0, meta);
                    }
                }

                drop(keys);
                for _ in 0..TXID_COMPACTION_STEPS_MAX {
                    if !compact_manifest_once(
                        grid,
                        storage,
                        next_manifest,
                        config,
                        unique_tx_nums,
                        release_addresses,
                    )? {
                        break;
                    }
                }
                assert_ne!(next_manifest.table_count(), 0);
                Ok(())
            },
        )
    }

    pub(crate) fn prepare_rewind(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        target_tx_num: u64,
    ) -> Result<PreparedTxidUpdate, TxidError> {
        let unique_tx_nums = self.unique_tx_nums;
        self.prepare_update(
            storage,
            |grid, storage, next_manifest, release_addresses| {
                assert!(target_tx_num <= TX_NUM_COUNT_MAX);
                for level_index in 0..TXID_LSM_LEVELS {
                    let level = std::sync::Arc::clone(&next_manifest.levels[level_index]);
                    if level.iter().all(|table| table.max_tx_num < target_tx_num) {
                        continue;
                    }
                    let mut next_level = Vec::new();
                    for table in level.iter() {
                        if table.max_tx_num < target_tx_num {
                            next_level.push(std::sync::Arc::clone(table));
                        } else if table.min_tx_num >= target_tx_num {
                            collect_table_block_addresses(table, release_addresses);
                        } else {
                            let (keys, old_blocks) = {
                                let reader = grid.as_reader(storage);
                                read_table_keys_and_blocks(&reader, table)?
                            };
                            release_addresses.extend_from_slice(&old_blocks);
                            let kept: Vec<TxidKey> = keys
                                .into_iter()
                                .filter(|key| key.tx_num().get() < target_tx_num)
                                .collect();
                            assert!(!kept.is_empty());
                            let table_id = next_manifest.next_table_id;
                            next_manifest.next_table_id =
                                table_id.checked_add(1).ok_or(TxidError::ManifestTooLarge)?;
                            let mut writer = grid.as_writer(storage);
                            let rebuilt = write_table_to_grid_with_multiplicity(
                                &mut writer,
                                table_id,
                                &kept,
                                unique_tx_nums,
                            )?;
                            next_level.push(rebuilt);
                        }
                    }
                    assert!(
                        level_index == 0 || next_level.is_sorted_by(|a, b| a.max_key < b.min_key)
                    );
                    next_manifest.levels[level_index] = std::sync::Arc::new(next_level);
                }
                Ok(())
            },
        )
    }

    pub(crate) fn finish_update(&mut self, prepared: PreparedTxidUpdate) {
        assert!(self.has_pending_checkpoint);
        self.has_pending_checkpoint = false;
        self.grid.finish_checkpoint(prepared.prepared_grid);
        self.manifest = prepared.next_manifest;
        self.manifest_blocks = prepared.new_manifest_blocks;
        assert_eq!(
            self.manifest.table_count() == 0,
            self.manifest_blocks.is_empty()
        );
    }

    #[cfg(test)]
    pub(crate) fn allocated_block_count(&self) -> u64 {
        self.grid.free_set().allocated_count()
    }

    #[cfg(test)]
    pub(crate) fn live_block_count(&self) -> Result<u64, TxidError> {
        let mut addresses = Vec::new();
        for pointer in self.grid.free_set_pointers() {
            addresses.push(pointer.address);
        }
        for pointer in &self.manifest_blocks {
            addresses.push(pointer.address);
        }
        for level in &self.manifest.levels {
            for table in level.iter() {
                collect_table_block_addresses(table, &mut addresses);
            }
        }
        let unique: std::collections::BTreeSet<_> = addresses.iter().copied().collect();
        if unique.len() != addresses.len() {
            return Err(TxidError::Corrupt(TxidCorruptReason::ManifestBlockLeak));
        }
        Ok(usize_to_u64(unique.len()))
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) fn fuzz_codecs(data: &[u8]) {
    let key = TxidKey::from_script_pubkey(data, TxNum::MIN);
    assert_eq!(key.prefix(), script_hash_prefix(script_hash(data)));
    if let Ok(entries) = parse_data_block_entries(data) {
        let prefix = TxidKey::from_bytes(entries[entries.len() / 2]).prefix();
        let mut bounded = Vec::new();
        let bounded_scan =
            scan_data_block_for_prefix(entries, prefix, TXID_PREFIX_CANDIDATES_MAX, &mut bounded);
        let mut electrum = Vec::new();
        let electrum_scan = scan_data_block_for_prefix(
            entries,
            prefix,
            ELECTRUM_PREFIX_CANDIDATES_MAX,
            &mut electrum,
        );
        if let Ok(keys) = decode_data_block(data) {
            assert_eq!(encode_data_block(&keys), data);
            let mut expected: Vec<TxNum> = keys
                .iter()
                .filter(|key| key.prefix() == prefix)
                .map(TxidKey::tx_num)
                .collect();
            electrum_scan.expect("single data block fits electrum candidate limit");
            assert!(!electrum.is_empty());
            assert_eq!(electrum, expected);
            assert_eq!(
                bounded_scan.is_ok(),
                expected.len() <= TXID_PREFIX_CANDIDATES_MAX
            );
            expected.truncate(TXID_PREFIX_CANDIDATES_MAX);
            assert_eq!(bounded, expected);
        }
    }
    if let Ok(index) = decode_index_block(data) {
        assert_eq!(encode_index_block(&index), data);
    }
    let mut input = data;
    if let Ok(raw) = decode_raw_table_meta(&mut input) {
        let consumed = data.len() - input.len();
        let storage = match raw.storage {
            RawTxidTableStorage::SingleBlock { root } => TxidTableStorage::SingleBlock { root },
            RawTxidTableStorage::Indexed {
                index_root,
                data_block_count,
            } => TxidTableStorage::Indexed {
                index_root,
                chunks: vec![
                    TxidIndexEntry {
                        first_key: raw.min_key,
                        pointer: index_root,
                    };
                    u32_to_usize(data_block_count)
                ],
            },
        };
        let filter = crate::utxo_forest::BinaryFuse8::build(&[raw.min_key.prefix_u64()])
            .expect("single-key filter builds");
        let meta = TxidTableMeta {
            id: raw.id,
            storage,
            entry_count: raw.entry_count,
            min_key: raw.min_key,
            max_key: raw.max_key,
            min_tx_num: raw.min_tx_num,
            max_tx_num: raw.max_tx_num,
            filter_len: raw.filter_len,
            filter_blocks: raw.filter_blocks,
            filter,
        };
        let mut reencoded = Vec::with_capacity(consumed);
        meta.encode_record(&mut reencoded)
            .expect("decoded table meta reencodes");
        assert_eq!(reencoded.as_slice(), &data[..consumed]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serialize::Encode;

    fn clone_table_meta(meta: &TxidTableMeta) -> TxidTableMeta {
        TxidTableMeta {
            id: meta.id,
            storage: meta.storage.clone(),
            entry_count: meta.entry_count,
            min_key: meta.min_key,
            max_key: meta.max_key,
            min_tx_num: meta.min_tx_num,
            max_tx_num: meta.max_tx_num,
            filter_len: meta.filter_len,
            filter_blocks: meta.filter_blocks.clone(),
            filter: meta.filter.clone(),
        }
    }

    #[test]
    fn txpos_delta_chunk_round_trips_single_and_multi_block_64_tx_chunks() {
        let mut entries = Vec::with_capacity(TXPOS_CHUNK_TXS);
        let mut height = 1u32;
        let mut offset = 81u32;
        for index in 0..TXPOS_CHUNK_TXS {
            if index > 0 && index % 7 == 0 {
                height += if index % 14 == 0 { 3 } else { 1 };
                offset = 81 + (index as u32 % 3);
            }
            let len = 60 + ((index as u32) * 37) % 1500;
            entries.push(TxPos {
                block_height: height,
                offset,
                len,
            });
            offset += len;
        }
        let encoded = encode_txpos_chunk(&entries);
        assert!(encoded.len() < entries.len() * 12);
        assert!(encoded.len() <= TXPOS_CHUNK_BYTES_MAX);
        assert_eq!(decode_txpos_chunk(&encoded), Ok(entries.clone()));

        for partial_len in [1usize, 2, 17, 63] {
            let partial = encode_txpos_chunk(&entries[..partial_len]);
            assert_eq!(
                decode_txpos_chunk(&partial),
                Ok(entries[..partial_len].to_vec())
            );
        }

        assert_eq!(decode_txpos_chunk(&[]), Err(TxposCodecError::Empty));
        assert_eq!(
            decode_txpos_chunk(&[0]),
            Err(TxposCodecError::InvalidCount(0))
        );
        assert_eq!(
            decode_txpos_chunk(&[65]),
            Err(TxposCodecError::InvalidCount(65))
        );
        let mut truncated = encoded.clone();
        truncated.pop();
        assert_eq!(
            decode_txpos_chunk(&truncated),
            Err(TxposCodecError::UnexpectedEnd)
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            decode_txpos_chunk(&trailing),
            Err(TxposCodecError::TrailingBytes)
        );

        let non_canonical = vec![1, 0, 0, 0, 0, 81, 0, 0, 0, 0x80 | 60, 0x00];
        assert_eq!(
            decode_txpos_chunk(&non_canonical),
            Err(TxposCodecError::NonCanonicalVarint)
        );
        let overflow = vec![1, 0, 0, 0, 0, 81, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0x10];
        assert_eq!(
            decode_txpos_chunk(&overflow),
            Err(TxposCodecError::VarintOverflow)
        );

        let invalid_offset = vec![1, 0, 0, 0, 0, 10, 0, 0, 0, 60];
        assert_eq!(
            decode_txpos_chunk(&invalid_offset),
            Err(TxposCodecError::InvalidEntry)
        );
        let invalid_len = vec![1, 0, 0, 0, 0, 81, 0, 0, 0, (TX_LEN_MIN - 1) as u8];
        assert_eq!(
            decode_txpos_chunk(&invalid_len),
            Err(TxposCodecError::InvalidEntry)
        );
    }

    #[test]
    fn tx_spans_from_raw_block_matches_genesis_and_multi_tx_block() {
        let genesis = crate::chainparams::Network::Regtest.genesis_block_bytes();
        let spans = tx_spans_from_raw_block(&genesis).unwrap();
        assert_eq!(spans.len(), 1);
        let (offset, len) = spans[0];
        let tx_bytes = &genesis[u32_to_usize(offset)..u32_to_usize(offset + len)];
        let mut slice = tx_bytes;
        let tx = crate::transaction::Transaction::decode(&mut slice).unwrap();
        assert!(slice.is_empty());
        assert_eq!(
            *tx.txid().as_byte_array(),
            crate::chainparams::Network::Regtest.genesis().merkle_root
        );

        let mut two_tx_block = genesis[..80].to_vec();
        two_tx_block.push(2);
        two_tx_block.extend_from_slice(tx_bytes);
        two_tx_block.extend_from_slice(tx_bytes);
        let two_spans = tx_spans_from_raw_block(&two_tx_block).unwrap();
        assert_eq!(two_spans, vec![(81, len), (81 + len, len)]);

        let mut bad = genesis.clone();
        bad.push(0);
        assert_eq!(tx_spans_from_raw_block(&bad), None);
        assert_eq!(tx_spans_from_raw_block(&genesis[..80]), None);
    }

    #[test]
    fn raw_block_frame_matches_block_decode_and_rejects_malformed() {
        let genesis = crate::chainparams::Network::Regtest.genesis_block_bytes();
        let expected_block = crate::block::Block::decode_exact(&genesis).unwrap();
        let expected_spans = tx_spans_from_raw_block(&genesis).unwrap();
        let frame = RawBlockFrame::open(&genesis).unwrap();
        assert_eq!(frame.header(), expected_block.header);
        assert_eq!(frame.tx_count(), 1);

        let (offset, len) = expected_spans[0];
        let tx_bytes = &genesis[u32_to_usize(offset)..u32_to_usize(offset + len)];
        let mut two_tx_block = genesis[..80].to_vec();
        two_tx_block.push(2);
        two_tx_block.extend_from_slice(tx_bytes);
        two_tx_block.extend_from_slice(tx_bytes);
        let expected_two_block = crate::block::Block::decode_exact(&two_tx_block).unwrap();
        let two_frame = RawBlockFrame::open(&two_tx_block).unwrap();
        assert_eq!(two_frame.header(), expected_two_block.header);
        assert_eq!(two_frame.tx_count(), 2);
        let mut scanned = Vec::new();
        let two_spans = two_frame.scan(|input| {
            let span = crate::transaction::scan_raw(input)?;
            scanned.push(span.raw());
            Ok(span)
        });
        assert_eq!(two_spans, Some(vec![(81, len), (81 + len, len)]));
        assert_eq!(scanned, [tx_bytes, tx_bytes]);

        let mut empty_tx_block = genesis[..80].to_vec();
        empty_tx_block.push(0);
        assert_eq!(RawBlockFrame::open(&empty_tx_block), None);

        let mut too_many = genesis[..crate::block::BLOCK_HEADER_SIZE].to_vec();
        let count = crate::block::BLOCK_TRANSACTIONS_COUNT_MAX + 1;
        crate::serialize::write_compact_size(&mut too_many, count);
        too_many.resize(
            too_many.len() + count * crate::transaction::Transaction::SIZE_MIN,
            0,
        );
        assert_eq!(RawBlockFrame::open(&too_many), None);

        let mut trailing = genesis.clone();
        trailing.push(0);
        assert_eq!(tx_spans_from_raw_block(&trailing), None);
        assert_eq!(RawBlockFrame::open(&genesis[..80]), None);

        let mut oversized = genesis.clone();
        oversized.resize(crate::transaction::BLOCK_WEIGHT_MAX, 0);
        assert!(RawBlockFrame::open(&oversized).is_some());
        oversized.push(0);
        assert_eq!(RawBlockFrame::open(&oversized), None);
    }

    #[test]
    fn txid_lsm_append_compact_lookup_prefix_collisions_across_blocks_and_rewind_without_leaks() {
        let mut storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let file = crate::storage::FileId::UtxoGrid;
        let config = TxidLsmConfig {
            l0_compaction_trigger: 3,
            target_table_keys: 6000,
        };
        let mut lsm = TxidLsm::new_empty(file, 256, config);

        let shared_prefix = 5034u64.to_be_bytes();
        let mut batch1 = Vec::new();
        for index in 0..5040u64 {
            let prefix = if index == 5034 || index == 5035 {
                shared_prefix
            } else {
                index.to_be_bytes()
            };
            batch1.push(TxidKey::new(prefix, TxNum::new(index).unwrap()));
        }
        let prep1 = lsm.prepare_append(&mut storage, batch1).unwrap();
        let cp1 = prep1.grid_checkpoint().clone();
        lsm.finish_update(prep1);
        assert_eq!(lsm.allocated_block_count(), lsm.live_block_count().unwrap());

        let reopened = TxidLsm::open(&storage, file, &cp1, config).unwrap();
        assert_eq!(
            reopened.find_candidates(&storage, shared_prefix).unwrap(),
            vec![TxNum::new(5034).unwrap(), TxNum::new(5035).unwrap()]
        );
        assert_eq!(
            reopened.find_candidates(&storage, [0xfe; 8]).unwrap(),
            Vec::new()
        );

        let split_prefix = 5999u64.to_be_bytes();
        for round in 0..3u64 {
            let mut batch = Vec::new();
            let base = 5040 + round * 500;
            for offset in 0..500u64 {
                let tx_num = base + offset;
                let prefix = if offset == 0 {
                    shared_prefix
                } else if tx_num == 5999 || tx_num == 6000 {
                    split_prefix
                } else {
                    tx_num.to_be_bytes()
                };
                batch.push(TxidKey::new(prefix, TxNum::new(tx_num).unwrap()));
            }
            let prep = lsm.prepare_append(&mut storage, batch).unwrap();
            lsm.finish_update(prep);
            assert_eq!(lsm.allocated_block_count(), lsm.live_block_count().unwrap());
        }

        assert_eq!(
            lsm.find_candidates(&storage, shared_prefix).unwrap(),
            vec![
                TxNum::new(5034).unwrap(),
                TxNum::new(5035).unwrap(),
                TxNum::new(5040).unwrap(),
                TxNum::new(5540).unwrap(),
                TxNum::new(6040).unwrap(),
            ]
        );
        assert_eq!(
            lsm.find_candidates(&storage, split_prefix).unwrap(),
            vec![TxNum::new(5999).unwrap(), TxNum::new(6000).unwrap()]
        );

        let prep_rewind = lsm.prepare_rewind(&mut storage, 5600).unwrap();
        let cp_rewind = prep_rewind.grid_checkpoint().clone();
        lsm.finish_update(prep_rewind);
        assert_eq!(lsm.allocated_block_count(), lsm.live_block_count().unwrap());
        let reopened_rewind = TxidLsm::open(&storage, file, &cp_rewind, config).unwrap();
        assert_eq!(
            reopened_rewind
                .find_candidates(&storage, shared_prefix)
                .unwrap(),
            vec![
                TxNum::new(5034).unwrap(),
                TxNum::new(5035).unwrap(),
                TxNum::new(5040).unwrap(),
                TxNum::new(5540).unwrap(),
            ]
        );
        assert_eq!(
            reopened_rewind
                .find_candidates(&storage, split_prefix)
                .unwrap(),
            Vec::new()
        );

        let prep_zero = lsm.prepare_rewind(&mut storage, 0).unwrap();
        let cp_zero = prep_zero.grid_checkpoint().clone();
        lsm.finish_update(prep_zero);
        assert_eq!(cp_zero.user_root, None);
        assert_eq!(lsm.allocated_block_count(), lsm.live_block_count().unwrap());
        let reopened_zero = TxidLsm::open(&storage, file, &cp_zero, config).unwrap();
        assert_eq!(
            reopened_zero
                .find_candidates(&storage, shared_prefix)
                .unwrap(),
            Vec::new()
        );

        let mut raw_key = Vec::new();
        TxidKey::new(shared_prefix, TxNum::new(42).unwrap())
            .as_bytes()
            .encode(&mut raw_key);
        assert_eq!(raw_key.len(), 13);
    }

    struct FakeGrid {
        next_addr: u64,
        user_root: Option<crate::grid::BlockPointer>,
        blocks: std::collections::BTreeMap<u64, (crate::grid::UserBlockKind, Vec<u8>)>,
        reads: std::sync::Mutex<Vec<u64>>,
        read_kinds: std::sync::Mutex<Vec<crate::grid::UserBlockKind>>,
        read_batches: std::sync::Mutex<Vec<(crate::grid::UserBlockKind, usize)>>,
        free_set: crate::grid::FreeSet,
    }

    impl FakeGrid {
        fn new() -> Self {
            Self {
                next_addr: 1,
                user_root: None,
                blocks: std::collections::BTreeMap::new(),
                reads: std::sync::Mutex::new(Vec::new()),
                read_kinds: std::sync::Mutex::new(Vec::new()),
                read_batches: std::sync::Mutex::new(Vec::new()),
                free_set: crate::grid::FreeSet::new(64),
            }
        }

        fn put(
            &mut self,
            kind: crate::grid::UserBlockKind,
            payload: Vec<u8>,
        ) -> crate::grid::BlockPointer {
            let addr = crate::grid::BlockAddress::new(self.next_addr).unwrap();
            self.next_addr += 1;
            let mut checksum = [0u8; 32];
            checksum[0..8].copy_from_slice(&addr.get().to_le_bytes());
            self.blocks.insert(addr.get(), (kind, payload));
            crate::grid::BlockPointer {
                address: addr,
                checksum,
            }
        }

        fn replace_payload(&mut self, ptr: crate::grid::BlockPointer, payload: Vec<u8>) {
            let entry = self.blocks.get_mut(&ptr.address.get()).unwrap();
            entry.1 = payload;
        }

        fn read_count(&self) -> usize {
            self.reads.lock().unwrap().len()
        }

        fn read_count_by_kind(&self, kind: crate::grid::UserBlockKind) -> usize {
            self.read_kinds
                .lock()
                .unwrap()
                .iter()
                .filter(|&&recorded| recorded == kind)
                .count()
        }

        fn take_read_batches(&self) -> Vec<(crate::grid::UserBlockKind, usize)> {
            std::mem::take(&mut *self.read_batches.lock().unwrap())
        }

        fn clear_reads(&self) {
            self.reads.lock().unwrap().clear();
            self.read_kinds.lock().unwrap().clear();
            self.read_batches.lock().unwrap().clear();
        }
    }

    impl GridWriter for FakeGrid {
        fn write_block(
            &mut self,
            kind: crate::grid::UserBlockKind,
            payload: &[u8],
        ) -> Result<crate::grid::BlockPointer, crate::grid::GridWriteError> {
            Ok(self.put(kind, payload.to_vec()))
        }
    }

    impl GridBlockReader for FakeGrid {
        fn read_block_into<'a>(
            &self,
            pointer: crate::grid::BlockPointer,
            expected_kind: crate::grid::UserBlockKind,
            scratch: &'a mut crate::storage::AlignedSectorBuf,
        ) -> Result<&'a [u8], crate::grid::GridError> {
            self.read_kinds.lock().unwrap().push(expected_kind);
            let (kind, payload) = self.read_user_block(pointer)?;
            if kind != expected_kind {
                return Err(crate::grid::GridError::Corrupt(
                    crate::grid::GridCorruptReason::BlockKindMismatch,
                ));
            }
            scratch.as_bytes_mut()[..payload.len()].copy_from_slice(&payload);
            Ok(&scratch.as_bytes()[..payload.len()])
        }

        fn read_blocks_into(
            &self,
            pointers: &[crate::grid::BlockPointer],
            expected_kind: crate::grid::UserBlockKind,
            scratch: &mut crate::grid::RunScratch,
        ) -> Result<Vec<Vec<u8>>, crate::grid::GridError> {
            self.read_batches
                .lock()
                .unwrap()
                .push((expected_kind, pointers.len()));
            let mut payloads = Vec::with_capacity(pointers.len());
            for &pointer in pointers {
                payloads.push(scratch.read_block(self, pointer, expected_kind)?.to_vec());
            }
            Ok(payloads)
        }
    }

    impl GridReader for FakeGrid {
        fn read_block_run(
            &self,
            run: &[crate::grid::BlockRead],
            scratch: &mut crate::grid::RunScratch,
        ) -> Vec<Result<Vec<u8>, crate::grid::GridError>> {
            self.read_batches
                .lock()
                .unwrap()
                .push((run[0].kind, run.len()));
            run.iter()
                .map(|read| {
                    scratch
                        .read_block(self, read.pointer, read.kind)
                        .map(<[u8]>::to_vec)
                })
                .collect()
        }

        fn user_root(&self) -> Option<crate::grid::BlockPointer> {
            self.user_root
        }

        fn read_user_block(
            &self,
            pointer: crate::grid::BlockPointer,
        ) -> Result<(crate::grid::UserBlockKind, Vec<u8>), crate::grid::GridError> {
            self.reads.lock().unwrap().push(pointer.address.get());
            self.blocks
                .get(&pointer.address.get())
                .cloned()
                .ok_or(crate::grid::GridError::Corrupt(
                    crate::grid::GridCorruptReason::AddressOutOfBounds,
                ))
        }

        fn free_set(&self) -> &crate::grid::FreeSet {
            &self.free_set
        }

        fn free_set_pointers(&self) -> &[crate::grid::BlockPointer] {
            &[]
        }
    }

    #[derive(Debug)]
    struct CountingStorage {
        inner: crate::storage::test_support::SharedSimStorage,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl CountingStorage {
        fn new(inner: crate::storage::test_support::SharedSimStorage) -> Self {
            Self {
                inner,
                reads: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn take_reads(&self) -> usize {
            self.reads.swap(0, std::sync::atomic::Ordering::Relaxed)
        }
    }

    impl crate::storage::Storage for CountingStorage {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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

    fn key(prefix_num: u64, tx_num: u64) -> TxidKey {
        TxidKey::new(prefix_num.to_be_bytes(), TxNum::new(tx_num).unwrap())
    }

    #[test]
    fn txindex_varint_spans_and_table_manifest_codec_validation() {
        let mut enc_max = Vec::new();
        encode_varint_u32(u32::MAX, &mut enc_max);
        assert_eq!(enc_max, vec![0xff, 0xff, 0xff, 0xff, 0x0f]);
        let mut slice = enc_max.as_slice();
        assert_eq!(decode_varint_u32(&mut slice), Ok(u32::MAX));
        assert!(slice.is_empty());

        let mut overflow = [0xffu8, 0xff, 0xff, 0xff, 0x10].as_slice();
        assert_eq!(
            decode_varint_u32(&mut overflow),
            Err(TxposCodecError::VarintOverflow)
        );

        let min_valid = TxPos {
            block_height: 0,
            offset: TX_OFFSET_MIN,
            len: TX_LEN_MIN,
        };
        assert!(min_valid.is_valid());
        assert!(
            !TxPos {
                block_height: 0,
                offset: TX_OFFSET_MIN - 1,
                len: TX_LEN_MIN,
            }
            .is_valid()
        );

        let mut minimal_block = vec![0u8; crate::block::BLOCK_HEADER_SIZE];
        minimal_block.push(1);
        minimal_block.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            tx_spans_from_raw_block(&minimal_block),
            Some(vec![(81, 10)])
        );

        let mut zero_tx_block = vec![0u8; crate::block::BLOCK_HEADER_SIZE];
        zero_tx_block.push(0);
        assert_eq!(tx_spans_from_raw_block(&zero_tx_block), None);

        let mut too_many_tx_block = vec![0u8; crate::block::BLOCK_HEADER_SIZE];
        too_many_tx_block.push(2);
        too_many_tx_block.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(tx_spans_from_raw_block(&too_many_tx_block), None);
        assert_eq!(RawBlockFrame::open(&too_many_tx_block), None);

        let oversized = vec![0u8; crate::transaction::BLOCK_WEIGHT_MAX + 1];
        assert_eq!(tx_spans_from_raw_block(&oversized), None);

        let mut exact_max_block = vec![0u8; crate::block::BLOCK_HEADER_SIZE];
        exact_max_block.push(1);
        exact_max_block.extend_from_slice(&1i32.to_le_bytes());
        exact_max_block.push(1);
        exact_max_block.extend_from_slice(&[0u8; 32]);
        exact_max_block.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        exact_max_block.push(0);
        exact_max_block.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        let out_count: u16 = 400;
        exact_max_block.push(0xfd);
        exact_max_block.extend_from_slice(&out_count.to_le_bytes());
        let fixed_overhead = exact_max_block.len() + 4;
        let per_out_overhead = 8 + 3;
        let total_scripts = crate::transaction::BLOCK_WEIGHT_MAX
            - fixed_overhead
            - usize::from(out_count) * per_out_overhead;
        let base_script = total_scripts / usize::from(out_count);
        let extra = total_scripts % usize::from(out_count);
        for i in 0..usize::from(out_count) {
            let slen = base_script + usize::from(i < extra);
            exact_max_block.extend_from_slice(&0u64.to_le_bytes());
            exact_max_block.push(0xfd);
            exact_max_block.extend_from_slice(&(slen as u16).to_le_bytes());
            exact_max_block.resize(exact_max_block.len() + slen, 0x6a);
        }
        exact_max_block.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(exact_max_block.len(), crate::transaction::BLOCK_WEIGHT_MAX);
        assert_eq!(
            tx_spans_from_raw_block(&exact_max_block),
            Some(vec![(
                81,
                (crate::transaction::BLOCK_WEIGHT_MAX - 81) as u32
            )])
        );

        assert!(TxidLsmConfig::DEFAULT.is_valid());
        assert!(
            !TxidLsmConfig {
                target_table_keys: 0,
                l0_compaction_trigger: 2,
            }
            .is_valid()
        );
        assert!(
            !TxidLsmConfig {
                target_table_keys: TXID_TABLE_KEYS_MAX + 1,
                l0_compaction_trigger: 2,
            }
            .is_valid()
        );
        assert!(
            !TxidLsmConfig {
                target_table_keys: 1,
                l0_compaction_trigger: 1,
            }
            .is_valid()
        );
        let small_cfg = TxidLsmConfig {
            target_table_keys: 4,
            l0_compaction_trigger: 2,
        };
        assert_eq!(small_cfg.level_keys_limit(1), 8);
        assert_eq!(small_cfg.level_keys_limit(2), 80);

        let valid_data = encode_data_block(&[key(1, 1), key(2, 2)]);
        assert_eq!(
            decode_data_block(&valid_data),
            Ok(vec![key(1, 1), key(2, 2)])
        );
        assert_eq!(
            decode_data_block(&valid_data[..4]),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut bad_magic = valid_data.clone();
        bad_magic[0] ^= 1;
        assert_eq!(
            decode_data_block(&bad_magic),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut bad_ver = valid_data.clone();
        bad_ver[4] ^= 1;
        assert_eq!(
            decode_data_block(&bad_ver),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut zero_count = vec![0u8; TXID_DATA_HEADER_SIZE];
        zero_count[0..4].copy_from_slice(&TXID_DATA_MAGIC);
        zero_count[4..8].copy_from_slice(&TXID_GRID_VERSION.to_le_bytes());
        assert_eq!(
            decode_data_block(&zero_count),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut huge_count = vec![0u8; TXID_DATA_HEADER_SIZE];
        huge_count[0..4].copy_from_slice(&TXID_DATA_MAGIC);
        huge_count[4..8].copy_from_slice(&TXID_GRID_VERSION.to_le_bytes());
        huge_count[8..12].copy_from_slice(&((TXID_DATA_KEYS_MAX as u32) + 1).to_le_bytes());
        assert_eq!(
            decode_data_block(&huge_count),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut short_body = valid_data.clone();
        short_body.pop();
        assert_eq!(
            decode_data_block(&short_body),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut unsorted_data = valid_data.clone();
        unsorted_data[TXID_DATA_HEADER_SIZE..TXID_DATA_HEADER_SIZE + TXID_KEY_BYTES]
            .copy_from_slice(key(5, 5).as_bytes());
        assert_eq!(
            decode_data_block(&unsorted_data),
            Err(TxidCorruptReason::DataBlockOrder)
        );

        let ptr1 = crate::grid::BlockPointer {
            address: crate::grid::BlockAddress::new(1).unwrap(),
            checksum: [1; 32],
        };
        let ptr2 = crate::grid::BlockPointer {
            address: crate::grid::BlockAddress::new(2).unwrap(),
            checksum: [2; 32],
        };
        let exact_index = TxidIndexBlock {
            entry_count: 2,
            max_key: key(20, 2),
            chunks: vec![
                TxidIndexEntry {
                    first_key: key(10, 1),
                    pointer: ptr1,
                },
                TxidIndexEntry {
                    first_key: key(20, 2),
                    pointer: ptr2,
                },
            ],
        };
        let encoded_index = encode_index_block(&exact_index);
        assert_eq!(decode_index_block(&encoded_index), Ok(exact_index));
        let mut idx_bad_chunks = encoded_index.clone();
        idx_bad_chunks[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            decode_index_block(&idx_bad_chunks),
            Err(TxidCorruptReason::IndexBlockHeader)
        );
        let mut idx_low_entries = encoded_index.clone();
        idx_low_entries[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            decode_index_block(&idx_low_entries),
            Err(TxidCorruptReason::IndexBlockHeader)
        );
        let mut idx_short = encoded_index.clone();
        idx_short.pop();
        assert_eq!(
            decode_index_block(&idx_short),
            Err(TxidCorruptReason::IndexBlockHeader)
        );
        let mut idx_past_max = encoded_index.clone();
        idx_past_max[16..16 + TXID_KEY_BYTES].copy_from_slice(key(19, 2).as_bytes());
        assert_eq!(
            decode_index_block(&idx_past_max),
            Err(TxidCorruptReason::IndexBlockOrder)
        );

        let mut grid = FakeGrid::new();
        let f_ptr = grid.put(crate::grid::UserBlockKind::Filter, vec![0u8; 20]);
        assert!(matches!(
            crate::utxo_forest::read_filter_from_grid(&grid, 21, &[f_ptr]).map_err(TxidError::from),
            Err(TxidError::Corrupt(TxidCorruptReason::FilterChunkLength))
        ));
        assert!(matches!(
            crate::utxo_forest::read_filter_from_grid(&grid, 15, &[f_ptr]).map_err(TxidError::from),
            Err(TxidError::Corrupt(TxidCorruptReason::FilterChunkLength))
        ));
        assert_eq!(
            crate::utxo_forest::read_filter_from_grid(&grid, 20, &[f_ptr]).map_err(TxidError::from),
            Err(TxidError::Corrupt(TxidCorruptReason::FilterDecode(
                crate::utxo_forest::FilterError::TrailingBytes
            )))
        );

        let big_filter_keys: Vec<u64> = (1..=60_000u64).collect();
        let big_filter = crate::utxo_forest::BinaryFuse8::build(&big_filter_keys).unwrap();
        let (big_filter_len, big_filter_blocks) =
            crate::utxo_forest::write_filter_to_grid(&mut grid, &big_filter).unwrap();
        assert!(big_filter_blocks.len() >= 2);
        let decoded_big_filter =
            crate::utxo_forest::read_filter_from_grid(&grid, big_filter_len, &big_filter_blocks)
                .unwrap();
        assert!(decoded_big_filter.contains(1));
        assert!(decoded_big_filter.contains(60_000));
        let orig_f0 = grid
            .blocks
            .get(&big_filter_blocks[0].address.get())
            .unwrap()
            .1
            .clone();
        grid.replace_payload(big_filter_blocks[0], orig_f0[..orig_f0.len() - 1].to_vec());
        assert!(matches!(
            crate::utxo_forest::read_filter_from_grid(&grid, big_filter_len, &big_filter_blocks)
                .map_err(TxidError::from),
            Err(TxidError::Corrupt(TxidCorruptReason::FilterChunkLength))
        ));
        grid.replace_payload(big_filter_blocks[0], orig_f0);

        let filter = crate::utxo_forest::BinaryFuse8::build(&[1u64, 2u64]).unwrap();
        let (filter_len, filter_blocks) =
            crate::utxo_forest::write_filter_to_grid(&mut grid, &filter).unwrap();
        let single_meta = std::sync::Arc::new(TxidTableMeta {
            id: 0,
            storage: TxidTableStorage::SingleBlock { root: ptr1 },
            entry_count: std::num::NonZeroU32::new(1).unwrap(),
            min_key: key(10, 5),
            max_key: key(10, 5),
            min_tx_num: 5,
            max_tx_num: 5,
            filter_len,
            filter_blocks: filter_blocks.clone(),
            filter: filter.clone(),
        });
        let mut single_bytes = Vec::new();
        single_meta.encode_record(&mut single_bytes).unwrap();
        assert!(decode_raw_table_meta(&mut single_bytes.as_slice()).is_ok());

        let indexed_meta = TxidTableMeta {
            id: 1,
            storage: TxidTableStorage::Indexed {
                index_root: ptr1,
                chunks: vec![
                    TxidIndexEntry {
                        first_key: key(10, 5),
                        pointer: ptr1,
                    },
                    TxidIndexEntry {
                        first_key: key(20, 6),
                        pointer: ptr1,
                    },
                ],
            },
            entry_count: std::num::NonZeroU32::new(2).unwrap(),
            min_key: key(10, 5),
            max_key: key(20, 6),
            min_tx_num: 5,
            max_tx_num: 6,
            filter_len,
            filter_blocks: filter_blocks.clone(),
            filter: filter.clone(),
        };
        let mut indexed_bytes = Vec::new();
        indexed_meta.encode_record(&mut indexed_bytes).unwrap();
        assert!(decode_raw_table_meta(&mut indexed_bytes.as_slice()).is_ok());

        let mut bad_cases: Vec<Vec<u8>> = Vec::new();
        let mut m = indexed_bytes.clone();
        m[48] = 2;
        bad_cases.push(m);
        let mut m = indexed_bytes.clone();
        m[49..53].copy_from_slice(&1u32.to_le_bytes());
        bad_cases.push(m);
        let mut m = indexed_bytes.clone();
        m[53..57].copy_from_slice(&1u32.to_le_bytes());
        bad_cases.push(m);
        let mut m = single_bytes.clone();
        m[49..53].copy_from_slice(&2u32.to_le_bytes());
        bad_cases.push(m);
        let mut m = single_bytes.clone();
        m[53..57].copy_from_slice(&0u32.to_le_bytes());
        bad_cases.push(m);
        let mut m = single_bytes.clone();
        m[53..57].copy_from_slice(&((TXID_DATA_KEYS_MAX as u32) + 1).to_le_bytes());
        bad_cases.push(m);
        let mut m = single_bytes.clone();
        m[70..83].copy_from_slice(key(11, 5).as_bytes());
        bad_cases.push(m);
        let mut m = single_bytes.clone();
        m[91..99].copy_from_slice(&6u64.to_le_bytes());
        bad_cases.push(m);
        let mut m = single_bytes.clone();
        m[83..91].copy_from_slice(&4u64.to_le_bytes());
        m[91..99].copy_from_slice(&4u64.to_le_bytes());
        bad_cases.push(m);
        let mut m = indexed_bytes.clone();
        m[70..83].copy_from_slice(key(10, 5).as_bytes());
        bad_cases.push(m);
        let mut m = indexed_bytes.clone();
        m[70..83].copy_from_slice(key(20, 5).as_bytes());
        m[91..99].copy_from_slice(&5u64.to_le_bytes());
        bad_cases.push(m);
        let mut m = indexed_bytes.clone();
        m[91..99].copy_from_slice(&(TX_NUM_MAX + 1).to_le_bytes());
        bad_cases.push(m);
        let mut m = indexed_bytes.clone();
        m[57..70].copy_from_slice(key(10, 4).as_bytes());
        bad_cases.push(m);
        let mut m = indexed_bytes.clone();
        m[57..70].copy_from_slice(key(10, 7).as_bytes());
        bad_cases.push(m);
        let mut m = indexed_bytes.clone();
        m[70..83].copy_from_slice(key(20, 4).as_bytes());
        bad_cases.push(m);
        let mut m = indexed_bytes.clone();
        m[70..83].copy_from_slice(key(20, 7).as_bytes());
        bad_cases.push(m);
        let mut m = indexed_bytes.clone();
        m[99..103].copy_from_slice(&15u32.to_le_bytes());
        bad_cases.push(m);
        let mut m = indexed_bytes.clone();
        m[103..107].copy_from_slice(&2u32.to_le_bytes());
        bad_cases.push(m);
        for (idx, case) in bad_cases.iter().enumerate() {
            assert_eq!(
                decode_raw_table_meta(&mut case.as_slice()).err(),
                Some(TxidCorruptReason::ManifestTableMeta),
                "bad_cases[{idx}]"
            );
        }

        let big_payload: Vec<u8> = (0..(crate::grid::BLOCK_PAYLOAD_MAX * 2 + 500))
            .map(|i| (i % 251) as u8)
            .collect();
        let (chunked_root, chunked_blocks) =
            write_manifest_to_grid(&mut grid, &big_payload).unwrap();
        assert_eq!(chunked_blocks.len(), 4);
        let (read_payload, read_blocks) =
            read_manifest_payload_from_grid(&grid, chunked_root).unwrap();
        assert_eq!(read_payload, big_payload);
        assert_eq!(read_blocks, chunked_blocks);

        let two_chunk_payload = vec![0xab; crate::grid::BLOCK_PAYLOAD_MAX + 10];
        let (two_root, two_blocks) = write_manifest_to_grid(&mut grid, &two_chunk_payload).unwrap();
        assert_eq!(two_blocks.len(), 3);
        let mut two_root_small_len = grid.blocks.get(&two_root.address.get()).unwrap().1.clone();
        two_root_small_len[12..16]
            .copy_from_slice(&(crate::grid::BLOCK_PAYLOAD_MAX as u32).to_le_bytes());
        let bad_two_root = grid.put(crate::grid::UserBlockKind::Manifest, two_root_small_len);
        let orig_two_c1_for_small = grid
            .blocks
            .get(&two_blocks[1].address.get())
            .unwrap()
            .1
            .clone();
        let exact_small_c1 = orig_two_c1_for_small[..orig_two_c1_for_small.len() - 10].to_vec();
        grid.replace_payload(two_blocks[1], exact_small_c1);
        assert!(matches!(
            read_manifest_payload_from_grid(&grid, bad_two_root),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
        ));
        grid.replace_payload(two_blocks[1], orig_two_c1_for_small);

        let mut two_c0 = grid
            .blocks
            .get(&two_blocks[0].address.get())
            .unwrap()
            .1
            .clone();
        let mut two_c1 = grid
            .blocks
            .get(&two_blocks[1].address.get())
            .unwrap()
            .1
            .clone();
        let orig_two_c0 = two_c0.clone();
        let orig_two_c1 = two_c1.clone();
        two_c0.pop();
        two_c1.push(0xcd);
        grid.replace_payload(two_blocks[0], two_c0);
        grid.replace_payload(two_blocks[1], two_c1);
        assert!(matches!(
            read_manifest_payload_from_grid(&grid, two_root),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
        ));
        grid.replace_payload(two_blocks[0], orig_two_c0);
        grid.replace_payload(two_blocks[1], orig_two_c1);

        let short_3 = grid.put(crate::grid::UserBlockKind::Manifest, vec![0u8; 3]);
        assert!(matches!(
            read_manifest_payload_from_grid(&grid, short_3),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
        ));
        let exact_4 = grid.put(
            crate::grid::UserBlockKind::Manifest,
            TXID_MANIFEST_MAGIC.to_vec(),
        );
        assert_eq!(
            read_manifest_payload_from_grid(&grid, exact_4).unwrap(),
            (TXID_MANIFEST_MAGIC.to_vec(), vec![exact_4])
        );
        let bad_4 = grid.put(crate::grid::UserBlockKind::Manifest, b"XXXX".to_vec());
        assert!(matches!(
            read_manifest_payload_from_grid(&grid, bad_4),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
        ));

        let valid_root_bytes = grid
            .blocks
            .get(&chunked_root.address.get())
            .unwrap()
            .1
            .clone();
        type RootMutator<'a> = Box<dyn Fn(&mut Vec<u8>) + 'a>;
        let corrupt_root_mutations: Vec<RootMutator<'_>> = vec![
            Box::new(|b| b[4..8].copy_from_slice(&99u32.to_le_bytes())),
            Box::new(|b| b[16..20].copy_from_slice(&1u32.to_le_bytes())),
            Box::new(|b| b[8..12].copy_from_slice(&1u32.to_le_bytes())),
            Box::new(|b| {
                b[12..16].copy_from_slice(&(crate::grid::BLOCK_PAYLOAD_MAX as u32).to_le_bytes())
            }),
            Box::new(|b| {
                b.pop();
            }),
            Box::new(|b| {
                b[12..16].copy_from_slice(&((big_payload.len() - 1) as u32).to_le_bytes());
            }),
            Box::new(|b| {
                b[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
            }),
            Box::new(|b| {
                b[12..16].copy_from_slice(
                    &((TXID_MANIFEST_CHUNK_DATA_MAX * 3 + 1) as u32).to_le_bytes(),
                );
            }),
        ];
        for (idx, mutate) in corrupt_root_mutations.iter().enumerate() {
            let mut mutated = valid_root_bytes.clone();
            mutate(&mut mutated);
            let bad_root = grid.put(crate::grid::UserBlockKind::Manifest, mutated);
            assert!(
                matches!(
                    read_manifest_payload_from_grid(&grid, bad_root),
                    Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
                ),
                "corrupt_root_mutations[{idx}]"
            );
        }

        let mut huge_len_root_bytes = valid_root_bytes.clone();
        huge_len_root_bytes[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        let huge_len_root = grid.put(crate::grid::UserBlockKind::Manifest, huge_len_root_bytes);
        grid.clear_reads();
        assert!(matches!(
            read_manifest_payload_from_grid(&grid, huge_len_root),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
        ));
        assert_eq!(grid.read_count(), 1);

        let mut short_len_root_bytes = valid_root_bytes.clone();
        short_len_root_bytes[12..16]
            .copy_from_slice(&((TXID_MANIFEST_CHUNK_DATA_MAX * 2) as u32).to_le_bytes());
        let short_len_root = grid.put(crate::grid::UserBlockKind::Manifest, short_len_root_bytes);
        grid.clear_reads();
        assert!(matches!(
            read_manifest_payload_from_grid(&grid, short_len_root),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
        ));
        assert_eq!(grid.read_count(), 1);

        let mut empty_last_root_bytes = valid_root_bytes.clone();
        empty_last_root_bytes[12..16]
            .copy_from_slice(&((TXID_MANIFEST_CHUNK_DATA_MAX * 2) as u32).to_le_bytes());
        let empty_last_root = grid.put(crate::grid::UserBlockKind::Manifest, empty_last_root_bytes);
        let last_chunk_ptr = chunked_blocks[2];
        let orig_last = grid
            .blocks
            .get(&last_chunk_ptr.address.get())
            .unwrap()
            .1
            .clone();
        grid.replace_payload(
            last_chunk_ptr,
            orig_last[..TXID_MANIFEST_CHUNK_HEADER_SIZE].to_vec(),
        );
        assert!(matches!(
            read_manifest_payload_from_grid(&grid, empty_last_root),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
        ));
        grid.replace_payload(last_chunk_ptr, orig_last.clone());

        let first_chunk_ptr = chunked_blocks[0];
        let orig_first = grid
            .blocks
            .get(&first_chunk_ptr.address.get())
            .unwrap()
            .1
            .clone();
        let chunk_mutations: Vec<(crate::grid::BlockPointer, Vec<u8>)> = vec![
            (first_chunk_ptr, {
                let mut c = orig_first.clone();
                c[0] ^= 1;
                c
            }),
            (first_chunk_ptr, {
                let mut c = orig_first.clone();
                c[4] ^= 1;
                c
            }),
            (first_chunk_ptr, {
                let mut c = orig_first.clone();
                c[8..12].copy_from_slice(&1u32.to_le_bytes());
                c
            }),
            (first_chunk_ptr, {
                let mut c = orig_first.clone();
                c[12..16].copy_from_slice(&2u32.to_le_bytes());
                c
            }),
            (first_chunk_ptr, orig_first[..orig_first.len() - 1].to_vec()),
            (
                last_chunk_ptr,
                orig_last[..TXID_MANIFEST_CHUNK_HEADER_SIZE].to_vec(),
            ),
        ];
        for (idx, (ptr, bad_chunk)) in chunk_mutations.into_iter().enumerate() {
            grid.replace_payload(ptr, bad_chunk);
            assert!(
                matches!(
                    read_manifest_payload_from_grid(&grid, chunked_root),
                    Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
                ),
                "chunk_mutations[{idx}]"
            );
            grid.replace_payload(first_chunk_ptr, orig_first.clone());
            grid.replace_payload(last_chunk_ptr, orig_last.clone());
        }

        let mut manifest = TxidManifest::empty();
        manifest.next_table_id = 2;
        std::sync::Arc::make_mut(&mut manifest.levels[0]).push(std::sync::Arc::clone(&single_meta));
        let valid_manifest_bytes = manifest.encode_payload().unwrap();
        let m_root = grid.put(
            crate::grid::UserBlockKind::Manifest,
            valid_manifest_bytes.clone(),
        );
        grid.user_root = Some(m_root);
        assert!(load_manifest_from_grid(&grid).is_ok());

        let empty_manifest_bytes = TxidManifest::empty().encode_payload().unwrap();
        grid.user_root = Some(grid.put(crate::grid::UserBlockKind::Manifest, empty_manifest_bytes));
        assert!(matches!(
            load_manifest_from_grid(&grid),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
        ));

        let mut bad_m_ver = valid_manifest_bytes.clone();
        bad_m_ver[4] ^= 1;
        grid.user_root = Some(grid.put(crate::grid::UserBlockKind::Manifest, bad_m_ver));
        assert!(matches!(
            load_manifest_from_grid(&grid),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
        ));

        let mut bad_m_levels = valid_manifest_bytes.clone();
        bad_m_levels[16..20].copy_from_slice(&3u32.to_le_bytes());
        grid.user_root = Some(grid.put(crate::grid::UserBlockKind::Manifest, bad_m_levels));
        assert!(matches!(
            load_manifest_from_grid(&grid),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
        ));

        let mut bad_m_id = valid_manifest_bytes.clone();
        bad_m_id[8..16].copy_from_slice(&0u64.to_le_bytes());
        grid.user_root = Some(grid.put(crate::grid::UserBlockKind::Manifest, bad_m_id));
        assert!(matches!(
            load_manifest_from_grid(&grid),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestTableMeta))
        ));

        let mut dup_manifest = TxidManifest::empty();
        dup_manifest.next_table_id = 2;
        std::sync::Arc::make_mut(&mut dup_manifest.levels[0])
            .push(std::sync::Arc::clone(&single_meta));
        std::sync::Arc::make_mut(&mut dup_manifest.levels[0])
            .push(std::sync::Arc::clone(&single_meta));
        let dup_bytes = dup_manifest.encode_payload().unwrap();
        grid.user_root = Some(grid.put(crate::grid::UserBlockKind::Manifest, dup_bytes));
        assert!(matches!(
            load_manifest_from_grid(&grid),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestTableMeta))
        ));

        let mut raw_l1_unsorted = Vec::new();
        raw_l1_unsorted.extend_from_slice(&TXID_MANIFEST_MAGIC);
        TXID_GRID_VERSION.encode(&mut raw_l1_unsorted);
        3u64.encode(&mut raw_l1_unsorted);
        usize_to_u32(TXID_LSM_LEVELS).encode(&mut raw_l1_unsorted);
        0u32.encode(&mut raw_l1_unsorted);
        2u32.encode(&mut raw_l1_unsorted);
        let mut second_l1 = clone_table_meta(&single_meta);
        second_l1.id = 1;
        single_meta.encode_record(&mut raw_l1_unsorted).unwrap();
        second_l1.encode_record(&mut raw_l1_unsorted).unwrap();
        for _ in 2..TXID_LSM_LEVELS {
            0u32.encode(&mut raw_l1_unsorted);
        }
        grid.user_root = Some(grid.put(crate::grid::UserBlockKind::Manifest, raw_l1_unsorted));
        assert!(matches!(
            load_manifest_from_grid(&grid),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestLevelOrder))
        ));

        let d1 = grid.put(
            crate::grid::UserBlockKind::TableData,
            encode_data_block(&[key(10, 1), key(15, 2)]),
        );
        let d2 = grid.put(
            crate::grid::UserBlockKind::TableData,
            encode_data_block(&[
                TxidKey::new(20u64.to_be_bytes(), TxNum::new(TX_NUM_MAX).unwrap()),
                key(25, 4),
            ]),
        );
        let d3 = grid.put(
            crate::grid::UserBlockKind::TableData,
            encode_data_block(&[key(30, 5), key(40, 6)]),
        );
        let idx_blk = TxidIndexBlock {
            entry_count: 6,
            max_key: key(40, 6),
            chunks: vec![
                TxidIndexEntry {
                    first_key: key(10, 1),
                    pointer: d1,
                },
                TxidIndexEntry {
                    first_key: TxidKey::new(20u64.to_be_bytes(), TxNum::new(TX_NUM_MAX).unwrap()),
                    pointer: d2,
                },
                TxidIndexEntry {
                    first_key: key(30, 5),
                    pointer: d3,
                },
            ],
        };
        let idx_root = grid.put(
            crate::grid::UserBlockKind::TableIndex,
            encode_index_block(&idx_blk),
        );
        let f_keys = [
            u64::from_le_bytes(10u64.to_be_bytes()),
            u64::from_le_bytes(15u64.to_be_bytes()),
            u64::from_le_bytes(20u64.to_be_bytes()),
            u64::from_le_bytes(25u64.to_be_bytes()),
            u64::from_le_bytes(30u64.to_be_bytes()),
            u64::from_le_bytes(40u64.to_be_bytes()),
        ];
        let tbl_filter = crate::utxo_forest::BinaryFuse8::build(&f_keys).unwrap();
        let (tf_len, tf_blocks) =
            crate::utxo_forest::write_filter_to_grid(&mut grid, &tbl_filter).unwrap();
        let tbl_meta = TxidTableMeta {
            id: 7,
            storage: TxidTableStorage::Indexed {
                index_root: idx_root,
                chunks: idx_blk.chunks,
            },
            entry_count: std::num::NonZeroU32::new(6).unwrap(),
            min_key: key(10, 1),
            max_key: key(40, 6),
            min_tx_num: 1,
            max_tx_num: TX_NUM_MAX,
            filter_len: tf_len,
            filter_blocks: tf_blocks,
            filter: tbl_filter,
        };
        assert!(read_table_keys_and_blocks(&grid, &tbl_meta).is_ok());

        let mut bad_cnt_meta = clone_table_meta(&tbl_meta);
        bad_cnt_meta.entry_count = std::num::NonZeroU32::new(5).unwrap();
        assert!(matches!(
            read_table_keys_and_blocks(&grid, &bad_cnt_meta),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        ));
        let mut bad_max_meta = clone_table_meta(&tbl_meta);
        bad_max_meta.max_key = key(41, 6);
        assert!(matches!(
            read_table_keys_and_blocks(&grid, &bad_max_meta),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        ));
        let mut bad_min_tx_num = clone_table_meta(&tbl_meta);
        bad_min_tx_num.min_tx_num = 0;
        assert!(matches!(
            read_table_keys_and_blocks(&grid, &bad_min_tx_num),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        ));
        let mut bad_max_tx_num = clone_table_meta(&tbl_meta);
        bad_max_tx_num.max_tx_num = TX_NUM_MAX - 1;
        assert!(matches!(
            read_table_keys_and_blocks(&grid, &bad_max_tx_num),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        ));
        let mut bad_min_single = clone_table_meta(&single_meta);
        let single_d = grid.put(
            crate::grid::UserBlockKind::TableData,
            encode_data_block(&[key(10, 5), key(11, 6)]),
        );
        bad_min_single.storage = TxidTableStorage::SingleBlock { root: single_d };
        assert!(matches!(
            read_table_keys_and_blocks(&grid, &bad_min_single),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        ));
        bad_min_single.entry_count = std::num::NonZeroU32::new(2).unwrap();
        bad_min_single.min_key = key(9, 5);
        bad_min_single.max_key = key(11, 6);
        assert!(matches!(
            read_table_keys_and_blocks(&grid, &bad_min_single),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        ));
        bad_min_single.min_key = key(10, 5);
        bad_min_single.max_key = key(12, 6);
        assert!(matches!(
            read_table_keys_and_blocks(&grid, &bad_min_single),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        ));

        assert!(!tbl_meta.overlaps_prefix(9u64.to_be_bytes()));
        assert!(!tbl_meta.overlaps_prefix(41u64.to_be_bytes()));
        assert!(tbl_meta.overlaps_prefix(10u64.to_be_bytes()));
        assert!(tbl_meta.overlaps_prefix(40u64.to_be_bytes()));

        grid.clear_reads();
        let mut out = Vec::new();
        find_prefix_in_table(
            &grid,
            &tbl_meta,
            9u64.to_be_bytes(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        find_prefix_in_table(
            &grid,
            &tbl_meta,
            41u64.to_be_bytes(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        assert_eq!(grid.read_count(), 0);

        grid.clear_reads();
        find_prefix_in_table(
            &grid,
            &tbl_meta,
            20u64.to_be_bytes(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, vec![TxNum::new(TX_NUM_MAX).unwrap()]);
        assert_eq!(grid.read_count(), 2);
        assert_eq!(
            grid.read_count_by_kind(crate::grid::UserBlockKind::TableIndex),
            0
        );

        let mut scan_zero_out = Vec::new();
        scan_data_block_for_prefix(
            &[*key(5, 0).as_bytes(), *key(6, 1).as_bytes()],
            5u64.to_be_bytes(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut scan_zero_out,
        )
        .unwrap();
        assert_eq!(scan_zero_out, vec![TxNum::new(0).unwrap()]);
    }

    #[test]
    fn txid_lsm_multi_level_compaction_range_pruning_recovery_and_rewind_boundaries() {
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut storage = CountingStorage::new(shared);
        let file = crate::storage::FileId::TxidGrid;
        let config = TxidLsmConfig {
            target_table_keys: 4,
            l0_compaction_trigger: 2,
        };
        let mut lsm = TxidLsm::new_empty(file, 1024, config);

        let mut tx_num = 0u64;
        for batch_idx in 0..2u64 {
            let mut keys = Vec::new();
            for j in 0..4u64 {
                let prefix = ((batch_idx * 4 + j + 1) * 100).to_be_bytes();
                keys.push(TxidKey::new(prefix, TxNum::new(tx_num).unwrap()));
                tx_num += 1;
            }
            let prep = lsm.prepare_append(&mut storage, keys).unwrap();
            lsm.finish_update(prep);
        }
        assert!(lsm.manifest.levels[0].is_empty());
        assert_eq!(lsm.manifest.level_keys(1), 8);
        assert!(lsm.manifest.levels[2].is_empty());

        for batch_idx in 2..14u64 {
            let mut keys = Vec::new();
            for j in 0..4u64 {
                let prefix = ((batch_idx * 4 + j + 1) * 100).to_be_bytes();
                keys.push(TxidKey::new(prefix, TxNum::new(tx_num).unwrap()));
                tx_num += 1;
            }
            let prep = lsm.prepare_append(&mut storage, keys).unwrap();
            lsm.finish_update(prep);
        }
        assert!(lsm.manifest.levels[0].is_empty());
        assert!(lsm.manifest.level_keys(1) <= 8);
        assert!(lsm.manifest.levels[2].len() >= 4);
        assert_eq!(lsm.allocated_block_count(), lsm.live_block_count().unwrap());

        let untouched_l2_0_id = lsm.manifest.levels[2][0].id;
        let mid_table = lsm.manifest.levels[2][1].clone();
        let mid_prefix = mid_table.min_key.prefix();
        let extra = vec![TxidKey::new(mid_prefix, TxNum::new(tx_num).unwrap())];
        tx_num += 1;
        let prep_l0_a = lsm.prepare_append(&mut storage, extra).unwrap();
        lsm.finish_update(prep_l0_a);
        let prep_l0_b = lsm
            .prepare_append(
                &mut storage,
                vec![TxidKey::new(mid_prefix, TxNum::new(tx_num).unwrap())],
            )
            .unwrap();
        tx_num += 1;
        lsm.finish_update(prep_l0_b);
        assert!(lsm.manifest.levels[0].is_empty());
        assert_eq!(lsm.manifest.levels[2][0].id, untouched_l2_0_id);
        assert_eq!(lsm.find_candidates(&storage, mid_prefix).unwrap().len(), 3);

        let l2_0_max_prefix = lsm.manifest.levels[2][0].max_key.prefix();
        let prep_same_a = lsm
            .prepare_append(
                &mut storage,
                vec![TxidKey::new(l2_0_max_prefix, TxNum::new(tx_num).unwrap())],
            )
            .unwrap();
        tx_num += 1;
        lsm.finish_update(prep_same_a);
        let prep_same_b = lsm
            .prepare_append(
                &mut storage,
                vec![TxidKey::new(l2_0_max_prefix, TxNum::new(tx_num).unwrap())],
            )
            .unwrap();
        tx_num += 1;
        lsm.finish_update(prep_same_b);
        assert_eq!(
            lsm.find_candidates(&storage, l2_0_max_prefix)
                .unwrap()
                .len(),
            3
        );

        let mut boundary_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let boundary_config = TxidLsmConfig {
            target_table_keys: 6,
            l0_compaction_trigger: 2,
        };
        let mut boundary_lsm = TxidLsm::new_empty(file, 1024, boundary_config);
        let boundary_batches = [
            vec![
                TxidKey::new(10u64.to_be_bytes(), TxNum::new(1).unwrap()),
                TxidKey::new(11u64.to_be_bytes(), TxNum::new(2).unwrap()),
                TxidKey::new(12u64.to_be_bytes(), TxNum::new(3).unwrap()),
                TxidKey::new(13u64.to_be_bytes(), TxNum::new(4).unwrap()),
                TxidKey::new(14u64.to_be_bytes(), TxNum::new(5).unwrap()),
                TxidKey::new(20u64.to_be_bytes(), TxNum::new(0).unwrap()),
            ],
            vec![
                TxidKey::new(30u64.to_be_bytes(), TxNum::new(TX_NUM_MAX).unwrap()),
                TxidKey::new(31u64.to_be_bytes(), TxNum::new(6).unwrap()),
            ],
        ];
        for batch in boundary_batches {
            let prep = boundary_lsm
                .prepare_append(&mut boundary_storage, batch)
                .unwrap();
            boundary_lsm.finish_update(prep);
        }
        assert!(boundary_lsm.manifest.levels[0].is_empty());
        assert_eq!(boundary_lsm.manifest.levels[1].len(), 2);
        assert_eq!(
            boundary_lsm
                .find_candidates(&boundary_storage, 20u64.to_be_bytes())
                .unwrap(),
            vec![TxNum::new(0).unwrap()]
        );
        assert_eq!(
            boundary_lsm
                .find_candidates(&boundary_storage, 30u64.to_be_bytes())
                .unwrap(),
            vec![TxNum::new(TX_NUM_MAX).unwrap()]
        );
        let orig_b_l1_0_id = boundary_lsm.manifest.levels[1][0].id;
        let b_max_prefix = boundary_lsm.manifest.levels[1][0].max_key.prefix();
        let prep_b1 = boundary_lsm
            .prepare_append(
                &mut boundary_storage,
                vec![TxidKey::new(b_max_prefix, TxNum::new(7).unwrap())],
            )
            .unwrap();
        boundary_lsm.finish_update(prep_b1);
        let prep_b2 = boundary_lsm
            .prepare_append(
                &mut boundary_storage,
                vec![TxidKey::new(b_max_prefix, TxNum::new(8).unwrap())],
            )
            .unwrap();
        boundary_lsm.finish_update(prep_b2);
        assert_ne!(boundary_lsm.manifest.levels[1][0].id, orig_b_l1_0_id);
        assert_eq!(
            boundary_lsm
                .find_candidates(&boundary_storage, b_max_prefix)
                .unwrap(),
            vec![
                TxNum::new(0).unwrap(),
                TxNum::new(7).unwrap(),
                TxNum::new(8).unwrap(),
            ]
        );

        let last_l2 = lsm.manifest.levels[2].last().unwrap().clone();
        let target_prefix = last_l2.min_key.prefix();
        let _ = storage.take_reads();
        let found = lsm.find_candidates(&storage, target_prefix).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(storage.take_reads(), 1);

        let first_l2 = lsm.manifest.levels[2][0].clone();
        let _ = storage.take_reads();
        let found_first = lsm
            .find_candidates(&storage, first_l2.min_key.prefix())
            .unwrap();
        assert_eq!(found_first.len(), 1);
        assert_eq!(storage.take_reads(), 1);

        let before_rb_alloc = lsm.allocated_block_count();
        let _rolled_back = lsm
            .prepare_append(
                &mut storage,
                vec![TxidKey::new(
                    999_999u64.to_be_bytes(),
                    TxNum::new(tx_num).unwrap(),
                )],
            )
            .unwrap();
        lsm.rollback_prepared();
        assert_eq!(lsm.allocated_block_count(), before_rb_alloc);
        assert!(
            lsm.find_candidates(&storage, 999_999u64.to_be_bytes())
                .unwrap()
                .is_empty()
        );

        let exact_max_table = lsm.manifest.levels[2][1].clone();
        let target_rewind = exact_max_table.max_tx_num;
        let prep_rw = lsm.prepare_rewind(&mut storage, target_rewind).unwrap();
        let cp_rw = prep_rw.grid_checkpoint().clone();
        lsm.finish_update(prep_rw);
        assert_eq!(lsm.allocated_block_count(), lsm.live_block_count().unwrap());
        for level in &lsm.manifest.levels {
            for tbl in level.iter() {
                assert!(tbl.max_tx_num < target_rewind);
            }
        }
        let reopened_rw = TxidLsm::open(&storage, file, &cp_rw, config).unwrap();
        assert_eq!(reopened_rw.manifest.levels, lsm.manifest.levels);

        assert!(!lsm.needs_recovery());
        lsm.mark_needs_recovery();
        assert!(lsm.needs_recovery());
        assert!(matches!(
            lsm.find_candidates(&storage, target_prefix),
            Err(TxidError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery
            ))
        ));
        assert!(matches!(
            lsm.prepare_append(
                &mut storage,
                vec![TxidKey::new(1u64.to_be_bytes(), TxNum::new(0).unwrap())]
            ),
            Err(TxidError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery
            ))
        ));
        assert!(matches!(
            lsm.prepare_rewind(&mut storage, 0),
            Err(TxidError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery
            ))
        ));
    }

    #[test]
    fn txid_table_meta_and_index_reject_oversized_entry_counts_and_report_bounds() {
        let mut grid = FakeGrid::new();
        let ptr1 = grid.put(
            crate::grid::UserBlockKind::TableData,
            encode_data_block(&[key(1, 0)]),
        );
        let ptr2 = grid.put(
            crate::grid::UserBlockKind::TableData,
            encode_data_block(&[key(2, 1)]),
        );
        let idx = TxidIndexBlock {
            entry_count: 2,
            max_key: key(2, 1),
            chunks: vec![
                TxidIndexEntry {
                    first_key: key(1, 0),
                    pointer: ptr1,
                },
                TxidIndexEntry {
                    first_key: key(2, 1),
                    pointer: ptr2,
                },
            ],
        };
        let encoded_idx = encode_index_block(&idx);
        assert!(decode_index_block(&encoded_idx).is_ok());

        let mut at_chunk_max = encoded_idx.clone();
        at_chunk_max[12..16].copy_from_slice(&(2 * TXID_DATA_KEYS_MAX as u32).to_le_bytes());
        assert!(decode_index_block(&at_chunk_max).is_ok());

        let mut too_many_for_chunks = encoded_idx.clone();
        too_many_for_chunks[12..16]
            .copy_from_slice(&((2 * TXID_DATA_KEYS_MAX as u32) + 1).to_le_bytes());
        assert_eq!(
            decode_index_block(&too_many_for_chunks),
            Err(TxidCorruptReason::IndexBlockHeader)
        );

        let wide_chunks: Vec<TxidIndexEntry> = (0..300u64)
            .map(|i| TxidIndexEntry {
                first_key: key(i + 1, i),
                pointer: ptr1,
            })
            .collect();
        let wide_idx = TxidIndexBlock {
            entry_count: TXID_TABLE_KEYS_MAX as u32,
            max_key: key(300, 299),
            chunks: wide_chunks,
        };
        let encoded_wide = encode_index_block(&wide_idx);
        assert!(decode_index_block(&encoded_wide).is_ok());

        let mut over_table_max = encoded_wide.clone();
        over_table_max[12..16].copy_from_slice(&((TXID_TABLE_KEYS_MAX as u32) + 2).to_le_bytes());
        assert_eq!(
            decode_index_block(&over_table_max),
            Err(TxidCorruptReason::IndexBlockHeader)
        );

        let filter = crate::utxo_forest::BinaryFuse8::build(&[1u64, 2u64]).unwrap();
        let (filter_len, filter_blocks) =
            crate::utxo_forest::write_filter_to_grid(&mut grid, &filter).unwrap();
        let meta = TxidTableMeta {
            id: 0,
            storage: TxidTableStorage::Indexed {
                index_root: ptr1,
                chunks: wide_idx.chunks,
            },
            entry_count: std::num::NonZeroU32::new(TXID_TABLE_KEYS_MAX as u32).unwrap(),
            min_key: key(10, 0),
            max_key: key(20, TXID_TABLE_KEYS_MAX as u64 - 1),
            min_tx_num: 0,
            max_tx_num: TXID_TABLE_KEYS_MAX as u64 - 1,
            filter_len,
            filter_blocks: filter_blocks.clone(),
            filter,
        };
        let mut meta_bytes = Vec::new();
        meta.encode_record(&mut meta_bytes).unwrap();
        assert!(decode_raw_table_meta(&mut meta_bytes.as_slice()).is_ok());

        let mut meta_over_max = meta_bytes.clone();
        meta_over_max[53..57].copy_from_slice(&((TXID_TABLE_KEYS_MAX as u32) + 1).to_le_bytes());
        meta_over_max[91..99].copy_from_slice(&(TXID_TABLE_KEYS_MAX as u64).to_le_bytes());
        assert_eq!(
            decode_raw_table_meta(&mut meta_over_max.as_slice()).err(),
            Some(TxidCorruptReason::ManifestTableMeta)
        );

        let mut meta_short_span = meta_bytes.clone();
        meta_short_span[91..99].copy_from_slice(&(TXID_TABLE_KEYS_MAX as u64 - 2).to_le_bytes());
        assert_eq!(
            decode_raw_table_meta(&mut meta_short_span.as_slice()).err(),
            Some(TxidCorruptReason::ManifestTableMeta)
        );

        let mut meta_nonzero_min_short_span = meta_bytes.clone();
        meta_nonzero_min_short_span[53..57].copy_from_slice(&4u32.to_le_bytes());
        meta_nonzero_min_short_span[57..70].copy_from_slice(key(10, 10).as_bytes());
        meta_nonzero_min_short_span[70..83].copy_from_slice(key(20, 11).as_bytes());
        meta_nonzero_min_short_span[83..91].copy_from_slice(&10u64.to_le_bytes());
        meta_nonzero_min_short_span[91..99].copy_from_slice(&11u64.to_le_bytes());
        assert_eq!(
            decode_raw_table_meta(&mut meta_nonzero_min_short_span.as_slice()).err(),
            Some(TxidCorruptReason::ManifestTableMeta)
        );

        struct DummyGridWriter(u64);
        impl GridWriter for DummyGridWriter {
            fn write_block(
                &mut self,
                _kind: crate::grid::UserBlockKind,
                _payload: &[u8],
            ) -> Result<crate::grid::BlockPointer, crate::grid::GridWriteError> {
                self.0 += 1;
                Ok(crate::grid::BlockPointer {
                    address: crate::grid::BlockAddress::new(self.0).unwrap(),
                    checksum: [0; 32],
                })
            }
        }
        let mut dummy_writer = DummyGridWriter(0);
        let max_manifest = vec![0u8; TXID_MANIFEST_INDEX_CHUNKS_MAX * TXID_MANIFEST_CHUNK_DATA_MAX];
        assert!(write_manifest_to_grid(&mut dummy_writer, &max_manifest).is_ok());
        let over_manifest =
            vec![0u8; (TXID_MANIFEST_INDEX_CHUNKS_MAX + 1) * TXID_MANIFEST_CHUNK_DATA_MAX + 1];
        assert_eq!(
            write_manifest_to_grid(&mut dummy_writer, &over_manifest),
            Err(TxidError::ManifestTooLarge)
        );

        let three_keys = vec![key(1, 0), key(2, 1), key(3, 2)];
        let table_meta = write_table_to_grid(&mut grid, 99, &three_keys).unwrap();
        assert!(read_table_keys_and_blocks(&grid, &table_meta).is_ok());
        let mut bad_count = clone_table_meta(&table_meta);
        bad_count.entry_count = std::num::NonZeroU32::new(4).unwrap();
        assert_eq!(
            read_table_keys_and_blocks(&grid, &bad_count),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );
        let mut bad_min = clone_table_meta(&table_meta);
        bad_min.min_key = key(0, 0);
        assert_eq!(
            read_table_keys_and_blocks(&grid, &bad_min),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );
        let mut bad_max = clone_table_meta(&table_meta);
        bad_max.max_key = key(4, 2);
        assert_eq!(
            read_table_keys_and_blocks(&grid, &bad_max),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        let file = crate::storage::FileId::TxidGrid;
        let config = TxidLsmConfig {
            l0_compaction_trigger: 2,
            target_table_keys: 4,
        };
        let mut storage =
            CountingStorage::new(crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            ));
        let mut lsm = TxidLsm::new_empty(file, 256, config);
        assert_eq!(lsm.tx_num_bounds(), None);
        let prep = lsm
            .prepare_append(
                &mut storage,
                vec![key(10, 0), key(20, 1), key(30, 2), key(40, 3)],
            )
            .unwrap();
        lsm.finish_update(prep);
        assert_eq!(lsm.tx_num_bounds(), Some((0, 3)));
        let prep_rw = lsm.prepare_rewind(&mut storage, 2).unwrap();
        lsm.finish_update(prep_rw);
        assert_eq!(lsm.tx_num_bounds(), Some((0, 1)));
    }

    #[test]
    fn txid_lsm_manifest_shares_untouched_levels_and_tables_with_arc() {
        let mut storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let file = crate::storage::FileId::TxidGrid;
        let config = TxidLsmConfig {
            target_table_keys: 4,
            l0_compaction_trigger: 3,
        };
        let mut lsm = TxidLsm::new_empty(file, 1024, config);

        let assert_unique_refs = |manifest: &TxidManifest| {
            for level in &manifest.levels {
                assert_eq!(std::sync::Arc::strong_count(level), 1);
                for table in level.iter() {
                    assert_eq!(std::sync::Arc::strong_count(table), 1);
                }
            }
        };

        let mut tx_num = 0u64;
        for batch_idx in 0..18u64 {
            let mut keys = Vec::new();
            for j in 0..4u64 {
                let prefix = ((batch_idx * 4 + j + 1) * 100).to_be_bytes();
                keys.push(TxidKey::new(prefix, TxNum::new(tx_num).unwrap()));
                tx_num += 1;
            }
            let prep = lsm.prepare_append(&mut storage, keys).unwrap();
            lsm.finish_update(prep);
            assert_unique_refs(&lsm.manifest);
        }
        assert!(lsm.manifest.levels[0].is_empty());
        assert!(!lsm.manifest.levels[1].is_empty());
        assert!(lsm.manifest.levels[2].len() >= 4);

        let l1_before_append = std::sync::Arc::clone(&lsm.manifest.levels[1]);
        let l2_before_append = std::sync::Arc::clone(&lsm.manifest.levels[2]);
        let l3_before_append = std::sync::Arc::clone(&lsm.manifest.levels[3]);
        let prep_l0 = lsm
            .prepare_append(
                &mut storage,
                vec![TxidKey::new(
                    900_000u64.to_be_bytes(),
                    TxNum::new(tx_num).unwrap(),
                )],
            )
            .unwrap();
        assert!(!std::sync::Arc::ptr_eq(
            &lsm.manifest.levels[0],
            &prep_l0.next_manifest.levels[0]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l1_before_append,
            &prep_l0.next_manifest.levels[1]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l2_before_append,
            &prep_l0.next_manifest.levels[2]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l3_before_append,
            &prep_l0.next_manifest.levels[3]
        ));
        tx_num += 1;
        lsm.finish_update(prep_l0);
        drop(l1_before_append);
        drop(l2_before_append);
        drop(l3_before_append);
        assert_unique_refs(&lsm.manifest);

        let l0_before_rb = std::sync::Arc::clone(&lsm.manifest.levels[0]);
        let l0_table_before_rb = std::sync::Arc::clone(&lsm.manifest.levels[0][0]);
        let l1_before_rb = std::sync::Arc::clone(&lsm.manifest.levels[1]);
        let l2_before_rb = std::sync::Arc::clone(&lsm.manifest.levels[2]);
        let prep_rb = lsm
            .prepare_append(
                &mut storage,
                vec![TxidKey::new(
                    900_100u64.to_be_bytes(),
                    TxNum::new(tx_num).unwrap(),
                )],
            )
            .unwrap();
        assert_eq!(prep_rb.next_manifest.levels[0].len(), 2);
        assert!(std::sync::Arc::ptr_eq(
            &l0_table_before_rb,
            &prep_rb.next_manifest.levels[0][1]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l1_before_rb,
            &prep_rb.next_manifest.levels[1]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l2_before_rb,
            &prep_rb.next_manifest.levels[2]
        ));
        drop(prep_rb);
        lsm.rollback_prepared();
        assert!(std::sync::Arc::ptr_eq(
            &l0_before_rb,
            &lsm.manifest.levels[0]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l0_table_before_rb,
            &lsm.manifest.levels[0][0]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l1_before_rb,
            &lsm.manifest.levels[1]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l2_before_rb,
            &lsm.manifest.levels[2]
        ));
        drop(l0_before_rb);
        drop(l0_table_before_rb);
        drop(l1_before_rb);
        drop(l2_before_rb);
        assert_unique_refs(&lsm.manifest);

        let prep_l0_second = lsm
            .prepare_append(
                &mut storage,
                vec![TxidKey::new(
                    900_150u64.to_be_bytes(),
                    TxNum::new(tx_num).unwrap(),
                )],
            )
            .unwrap();
        tx_num += 1;
        lsm.finish_update(prep_l0_second);
        assert_eq!(lsm.manifest.levels[0].len(), 2);
        assert_unique_refs(&lsm.manifest);

        let l2_before_compact = std::sync::Arc::clone(&lsm.manifest.levels[2]);
        let l3_before_compact = std::sync::Arc::clone(&lsm.manifest.levels[3]);
        let prep_compact = lsm
            .prepare_append(
                &mut storage,
                vec![TxidKey::new(
                    900_200u64.to_be_bytes(),
                    TxNum::new(tx_num).unwrap(),
                )],
            )
            .unwrap();
        tx_num += 1;
        assert!(prep_compact.next_manifest.levels[0].is_empty());
        assert!(std::sync::Arc::ptr_eq(
            &l3_before_compact,
            &prep_compact.next_manifest.levels[3]
        ));
        let compacted = &prep_compact.next_manifest.levels[2];
        assert_eq!(compacted.len(), l2_before_compact.len() + 1);
        for (before, after) in l2_before_compact.iter().zip(compacted.iter()) {
            assert!(std::sync::Arc::ptr_eq(before, after));
        }
        lsm.finish_update(prep_compact);
        drop(l2_before_compact);
        drop(l3_before_compact);
        assert_unique_refs(&lsm.manifest);

        let rewind_target = tx_num;
        let prep_new_l0 = lsm
            .prepare_append(
                &mut storage,
                vec![TxidKey::new(
                    900_300u64.to_be_bytes(),
                    TxNum::new(tx_num).unwrap(),
                )],
            )
            .unwrap();
        lsm.finish_update(prep_new_l0);
        assert_eq!(lsm.manifest.levels[0].len(), 1);
        assert_unique_refs(&lsm.manifest);

        let l1_before_rw = std::sync::Arc::clone(&lsm.manifest.levels[1]);
        let l2_before_rw = std::sync::Arc::clone(&lsm.manifest.levels[2]);
        let l3_before_rw = std::sync::Arc::clone(&lsm.manifest.levels[3]);
        let prep_rw_rb = lsm.prepare_rewind(&mut storage, rewind_target).unwrap();
        assert!(prep_rw_rb.next_manifest.levels[0].is_empty());
        assert!(std::sync::Arc::ptr_eq(
            &l1_before_rw,
            &prep_rw_rb.next_manifest.levels[1]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l2_before_rw,
            &prep_rw_rb.next_manifest.levels[2]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l3_before_rw,
            &prep_rw_rb.next_manifest.levels[3]
        ));
        drop(prep_rw_rb);
        lsm.rollback_prepared();
        assert_eq!(lsm.manifest.levels[0].len(), 1);
        drop(l1_before_rw);
        drop(l2_before_rw);
        drop(l3_before_rw);
        assert_unique_refs(&lsm.manifest);

        let l1_before_rw = std::sync::Arc::clone(&lsm.manifest.levels[1]);
        let l2_before_rw = std::sync::Arc::clone(&lsm.manifest.levels[2]);
        let l3_before_rw = std::sync::Arc::clone(&lsm.manifest.levels[3]);
        let prep_rw = lsm.prepare_rewind(&mut storage, rewind_target).unwrap();
        assert!(std::sync::Arc::ptr_eq(
            &l1_before_rw,
            &prep_rw.next_manifest.levels[1]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l2_before_rw,
            &prep_rw.next_manifest.levels[2]
        ));
        assert!(std::sync::Arc::ptr_eq(
            &l3_before_rw,
            &prep_rw.next_manifest.levels[3]
        ));
        lsm.finish_update(prep_rw);
        drop(l1_before_rw);
        drop(l2_before_rw);
        drop(l3_before_rw);
        assert_unique_refs(&lsm.manifest);

        let partial_target = lsm.manifest.levels[2].last().unwrap().max_tx_num;
        let prep_partial = lsm.prepare_rewind(&mut storage, partial_target).unwrap();
        let before = &lsm.manifest.levels[2];
        let (last, retained) = before.split_last().unwrap();
        assert!(last.min_tx_num < partial_target);
        let after = &prep_partial.next_manifest.levels[2];
        assert_eq!(after.len(), before.len());
        for (original, kept) in retained.iter().zip(after.iter()) {
            assert!(std::sync::Arc::ptr_eq(original, kept));
        }
        let rebuilt = after.last().unwrap();
        assert!(!std::sync::Arc::ptr_eq(last, rebuilt));
        assert_eq!(rebuilt.min_tx_num, last.min_tx_num);
        assert_eq!(rebuilt.max_tx_num, partial_target - 1);
        assert!(std::sync::Arc::ptr_eq(
            &lsm.manifest.levels[3],
            &prep_partial.next_manifest.levels[3]
        ));
        lsm.finish_update(prep_partial);
        assert_unique_refs(&lsm.manifest);

        let prep_empty = lsm.prepare_rewind(&mut storage, 0).unwrap();
        assert_eq!(prep_empty.next_manifest.table_count(), 0);
        lsm.finish_update(prep_empty);
        assert_eq!(lsm.manifest.table_count(), 0);
        assert!(lsm.manifest_blocks.is_empty());
        assert_unique_refs(&lsm.manifest);
    }

    #[test]
    fn txid_table_round_trips_multiple_filter_and_data_batches() {
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(crate::storage::FileId::TxidGrid, 64);
        let count = 3 * crate::grid::WRITE_BATCH_BLOCKS_MAX * TXID_DATA_KEYS_MAX + 1;
        let keys: Vec<_> = (0..usize_to_u64(count)).map(|i| key(i, i)).collect();
        storage.trace_block_writes();
        let table = write_table_to_grid(&mut grid.as_writer(&mut storage), 0, &keys).unwrap();
        let runs: Vec<_> = storage.block_writes().iter().map(|&(_, len)| len).collect();
        assert_eq!(runs, [2, 4, 4, 4, 1, 1]);
        let reader = grid.as_reader(&storage);
        let filter = crate::utxo_forest::read_filter_from_grid(
            &reader,
            table.filter_len,
            &table.filter_blocks,
        )
        .unwrap();
        assert_eq!(filter, table.filter);
        let (actual, blocks) = read_table_keys_and_blocks(&reader, &table).unwrap();
        assert_eq!(actual, keys);
        assert_eq!(blocks.len(), runs.iter().sum::<usize>());
    }

    #[test]
    fn txid_lsm_deduplicates_across_full_and_partial_output_tables() {
        let file = crate::storage::FileId::TxidGrid;
        let config = TxidLsmConfig {
            target_table_keys: 2,
            l0_compaction_trigger: 4,
        };
        let keys = [key(1, 0), key(2, 1), key(2, 2), key(3, 3)];
        for count in [3, 4] {
            let mut storage = crate::grid::sim::SimStorage::new();
            let mut lsm = TxidLsm::new_empty(file, 64, config);
            for batch in [&keys[..2], &keys[1..3], &keys[2..count]] {
                let update = lsm.prepare_append(&mut storage, batch.to_vec()).unwrap();
                lsm.finish_update(update);
            }
            let update = lsm
                .prepare_append(&mut storage, vec![keys[count - 1]])
                .unwrap();
            let checkpoint = update.grid_checkpoint().clone();
            lsm.finish_update(update);
            let reopened = TxidLsm::open(&storage, file, &checkpoint, config).unwrap();
            assert!(reopened.manifest.levels[0].is_empty());
            assert_eq!(reopened.manifest.levels[1].len(), 2);
            let reader = reopened.grid.as_reader(&storage);
            for (table, expected) in reopened.manifest.levels[1]
                .iter()
                .zip(keys[..count].chunks(2))
            {
                let (actual, _) = read_table_keys_and_blocks(&reader, table).unwrap();
                assert_eq!(actual, expected);
            }
            assert_eq!(
                reopened.allocated_block_count(),
                reopened.live_block_count().unwrap()
            );
        }
    }

    #[test]
    fn txid_lsm_rejects_mismatched_keys_before_writing_compacted_table() {
        let file = crate::storage::FileId::TxidGrid;
        let config = TxidLsmConfig {
            target_table_keys: 2,
            l0_compaction_trigger: 2,
        };
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 64);
        let mut writer = grid.as_writer(&mut storage);
        let table = write_table_to_grid(&mut writer, 0, &[key(1, 2), key(3, 3)]).unwrap();
        let mut meta = clone_table_meta(&table);
        meta.min_key = key(1, 0);
        meta.max_key = key(3, 1);
        meta.min_tx_num = 0;
        meta.max_tx_num = 1;
        let mut manifest = TxidManifest::empty();
        manifest.next_table_id = 1;
        std::sync::Arc::make_mut(&mut manifest.levels[0]).push(std::sync::Arc::new(meta));
        let payload = manifest.encode_payload().unwrap();
        let (root, _) = write_manifest_to_grid(&mut writer, &payload).unwrap();
        let checkpoint = grid.prepare_checkpoint(&mut storage, Some(root)).unwrap();
        let mut lsm = TxidLsm::open(&storage, file, checkpoint.checkpoint(), config).unwrap();
        let before = lsm.grid.free_set().clone();
        let error = lsm
            .prepare_append(&mut storage, vec![key(2, 2), key(4, 3)])
            .unwrap_err();
        assert_eq!(error, TxidError::Corrupt(TxidCorruptReason::DataBlockOrder));
        assert_eq!(lsm.grid.free_set(), &before);
        assert_eq!(lsm.manifest, manifest);
    }

    #[test]
    fn txid_lsm_streaming_cursor_detects_corruption_and_rolls_back_compaction() {
        let mut fake = FakeGrid::new();
        let multi_count = TXID_DATA_KEYS_MAX + 8;
        let keys: Vec<TxidKey> = (0..multi_count)
            .map(|i| key((i as u64) * 2 + 10, i as u64))
            .collect();
        let meta = write_table_to_grid(&mut fake, 1, &keys).unwrap();
        let TxidTableStorage::Indexed { index_root, chunks } = &meta.storage else {
            panic!("expected indexed multi-block table");
        };
        assert_eq!(chunks.len(), 2);

        let raw_index = fake
            .read_block(*index_root, crate::grid::UserBlockKind::TableIndex)
            .unwrap();
        let decoded_index = decode_index_block(&raw_index).unwrap();
        assert_eq!(&decoded_index.chunks, chunks);
        assert_eq!(decoded_index.entry_count, meta.entry_count.get());
        assert_eq!(decoded_index.max_key, meta.max_key);

        let mut bad_first_key_index = decoded_index.clone();
        bad_first_key_index.chunks[1].first_key = key((TXID_DATA_KEYS_MAX as u64) * 2 + 9, 0);
        let bad_first_key_root = fake.put(
            crate::grid::UserBlockKind::TableIndex,
            encode_index_block(&bad_first_key_index),
        );
        let mut bad_first_key_meta = clone_table_meta(&meta);
        bad_first_key_meta.storage = TxidTableStorage::Indexed {
            index_root: bad_first_key_root,
            chunks: bad_first_key_index.chunks,
        };
        assert_eq!(
            read_table_keys_and_blocks(&fake, &bad_first_key_meta),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        let mut overlap_keys = keys[TXID_DATA_KEYS_MAX..].to_vec();
        overlap_keys[0] = keys[TXID_DATA_KEYS_MAX - 1];
        let overlap_ptr = fake.put(
            crate::grid::UserBlockKind::TableData,
            encode_data_block(&overlap_keys),
        );
        let mut overlap_index = decoded_index.clone();
        overlap_index.chunks[1] = TxidIndexEntry {
            first_key: overlap_keys[0],
            pointer: overlap_ptr,
        };
        let overlap_index_root = fake.put(
            crate::grid::UserBlockKind::TableIndex,
            encode_index_block(&overlap_index),
        );
        let mut overlap_meta = clone_table_meta(&meta);
        overlap_meta.storage = TxidTableStorage::Indexed {
            index_root: overlap_index_root,
            chunks: overlap_index.chunks,
        };
        assert_eq!(
            read_table_keys_and_blocks(&fake, &overlap_meta),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        let mut bad_count_index = decoded_index.clone();
        bad_count_index.entry_count = meta.entry_count.get() + 1;
        let bad_count_root = fake.put(
            crate::grid::UserBlockKind::TableIndex,
            encode_index_block(&bad_count_index),
        );
        let mut bad_count_meta = clone_table_meta(&meta);
        bad_count_meta.entry_count = std::num::NonZeroU32::new(meta.entry_count.get() + 1).unwrap();
        bad_count_meta.storage = TxidTableStorage::Indexed {
            index_root: bad_count_root,
            chunks: bad_count_index.chunks,
        };
        assert_eq!(
            read_table_keys_and_blocks(&fake, &bad_count_meta),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        let mut bad_min_tx_meta = clone_table_meta(&meta);
        bad_min_tx_meta.min_tx_num += 1;
        let mut bad_max_tx_meta = clone_table_meta(&meta);
        bad_max_tx_meta.max_tx_num = keys[TXID_DATA_KEYS_MAX - 2].tx_num().get();
        let mut read_scratch = crate::grid::RunScratch::new();
        for invalid in [bad_min_tx_meta, bad_max_tx_meta] {
            let mut cursor = TableKeyCursor::open(&invalid, &mut Vec::new());
            assert_eq!(
                cursor.next_key(&fake, &mut read_scratch),
                Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
            );
        }

        let file = crate::storage::FileId::TxidGrid;
        let cfg = TxidLsmConfig {
            target_table_keys: multi_count,
            l0_compaction_trigger: 2,
        };
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut lsm = TxidLsm::new_empty(file, 256, cfg);
        let update = lsm.prepare_append(&mut storage, keys).unwrap();
        lsm.finish_update(update);
        let before = lsm.grid.free_set().clone();
        let mut corrupt_table = clone_table_meta(&lsm.manifest.levels[0][0]);
        corrupt_table.max_tx_num += 1;
        std::sync::Arc::make_mut(&mut lsm.manifest.levels[0])[0] =
            std::sync::Arc::new(corrupt_table);
        let interleaved = (0..multi_count)
            .map(|i| key((i as u64) * 2 + 11, (i + multi_count) as u64))
            .collect();
        storage.trace_block_writes();
        let compact_err = lsm.prepare_append(&mut storage, interleaved).unwrap_err();
        assert_eq!(
            compact_err,
            TxidError::Corrupt(TxidCorruptReason::DataBlockOrder)
        );
        assert_eq!(storage.block_writes().len(), 6);
        assert_eq!(lsm.grid.free_set(), &before);
    }

    #[test]
    fn txid_lsm_rejects_impossible_transaction_span_during_merge() {
        let mut storage = crate::grid::sim::SimStorage::new();
        let config = TxidLsmConfig {
            target_table_keys: 2,
            l0_compaction_trigger: 2,
        };
        let mut lsm = TxidLsm::new_empty(crate::storage::FileId::TxidGrid, 64, config);
        let update = lsm.prepare_append(&mut storage, vec![key(1, 4)]).unwrap();
        lsm.finish_update(update);
        let before = lsm.grid.free_set().clone();
        let err = lsm
            .prepare_append(&mut storage, vec![key(2, 4)])
            .unwrap_err();
        assert_eq!(err, TxidError::Corrupt(TxidCorruptReason::DataBlockOrder));
        assert_eq!(lsm.grid.free_set(), &before);
    }

    #[test]
    fn txid_lsm_compaction_microbenchmark_batched_writes() {
        let file = crate::storage::FileId::TxidGrid;
        let table_keys = 16_384usize;
        let table_count = 12usize;
        let cfg = TxidLsmConfig {
            target_table_keys: table_keys,
            l0_compaction_trigger: table_count,
        };
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 4096);
        let mut manifest = TxidManifest::empty();

        for table_idx in 0..table_count {
            let mut keys = Vec::with_capacity(table_keys);
            for slot in 0..table_keys {
                let prefix = ((slot as u64) * (table_count as u64) + (table_idx as u64))
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15);
                let tx_num = (table_idx * table_keys + slot) as u64;
                keys.push(key(prefix, tx_num));
            }
            keys.sort_unstable();
            let id = manifest.next_table_id;
            manifest.next_table_id += 1;
            let meta = {
                let mut writer = grid.as_writer(&mut storage);
                write_table_to_grid(&mut writer, id, &keys).unwrap()
            };
            std::sync::Arc::make_mut(&mut manifest.levels[0]).push(meta);
        }

        storage.trace_block_writes();
        let mut release_addresses = Vec::new();
        let started = std::time::Instant::now();
        let compacted = compact_manifest_once(
            &mut grid,
            &mut storage,
            &mut manifest,
            cfg,
            true,
            &mut release_addresses,
        )
        .unwrap();
        let elapsed = started.elapsed();

        assert!(compacted);
        assert!(manifest.levels[0].is_empty());
        assert_eq!(manifest.levels[1].len(), table_count);
        assert_eq!(manifest.level_keys(1), table_count * table_keys);
        assert_eq!(release_addresses.len(), table_count * 6);
        let writes = storage.block_writes();
        let block_count: usize = writes.iter().map(|(_, count)| count).sum();
        assert_eq!(block_count, table_count * 6);
        assert!(
            writes.len() <= table_count * 3,
            "expected batched writes, got {} calls for {} blocks in {:?}",
            writes.len(),
            block_count,
            elapsed
        );
        eprintln!(
            "txid_lsm_compaction_microbenchmark: tables={} keys_per_table={} wall_ms={:.2} write_aligned_calls={} blocks_written={}",
            table_count,
            table_keys,
            elapsed.as_secs_f64() * 1000.0,
            writes.len(),
            block_count,
        );
    }

    #[test]
    fn txid_lsm_batches_cursor_and_filter_reads_via_read_blocks() {
        let mut fake = FakeGrid::new();
        let total_keys = TXID_DATA_KEYS_MAX * 9 + 17;
        let keys: Vec<TxidKey> = (0..total_keys)
            .map(|i| key((i as u64) * 2 + 10, i as u64))
            .collect();
        let meta = write_table_to_grid(&mut fake, 0, &keys).unwrap();
        let chunk_count = usize::try_from(meta.storage.data_block_count()).unwrap();
        assert_eq!(chunk_count, 10);

        fake.clear_reads();
        let mut release_addresses = Vec::new();
        let mut read_scratch = crate::grid::RunScratch::new();
        let mut cursor = TableKeyCursor::open(&meta, &mut release_addresses);
        let mut read_keys = Vec::with_capacity(keys.len());
        while let Some(k) = cursor.next_key(&fake, &mut read_scratch).unwrap() {
            read_keys.push(k);
        }
        assert_eq!(read_keys, keys);
        let cursor_batches = fake.take_read_batches();
        assert_eq!(
            cursor_batches.len(),
            chunk_count.div_ceil(crate::grid::GRID_IO_BATCH_BLOCKS_MAX)
        );
        assert_eq!(
            cursor_batches,
            vec![
                (crate::grid::UserBlockKind::TableData, 4),
                (crate::grid::UserBlockKind::TableData, 4),
                (crate::grid::UserBlockKind::TableData, 2),
            ]
        );
        assert_eq!(
            fake.read_count_by_kind(crate::grid::UserBlockKind::TableIndex),
            0
        );

        let filter_keys: Vec<u64> = (1..=300_000u64).collect();
        let big_filter = crate::utxo_forest::BinaryFuse8::build(&filter_keys).unwrap();
        let (filter_len, filter_blocks) =
            crate::utxo_forest::write_filter_to_grid(&mut fake, &big_filter).unwrap();
        assert!(filter_blocks.len() > crate::grid::GRID_IO_BATCH_BLOCKS_MAX);

        fake.clear_reads();
        let decoded =
            crate::utxo_forest::read_filter_from_grid(&fake, filter_len, &filter_blocks).unwrap();
        assert!(decoded.contains(1));
        assert!(decoded.contains(300_000));
        let filter_batches = fake.take_read_batches();
        assert_eq!(
            filter_batches.len(),
            filter_blocks
                .len()
                .div_ceil(crate::grid::GRID_IO_BATCH_BLOCKS_MAX)
        );
        assert!(
            filter_batches
                .iter()
                .all(|&(kind, len)| kind == crate::grid::UserBlockKind::Filter
                    && (1..=crate::grid::GRID_IO_BATCH_BLOCKS_MAX).contains(&len))
        );
        let total_filter_blocks_read: usize = filter_batches.iter().map(|&(_, len)| len).sum();
        assert_eq!(total_filter_blocks_read, filter_blocks.len());
    }

    #[test]
    fn txid_lsm_cached_index_avoids_table_index_reads_after_write_and_manifest_load() {
        let mut fake = FakeGrid::new();
        let total_keys = TXID_DATA_KEYS_MAX * 2 + 5;
        let keys: Vec<TxidKey> = (0..total_keys)
            .map(|i| key((i as u64) * 3 + 100, i as u64))
            .collect();
        let meta = write_table_to_grid(&mut fake, 0, &keys).unwrap();
        assert!(meta.storage.is_indexed());

        let target_key = keys[TXID_DATA_KEYS_MAX + 2];

        fake.clear_reads();
        let mut collected = Vec::new();
        collect_table_block_addresses(&meta, &mut collected);
        assert_eq!(fake.read_count(), 0);
        assert_eq!(collected.len(), 1 + 3 + meta.filter_blocks.len());

        let mut cursor_addrs = Vec::new();
        let _cursor = TableKeyCursor::open(&meta, &mut cursor_addrs);
        assert_eq!(fake.read_count(), 0);
        assert_eq!(cursor_addrs, collected);

        let mut out = Vec::new();
        find_prefix_in_overlapping_table(
            &fake,
            &meta,
            target_key.prefix(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, vec![target_key.tx_num()]);
        assert_eq!(
            fake.read_count_by_kind(crate::grid::UserBlockKind::TableIndex),
            0
        );
        assert_eq!(
            fake.read_count_by_kind(crate::grid::UserBlockKind::TableData),
            1
        );

        let mut manifest = TxidManifest::empty();
        manifest.next_table_id = 1;
        std::sync::Arc::make_mut(&mut manifest.levels[0]).push(std::sync::Arc::clone(&meta));
        let payload = manifest.encode_payload().unwrap();
        let (manifest_root, _) = write_manifest_to_grid(&mut fake, &payload).unwrap();
        fake.user_root = Some(manifest_root);

        fake.clear_reads();
        let (loaded_manifest, _) = load_manifest_from_grid(&fake).unwrap();
        assert_eq!(
            fake.read_count_by_kind(crate::grid::UserBlockKind::TableIndex),
            1
        );
        let loaded_meta = &loaded_manifest.levels[0][0];

        fake.clear_reads();
        let mut loaded_collected = Vec::new();
        collect_table_block_addresses(loaded_meta, &mut loaded_collected);
        assert_eq!(fake.read_count(), 0);
        assert_eq!(loaded_collected, collected);

        let mut loaded_cursor_addrs = Vec::new();
        let _loaded_cursor = TableKeyCursor::open(loaded_meta, &mut loaded_cursor_addrs);
        assert_eq!(fake.read_count(), 0);
        assert_eq!(loaded_cursor_addrs, collected);

        let mut loaded_out = Vec::new();
        find_prefix_in_overlapping_table(
            &fake,
            loaded_meta,
            target_key.prefix(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut loaded_out,
        )
        .unwrap();
        assert_eq!(loaded_out, vec![target_key.tx_num()]);
        assert_eq!(
            fake.read_count_by_kind(crate::grid::UserBlockKind::TableIndex),
            0
        );
        assert_eq!(
            fake.read_count_by_kind(crate::grid::UserBlockKind::TableData),
            1
        );
    }

    #[test]
    fn load_manifest_from_grid_rejects_inconsistent_table_index_blocks() {
        let mut fake = FakeGrid::new();
        let total_keys = TXID_DATA_KEYS_MAX * 2 + 5;
        let keys: Vec<TxidKey> = (0..total_keys)
            .map(|i| key((i as u64) * 3 + 100, i as u64))
            .collect();
        let meta = write_table_to_grid(&mut fake, 0, &keys).unwrap();
        let TxidTableStorage::Indexed { index_root, .. } = &meta.storage else {
            panic!("expected indexed table");
        };
        let index_root = *index_root;
        let raw_index = fake
            .read_block(index_root, crate::grid::UserBlockKind::TableIndex)
            .unwrap();
        let orig_index = decode_index_block(&raw_index).unwrap();

        let mut manifest = TxidManifest::empty();
        manifest.next_table_id = 1;
        std::sync::Arc::make_mut(&mut manifest.levels[0]).push(std::sync::Arc::clone(&meta));
        let payload = manifest.encode_payload().unwrap();
        let (manifest_root, _) = write_manifest_to_grid(&mut fake, &payload).unwrap();
        fake.user_root = Some(manifest_root);

        assert!(load_manifest_from_grid(&fake).is_ok());

        let mut wrong_chunk_count = orig_index.clone();
        wrong_chunk_count.chunks.pop();
        wrong_chunk_count.entry_count = u32::try_from(TXID_DATA_KEYS_MAX * 2).unwrap();
        fake.replace_payload(index_root, encode_index_block(&wrong_chunk_count));
        assert_eq!(
            load_manifest_from_grid(&fake),
            Err(TxidError::Corrupt(TxidCorruptReason::IndexBlockHeader))
        );

        let mut wrong_entry_count = orig_index.clone();
        wrong_entry_count.entry_count -= 1;
        fake.replace_payload(index_root, encode_index_block(&wrong_entry_count));
        assert_eq!(
            load_manifest_from_grid(&fake),
            Err(TxidError::Corrupt(TxidCorruptReason::IndexBlockHeader))
        );

        let mut wrong_max_key = orig_index.clone();
        wrong_max_key.max_key = key((total_keys as u64) * 3 + 101, total_keys as u64);
        fake.replace_payload(index_root, encode_index_block(&wrong_max_key));
        assert_eq!(
            load_manifest_from_grid(&fake),
            Err(TxidError::Corrupt(TxidCorruptReason::IndexBlockHeader))
        );

        let mut wrong_min_key = orig_index.clone();
        wrong_min_key.chunks[0].first_key = key(99, 0);
        fake.replace_payload(index_root, encode_index_block(&wrong_min_key));
        assert_eq!(
            load_manifest_from_grid(&fake),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        fake.replace_payload(index_root, encode_index_block(&orig_index));
        assert!(load_manifest_from_grid(&fake).is_ok());
    }

    #[test]
    fn electrum_script_hash_keys_support_large_prefix_scans_and_rewind() {
        let mut storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let file = crate::storage::FileId::ElectrumGrid;
        let config = TxidLsmConfig::DEFAULT;

        let script_a = [0x00, 0x14, 0xaa, 0xbb, 0xcc, 0xdd];
        let script_b = [0x51, 0x20, 0x11, 0x22, 0x33, 0x44];
        let hash_a = script_hash(&script_a);
        let hash_b = script_hash(&script_b);
        assert_ne!(hash_a, hash_b);
        assert_eq!(script_hash_prefix(hash_a), hash_a.as_byte_array()[..8]);
        assert_eq!(
            TxidKey::from_script_pubkey(&script_a, TxNum::new(7).unwrap()),
            TxidKey::from_script_hash(hash_a, TxNum::new(7).unwrap())
        );

        let total_hits = TXID_PREFIX_CANDIDATES_MAX + 500;
        let mut keys = Vec::with_capacity(total_hits + 2);
        for tx_num in 0..total_hits {
            keys.push(TxidKey::from_script_pubkey(
                &script_a,
                TxNum::new(u64::try_from(tx_num).unwrap()).unwrap(),
            ));
        }
        keys.push(TxidKey::from_script_pubkey(
            &script_b,
            TxNum::new(u64::try_from(total_hits).unwrap()).unwrap(),
        ));
        keys.push(TxidKey::from_script_pubkey(
            &script_b,
            TxNum::new(u64::try_from(total_hits).unwrap()).unwrap(),
        ));

        let mut lsm = TxidLsm::new_empty(file, 256, config);
        let prepared = lsm.prepare_append(&mut storage, keys).unwrap();
        let checkpoint = prepared.grid_checkpoint().clone();
        lsm.finish_update(prepared);

        let err = lsm
            .find_candidates(&storage, script_hash_prefix(hash_a))
            .unwrap_err();
        assert_eq!(err, TxidError::TooManyCandidates);

        let hits_a = lsm
            .find_candidates_with_limit(
                &storage,
                script_hash_prefix(hash_a),
                ELECTRUM_PREFIX_CANDIDATES_MAX,
            )
            .unwrap();
        assert_eq!(hits_a.len(), total_hits);
        assert_eq!(hits_a[0].get(), 0);
        assert_eq!(hits_a[total_hits - 1].get(), (total_hits - 1) as u64);

        let hits_b = lsm
            .find_candidates_with_limit(
                &storage,
                script_hash_prefix(hash_b),
                ELECTRUM_PREFIX_CANDIDATES_MAX,
            )
            .unwrap();
        assert_eq!(
            hits_b,
            vec![TxNum::new(u64::try_from(total_hits).unwrap()).unwrap()]
        );

        let mut reopened = TxidLsm::open(&storage, file, &checkpoint, config).unwrap();
        let reader = crate::storage::Storage::index_sector_reader(&storage).electrum_grid();
        let plan = reopened.read_plan(reader);
        assert_eq!(
            plan.find_candidates_with_limit(
                script_hash_prefix(hash_a),
                ELECTRUM_PREFIX_CANDIDATES_MAX,
            )
            .unwrap()
            .len(),
            total_hits
        );
        let rewound = reopened.prepare_rewind(&mut storage, 100).unwrap();
        reopened.finish_update(rewound);
        let after_rewind = reopened
            .find_candidates_with_limit(
                &storage,
                script_hash_prefix(hash_a),
                ELECTRUM_PREFIX_CANDIDATES_MAX,
            )
            .unwrap();
        assert_eq!(after_rewind.len(), 100);
        assert!(
            reopened
                .find_candidates_with_limit(
                    &storage,
                    script_hash_prefix(hash_b),
                    ELECTRUM_PREFIX_CANDIDATES_MAX,
                )
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn parse_data_block_entries_and_inplace_prefix_scan_cover_boundaries_and_corruption() {
        let valid_keys = [key(10, 0), key(20, 5), key(20, 7), key(30, TX_NUM_MAX)];
        let valid_raw = encode_data_block(&valid_keys);
        let parsed = parse_data_block_entries(&valid_raw).unwrap();
        assert_eq!(parsed.len(), valid_keys.len());
        for (raw, expected) in parsed.iter().zip(valid_keys.iter()) {
            assert_eq!(raw, expected.as_bytes());
        }

        assert_eq!(
            parse_data_block_entries(&valid_raw[..TXID_DATA_HEADER_SIZE - 1]),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut bad_magic = valid_raw.clone();
        bad_magic[3] ^= 0xff;
        assert_eq!(
            parse_data_block_entries(&bad_magic),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut bad_version = valid_raw.clone();
        bad_version[4] ^= 1;
        assert_eq!(
            parse_data_block_entries(&bad_version),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut zero_count = vec![0u8; TXID_DATA_HEADER_SIZE];
        zero_count[0..4].copy_from_slice(&TXID_DATA_MAGIC);
        zero_count[4..8].copy_from_slice(&TXID_GRID_VERSION.to_le_bytes());
        assert_eq!(
            parse_data_block_entries(&zero_count),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut huge_count = vec![0u8; TXID_DATA_HEADER_SIZE];
        huge_count[0..4].copy_from_slice(&TXID_DATA_MAGIC);
        huge_count[4..8].copy_from_slice(&TXID_GRID_VERSION.to_le_bytes());
        huge_count[8..12].copy_from_slice(&((TXID_DATA_KEYS_MAX as u32) + 1).to_le_bytes());
        assert_eq!(
            parse_data_block_entries(&huge_count),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut short_body = valid_raw.clone();
        short_body.pop();
        assert_eq!(
            parse_data_block_entries(&short_body),
            Err(TxidCorruptReason::DataBlockHeader)
        );
        let mut extra_body = valid_raw.clone();
        extra_body.push(0);
        assert_eq!(
            parse_data_block_entries(&extra_body),
            Err(TxidCorruptReason::DataBlockHeader)
        );

        let mut out = Vec::new();
        for missing in [9u64, 15, 25, 31] {
            out.clear();
            scan_data_block_for_prefix(
                parsed,
                missing.to_be_bytes(),
                TXID_PREFIX_CANDIDATES_MAX,
                &mut out,
            )
            .unwrap();
            assert!(out.is_empty());
        }

        out.clear();
        scan_data_block_for_prefix(
            parsed,
            10u64.to_be_bytes(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, vec![TxNum::MIN]);

        out.clear();
        scan_data_block_for_prefix(
            parsed,
            20u64.to_be_bytes(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, vec![TxNum::new(5).unwrap(), TxNum::new(7).unwrap()]);

        out.clear();
        scan_data_block_for_prefix(
            parsed,
            30u64.to_be_bytes(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, vec![TxNum::MAX]);

        let max_candidates: Vec<[u8; TXID_KEY_BYTES]> = (0..TXID_PREFIX_CANDIDATES_MAX)
            .map(|i| *key(42, i as u64).as_bytes())
            .collect();
        out.clear();
        scan_data_block_for_prefix(
            &max_candidates,
            42u64.to_be_bytes(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        assert_eq!(out.len(), TXID_PREFIX_CANDIDATES_MAX);

        let too_many_entries: Vec<[u8; TXID_KEY_BYTES]> = (0..=TXID_PREFIX_CANDIDATES_MAX)
            .map(|i| *key(42, i as u64).as_bytes())
            .collect();
        out.clear();
        assert_eq!(
            scan_data_block_for_prefix(
                &too_many_entries,
                42u64.to_be_bytes(),
                TXID_PREFIX_CANDIDATES_MAX,
                &mut out
            ),
            Err(TxidError::TooManyCandidates)
        );
        assert_eq!(out.len(), TXID_PREFIX_CANDIDATES_MAX);

        let mut overfilled = vec![TxNum::MIN; TXID_PREFIX_CANDIDATES_MAX + 1];
        assert_eq!(
            scan_data_block_for_prefix(
                parsed,
                10u64.to_be_bytes(),
                TXID_PREFIX_CANDIDATES_MAX,
                &mut overfilled
            ),
            Err(TxidError::TooManyCandidates)
        );

        let duplicate_entries = [
            *key(10, 1).as_bytes(),
            *key(20, 5).as_bytes(),
            *key(20, 5).as_bytes(),
            *key(30, 9).as_bytes(),
        ];
        out.clear();
        assert_eq!(
            scan_data_block_for_prefix(
                &duplicate_entries,
                20u64.to_be_bytes(),
                TXID_PREFIX_CANDIDATES_MAX,
                &mut out
            ),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        let reversed_in_prefix = [
            *key(10, 1).as_bytes(),
            *key(20, 7).as_bytes(),
            *key(20, 5).as_bytes(),
            *key(30, 9).as_bytes(),
        ];
        out.clear();
        assert_eq!(
            scan_data_block_for_prefix(
                &reversed_in_prefix,
                20u64.to_be_bytes(),
                TXID_PREFIX_CANDIDATES_MAX,
                &mut out
            ),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        let reversed_at_stop = [
            *key(10, 1).as_bytes(),
            *key(20, 5).as_bytes(),
            *key(15, 9).as_bytes(),
        ];
        out.clear();
        assert_eq!(
            scan_data_block_for_prefix(
                &reversed_at_stop,
                20u64.to_be_bytes(),
                TXID_PREFIX_CANDIDATES_MAX,
                &mut out
            ),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        let mut fake = FakeGrid::new();
        let single_meta = write_table_to_grid(&mut fake, 1, &valid_keys).unwrap();
        let TxidTableStorage::SingleBlock { root } = single_meta.storage else {
            panic!("expected single block table");
        };
        let mut single_out = Vec::new();
        find_prefix_in_overlapping_table(
            &fake,
            &single_meta,
            20u64.to_be_bytes(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut single_out,
        )
        .unwrap();
        assert_eq!(
            single_out,
            vec![TxNum::new(5).unwrap(), TxNum::new(7).unwrap()]
        );

        let mut corrupt_single = valid_raw.clone();
        corrupt_single[TXID_DATA_HEADER_SIZE + TXID_KEY_BYTES * 2
            ..TXID_DATA_HEADER_SIZE + TXID_KEY_BYTES * 3]
            .copy_from_slice(key(20, 5).as_bytes());
        fake.replace_payload(root, corrupt_single);
        single_out.clear();
        assert_eq!(
            find_prefix_in_overlapping_table(
                &fake,
                &single_meta,
                20u64.to_be_bytes(),
                TXID_PREFIX_CANDIDATES_MAX,
                &mut single_out,
            ),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        fake.replace_payload(root, bad_magic.clone());
        single_out.clear();
        assert_eq!(
            find_prefix_in_overlapping_table(
                &fake,
                &single_meta,
                20u64.to_be_bytes(),
                TXID_PREFIX_CANDIDATES_MAX,
                &mut single_out,
            ),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockHeader))
        );

        let indexed_count = TXID_DATA_KEYS_MAX + 4;
        let mut indexed_keys: Vec<TxidKey> = (0..indexed_count)
            .map(|i| key((i as u64) * 2 + 10, i as u64))
            .collect();
        let target_idx = TXID_DATA_KEYS_MAX + 1;
        let target_prefix = indexed_keys[target_idx].prefix();
        indexed_keys[target_idx + 1] = TxidKey::new(target_prefix, TxNum::new(999_999).unwrap());
        let indexed_meta = write_table_to_grid(&mut fake, 2, &indexed_keys).unwrap();
        let TxidTableStorage::Indexed { chunks, .. } = &indexed_meta.storage else {
            panic!("expected indexed table");
        };
        let second_chunk_ptr = chunks[1].pointer;
        let second_chunk_raw = fake
            .read_block(second_chunk_ptr, crate::grid::UserBlockKind::TableData)
            .unwrap();
        let mut indexed_out = Vec::new();
        find_prefix_in_overlapping_table(
            &fake,
            &indexed_meta,
            target_prefix,
            TXID_PREFIX_CANDIDATES_MAX,
            &mut indexed_out,
        )
        .unwrap();
        assert_eq!(
            indexed_out,
            vec![
                TxNum::new(target_idx as u64).unwrap(),
                TxNum::new(999_999).unwrap(),
            ]
        );

        let mut corrupt_indexed = second_chunk_raw;
        corrupt_indexed[TXID_DATA_HEADER_SIZE + TXID_KEY_BYTES * 2
            ..TXID_DATA_HEADER_SIZE + TXID_KEY_BYTES * 3]
            .copy_from_slice(indexed_keys[target_idx].as_bytes());
        fake.replace_payload(second_chunk_ptr, corrupt_indexed);
        indexed_out.clear();
        assert_eq!(
            find_prefix_in_overlapping_table(
                &fake,
                &indexed_meta,
                target_prefix,
                TXID_PREFIX_CANDIDATES_MAX,
                &mut indexed_out
            ),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        fake.replace_payload(second_chunk_ptr, bad_magic);
        indexed_out.clear();
        assert_eq!(
            find_prefix_in_overlapping_table(
                &fake,
                &indexed_meta,
                target_prefix,
                TXID_PREFIX_CANDIDATES_MAX,
                &mut indexed_out
            ),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockHeader))
        );
    }

    #[test]
    fn inplace_scan_matches_decode_data_block_on_full_5035_entry_block() {
        let mut keys = Vec::with_capacity(TXID_DATA_KEYS_MAX);
        keys.push(key(0, 0));
        for i in 1..(TXID_DATA_KEYS_MAX - 5) {
            let prefix_num = if i % 250 == 0 {
                (i as u64) * 2 - 2
            } else {
                (i as u64) * 2
            };
            keys.push(key(prefix_num, i as u64));
        }
        let tail_prefix = ((TXID_DATA_KEYS_MAX as u64) * 2) + 100;
        keys.push(key(tail_prefix, 10));
        keys.push(key(tail_prefix, 20));
        keys.push(key(tail_prefix, 30));
        keys.push(key(u64::MAX - 1, TX_NUM_MAX - 1));
        keys.push(key(u64::MAX, TX_NUM_MAX));
        assert_eq!(keys.len(), TXID_DATA_KEYS_MAX);

        let encoded = encode_data_block(&keys);
        let decoded = decode_data_block(&encoded).unwrap();
        let parsed = parse_data_block_entries(&encoded).unwrap();
        assert_eq!(decoded.len(), TXID_DATA_KEYS_MAX);
        assert_eq!(parsed.len(), TXID_DATA_KEYS_MAX);

        let probes = [
            0u64,
            1,
            2,
            498,
            500,
            501,
            2500,
            4998,
            5000,
            10_000,
            tail_prefix - 1,
            tail_prefix,
            tail_prefix + 1,
            u64::MAX - 1,
            u64::MAX,
        ];
        for probe in probes {
            let prefix = probe.to_be_bytes();
            let expected: Vec<TxNum> = decoded
                .iter()
                .filter(|k| k.prefix() == prefix)
                .map(TxidKey::tx_num)
                .collect();
            let mut actual = Vec::new();
            scan_data_block_for_prefix(parsed, prefix, TXID_PREFIX_CANDIDATES_MAX, &mut actual)
                .unwrap();
            assert_eq!(actual, expected);
        }
    }

    struct LsmFixture {
        storage: crate::grid::sim::SimStorage,
        grid: crate::grid::ExternalGrid,
        tables: Vec<TxidTableMeta>,
    }

    impl LsmFixture {
        const FILE: crate::storage::FileId = crate::storage::FileId::TxidGrid;
        const CAPACITY: u64 = 512;
        const TABLES: usize = 34;

        fn new() -> LsmFixture {
            let mut storage = crate::grid::sim::SimStorage::new();
            let mut grid = crate::grid::ExternalGrid::new_empty(Self::FILE, Self::CAPACITY);
            let keys_per_table = TXID_DATA_KEYS_MAX + 1;
            let tables = (0..Self::TABLES)
                .map(|id| {
                    let keys: Vec<TxidKey> = (0..keys_per_table)
                        .map(|slot| {
                            let tx_num = usize_to_u64(id * keys_per_table + slot);
                            key(tx_num * 3 + 1, tx_num)
                        })
                        .collect();
                    let mut writer = grid.as_writer(&mut storage);
                    let meta = write_table_to_grid(&mut writer, id as u64, &keys).unwrap();
                    assert!(meta.storage.is_indexed());
                    assert_eq!(meta.filter_blocks.len(), 1);
                    clone_table_meta(&meta)
                })
                .collect();
            let prepared = grid.prepare_checkpoint(&mut storage, None).unwrap();
            grid.finish_checkpoint(prepared);
            LsmFixture {
                storage,
                grid,
                tables,
            }
        }

        fn open(&mut self, change: impl FnOnce(&mut [TxidTableMeta])) -> Result<(), TxidError> {
            let mut tables: Vec<_> = self.tables.iter().map(clone_table_meta).collect();
            change(&mut tables);
            let mut manifest = TxidManifest::empty();
            manifest.next_table_id = tables.len() as u64;
            manifest.levels[0] =
                std::sync::Arc::new(tables.into_iter().map(std::sync::Arc::new).collect());
            let payload = manifest.encode_payload().unwrap();
            let mut writer = self.grid.as_writer(&mut self.storage);
            let (root, _) = write_manifest_to_grid(&mut writer, &payload).unwrap();
            let prepared = self
                .grid
                .prepare_checkpoint(&mut self.storage, Some(root))
                .unwrap();
            self.storage.trace_block_reads();
            let opened = TxidLsm::open(
                &self.storage,
                Self::FILE,
                prepared.checkpoint(),
                TxidLsmConfig::DEFAULT,
            );
            self.grid.rollback();
            opened.map(|lsm| {
                assert_eq!(lsm.manifest.next_table_id, manifest.next_table_id);
                for (opened, written) in lsm.manifest.levels[0].iter().zip(&*manifest.levels[0]) {
                    assert_eq!(opened.id, written.id);
                    assert_eq!(opened.storage, written.storage);
                    assert_eq!(opened.filter_blocks, written.filter_blocks);
                }
            })
        }
    }

    #[test]
    fn txid_lsm_open_coalesces_blocks_of_neighbor_tables_with_one_buffer_per_worker() {
        let mut fixture = LsmFixture::new();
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

        for [table, next] in fixture.tables.array_windows() {
            let index_root = table.storage.root().address;
            let next_filter = next.filter_blocks[0].address;
            assert_eq!(next_filter.get(), index_root.get() + 1);
            assert!(
                reads
                    .iter()
                    .any(|read| read.start == index_root && read.blocks == 2)
            );
        }
        let free_set_and_manifest_reads = 2;
        assert_eq!(
            reads.len(),
            LsmFixture::TABLES + 1 + free_set_and_manifest_reads
        );
    }

    #[test]
    fn txid_manifest_chunks_are_read_in_runs_and_report_the_first_fault() {
        let file = crate::storage::FileId::TxidGrid;
        let kind = crate::grid::UserBlockKind::Manifest;
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 16);
        let payload = vec![0x5a; TXID_MANIFEST_CHUNK_DATA_MAX * 5 + 1];
        let mut writer = grid.as_writer(&mut storage);
        let (root, blocks) = write_manifest_to_grid(&mut writer, &payload).unwrap();

        storage.trace_block_reads();
        assert_eq!(
            read_manifest_payload_from_grid(&grid.as_reader(&storage), root),
            Ok((payload, blocks.clone()))
        );
        let runs: Vec<(u64, usize)> = storage
            .take_block_reads()
            .iter()
            .map(|read| (read.start.get(), read.blocks))
            .collect();
        assert_eq!(runs, [(7, 1), (1, 4), (5, 2)]);

        let mut swapped = grid.read_block(&storage, root, kind).unwrap();
        let pointers = &mut swapped[TXID_MANIFEST_INDEX_HEADER_SIZE..];
        let (first, rest) = pointers.split_at_mut(crate::grid::BLOCK_POINTER_SIZE);
        first.swap_with_slice(&mut rest[..crate::grid::BLOCK_POINTER_SIZE]);
        let swapped_root = grid.write_block(&mut storage, kind, &swapped).unwrap();
        crate::storage::Storage::sync(&mut storage, file).unwrap();
        storage.corrupt_block_bit(file, blocks[0].address, crate::grid::BLOCK_HEADER_SIZE, 0);
        let reader = grid.as_reader(&storage);
        assert_eq!(
            read_manifest_payload_from_grid(&reader, swapped_root),
            Err(TxidError::Corrupt(TxidCorruptReason::ManifestHeader))
        );
        assert_eq!(
            read_manifest_payload_from_grid(&reader, root),
            Err(TxidError::Grid(crate::grid::GridError::Corrupt(
                crate::grid::GridCorruptReason::BlockChecksumMismatch
            )))
        );
    }

    #[test]
    fn txid_lsm_open_reports_the_first_fault_in_manifest_order() {
        type Change = fn(&mut [TxidTableMeta]);
        let grid_corrupt = |reason| TxidError::Grid(crate::grid::GridError::Corrupt(reason));
        let checksum_mismatch = grid_corrupt(crate::grid::GridCorruptReason::BlockChecksumMismatch);
        let truncated = grid_corrupt(crate::grid::GridCorruptReason::BlockTruncated);
        let out_of_bounds = grid_corrupt(crate::grid::GridCorruptReason::AddressOutOfBounds);
        let index_header = TxidError::Corrupt(TxidCorruptReason::IndexBlockHeader);
        let data_order = TxidError::Corrupt(TxidCorruptReason::DataBlockOrder);
        let table_meta = TxidError::Corrupt(TxidCorruptReason::ManifestTableMeta);

        let mut fixture = LsmFixture::new();
        let faults: [(&str, TxidError, Change); 9] = [
            ("filter checksum", checksum_mismatch, |tables| {
                tables[20].filter_blocks[0].checksum[0] ^= 1;
            }),
            ("index checksum", checksum_mismatch, |tables| {
                let TxidTableStorage::Indexed { index_root, .. } = &mut tables[20].storage else {
                    panic!("expected indexed table");
                };
                index_root.checksum[0] ^= 1;
            }),
            ("filter block past the file", truncated, |tables| {
                tables[20].filter_blocks[0].address =
                    crate::grid::BlockAddress::new(LsmFixture::CAPACITY).unwrap();
            }),
            ("filter block past the grid", out_of_bounds, |tables| {
                tables[20].filter_blocks[0].address =
                    crate::grid::BlockAddress::new(LsmFixture::CAPACITY + 1).unwrap();
            }),
            ("index maximum key", index_header, |tables| {
                let tx_num = tables[12].max_tx_num - 1;
                tables[12].max_key = key(tx_num * 3 + 1, tx_num);
            }),
            ("index minimum key", data_order, |tables| {
                let tx_num = tables[12].min_tx_num + 1;
                tables[12].min_key = key(tx_num * 3 + 1, tx_num);
            }),
            ("repeated table id", table_meta, |tables| {
                tables[9].id = tables[3].id;
            }),
            ("filter before table id", checksum_mismatch, |tables| {
                tables[5].filter_blocks[0].checksum[0] ^= 1;
                tables[9].id = tables[3].id;
            }),
            ("table id before filter", table_meta, |tables| {
                tables[9].id = tables[3].id;
                tables[20].filter_blocks[0].checksum[0] ^= 1;
            }),
        ];
        for (name, expected, change) in faults {
            assert_eq!(fixture.open(change), Err(expected), "{name}");
        }

        fixture
            .open(|tables| tables[20].filter_blocks = tables[8].filter_blocks.clone())
            .unwrap();
    }

    #[test]
    fn write_table_with_repeated_electrum_prefixes_matches_build_filter() {
        let mut keys = Vec::new();
        for script_index in 0..32u64 {
            let prefix = script_hash_prefix(script_hash(&script_index.to_le_bytes()));
            for repeat in 0..16u64 {
                keys.push(TxidKey::new(
                    prefix,
                    TxNum::new(repeat * 32 + script_index).unwrap(),
                ));
            }
        }
        keys.sort_unstable();
        keys.dedup();

        let all_prefix_hashes: Vec<u64> = keys.iter().map(TxidKey::prefix_u64).collect();
        let mut deduped_order = Vec::new();
        for &prefix_u64 in &all_prefix_hashes {
            if deduped_order.last().copied() != Some(prefix_u64) {
                deduped_order.push(prefix_u64);
            }
        }
        assert_eq!(deduped_order.len(), 32);
        assert!(!deduped_order.windows(2).all(|pair| pair[0] <= pair[1]));

        let mut fake = FakeGrid::new();
        let meta = write_table_to_grid_with_multiplicity(&mut fake, 1, &keys, false).unwrap();
        let expected_filter = crate::utxo_forest::BinaryFuse8::build(&all_prefix_hashes).unwrap();
        assert_eq!(meta.filter, expected_filter);
        let mut actual_bytes = Vec::new();
        let mut expected_bytes = Vec::new();
        meta.filter.encode(&mut actual_bytes);
        expected_filter.encode(&mut expected_bytes);
        assert_eq!(actual_bytes, expected_bytes);
        for &prefix_u64 in &deduped_order {
            assert!(meta.filter.contains(prefix_u64));
        }

        let single_prefix = script_hash_prefix(script_hash(b"single-repeated-script"));
        let single_prefix_keys: Vec<TxidKey> = (0..64u64)
            .map(|tx_num| TxidKey::new(single_prefix, TxNum::new(tx_num).unwrap()))
            .collect();
        let single_meta =
            write_table_to_grid_with_multiplicity(&mut fake, 2, &single_prefix_keys, false)
                .unwrap();
        let expected_single =
            crate::utxo_forest::BinaryFuse8::build(&[single_prefix_keys[0].prefix_u64()]).unwrap();
        assert_eq!(single_meta.filter, expected_single);
        let mut actual_single_bytes = Vec::new();
        let mut expected_single_bytes = Vec::new();
        single_meta.filter.encode(&mut actual_single_bytes);
        expected_single.encode(&mut expected_single_bytes);
        assert_eq!(actual_single_bytes, expected_single_bytes);
        assert!(
            single_meta
                .filter
                .contains(single_prefix_keys[0].prefix_u64())
        );
    }

    #[test]
    fn electrum_repeated_prefixes_survive_flush_compaction_and_rewind() {
        let mut storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let file = crate::storage::FileId::ElectrumGrid;
        let config = TxidLsmConfig {
            l0_compaction_trigger: 2,
            target_table_keys: 64,
        };
        let mut lsm = TxidLsm::new_empty(file, 512, config);

        let hot_prefix = script_hash_prefix(script_hash(b"hot-electrum-script"));
        let warm_prefix = script_hash_prefix(script_hash(b"warm-electrum-script"));
        let absent_prefix = script_hash_prefix(script_hash(b"absent-electrum-script"));

        let mut expected_hot = Vec::new();
        let mut expected_warm = Vec::new();
        for round in 0..6u64 {
            let mut batch = Vec::new();
            let base = round * 30;
            for offset in 0..30u64 {
                let tx_num = TxNum::new(base + offset).unwrap();
                batch.push(TxidKey::new(hot_prefix, tx_num));
                expected_hot.push(tx_num);
                if offset % 2 == 0 {
                    batch.push(TxidKey::new(warm_prefix, tx_num));
                    expected_warm.push(tx_num);
                }
                let unique_prefix = script_hash_prefix(script_hash(&(base + offset).to_le_bytes()));
                batch.push(TxidKey::new(unique_prefix, tx_num));
            }
            let prep = lsm.prepare_append(&mut storage, batch).unwrap();
            let checkpoint = prep.grid_checkpoint().clone();
            lsm.finish_update(prep);
            assert_eq!(lsm.allocated_block_count(), lsm.live_block_count().unwrap());

            let reopened = TxidLsm::open(&storage, file, &checkpoint, config).unwrap();
            assert_eq!(
                reopened.find_candidates(&storage, hot_prefix).unwrap(),
                expected_hot
            );
            assert_eq!(
                reopened.find_candidates(&storage, warm_prefix).unwrap(),
                expected_warm
            );
            assert_eq!(
                reopened.find_candidates(&storage, absent_prefix).unwrap(),
                Vec::new()
            );
        }

        assert!(
            lsm.manifest.levels[1..]
                .iter()
                .any(|level| !level.is_empty())
        );

        let rewind_target = 75u64;
        let prep_rewind = lsm.prepare_rewind(&mut storage, rewind_target).unwrap();
        let cp_rewind = prep_rewind.grid_checkpoint().clone();
        lsm.finish_update(prep_rewind);
        assert_eq!(lsm.allocated_block_count(), lsm.live_block_count().unwrap());

        let reopened_rewind = TxidLsm::open(&storage, file, &cp_rewind, config).unwrap();
        let kept_hot: Vec<TxNum> = expected_hot
            .into_iter()
            .filter(|tx_num| tx_num.get() < rewind_target)
            .collect();
        let kept_warm: Vec<TxNum> = expected_warm
            .into_iter()
            .filter(|tx_num| tx_num.get() < rewind_target)
            .collect();
        assert_eq!(
            reopened_rewind
                .find_candidates(&storage, hot_prefix)
                .unwrap(),
            kept_hot
        );
        assert_eq!(
            reopened_rewind
                .find_candidates(&storage, warm_prefix)
                .unwrap(),
            kept_warm
        );
        assert_eq!(
            reopened_rewind
                .find_candidates(&storage, absent_prefix)
                .unwrap(),
            Vec::new()
        );

        let prep_zero = lsm.prepare_rewind(&mut storage, 0).unwrap();
        let cp_zero = prep_zero.grid_checkpoint().clone();
        lsm.finish_update(prep_zero);
        assert_eq!(cp_zero.user_root, None);
        let reopened_zero = TxidLsm::open(&storage, file, &cp_zero, config).unwrap();
        assert_eq!(
            reopened_zero.find_candidates(&storage, hot_prefix).unwrap(),
            Vec::new()
        );
    }

    #[test]
    #[ignore]
    fn benchmark_posix_txid_lsm_open_against_sequential_reads() {
        let file = crate::storage::FileId::TxidGrid;
        let table_count = 512u64;
        let keys_per_table = 40_000u64;
        let rounds = 7;
        let dir = std::env::temp_dir().join(format!("elo-txid-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut storage = crate::storage::PosixStorage::open(&dir).unwrap();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 1 << 14);
        let mut manifest = TxidManifest::empty();
        manifest.next_table_id = table_count;
        for id in 0..table_count {
            let keys: Vec<TxidKey> = (0..keys_per_table)
                .map(|slot| key(id * keys_per_table + slot, id * keys_per_table + slot))
                .collect();
            let mut writer = grid.as_writer(&mut storage);
            let meta = write_table_to_grid(&mut writer, id, &keys).unwrap();
            assert!(meta.storage.is_indexed());
            std::sync::Arc::make_mut(&mut manifest.levels[1]).push(meta);
        }
        let payload = manifest.encode_payload().unwrap();
        let mut writer = grid.as_writer(&mut storage);
        let (root, _) = write_manifest_to_grid(&mut writer, &payload).unwrap();
        let prepared = grid.prepare_checkpoint(&mut storage, Some(root)).unwrap();
        crate::storage::Storage::sync(&mut storage, file).unwrap();

        let reader = grid.as_reader(&storage);
        let mut sequential_times = Vec::new();
        let mut open_times = Vec::new();
        for _ in 0..rounds {
            let start = std::time::Instant::now();
            for meta in manifest.levels[1].iter() {
                let TxidTableStorage::Indexed { index_root, chunks } = &meta.storage else {
                    panic!("expected indexed table");
                };
                let raw_index = reader
                    .read_block(*index_root, crate::grid::UserBlockKind::TableIndex)
                    .unwrap();
                assert_eq!(&decode_index_block(&raw_index).unwrap().chunks, chunks);
                let mut bytes = Vec::new();
                for batch in meta
                    .filter_blocks
                    .chunks(crate::grid::GRID_IO_BATCH_BLOCKS_MAX)
                {
                    let kind = crate::grid::UserBlockKind::Filter;
                    bytes.extend(reader.read_blocks(batch, kind).unwrap().concat());
                }
                assert_eq!(
                    crate::utxo_forest::BinaryFuse8::decode(&bytes).unwrap(),
                    meta.filter
                );
            }
            sequential_times.push(start.elapsed());

            let start = std::time::Instant::now();
            let opened = TxidLsm::open(
                &storage,
                file,
                prepared.checkpoint(),
                TxidLsmConfig::DEFAULT,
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
            "txid lsm open: tables={table_count} parallelism={:?} sequential min={:?} median={:?} | open min={:?} median={:?}",
            std::thread::available_parallelism(),
            sequential_times[0],
            sequential_times[rounds / 2],
            open_times[0],
            open_times[rounds / 2],
        );
        assert!(open_times[rounds / 2] < sequential_times[rounds / 2]);
    }

    #[test]
    fn txid_lsm_batches_multi_chunk_prefix_lookup_reads_via_read_blocks() {
        let mut fake = FakeGrid::new();
        let before_prefix = 10u64.to_be_bytes();
        let target_prefix = 20u64.to_be_bytes();
        let after_prefix = 30u64.to_be_bytes();

        let target_count = TXID_DATA_KEYS_MAX * 9 + 17;
        let mut keys = Vec::with_capacity(TXID_DATA_KEYS_MAX + target_count + TXID_DATA_KEYS_MAX);
        for i in 0..TXID_DATA_KEYS_MAX {
            let tx_num = TxNum::new((target_count + i) as u64).unwrap();
            keys.push(TxidKey::new(before_prefix, tx_num));
        }
        let mut expected = Vec::with_capacity(target_count);
        for i in 0..target_count {
            let tx_num = TxNum::new(i as u64).unwrap();
            expected.push(tx_num);
            keys.push(TxidKey::new(target_prefix, tx_num));
        }
        for i in 0..TXID_DATA_KEYS_MAX {
            let tx_num = TxNum::new((target_count + TXID_DATA_KEYS_MAX + i) as u64).unwrap();
            keys.push(TxidKey::new(after_prefix, tx_num));
        }
        let meta = write_table_to_grid(&mut fake, 1, &keys).unwrap();
        let chunk_count = usize::try_from(meta.storage.data_block_count()).unwrap();
        assert_eq!(chunk_count, 12);

        fake.clear_reads();
        let mut out = Vec::new();
        find_prefix_in_overlapping_table(
            &fake,
            &meta,
            target_prefix,
            ELECTRUM_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, expected);
        let matching_chunks = 10usize;
        let batches = fake.take_read_batches();
        assert_eq!(
            batches.len(),
            matching_chunks.div_ceil(crate::grid::GRID_IO_BATCH_BLOCKS_MAX)
        );
        assert_eq!(
            batches,
            vec![
                (crate::grid::UserBlockKind::TableData, 4),
                (crate::grid::UserBlockKind::TableData, 4),
                (crate::grid::UserBlockKind::TableData, 2),
            ]
        );
        assert_eq!(
            fake.read_count_by_kind(crate::grid::UserBlockKind::TableData),
            matching_chunks
        );

        out.clear();
        let single_prefix_keys: Vec<TxidKey> = (0..(TXID_DATA_KEYS_MAX * 2 + 5))
            .map(|i| key((i as u64) * 2 + 100, i as u64))
            .collect();
        let single_chunk_meta = write_table_to_grid(&mut fake, 2, &single_prefix_keys).unwrap();
        let point_key = single_prefix_keys[TXID_DATA_KEYS_MAX + 2];
        fake.clear_reads();
        find_prefix_in_overlapping_table(
            &fake,
            &single_chunk_meta,
            point_key.prefix(),
            TXID_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, vec![point_key.tx_num()]);
        assert!(fake.take_read_batches().is_empty());
        assert_eq!(fake.read_count(), 1);

        let mid_before_count = TXID_DATA_KEYS_MAX / 2;
        let mid_target_count = TXID_DATA_KEYS_MAX * 5 + 31;
        let mid_after_count = TXID_DATA_KEYS_MAX;
        let mut mid_keys =
            Vec::with_capacity(mid_before_count + mid_target_count + mid_after_count);
        for i in 0..mid_before_count {
            let tx_num = TxNum::new((mid_target_count + i) as u64).unwrap();
            mid_keys.push(TxidKey::new(before_prefix, tx_num));
        }
        let mut mid_expected = Vec::with_capacity(mid_target_count);
        for i in 0..mid_target_count {
            let tx_num = TxNum::new(i as u64).unwrap();
            mid_expected.push(tx_num);
            mid_keys.push(TxidKey::new(target_prefix, tx_num));
        }
        for i in 0..mid_after_count {
            let tx_num = TxNum::new((mid_target_count + mid_before_count + i) as u64).unwrap();
            mid_keys.push(TxidKey::new(after_prefix, tx_num));
        }
        let mid_meta = write_table_to_grid(&mut fake, 3, &mid_keys).unwrap();
        fake.clear_reads();
        out.clear();
        find_prefix_in_overlapping_table(
            &fake,
            &mid_meta,
            target_prefix,
            ELECTRUM_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, mid_expected);
        assert_eq!(
            fake.take_read_batches(),
            vec![
                (crate::grid::UserBlockKind::TableData, 4),
                (crate::grid::UserBlockKind::TableData, 2),
            ]
        );

        let max_boundary_prefix = 40u64.to_be_bytes();
        let mut boundary_keys = Vec::with_capacity(TXID_DATA_KEYS_MAX + 1);
        for i in 0..TXID_DATA_KEYS_MAX {
            boundary_keys.push(TxidKey::new(
                max_boundary_prefix,
                TxNum::new((i + 1) as u64).unwrap(),
            ));
        }
        boundary_keys.push(TxidKey::new(max_boundary_prefix, TxNum::MAX));
        let boundary_meta = write_table_to_grid(&mut fake, 4, &boundary_keys).unwrap();
        fake.clear_reads();
        out.clear();
        find_prefix_in_overlapping_table(
            &fake,
            &boundary_meta,
            max_boundary_prefix,
            TXID_DATA_KEYS_MAX + 1,
            &mut out,
        )
        .unwrap();
        assert_eq!(out.len(), TXID_DATA_KEYS_MAX + 1);
        assert_eq!(out.first().copied(), Some(TxNum::new(1).unwrap()));
        assert_eq!(out.last().copied(), Some(TxNum::MAX));
        assert_eq!(
            fake.take_read_batches(),
            vec![(crate::grid::UserBlockKind::TableData, 2)]
        );
    }

    #[test]
    fn txid_lsm_batched_lookup_stops_early_on_too_many_candidates_and_corruption() {
        let mut fake = FakeGrid::new();
        let target_prefix = 55u64.to_be_bytes();
        let total_keys = TXID_DATA_KEYS_MAX * 9 + 17;
        let keys: Vec<TxidKey> = (0..total_keys)
            .map(|i| TxidKey::new(target_prefix, TxNum::new(i as u64).unwrap()))
            .collect();
        let meta = write_table_to_grid(&mut fake, 1, &keys).unwrap();
        let TxidTableStorage::Indexed { chunks, .. } = &meta.storage else {
            panic!("expected indexed table");
        };
        assert_eq!(chunks.len(), 10);

        fake.clear_reads();
        let mut out = Vec::new();
        let limit = TXID_DATA_KEYS_MAX * 2 + 5;
        let err = find_prefix_in_overlapping_table(&fake, &meta, target_prefix, limit, &mut out)
            .unwrap_err();
        assert_eq!(err, TxidError::TooManyCandidates);
        assert_eq!(out.len(), limit);
        assert_eq!(
            fake.take_read_batches(),
            vec![(crate::grid::UserBlockKind::TableData, 4)]
        );
        assert_eq!(fake.read_count(), 4);

        let second_window_ptr = chunks[5].pointer;
        let second_window_raw = fake
            .read_block(second_window_ptr, crate::grid::UserBlockKind::TableData)
            .unwrap();
        let mut reversed_chunk = second_window_raw.clone();
        let dup_key = keys[TXID_DATA_KEYS_MAX * 5];
        reversed_chunk
            [TXID_DATA_HEADER_SIZE + TXID_KEY_BYTES..TXID_DATA_HEADER_SIZE + TXID_KEY_BYTES * 2]
            .copy_from_slice(dup_key.as_bytes());
        fake.replace_payload(second_window_ptr, reversed_chunk);

        fake.clear_reads();
        out.clear();
        let err = find_prefix_in_overlapping_table(
            &fake,
            &meta,
            target_prefix,
            ELECTRUM_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap_err();
        assert_eq!(err, TxidError::Corrupt(TxidCorruptReason::DataBlockOrder));
        assert_eq!(
            fake.take_read_batches(),
            vec![
                (crate::grid::UserBlockKind::TableData, 4),
                (crate::grid::UserBlockKind::TableData, 4),
            ]
        );

        let first_window_ptr = chunks[2].pointer;
        fake.replace_payload(first_window_ptr, b"BAD!".to_vec());
        fake.clear_reads();
        out.clear();
        let err = find_prefix_in_overlapping_table(
            &fake,
            &meta,
            target_prefix,
            ELECTRUM_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap_err();
        assert_eq!(err, TxidError::Corrupt(TxidCorruptReason::DataBlockHeader));
        assert_eq!(
            fake.take_read_batches(),
            vec![(crate::grid::UserBlockKind::TableData, 4)]
        );
    }

    #[test]
    fn txid_lsm_209_chunk_prefix_lookup_coalesces_aligned_reads() {
        let file = crate::storage::FileId::ElectrumGrid;
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 512);
        let target_prefix = 77u64.to_be_bytes();
        let keys: Vec<TxidKey> = (0..ELECTRUM_PREFIX_CANDIDATES_MAX)
            .map(|i| TxidKey::new(target_prefix, TxNum::new(i as u64).unwrap()))
            .collect();
        let meta = {
            let mut writer = grid.as_writer(&mut storage);
            write_table_to_grid(&mut writer, 0, &keys).unwrap()
        };
        assert_eq!(meta.storage.data_block_count(), 209);

        storage.trace_block_reads();
        let reader = grid.as_reader(&storage);
        let mut out = Vec::new();
        find_prefix_in_overlapping_table(
            &reader,
            &meta,
            target_prefix,
            ELECTRUM_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        let reads = storage.take_block_reads();
        assert_eq!(out.len(), ELECTRUM_PREFIX_CANDIDATES_MAX);
        assert_eq!(reads.len(), 53);
        assert_eq!(reads.iter().filter(|read| read.blocks == 4).count(), 52);
        assert_eq!(reads.iter().filter(|read| read.blocks == 1).count(), 1);
    }

    #[test]
    #[ignore]
    fn benchmark_repeated_prefix_table_write() {
        let total_keys = TXID_TABLE_KEYS_TARGET_DEFAULT;
        let unique_prefixes = 4_096usize;
        assert_eq!(total_keys % unique_prefixes, 0);
        let repeats_per_prefix = total_keys / unique_prefixes;
        let mut keys = Vec::with_capacity(total_keys);
        for prefix_index in 0..unique_prefixes {
            let prefix = script_hash_prefix(script_hash(&usize_to_u64(prefix_index).to_le_bytes()));
            for repeat in 0..repeats_per_prefix {
                let tx_num = usize_to_u64(repeat * unique_prefixes + prefix_index);
                keys.push(TxidKey::new(prefix, TxNum::new(tx_num).unwrap()));
            }
        }
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), total_keys);

        let rounds = 5;
        let mut times = Vec::with_capacity(rounds);
        for round in 0..rounds {
            let mut fake = FakeGrid::new();
            let start = std::time::Instant::now();
            let meta =
                write_table_to_grid_with_multiplicity(&mut fake, usize_to_u64(round), &keys, false)
                    .unwrap();
            times.push(start.elapsed());
            assert_eq!(u32_to_usize(meta.entry_count.get()), total_keys);
        }
        times.sort_unstable();
        eprintln!(
            "repeated-prefix table write: keys={total_keys} unique_prefixes={unique_prefixes} min={:?} median={:?}",
            times[0],
            times[rounds / 2],
        );
    }

    #[test]
    fn lsm_compaction_and_prefix_scan_reuse_aligned_scratch_buffers() {
        let file = crate::storage::FileId::ElectrumGrid;
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 256);
        let target_prefix = 99u64.to_be_bytes();
        let per_table_keys = TXID_DATA_KEYS_MAX * 8 + 13;
        let keys_a: Vec<TxidKey> = (0..per_table_keys)
            .map(|i| TxidKey::new(target_prefix, TxNum::new((i as u64) * 2).unwrap()))
            .collect();
        let keys_b: Vec<TxidKey> = (0..per_table_keys)
            .map(|i| TxidKey::new(target_prefix, TxNum::new((i as u64) * 2 + 1).unwrap()))
            .collect();

        let meta_a = {
            let mut writer = grid.as_writer(&mut storage);
            write_table_to_grid_with_multiplicity(&mut writer, 0, &keys_a, false).unwrap()
        };
        let meta_b = {
            let mut writer = grid.as_writer(&mut storage);
            write_table_to_grid_with_multiplicity(&mut writer, 1, &keys_b, false).unwrap()
        };
        assert_eq!(meta_a.storage.data_block_count(), 9);
        assert_eq!(meta_b.storage.data_block_count(), 9);

        let mut manifest = TxidManifest::empty();
        manifest.next_table_id = 2;
        std::sync::Arc::make_mut(&mut manifest.levels[0]).push(meta_a);
        std::sync::Arc::make_mut(&mut manifest.levels[0]).push(meta_b);
        let config = TxidLsmConfig {
            target_table_keys: per_table_keys * 2,
            l0_compaction_trigger: 2,
        };
        let mut release_addresses = Vec::new();
        let allocs_before_compact = crate::storage::aligned_buf_allocs();
        let compacted = compact_manifest_once(
            &mut grid,
            &mut storage,
            &mut manifest,
            config,
            false,
            &mut release_addresses,
        )
        .unwrap();
        let allocs_during_compact = crate::storage::aligned_buf_allocs() - allocs_before_compact;
        assert!(compacted);
        assert_eq!(manifest.levels[0].len(), 0);
        assert_eq!(manifest.levels[1].len(), 1);
        let merged_meta = &manifest.levels[1][0];
        assert_eq!(merged_meta.storage.data_block_count(), 17);
        assert_eq!(allocs_during_compact, 1);

        let reader = grid.as_reader(&storage);
        let allocs_before_multi_table = crate::storage::aligned_buf_allocs();
        let mut multi_manifest = TxidManifest::empty();
        std::sync::Arc::make_mut(&mut multi_manifest.levels[0])
            .push(std::sync::Arc::clone(merged_meta));
        std::sync::Arc::make_mut(&mut multi_manifest.levels[0])
            .push(std::sync::Arc::clone(merged_meta));
        let multi_candidates = find_candidates_with_reader(
            &multi_manifest,
            &reader,
            target_prefix,
            ELECTRUM_PREFIX_CANDIDATES_MAX,
        )
        .unwrap();
        assert_eq!(
            crate::storage::aligned_buf_allocs() - allocs_before_multi_table,
            1
        );
        assert_eq!(multi_candidates.len(), per_table_keys * 2);
        let allocs_before_prefix = crate::storage::aligned_buf_allocs();
        let mut out = Vec::new();
        find_prefix_in_overlapping_table(
            &reader,
            merged_meta,
            target_prefix,
            ELECTRUM_PREFIX_CANDIDATES_MAX,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            crate::storage::aligned_buf_allocs() - allocs_before_prefix,
            1
        );
        assert_eq!(out.len(), per_table_keys * 2);

        let allocs_before_scan = crate::storage::aligned_buf_allocs();
        let (all_keys, _) = read_table_keys_and_blocks(&reader, merged_meta).unwrap();
        assert_eq!(crate::storage::aligned_buf_allocs() - allocs_before_scan, 1);
        assert_eq!(all_keys.len(), per_table_keys * 2);
        for (index, key) in all_keys.iter().enumerate() {
            assert_eq!(key.prefix(), target_prefix);
            assert_eq!(key.tx_num().get(), index as u64);
        }
    }

    #[test]
    fn cross_level_lookup_batches_coalesces_and_reuses_single_scratch_buffer() {
        let target_prefix = 5_000u64.to_be_bytes();
        let miss_prefix = 5_001u64.to_be_bytes();

        let single_l1_keys = vec![
            key(1_000, 1),
            TxidKey::new(target_prefix, TxNum::new(10).unwrap()),
            key(9_000, 2),
        ];
        let single_l0_a_keys = vec![
            key(2_000, 3),
            TxidKey::new(target_prefix, TxNum::new(20).unwrap()),
            key(8_000, 4),
        ];
        let single_l0_b_keys = vec![
            key(3_000, 5),
            TxidKey::new(target_prefix, TxNum::new(30).unwrap()),
            key(7_000, 6),
        ];
        let mut indexed_l2_keys: Vec<TxidKey> = (0..(TXID_DATA_KEYS_MAX * 2 + 5))
            .map(|i| key((i as u64) * 2 + 10_000, (i as u64) + 100))
            .collect();
        indexed_l2_keys.push(TxidKey::new(target_prefix, TxNum::new(40).unwrap()));
        indexed_l2_keys.sort_unstable();

        let mut fake = FakeGrid::new();
        let fake_l1 = write_table_to_grid(&mut fake, 1, &single_l1_keys).unwrap();
        let fake_l0_a = write_table_to_grid(&mut fake, 2, &single_l0_a_keys).unwrap();
        let fake_l0_b = write_table_to_grid(&mut fake, 3, &single_l0_b_keys).unwrap();
        let fake_l2 = write_table_to_grid(&mut fake, 4, &indexed_l2_keys).unwrap();
        assert!(matches!(
            fake_l1.storage,
            TxidTableStorage::SingleBlock { .. }
        ));
        assert!(matches!(
            fake_l0_a.storage,
            TxidTableStorage::SingleBlock { .. }
        ));
        assert!(matches!(
            fake_l0_b.storage,
            TxidTableStorage::SingleBlock { .. }
        ));
        assert!(matches!(fake_l2.storage, TxidTableStorage::Indexed { .. }));

        let mut fake_manifest = TxidManifest::empty();
        std::sync::Arc::make_mut(&mut fake_manifest.levels[0]).push(fake_l0_b.clone());
        std::sync::Arc::make_mut(&mut fake_manifest.levels[0]).push(fake_l0_a.clone());
        std::sync::Arc::make_mut(&mut fake_manifest.levels[1]).push(fake_l1.clone());
        std::sync::Arc::make_mut(&mut fake_manifest.levels[2]).push(fake_l2.clone());

        fake.clear_reads();
        let allocs_before_miss = crate::storage::aligned_buf_allocs();
        let miss = find_candidates_with_reader(
            &fake_manifest,
            &fake,
            miss_prefix,
            TXID_PREFIX_CANDIDATES_MAX,
        )
        .unwrap();
        assert!(miss.is_empty());
        assert_eq!(crate::storage::aligned_buf_allocs() - allocs_before_miss, 0);
        assert_eq!(fake.read_count(), 0);
        assert!(fake.take_read_batches().is_empty());

        fake.clear_reads();
        let allocs_before_hit = crate::storage::aligned_buf_allocs();
        let found = find_candidates_with_reader(
            &fake_manifest,
            &fake,
            target_prefix,
            TXID_PREFIX_CANDIDATES_MAX,
        )
        .unwrap();
        assert_eq!(crate::storage::aligned_buf_allocs() - allocs_before_hit, 1);
        assert_eq!(
            found,
            vec![
                TxNum::new(10).unwrap(),
                TxNum::new(20).unwrap(),
                TxNum::new(30).unwrap(),
                TxNum::new(40).unwrap(),
            ]
        );
        assert_eq!(
            fake.take_read_batches(),
            vec![(crate::grid::UserBlockKind::TableData, 4)]
        );
        assert_eq!(
            fake.read_count_by_kind(crate::grid::UserBlockKind::TableData),
            4
        );

        let mut single_manifest = TxidManifest::empty();
        std::sync::Arc::make_mut(&mut single_manifest.levels[1]).push(fake_l1.clone());
        fake.clear_reads();
        let allocs_before_single = crate::storage::aligned_buf_allocs();
        let single_found = find_candidates_with_reader(
            &single_manifest,
            &fake,
            target_prefix,
            TXID_PREFIX_CANDIDATES_MAX,
        )
        .unwrap();
        assert_eq!(
            crate::storage::aligned_buf_allocs() - allocs_before_single,
            1
        );
        assert_eq!(single_found, vec![TxNum::new(10).unwrap()]);
        assert!(fake.take_read_batches().is_empty());
        assert_eq!(fake.read_count(), 1);

        let mut preallocated_scratch = Some(crate::grid::RunScratch::new());
        let mut reused_out = Vec::new();
        fake.clear_reads();
        let allocs_before_reused = crate::storage::aligned_buf_allocs();
        find_prefix_in_overlapping_table_with_scratch(
            &fake,
            &fake_l1,
            target_prefix,
            TXID_PREFIX_CANDIDATES_MAX,
            &mut reused_out,
            &mut preallocated_scratch,
        )
        .unwrap();
        assert_eq!(
            crate::storage::aligned_buf_allocs() - allocs_before_reused,
            0
        );
        assert_eq!(reused_out, vec![TxNum::new(10).unwrap()]);
        assert!(fake.take_read_batches().is_empty());

        let file = crate::storage::FileId::ElectrumGrid;
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 256);
        let (sim_l1, sim_l0_a, sim_l0_b, sim_l2, contiguous_start) = {
            let mut writer = grid.as_writer(&mut storage);
            let mut l1 = std::sync::Arc::into_inner(
                write_table_to_grid(&mut writer, 1, &single_l1_keys).unwrap(),
            )
            .unwrap();
            let mut l0_a = std::sync::Arc::into_inner(
                write_table_to_grid(&mut writer, 2, &single_l0_a_keys).unwrap(),
            )
            .unwrap();
            let mut l0_b = std::sync::Arc::into_inner(
                write_table_to_grid(&mut writer, 3, &single_l0_b_keys).unwrap(),
            )
            .unwrap();
            let mut l2 = std::sync::Arc::into_inner(
                write_table_to_grid(&mut writer, 4, &indexed_l2_keys).unwrap(),
            )
            .unwrap();
            let ptr_l1 = writer
                .write_block(
                    crate::grid::UserBlockKind::TableData,
                    &encode_data_block(&single_l1_keys),
                )
                .unwrap();
            let ptr_l0_a = writer
                .write_block(
                    crate::grid::UserBlockKind::TableData,
                    &encode_data_block(&single_l0_a_keys),
                )
                .unwrap();
            let ptr_l0_b = writer
                .write_block(
                    crate::grid::UserBlockKind::TableData,
                    &encode_data_block(&single_l0_b_keys),
                )
                .unwrap();
            let ptr_l2_chunk = writer
                .write_block(
                    crate::grid::UserBlockKind::TableData,
                    &encode_data_block(&indexed_l2_keys[..TXID_DATA_KEYS_MAX]),
                )
                .unwrap();
            assert_eq!(ptr_l0_a.address.get(), ptr_l1.address.get() + 1);
            assert_eq!(ptr_l0_b.address.get(), ptr_l1.address.get() + 2);
            assert_eq!(ptr_l2_chunk.address.get(), ptr_l1.address.get() + 3);
            l1.storage = TxidTableStorage::SingleBlock { root: ptr_l1 };
            l0_a.storage = TxidTableStorage::SingleBlock { root: ptr_l0_a };
            l0_b.storage = TxidTableStorage::SingleBlock { root: ptr_l0_b };
            if let TxidTableStorage::Indexed { chunks, .. } = &mut l2.storage {
                chunks[0].pointer = ptr_l2_chunk;
            } else {
                panic!("expected indexed table");
            }
            (
                std::sync::Arc::new(l1),
                std::sync::Arc::new(l0_a),
                std::sync::Arc::new(l0_b),
                std::sync::Arc::new(l2),
                ptr_l1.address,
            )
        };
        let mut sim_manifest = TxidManifest::empty();
        std::sync::Arc::make_mut(&mut sim_manifest.levels[0]).push(sim_l0_b);
        std::sync::Arc::make_mut(&mut sim_manifest.levels[0]).push(sim_l0_a);
        std::sync::Arc::make_mut(&mut sim_manifest.levels[1]).push(sim_l1);
        std::sync::Arc::make_mut(&mut sim_manifest.levels[2]).push(sim_l2);

        storage.trace_block_reads();
        let reader = grid.as_reader(&storage);
        let allocs_before_sim = crate::storage::aligned_buf_allocs();
        let sim_found = find_candidates_with_reader(
            &sim_manifest,
            &reader,
            target_prefix,
            TXID_PREFIX_CANDIDATES_MAX,
        )
        .unwrap();
        assert_eq!(crate::storage::aligned_buf_allocs() - allocs_before_sim, 1);
        assert_eq!(sim_found, found);
        let reads = storage.take_block_reads();
        assert_eq!(reads.len(), 1);
        assert_eq!(reads[0].start, contiguous_start);
        assert_eq!(reads[0].blocks, 4);
    }

    #[test]
    fn cross_level_batched_lookup_stops_early_on_too_many_candidates_and_corruption() {
        let mut fake = FakeGrid::new();
        let target_prefix = 88u64.to_be_bytes();
        let mut manifest = TxidManifest::empty();
        let mut table_ptrs = Vec::new();
        for table_idx in 0..6u64 {
            let keys = vec![
                TxidKey::new(target_prefix, TxNum::new(table_idx * 2).unwrap()),
                TxidKey::new(target_prefix, TxNum::new(table_idx * 2 + 1).unwrap()),
            ];
            let meta = write_table_to_grid(&mut fake, table_idx + 1, &keys).unwrap();
            let TxidTableStorage::SingleBlock { root } = meta.storage else {
                panic!("expected single-block table");
            };
            table_ptrs.push(root);
            let level = usize::try_from(table_idx).unwrap() % TXID_LSM_LEVELS;
            std::sync::Arc::make_mut(&mut manifest.levels[level]).push(meta);
        }

        fake.clear_reads();
        let err = find_candidates_with_reader(&manifest, &fake, target_prefix, 3).unwrap_err();
        assert_eq!(err, TxidError::TooManyCandidates);
        assert_eq!(
            fake.take_read_batches(),
            vec![(crate::grid::UserBlockKind::TableData, 4)]
        );
        assert_eq!(fake.read_count(), 4);

        let corrupt_ptr = table_ptrs[1];
        fake.replace_payload(corrupt_ptr, b"BAD!".to_vec());
        fake.clear_reads();
        let err = find_candidates_with_reader(
            &manifest,
            &fake,
            target_prefix,
            TXID_PREFIX_CANDIDATES_MAX,
        )
        .unwrap_err();
        assert_eq!(err, TxidError::Corrupt(TxidCorruptReason::DataBlockHeader));
        assert_eq!(
            fake.take_read_batches(),
            vec![(crate::grid::UserBlockKind::TableData, 4)]
        );
        assert_eq!(fake.read_count(), 4);
    }

    #[test]
    fn txid_lsm_compact_picks_min_overlap_victim_and_breaks_ties_by_lowest_index() {
        let file = crate::storage::FileId::TxidGrid;
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 512);
        let mut manifest = TxidManifest::empty();

        let make_table = |keys: &[TxidKey],
                          grid: &mut crate::grid::ExternalGrid,
                          storage: &mut crate::grid::sim::SimStorage,
                          next_id: &mut u64| {
            let id = *next_id;
            *next_id += 1;
            let mut writer = grid.as_writer(storage);
            write_table_to_grid(&mut writer, id, keys).unwrap()
        };

        let l1_0 = make_table(
            &[key(100, 1), key(150, 2), key(190, 3)],
            &mut grid,
            &mut storage,
            &mut manifest.next_table_id,
        );
        let l1_1 = make_table(
            &[key(300, 4), key(350, 5), key(390, 6)],
            &mut grid,
            &mut storage,
            &mut manifest.next_table_id,
        );
        let l1_2 = make_table(
            &[key(500, 7), key(550, 8), key(590, 9)],
            &mut grid,
            &mut storage,
            &mut manifest.next_table_id,
        );

        let l2_heavy_a: Vec<TxidKey> = (0..15).map(|i| key(110 + i, 100 + i)).collect();
        let l2_heavy_b: Vec<TxidKey> = (0..15).map(|i| key(160 + i, 200 + i)).collect();
        let l2_light = vec![key(310, 300), key(320, 301)];
        let l2_medium: Vec<TxidKey> = (0..10).map(|i| key(510 + i, 400 + i)).collect();

        let l2_0 = make_table(
            &l2_heavy_a,
            &mut grid,
            &mut storage,
            &mut manifest.next_table_id,
        );
        let l2_1 = make_table(
            &l2_heavy_b,
            &mut grid,
            &mut storage,
            &mut manifest.next_table_id,
        );
        let l2_2 = make_table(
            &l2_light,
            &mut grid,
            &mut storage,
            &mut manifest.next_table_id,
        );
        let l2_3 = make_table(
            &l2_medium,
            &mut grid,
            &mut storage,
            &mut manifest.next_table_id,
        );

        let l1_0_id = l1_0.id;
        let l1_2_id = l1_2.id;
        let l2_0_id = l2_0.id;
        let l2_1_id = l2_1.id;
        let l2_3_id = l2_3.id;
        std::sync::Arc::make_mut(&mut manifest.levels[1]).extend([l1_0, l1_1, l1_2]);
        std::sync::Arc::make_mut(&mut manifest.levels[2]).extend([l2_0, l2_1, l2_2, l2_3]);

        let config = TxidLsmConfig {
            target_table_keys: 4,
            l0_compaction_trigger: 4,
        };
        let mut release = Vec::new();
        let compacted = compact_manifest_once(
            &mut grid,
            &mut storage,
            &mut manifest,
            config,
            true,
            &mut release,
        )
        .unwrap();
        assert!(compacted);
        let remaining_l1_ids: Vec<u64> = manifest.levels[1].iter().map(|t| t.id).collect();
        assert_eq!(remaining_l1_ids, vec![l1_0_id, l1_2_id]);
        assert!(manifest.levels[2].iter().any(|t| t.id == l2_0_id));
        assert!(manifest.levels[2].iter().any(|t| t.id == l2_1_id));
        assert!(manifest.levels[2].iter().any(|t| t.id == l2_3_id));

        let mut storage_zero = crate::grid::sim::SimStorage::new();
        let mut grid_zero = crate::grid::ExternalGrid::new_empty(file, 512);
        let mut manifest_zero = TxidManifest::empty();
        let z_l1_0 = make_table(
            &[key(10, 1), key(20, 2), key(30, 3)],
            &mut grid_zero,
            &mut storage_zero,
            &mut manifest_zero.next_table_id,
        );
        let z_l1_1 = make_table(
            &[key(100, 4), key(110, 5), key(120, 6)],
            &mut grid_zero,
            &mut storage_zero,
            &mut manifest_zero.next_table_id,
        );
        let z_l2_0 = make_table(
            &[key(15, 10), key(25, 11)],
            &mut grid_zero,
            &mut storage_zero,
            &mut manifest_zero.next_table_id,
        );
        let z_l1_0_id = z_l1_0.id;
        let z_l2_0_id = z_l2_0.id;
        let mut expected_zero_release = Vec::new();
        collect_table_block_addresses(&z_l1_1, &mut expected_zero_release);
        std::sync::Arc::make_mut(&mut manifest_zero.levels[1]).extend([z_l1_0, z_l1_1]);
        std::sync::Arc::make_mut(&mut manifest_zero.levels[2]).push(z_l2_0);

        let mut zero_release = Vec::new();
        let compacted_zero = compact_manifest_once(
            &mut grid_zero,
            &mut storage_zero,
            &mut manifest_zero,
            TxidLsmConfig {
                target_table_keys: 2,
                l0_compaction_trigger: 4,
            },
            true,
            &mut zero_release,
        )
        .unwrap();
        assert!(compacted_zero);
        assert_eq!(
            manifest_zero.levels[1]
                .iter()
                .map(|t| t.id)
                .collect::<Vec<_>>(),
            vec![z_l1_0_id]
        );
        assert!(manifest_zero.levels[2].iter().any(|t| t.id == z_l2_0_id));
        assert_eq!(zero_release, expected_zero_release);

        let mut storage_tie = crate::grid::sim::SimStorage::new();
        let mut grid_tie = crate::grid::ExternalGrid::new_empty(file, 512);
        let mut manifest_tie = TxidManifest::empty();
        let t_l1_0 = make_table(
            &[key(10, 1), key(20, 2), key(30, 3)],
            &mut grid_tie,
            &mut storage_tie,
            &mut manifest_tie.next_table_id,
        );
        let t_l1_1 = make_table(
            &[key(100, 4), key(110, 5), key(120, 6)],
            &mut grid_tie,
            &mut storage_tie,
            &mut manifest_tie.next_table_id,
        );
        let t_l1_2 = make_table(
            &[key(200, 7), key(210, 8), key(220, 9)],
            &mut grid_tie,
            &mut storage_tie,
            &mut manifest_tie.next_table_id,
        );
        let t_l2_0 = make_table(
            &(0..10).map(|i| key(11 + i, 50 + i)).collect::<Vec<_>>(),
            &mut grid_tie,
            &mut storage_tie,
            &mut manifest_tie.next_table_id,
        );
        let t_l2_1 = make_table(
            &[key(101, 100), key(102, 101), key(103, 102), key(104, 103)],
            &mut grid_tie,
            &mut storage_tie,
            &mut manifest_tie.next_table_id,
        );
        let t_l2_2 = make_table(
            &[key(201, 200), key(202, 201), key(203, 202), key(204, 203)],
            &mut grid_tie,
            &mut storage_tie,
            &mut manifest_tie.next_table_id,
        );
        let t_l1_0_id = t_l1_0.id;
        let t_l1_2_id = t_l1_2.id;
        std::sync::Arc::make_mut(&mut manifest_tie.levels[1]).extend([t_l1_0, t_l1_1, t_l1_2]);
        std::sync::Arc::make_mut(&mut manifest_tie.levels[2]).extend([t_l2_0, t_l2_1, t_l2_2]);

        let mut tie_release = Vec::new();
        let compacted_tie = compact_manifest_once(
            &mut grid_tie,
            &mut storage_tie,
            &mut manifest_tie,
            TxidLsmConfig {
                target_table_keys: 4,
                l0_compaction_trigger: 4,
            },
            true,
            &mut tie_release,
        )
        .unwrap();
        assert!(compacted_tie);
        assert_eq!(
            manifest_tie.levels[1]
                .iter()
                .map(|t| t.id)
                .collect::<Vec<_>>(),
            vec![t_l1_0_id, t_l1_2_id]
        );
    }

    #[test]
    fn min_overlap_matches_exhaustive_scoring_across_split_prefixes() {
        let mut grid = FakeGrid::new();
        let mut id = 0;
        let mut table = |keys: &[TxidKey]| {
            id += 1;
            write_table_to_grid(&mut grid, id, keys).unwrap()
        };
        let sources = [
            table(&[key(1, 4), key(1, 6)]),
            table(&[key(1, 8), key(1, 10)]),
            table(&[key(1, 12), key(3, 14)]),
            table(&[key(4, 16), key(5, 18)]),
            table(&[key(6, 20), key(8, 22)]),
            table(&[key(9, 24)]),
        ];
        let destinations = [
            table(&[key(0, 0), key(1, 1), key(1, 2)]),
            table(&[key(1, 6)]),
            table(&[key(1, 7), key(2, 9)]),
            table(&[key(3, 15), key(4, 17)]),
            table(&[key(5, 19), key(6, 21)]),
            table(&[key(7, 23)]),
            table(&[key(10, 25)]),
        ];
        for len in 1..=sources.len() {
            for source in sources.windows(len) {
                for count in 0..=destinations.len() {
                    let dest = &destinations[..count];
                    let (index, range) = min_overlap_victim(source, dest);
                    let (expected_index, expected_range, _) = source
                        .iter()
                        .enumerate()
                        .map(|(index, table)| {
                            let mut start = 0;
                            let mut overlaps = 0;
                            let mut entries = 0u64;
                            for other in dest {
                                if other.max_key.prefix() < table.min_key.prefix() {
                                    start += 1;
                                } else if other.min_key <= table.max_key {
                                    overlaps += 1;
                                    entries += u64::from(other.entry_count.get());
                                }
                            }
                            (index, start..start + overlaps, entries)
                        })
                        .min_by_key(|&(_, _, entries)| entries)
                        .unwrap();
                    assert_eq!(index, expected_index);
                    assert_eq!(range, expected_range);
                }
            }
        }
    }

    #[test]
    fn table_key_cursor_validates_corruption_and_boundaries() {
        let mut fake = FakeGrid::new();
        let single_keys = vec![key(42, 7)];
        let single_meta = write_table_to_grid(&mut fake, 1, &single_keys).unwrap();
        let mut read_scratch = crate::grid::RunScratch::new();
        let mut cursor = TableKeyCursor::open(&single_meta, &mut Vec::new());
        assert_eq!(
            cursor.next_key(&fake, &mut read_scratch),
            Ok(Some(key(42, 7)))
        );
        assert_eq!(cursor.next_key(&fake, &mut read_scratch), Ok(None));

        let mut bad_header_bytes = encode_data_block(&[key(10, 1), key(20, 2)]);
        bad_header_bytes[0] ^= 0xff;
        let bad_header_ptr = fake.put(crate::grid::UserBlockKind::TableData, bad_header_bytes);
        let mut bad_header_meta = clone_table_meta(&single_meta);
        bad_header_meta.storage = TxidTableStorage::SingleBlock {
            root: bad_header_ptr,
        };
        let mut bad_header_cursor = TableKeyCursor::open(&bad_header_meta, &mut Vec::new());
        for _ in 0..2 {
            assert_eq!(
                bad_header_cursor.next_key(&fake, &mut read_scratch),
                Err(TxidError::Corrupt(TxidCorruptReason::DataBlockHeader))
            );
        }

        let mut unsorted_bytes = encode_data_block(&[key(10, 1), key(20, 2), key(30, 3)]);
        unsorted_bytes
            [TXID_DATA_HEADER_SIZE + TXID_KEY_BYTES..TXID_DATA_HEADER_SIZE + 2 * TXID_KEY_BYTES]
            .copy_from_slice(key(30, 3).as_bytes());
        unsorted_bytes[TXID_DATA_HEADER_SIZE + 2 * TXID_KEY_BYTES
            ..TXID_DATA_HEADER_SIZE + 3 * TXID_KEY_BYTES]
            .copy_from_slice(key(20, 2).as_bytes());
        let unsorted_ptr = fake.put(crate::grid::UserBlockKind::TableData, unsorted_bytes);
        let valid_three_meta =
            write_table_to_grid(&mut fake, 2, &[key(10, 1), key(20, 2), key(30, 3)]).unwrap();
        let mut unsorted_meta = clone_table_meta(&valid_three_meta);
        unsorted_meta.storage = TxidTableStorage::SingleBlock { root: unsorted_ptr };
        let mut unsorted_cursor = TableKeyCursor::open(&unsorted_meta, &mut Vec::new());
        assert_eq!(
            unsorted_cursor.next_key(&fake, &mut read_scratch),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        let mut dup_bytes = encode_data_block(&[key(10, 1), key(20, 2)]);
        dup_bytes
            [TXID_DATA_HEADER_SIZE + TXID_KEY_BYTES..TXID_DATA_HEADER_SIZE + 2 * TXID_KEY_BYTES]
            .copy_from_slice(key(10, 1).as_bytes());
        let dup_ptr = fake.put(crate::grid::UserBlockKind::TableData, dup_bytes);
        let valid_two_meta = write_table_to_grid(&mut fake, 3, &[key(10, 1), key(20, 2)]).unwrap();
        let mut dup_meta = clone_table_meta(&valid_two_meta);
        dup_meta.storage = TxidTableStorage::SingleBlock { root: dup_ptr };
        let mut dup_cursor = TableKeyCursor::open(&dup_meta, &mut Vec::new());
        assert_eq!(
            dup_cursor.next_key(&fake, &mut read_scratch),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        let mut bad_max_key_meta = clone_table_meta(&valid_two_meta);
        bad_max_key_meta.max_key = key(25, 2);
        let mut bad_max_key_cursor = TableKeyCursor::open(&bad_max_key_meta, &mut Vec::new());
        assert_eq!(
            bad_max_key_cursor.next_key(&fake, &mut read_scratch),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        let mut bad_first_key_meta = clone_table_meta(&valid_two_meta);
        bad_first_key_meta.min_key = key(9, 1);
        let mut bad_first_key_cursor = TableKeyCursor::open(&bad_first_key_meta, &mut Vec::new());
        assert_eq!(
            bad_first_key_cursor.next_key(&fake, &mut read_scratch),
            Err(TxidError::Corrupt(TxidCorruptReason::DataBlockOrder))
        );

        let partial_batch_count = TXID_DATA_KEYS_MAX * 5 + 3;
        let partial_keys: Vec<TxidKey> = (0..partial_batch_count)
            .map(|i| key((i as u64) * 3 + 1, i as u64))
            .collect();
        let partial_meta = write_table_to_grid(&mut fake, 4, &partial_keys).unwrap();
        assert_eq!(partial_meta.storage.data_block_count(), 6);
        let (roundtrip, _) = read_table_keys_and_blocks(&fake, &partial_meta).unwrap();
        assert_eq!(roundtrip, partial_keys);
    }

    #[test]
    fn txid_lsm_l1_min_overlap_compaction_reduces_block_writes_and_measures_runtime() {
        let file = crate::storage::FileId::TxidGrid;
        let mut storage = crate::grid::sim::SimStorage::new();
        let mut grid = crate::grid::ExternalGrid::new_empty(file, 4096);
        let mut manifest = TxidManifest::empty();

        let l1_keys_each = TXID_DATA_KEYS_MAX + 50;
        let l1_0_keys: Vec<TxidKey> = (0..l1_keys_each)
            .map(|i| key((i as u64) * 20, i as u64))
            .collect();
        let l1_1_keys: Vec<TxidKey> = (0..l1_keys_each)
            .map(|i| key(1_000_000 + (i as u64) * 2, (l1_keys_each + i) as u64))
            .collect();

        let mut next_tx_num = (l1_keys_each * 2) as u64;
        let l1_0 = {
            let id = manifest.next_table_id;
            manifest.next_table_id += 1;
            let mut writer = grid.as_writer(&mut storage);
            write_table_to_grid(&mut writer, id, &l1_0_keys).unwrap()
        };
        let l1_1 = {
            let id = manifest.next_table_id;
            manifest.next_table_id += 1;
            let mut writer = grid.as_writer(&mut storage);
            write_table_to_grid(&mut writer, id, &l1_1_keys).unwrap()
        };
        let l1_0_id = l1_0.id;
        std::sync::Arc::make_mut(&mut manifest.levels[1]).extend([l1_0, l1_1]);

        let heavy_l2_table_count = 4usize;
        let heavy_l2_keys_each = TXID_DATA_KEYS_MAX * 2;
        let mut heavy_l2_blocks = 0u64;
        for table_idx in 0..heavy_l2_table_count {
            let base_prefix = (table_idx * heavy_l2_keys_each) as u64 * 2 + 1;
            let keys: Vec<TxidKey> = (0..heavy_l2_keys_each)
                .map(|i| {
                    let tx_num = next_tx_num;
                    next_tx_num += 1;
                    key(base_prefix + (i as u64) * 2, tx_num)
                })
                .collect();
            let id = manifest.next_table_id;
            manifest.next_table_id += 1;
            let meta = {
                let mut writer = grid.as_writer(&mut storage);
                write_table_to_grid(&mut writer, id, &keys).unwrap()
            };
            heavy_l2_blocks += u64::from(meta.storage.data_block_count());
            std::sync::Arc::make_mut(&mut manifest.levels[2]).push(meta);
        }
        let light_l2_keys: Vec<TxidKey> = (0..32)
            .map(|i| {
                let tx_num = next_tx_num;
                next_tx_num += 1;
                key(1_000_001 + (i as u64) * 2, tx_num)
            })
            .collect();
        let light_l2 = {
            let id = manifest.next_table_id;
            manifest.next_table_id += 1;
            let mut writer = grid.as_writer(&mut storage);
            write_table_to_grid(&mut writer, id, &light_l2_keys).unwrap()
        };
        std::sync::Arc::make_mut(&mut manifest.levels[2]).push(light_l2);

        let config = TxidLsmConfig {
            target_table_keys: l1_keys_each - 10,
            l0_compaction_trigger: 4,
        };
        storage.trace_block_writes();
        let mut release = Vec::new();
        let started = std::time::Instant::now();
        let compacted = compact_manifest_once(
            &mut grid,
            &mut storage,
            &mut manifest,
            config,
            true,
            &mut release,
        )
        .unwrap();
        let elapsed = started.elapsed();

        assert!(compacted);
        assert_eq!(manifest.levels[1].len(), 1);
        assert_eq!(manifest.levels[1][0].id, l1_0_id);
        let blocks_written: usize = storage.block_writes().iter().map(|(_, count)| count).sum();
        assert!(
            (blocks_written as u64) < heavy_l2_blocks,
            "expected min-overlap L1->L2 compaction to write fewer blocks ({blocks_written}) than heavy L2 overlap ({heavy_l2_blocks})"
        );
        eprintln!(
            "txid_lsm_l1_min_overlap_compaction: wall_ms={:.2} blocks_written={} heavy_l2_data_blocks={}",
            elapsed.as_secs_f64() * 1000.0,
            blocks_written,
            heavy_l2_blocks,
        );
    }
}

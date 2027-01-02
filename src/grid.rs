use bitcoin_hashes::HashEngine;

pub(crate) const BLOCK_SECTORS: usize = 16;

pub(crate) const WRITE_BATCH_BLOCKS_MAX: usize =
    crate::storage::IO_CHUNK_SECTORS_MAX / BLOCK_SECTORS;

pub(crate) const GRID_IO_BATCH_BLOCKS_MAX: usize = WRITE_BATCH_BLOCKS_MAX;

pub(crate) const BLOCK_SIZE: usize = BLOCK_SECTORS * crate::storage::SECTOR_SIZE;

pub(crate) const BLOCK_HEADER_SIZE: usize = 64;

pub(crate) const BLOCK_PAYLOAD_MAX: usize = BLOCK_SIZE - BLOCK_HEADER_SIZE;

const DIGEST_SIZE: usize = 32;

const BLOCK_MAGIC: [u8; 4] = *b"ELOB";

const GRID_SUPERBLOCK_MAGIC: [u8; 4] = *b"ELOG";

const FORMAT_VERSION: u32 = 1;

const SUPERBLOCK_SLOTS_COUNT: usize = 2;

const SUPERBLOCK_MIRRORS_COUNT: usize = 2;

const SUPERBLOCK_COPIES_COUNT: usize = 4;

const GRID_DATA_START_SECTOR: u64 = BLOCK_SECTORS as u64;

pub(crate) const BLOCK_POINTER_SIZE: usize = 8 + DIGEST_SIZE;

const SUPERBLOCK_FIXED_SIZE: usize = 80;

pub(crate) const FREE_SET_POINTERS_MAX: usize = 64;

const SUPERBLOCK_USED_SIZE: usize =
    SUPERBLOCK_FIXED_SIZE + FREE_SET_POINTERS_MAX * BLOCK_POINTER_SIZE;

const SUPERBLOCK_BODY_SIZE: usize = crate::storage::SECTOR_SIZE - DIGEST_SIZE;

const FREE_SET_CHUNK_HEADER_SIZE: usize = 24;

const FREE_SET_CHUNK_WORDS_MAX: usize = (BLOCK_PAYLOAD_MAX - FREE_SET_CHUNK_HEADER_SIZE) / 8;

const FREE_SET_CHUNK_BYTES_MAX: usize = FREE_SET_CHUNK_WORDS_MAX * 8;

pub(crate) const FREE_SET_CHUNK_BITS_MAX: u64 = (FREE_SET_CHUNK_WORDS_MAX as u64) * 64;

pub(crate) const GRID_BLOCKS_MIN: u64 = 3;

pub(crate) const GRID_BLOCKS_MAX: u64 = (FREE_SET_POINTERS_MAX as u64) * FREE_SET_CHUNK_BITS_MAX;

#[cfg(any(test, fuzzing))]
const SCRUB_BLOCKS_PER_STEP_MAX: usize = 1024;

const _: () = assert!(BLOCK_SIZE == 65_536);
const _: () = assert!(crate::storage::IO_CHUNK_SECTORS_MAX.is_multiple_of(BLOCK_SECTORS));
const _: () = assert!(WRITE_BATCH_BLOCKS_MAX == 4);
const _: () = assert!(WRITE_BATCH_BLOCKS_MAX >= 1);
const _: () = assert!(GRID_IO_BATCH_BLOCKS_MAX == 4);
const _: () =
    assert!(GRID_IO_BATCH_BLOCKS_MAX * BLOCK_SECTORS == crate::storage::IO_CHUNK_SECTORS_MAX);
const _: () = assert!(BLOCK_SIZE.is_power_of_two());
const _: () = assert!(BLOCK_HEADER_SIZE < BLOCK_SIZE);
const _: () = assert!(BLOCK_HEADER_SIZE + BLOCK_PAYLOAD_MAX == BLOCK_SIZE);
const _: () = assert!(SUPERBLOCK_COPIES_COUNT == SUPERBLOCK_SLOTS_COUNT * SUPERBLOCK_MIRRORS_COUNT);
const _: () = assert!(SUPERBLOCK_COPIES_COUNT as u64 <= GRID_DATA_START_SECTOR);
const _: () = assert!(SUPERBLOCK_USED_SIZE == 2640);
const _: () = assert!(SUPERBLOCK_USED_SIZE <= SUPERBLOCK_BODY_SIZE);
const _: () = assert!(FREE_SET_CHUNK_HEADER_SIZE + FREE_SET_CHUNK_BYTES_MAX == BLOCK_PAYLOAD_MAX);
const _: () = assert!(GRID_BLOCKS_MIN >= 3);
const _: () = assert!(GRID_BLOCKS_MAX > GRID_BLOCKS_MIN);
const _: () = assert!(GRID_BLOCKS_MAX.checked_mul(BLOCK_SECTORS as u64).is_some());

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct BlockAddress(std::num::NonZeroU64);

impl BlockAddress {
    pub(crate) const fn new(raw: u64) -> Option<BlockAddress> {
        if raw > GRID_BLOCKS_MAX {
            return None;
        }
        match std::num::NonZeroU64::new(raw) {
            Some(value) => Some(BlockAddress(value)),
            None => None,
        }
    }

    pub(crate) const fn get(self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum UserBlockKind {
    Manifest,
    TableIndex,
    TableData,
    Filter,
    Forest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum BlockKind {
    FreeSet,
    User(UserBlockKind),
}

impl BlockKind {
    const fn to_u32(self) -> u32 {
        match self {
            BlockKind::FreeSet => 1,
            BlockKind::User(UserBlockKind::Manifest) => 2,
            BlockKind::User(UserBlockKind::TableIndex) => 3,
            BlockKind::User(UserBlockKind::TableData) => 4,
            BlockKind::User(UserBlockKind::Filter) => 5,
            BlockKind::User(UserBlockKind::Forest) => 6,
        }
    }

    const fn from_u32(value: u32) -> Option<BlockKind> {
        match value {
            1 => Some(BlockKind::FreeSet),
            2 => Some(BlockKind::User(UserBlockKind::Manifest)),
            3 => Some(BlockKind::User(UserBlockKind::TableIndex)),
            4 => Some(BlockKind::User(UserBlockKind::TableData)),
            5 => Some(BlockKind::User(UserBlockKind::Filter)),
            6 => Some(BlockKind::User(UserBlockKind::Forest)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExpectedBlockKind {
    FreeSet,
    #[cfg(any(test, fuzzing))]
    AnyUser,
    User(UserBlockKind),
}

impl ExpectedBlockKind {
    const fn matches(self, actual: BlockKind) -> bool {
        match (self, actual) {
            (ExpectedBlockKind::FreeSet, BlockKind::FreeSet) => true,
            #[cfg(any(test, fuzzing))]
            (ExpectedBlockKind::AnyUser, BlockKind::User(_)) => true,
            (ExpectedBlockKind::User(expected), BlockKind::User(found)) => {
                BlockKind::User(expected).to_u32() == BlockKind::User(found).to_u32()
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct BlockPointer {
    pub(crate) address: BlockAddress,
    pub(crate) checksum: [u8; DIGEST_SIZE],
}

impl BlockPointer {
    fn to_bytes(self) -> [u8; BLOCK_POINTER_SIZE] {
        let mut bytes = [0; BLOCK_POINTER_SIZE];
        bytes[..8].copy_from_slice(&self.address.get().to_le_bytes());
        bytes[8..].copy_from_slice(&self.checksum);
        bytes
    }

    fn from_bytes(bytes: &[u8; BLOCK_POINTER_SIZE]) -> Option<BlockPointer> {
        let address = BlockAddress::new(u64::from_le_bytes(read_array(&bytes[..8])))?;
        Some(BlockPointer {
            address,
            checksum: read_array(&bytes[8..]),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockHeader {
    pub(crate) kind: BlockKind,
    pub(crate) address: BlockAddress,
    pub(crate) payload_len: u32,
    pub(crate) checksum: [u8; DIGEST_SIZE],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GridCorruptReason {
    Superblock,
    CapacityMismatch,
    AddressOutOfBounds,
    BlockTruncated,
    BlockHeader,
    BlockKindMismatch,
    BlockAddressMismatch,
    BlockPadding,
    BlockChecksumMismatch,
    FreeSet,
}

impl std::fmt::Display for GridCorruptReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GridCorruptReason::Superblock => write!(f, "no valid grid superblock copy"),
            GridCorruptReason::CapacityMismatch => {
                write!(f, "grid capacity does not match superblock")
            }
            GridCorruptReason::AddressOutOfBounds => write!(f, "grid block address out of bounds"),
            GridCorruptReason::BlockTruncated => write!(f, "grid block read hit unexpected eof"),
            GridCorruptReason::BlockHeader => write!(f, "corrupt grid block header"),
            GridCorruptReason::BlockKindMismatch => write!(f, "grid block kind mismatch"),
            GridCorruptReason::BlockAddressMismatch => {
                write!(f, "grid block address mismatch (misdirected write)")
            }
            GridCorruptReason::BlockPadding => write!(f, "non-zero trailing grid block padding"),
            GridCorruptReason::BlockChecksumMismatch => {
                write!(f, "grid block checksum mismatch")
            }
            GridCorruptReason::FreeSet => write!(f, "corrupt grid free set"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GridError {
    Io(crate::storage::StorageError),
    Corrupt(GridCorruptReason),
}

impl std::fmt::Display for GridError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GridError::Io(error) => write!(f, "{error}"),
            GridError::Corrupt(reason) => write!(f, "corrupt grid: {reason}"),
        }
    }
}

impl std::error::Error for GridError {}

impl From<crate::storage::StorageError> for GridError {
    fn from(error: crate::storage::StorageError) -> GridError {
        GridError::Io(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GridWriteError {
    Io(crate::storage::StorageError),
    NoSpace,
    NeedsRecovery,
}

impl std::fmt::Display for GridWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GridWriteError::Io(error) => write!(f, "{error}"),
            GridWriteError::NoSpace => write!(f, "grid has no free blocks available"),
            GridWriteError::NeedsRecovery => {
                write!(f, "grid needs recovery after failed superblock write")
            }
        }
    }
}

impl std::error::Error for GridWriteError {}

impl From<crate::storage::StorageError> for GridWriteError {
    fn from(error: crate::storage::StorageError) -> GridWriteError {
        GridWriteError::Io(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GridCheckpointError {
    Io(crate::storage::StorageError),
    NeedsRecovery,
}

impl std::fmt::Display for GridCheckpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GridCheckpointError::Io(error) => write!(f, "{error}"),
            GridCheckpointError::NeedsRecovery => {
                write!(f, "grid needs recovery after failed superblock write")
            }
        }
    }
}

impl std::error::Error for GridCheckpointError {}

impl From<crate::storage::StorageError> for GridCheckpointError {
    fn from(error: crate::storage::StorageError) -> GridCheckpointError {
        GridCheckpointError::Io(error)
    }
}

fn read_array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    assert_eq!(bytes.len(), N);
    let mut out = [0; N];
    out.copy_from_slice(bytes);
    out
}

fn sha256_bytes(bytes: &[u8]) -> [u8; DIGEST_SIZE] {
    bitcoin_hashes::sha256::Hash::hash(bytes).to_byte_array()
}

fn block_start_sector(address: BlockAddress) -> u64 {
    let raw = address.get();
    assert!(raw >= 1);
    assert!(raw <= GRID_BLOCKS_MAX);
    let zero_based = raw - 1;
    let block_offset = zero_based.checked_mul(BLOCK_SECTORS as u64);
    assert!(block_offset.is_some());
    let sector = GRID_DATA_START_SECTOR.checked_add(block_offset.unwrap_or(0));
    assert!(sector.is_some());
    sector.unwrap_or(u64::MAX)
}

fn compute_block_checksum(bytes: &[u8]) -> [u8; DIGEST_SIZE] {
    assert_eq!(bytes.len(), BLOCK_SIZE);
    let mut engine = bitcoin_hashes::sha256::HashEngine::new();
    engine.input(&bytes[0..32]);
    engine.input(&bytes[BLOCK_HEADER_SIZE..]);
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

fn encode_block_into(
    bytes: &mut [u8],
    kind: BlockKind,
    address: BlockAddress,
    payload: &[u8],
) -> BlockPointer {
    assert_eq!(bytes.len(), BLOCK_SIZE);
    assert!(payload.len() <= BLOCK_PAYLOAD_MAX);
    let payload_len = u32::try_from(payload.len()).expect("block payload length fits in u32");
    bytes[0..4].copy_from_slice(&BLOCK_MAGIC);
    bytes[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    bytes[8..12].copy_from_slice(&kind.to_u32().to_le_bytes());
    bytes[12..16].copy_from_slice(&payload_len.to_le_bytes());
    bytes[16..24].copy_from_slice(&address.get().to_le_bytes());
    bytes[24..32].fill(0);
    bytes[BLOCK_HEADER_SIZE..BLOCK_HEADER_SIZE + payload.len()].copy_from_slice(payload);
    bytes[BLOCK_HEADER_SIZE + payload.len()..].fill(0);
    let checksum = compute_block_checksum(bytes);
    bytes[32..64].copy_from_slice(&checksum);
    BlockPointer { address, checksum }
}

#[cfg(test)]
pub(crate) fn encode_block(
    kind: BlockKind,
    address: BlockAddress,
    payload: &[u8],
) -> (crate::storage::AlignedSectorBuf, BlockPointer) {
    assert!(payload.len() <= BLOCK_PAYLOAD_MAX);
    let mut buf = crate::storage::AlignedSectorBuf::new(BLOCK_SECTORS);
    let pointer = encode_block_into(buf.as_bytes_mut(), kind, address, payload);
    (buf, pointer)
}

fn is_zero(bytes: &[u8]) -> bool {
    let (words, rest) = bytes.as_chunks::<16>();
    let words_or = words
        .iter()
        .fold(0, |bits, word| bits | u128::from_ne_bytes(*word));
    let rest_or = rest.iter().fold(0, |bits, byte| bits | byte);
    words_or == 0 && rest_or == 0
}

fn verify_block_bytes(
    bytes: &[u8],
    expected_pointer: BlockPointer,
    expected_kind: ExpectedBlockKind,
) -> Result<BlockHeader, GridCorruptReason> {
    assert_eq!(bytes.len(), BLOCK_SIZE);
    if bytes[0..4] != BLOCK_MAGIC {
        return Err(GridCorruptReason::BlockHeader);
    }
    let version = u32::from_le_bytes(read_array(&bytes[4..8]));
    if version != FORMAT_VERSION {
        return Err(GridCorruptReason::BlockHeader);
    }
    let Some(kind) = BlockKind::from_u32(u32::from_le_bytes(read_array(&bytes[8..12]))) else {
        return Err(GridCorruptReason::BlockHeader);
    };
    let payload_len = u32::from_le_bytes(read_array(&bytes[12..16]));
    if u64::from(payload_len) > BLOCK_PAYLOAD_MAX as u64 {
        return Err(GridCorruptReason::BlockHeader);
    }
    let raw_address = u64::from_le_bytes(read_array(&bytes[16..24]));
    let Some(address) = BlockAddress::new(raw_address) else {
        return Err(GridCorruptReason::BlockAddressMismatch);
    };
    if address != expected_pointer.address {
        return Err(GridCorruptReason::BlockAddressMismatch);
    }
    if !is_zero(&bytes[24..32]) {
        return Err(GridCorruptReason::BlockHeader);
    }
    let stored_checksum = read_array::<DIGEST_SIZE>(&bytes[32..64]);
    if stored_checksum != expected_pointer.checksum {
        return Err(GridCorruptReason::BlockChecksumMismatch);
    }
    let computed_checksum = compute_block_checksum(bytes);
    if computed_checksum != stored_checksum {
        return Err(GridCorruptReason::BlockChecksumMismatch);
    }
    if !expected_kind.matches(kind) {
        return Err(GridCorruptReason::BlockKindMismatch);
    }
    let payload_end = BLOCK_HEADER_SIZE + (payload_len as usize);
    if !is_zero(&bytes[payload_end..]) {
        return Err(GridCorruptReason::BlockPadding);
    }
    Ok(BlockHeader {
        kind,
        address,
        payload_len,
        checksum: stored_checksum,
    })
}

pub(crate) fn verify_block_sectors(
    block: &crate::storage::AlignedSectorBuf,
    expected_pointer: BlockPointer,
    expected_kind: ExpectedBlockKind,
) -> Result<BlockHeader, GridCorruptReason> {
    verify_block_bytes(block.as_bytes(), expected_pointer, expected_kind)
}

fn block_payload_slice(bytes: &[u8], payload_len: usize) -> &[u8] {
    assert_eq!(bytes.len(), BLOCK_SIZE);
    assert!(payload_len <= BLOCK_PAYLOAD_MAX);
    &bytes[BLOCK_HEADER_SIZE..BLOCK_HEADER_SIZE + payload_len]
}

fn verified_user_payload(
    block: &[u8],
    pointer: BlockPointer,
    expected_kind: UserBlockKind,
) -> Result<&[u8], GridError> {
    let header = verify_block_bytes(block, pointer, ExpectedBlockKind::User(expected_kind))
        .map_err(GridError::Corrupt)?;
    let payload_len = usize::try_from(header.payload_len).expect("u32 fits in usize");
    Ok(block_payload_slice(block, payload_len))
}

fn extract_block_payload(block: &crate::storage::AlignedSectorBuf, payload_len: usize) -> Vec<u8> {
    block_payload_slice(block.as_bytes(), payload_len).to_vec()
}

fn free_set_word_count(block_count_max: u64) -> usize {
    assert!(block_count_max >= 1);
    assert!(block_count_max <= GRID_BLOCKS_MAX);
    let words = block_count_max.div_ceil(64);
    assert!(words <= (FREE_SET_POINTERS_MAX * FREE_SET_CHUNK_WORDS_MAX) as u64);
    words as usize
}

pub(crate) fn free_set_chunk_count(block_count_max: u64) -> usize {
    let words = free_set_word_count(block_count_max);
    let chunks = words.div_ceil(FREE_SET_CHUNK_WORDS_MAX);
    assert!(chunks >= 1);
    assert!(chunks <= FREE_SET_POINTERS_MAX);
    chunks
}

fn bit_position(address: BlockAddress, block_count_max: u64) -> (usize, u64) {
    let raw = address.get();
    assert!(raw >= 1);
    assert!(raw <= block_count_max);
    let zero_based = raw - 1;
    let word_index = usize::try_from(zero_based / 64).expect("word index fits usize");
    let mask = 1u64 << (zero_based % 64);
    (word_index, mask)
}

fn block_address_from_bit(word_index: usize, bit: u32, block_count_max: u64) -> BlockAddress {
    assert!(bit < 64);
    assert!(block_count_max >= 1);
    assert!(block_count_max <= GRID_BLOCKS_MAX);
    assert!(word_index < free_set_word_count(block_count_max));
    let word_index_u64 = u64::try_from(word_index).expect("word index fits u64");
    let index = word_index_u64 * 64 + u64::from(bit);
    assert!(index < block_count_max);
    BlockAddress::new(index + 1).expect("index within block_count_max")
}

fn encode_free_set_words(
    words: &[u64],
    block_count_max: u64,
    allocated_count: u64,
) -> Vec<Vec<u8>> {
    assert_eq!(words.len(), free_set_word_count(block_count_max));
    assert!(allocated_count <= block_count_max);
    let &last_word = words.last().expect("free set has at least one word");
    assert_eq!(last_word & !last_word_mask(block_count_max), 0);
    let chunk_count = free_set_chunk_count(block_count_max);
    let chunk_count_u32 = u32::try_from(chunk_count).expect("chunk count fits u32");
    let mut chunks = Vec::with_capacity(chunk_count);
    for chunk_index in 0..chunk_count {
        let word_start = chunk_index * FREE_SET_CHUNK_WORDS_MAX;
        let word_end = (word_start + FREE_SET_CHUNK_WORDS_MAX).min(words.len());
        let word_slice = &words[word_start..word_end];
        let chunk_index_u32 = u32::try_from(chunk_index).expect("chunk index fits u32");
        let mut bytes = Vec::with_capacity(FREE_SET_CHUNK_HEADER_SIZE + word_slice.len() * 8);
        bytes.extend_from_slice(&chunk_index_u32.to_le_bytes());
        bytes.extend_from_slice(&chunk_count_u32.to_le_bytes());
        bytes.extend_from_slice(&block_count_max.to_le_bytes());
        bytes.extend_from_slice(&allocated_count.to_le_bytes());
        for &word in word_slice {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        assert!(bytes.len() <= BLOCK_PAYLOAD_MAX);
        chunks.push(bytes);
    }
    assert_eq!(chunks.len(), chunk_count);
    chunks
}

#[derive(Clone, Debug)]
pub(crate) struct BlockAddressSet {
    block_count_max: u64,
    words: Vec<u64>,
}

impl BlockAddressSet {
    pub(crate) fn new(block_count_max: u64) -> BlockAddressSet {
        BlockAddressSet {
            block_count_max,
            words: vec![0; free_set_word_count(block_count_max)],
        }
    }

    pub(crate) fn insert(&mut self, address: BlockAddress) -> bool {
        let (word_index, mask) = bit_position(address, self.block_count_max);
        let inserted = (self.words[word_index] & mask) == 0;
        self.words[word_index] |= mask;
        inserted
    }
}

#[derive(Debug)]
struct PreparedFreeSet {
    new_addresses: Vec<BlockAddress>,
    next_committed: Vec<u64>,
    next_allocated_count: u64,
    chunks: Vec<Vec<u8>>,
}

fn last_word_mask(block_count_max: u64) -> u64 {
    assert!(block_count_max >= 1);
    assert!(block_count_max <= GRID_BLOCKS_MAX);
    let trailing_bits = block_count_max % 64;
    let mask = if trailing_bits == 0 {
        u64::MAX
    } else {
        (1u64 << trailing_bits) - 1
    };
    assert_ne!(mask, 0);
    mask
}

mod reserved_words {
    use super::{GRID_BLOCKS_MAX, free_set_word_count, last_word_mask};

    fn find_first_free_word(words: &[u64], last_word_mask: u64) -> Option<usize> {
        assert!(!words.is_empty());
        assert_ne!(last_word_mask, 0);
        let (&last_word, prefix) = words.split_last().expect("free set has at least one word");
        assert_eq!(last_word & !last_word_mask, 0);
        if let Some(word_index) = prefix.iter().position(|&word| word != u64::MAX) {
            assert_ne!(words[word_index], u64::MAX);
            return Some(word_index);
        }
        if last_word != last_word_mask {
            Some(prefix.len())
        } else {
            None
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct ReservedWords {
        words: Vec<u64>,
        last_word_mask: u64,
        first_free_word: Option<usize>,
    }

    impl ReservedWords {
        pub(super) fn new(block_count_max: u64) -> ReservedWords {
            assert!(block_count_max >= 1);
            assert!(block_count_max <= GRID_BLOCKS_MAX);
            let word_count = free_set_word_count(block_count_max);
            assert!(word_count >= 1);
            ReservedWords {
                words: vec![0; word_count],
                last_word_mask: last_word_mask(block_count_max),
                first_free_word: Some(0),
            }
        }

        pub(super) fn from_words(block_count_max: u64, words: Vec<u64>) -> ReservedWords {
            assert!(block_count_max >= 1);
            assert!(block_count_max <= GRID_BLOCKS_MAX);
            assert_eq!(words.len(), free_set_word_count(block_count_max));
            let last_mask = last_word_mask(block_count_max);
            let first_free_word = find_first_free_word(&words, last_mask);
            ReservedWords {
                words,
                last_word_mask: last_mask,
                first_free_word,
            }
        }

        pub(super) fn len(&self) -> usize {
            assert!(!self.words.is_empty());
            self.words.len()
        }

        pub(super) fn word(&self, word_index: usize) -> u64 {
            assert!(word_index < self.words.len());
            self.words[word_index]
        }

        pub(super) fn first_free_word(&self) -> Option<usize> {
            if let Some(word_index) = self.first_free_word {
                assert!(word_index < self.words.len());
            }
            self.first_free_word
        }

        pub(super) fn free_bits(&self, word_index: usize) -> u64 {
            let full_mask = self.full_word_mask(word_index);
            let word = self.words[word_index];
            assert_eq!(word & !full_mask, 0);
            !word & full_mask
        }

        pub(super) fn set_bit(&mut self, word_index: usize, mask: u64) {
            let full_mask = self.full_word_mask(word_index);
            assert_eq!(mask.count_ones(), 1);
            assert_eq!(mask & !full_mask, 0);
            let first_free = self
                .first_free_word
                .expect("setting a free bit requires a free word");
            assert!(word_index >= first_free);
            assert_eq!(self.words[word_index] & mask, 0);
            self.words[word_index] |= mask;
            if self.words[first_free] == self.full_word_mask(first_free) {
                self.first_free_word =
                    find_first_free_word(&self.words[first_free..], self.last_word_mask)
                        .map(|offset| first_free + offset);
            }
            if let Some(next_free) = self.first_free_word {
                assert_ne!(self.words[next_free], self.full_word_mask(next_free));
            } else {
                let &last_word = self.words.last().expect("free set has at least one word");
                assert_eq!(last_word, self.last_word_mask);
            }
        }

        pub(super) fn copy_from_slice(&mut self, source: &[u64]) {
            assert_eq!(source.len(), self.words.len());
            let first_free_word = find_first_free_word(source, self.last_word_mask);
            self.words.copy_from_slice(source);
            self.first_free_word = first_free_word;
        }

        fn full_word_mask(&self, word_index: usize) -> u64 {
            assert!(word_index < self.words.len());
            assert_ne!(self.last_word_mask, 0);
            if word_index + 1 == self.words.len() {
                self.last_word_mask
            } else {
                u64::MAX
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FreeSet {
    block_count_max: u64,
    committed: Vec<u64>,
    reserved: reserved_words::ReservedWords,
    released: Vec<u64>,
    committed_count: u64,
    reserved_count: u64,
    released_count: u64,
}

impl FreeSet {
    pub(crate) fn new(block_count_max: u64) -> FreeSet {
        assert!(block_count_max >= 1);
        assert!(block_count_max <= GRID_BLOCKS_MAX);
        let words = free_set_word_count(block_count_max);
        FreeSet {
            block_count_max,
            committed: vec![0; words],
            reserved: reserved_words::ReservedWords::new(block_count_max),
            released: vec![0; words],
            committed_count: 0,
            reserved_count: 0,
            released_count: 0,
        }
    }

    pub(crate) fn block_count_max(&self) -> u64 {
        self.block_count_max
    }

    pub(crate) fn chunk_count(&self) -> usize {
        free_set_chunk_count(self.block_count_max)
    }

    pub(crate) fn allocated_count(&self) -> u64 {
        let live = self.reserved_count.checked_sub(self.released_count);
        assert!(live.is_some());
        live.unwrap_or(0)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn committed_count(&self) -> u64 {
        self.committed_count
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn pending_release_count(&self) -> u64 {
        self.released_count
    }

    pub(crate) fn available_count(&self) -> u64 {
        let available = self.block_count_max.checked_sub(self.reserved_count);
        assert!(available.is_some());
        available.unwrap_or(0)
    }

    #[cfg(test)]
    fn first_free_word(&self) -> Option<usize> {
        self.reserved.first_free_word()
    }

    pub(crate) fn is_committed(&self, address: BlockAddress) -> bool {
        let (word_index, mask) = bit_position(address, self.block_count_max);
        (self.committed[word_index] & mask) != 0
    }

    pub(crate) fn is_acquired_uncommitted(&self, address: BlockAddress) -> bool {
        let (word_index, mask) = bit_position(address, self.block_count_max);
        (self.reserved.word(word_index) & !self.committed[word_index] & mask) != 0
    }

    pub(crate) fn is_pending_release(&self, address: BlockAddress) -> bool {
        let (word_index, mask) = bit_position(address, self.block_count_max);
        (self.released[word_index] & mask) != 0
    }

    pub(crate) fn is_allocated(&self, address: BlockAddress) -> bool {
        let (word_index, mask) = bit_position(address, self.block_count_max);
        let reserved = self.reserved.word(word_index) & mask;
        let released = self.released[word_index] & mask;
        reserved != 0 && released == 0
    }

    fn peek_available(&self) -> Option<BlockAddress> {
        let Some(word_index) = self.reserved.first_free_word() else {
            assert_eq!(self.reserved_count, self.block_count_max);
            return None;
        };
        assert!(self.reserved_count < self.block_count_max);
        let free_bits = self.reserved.free_bits(word_index);
        assert_ne!(free_bits, 0);
        Some(block_address_from_bit(
            word_index,
            free_bits.trailing_zeros(),
            self.block_count_max,
        ))
    }

    fn peek_contiguous_available(&self, max_blocks: usize) -> Option<(BlockAddress, usize)> {
        assert!(max_blocks >= 1);
        assert!(max_blocks <= WRITE_BATCH_BLOCKS_MAX);
        let start = self.peek_available()?;
        let mut run_len = 1usize;
        while run_len < max_blocks {
            let next_raw = start.get() + (run_len as u64);
            if next_raw > self.block_count_max {
                break;
            }
            let next_address = BlockAddress::new(next_raw).expect("index within block_count_max");
            let (word_index, mask) = bit_position(next_address, self.block_count_max);
            if (self.reserved.word(word_index) & mask) != 0 {
                break;
            }
            run_len += 1;
        }
        Some((start, run_len))
    }

    fn acquire_specific(&mut self, address: BlockAddress) {
        let (word_index, mask) = bit_position(address, self.block_count_max);
        assert_eq!(self.released[word_index] & mask, 0);
        self.reserved.set_bit(word_index, mask);
        self.reserved_count += 1;
        assert!(self.reserved_count <= self.block_count_max);
        assert_eq!(
            self.reserved.first_free_word().is_none(),
            self.reserved_count == self.block_count_max
        );
    }

    #[cfg(test)]
    pub(crate) fn acquire(&mut self) -> Option<BlockAddress> {
        let address = self.peek_available()?;
        self.acquire_specific(address);
        Some(address)
    }

    pub(crate) fn release(&mut self, address: BlockAddress) {
        assert!(self.is_allocated(address));
        let (word_index, mask) = bit_position(address, self.block_count_max);
        assert_eq!(self.released[word_index] & mask, 0);
        self.released[word_index] |= mask;
        self.released_count += 1;
        assert!(self.released_count <= self.reserved_count);
    }

    pub(crate) fn rollback(&mut self) {
        assert_eq!(self.reserved.len(), self.committed.len());
        assert_eq!(self.released.len(), self.committed.len());
        self.reserved.copy_from_slice(&self.committed);
        self.reserved_count = self.committed_count;
        self.released.fill(0);
        self.released_count = 0;
        assert_eq!(self.allocated_count(), self.committed_count);
        assert_eq!(
            self.reserved.first_free_word().is_none(),
            self.reserved_count == self.block_count_max
        );
    }

    fn prepare_checkpoint(
        &self,
        old_free_set_addresses: &[BlockAddress],
    ) -> Option<PreparedFreeSet> {
        let chunk_count = self.chunk_count();
        assert!(old_free_set_addresses.is_empty() || old_free_set_addresses.len() == chunk_count);
        for &address in old_free_set_addresses {
            assert!(self.is_committed(address));
            assert!(!self.is_pending_release(address));
        }
        if self.available_count() < chunk_count as u64 {
            return None;
        }
        let start_word = self
            .reserved
            .first_free_word()
            .expect("available_count >= chunk_count guarantees a free word");
        assert_ne!(self.reserved.free_bits(start_word), 0);
        let mut new_addresses = Vec::with_capacity(chunk_count);
        for word_index in start_word..self.reserved.len() {
            if new_addresses.len() == chunk_count {
                break;
            }
            let mut free_bits = self.reserved.free_bits(word_index);
            while free_bits != 0 && new_addresses.len() < chunk_count {
                let address = block_address_from_bit(
                    word_index,
                    free_bits.trailing_zeros(),
                    self.block_count_max,
                );
                new_addresses.push(address);
                free_bits &= free_bits - 1;
            }
        }
        assert_eq!(new_addresses.len(), chunk_count);

        let mut next_committed = Vec::with_capacity(self.reserved.len());
        for word_index in 0..self.reserved.len() {
            let word = self.reserved.word(word_index) & !self.released[word_index];
            next_committed.push(word);
        }
        for &old_address in old_free_set_addresses {
            let (word_index, mask) = bit_position(old_address, self.block_count_max);
            assert_ne!(next_committed[word_index] & mask, 0);
            next_committed[word_index] &= !mask;
        }
        for &new_address in &new_addresses {
            let (word_index, mask) = bit_position(new_address, self.block_count_max);
            assert_eq!(next_committed[word_index] & mask, 0);
            next_committed[word_index] |= mask;
        }
        let live_before_meta = self.allocated_count();
        let after_old_release = live_before_meta.checked_sub(old_free_set_addresses.len() as u64);
        assert!(after_old_release.is_some());
        let next_allocated_count = after_old_release
            .unwrap_or(0)
            .checked_add(new_addresses.len() as u64);
        assert!(next_allocated_count.is_some());
        let next_allocated_count = next_allocated_count.unwrap_or(0);
        let actual_popcount: u64 = next_committed
            .iter()
            .map(|word| u64::from(word.count_ones()))
            .sum();
        assert_eq!(actual_popcount, next_allocated_count);

        let chunks =
            encode_free_set_words(&next_committed, self.block_count_max, next_allocated_count);
        Some(PreparedFreeSet {
            new_addresses,
            next_committed,
            next_allocated_count,
            chunks,
        })
    }

    fn apply_checkpoint(&mut self, prepared: PreparedFreeSet) {
        assert_eq!(prepared.next_committed.len(), self.committed.len());
        assert!(prepared.next_allocated_count <= self.block_count_max);
        self.committed.copy_from_slice(&prepared.next_committed);
        self.reserved = reserved_words::ReservedWords::from_words(
            self.block_count_max,
            prepared.next_committed,
        );
        self.committed_count = prepared.next_allocated_count;
        self.reserved_count = prepared.next_allocated_count;
        self.released.fill(0);
        self.released_count = 0;
        assert_eq!(
            self.reserved.first_free_word().is_none(),
            self.reserved_count == self.block_count_max
        );
    }

    #[cfg(test)]
    pub(crate) fn commit_working(&mut self) {
        assert_eq!(self.reserved.len(), self.committed.len());
        let next_count = self.allocated_count();
        for word_index in 0..self.committed.len() {
            self.committed[word_index] =
                self.reserved.word(word_index) & !self.released[word_index];
        }
        self.reserved.copy_from_slice(&self.committed);
        self.committed_count = next_count;
        self.reserved_count = next_count;
        self.released.fill(0);
        self.released_count = 0;
        assert!(self.committed_count <= self.block_count_max);
        assert_eq!(
            self.reserved.first_free_word().is_none(),
            self.reserved_count == self.block_count_max
        );
    }

    #[cfg(test)]
    pub(crate) fn encode_checkpoint(&self) -> Vec<Vec<u8>> {
        encode_free_set_words(&self.committed, self.block_count_max, self.committed_count)
    }

    pub(crate) fn decode_checkpoint(
        block_count_max: u64,
        expected_allocated_count: u64,
        chunks: &[&[u8]],
    ) -> Result<FreeSet, GridCorruptReason> {
        if !(1..=GRID_BLOCKS_MAX).contains(&block_count_max) {
            return Err(GridCorruptReason::FreeSet);
        }
        if expected_allocated_count > block_count_max {
            return Err(GridCorruptReason::FreeSet);
        }
        let expected_words = free_set_word_count(block_count_max);
        let expected_chunks = free_set_chunk_count(block_count_max);
        if chunks.len() != expected_chunks {
            return Err(GridCorruptReason::FreeSet);
        }
        let expected_chunks_u32 = u32::try_from(expected_chunks).expect("chunk count fits u32");
        let mut committed = Vec::with_capacity(expected_words);
        for (chunk_index, chunk) in chunks.iter().enumerate() {
            let word_start = chunk_index * FREE_SET_CHUNK_WORDS_MAX;
            let word_end = (word_start + FREE_SET_CHUNK_WORDS_MAX).min(expected_words);
            let expected_chunk_words = word_end - word_start;
            let expected_chunk_bytes = FREE_SET_CHUNK_HEADER_SIZE + expected_chunk_words * 8;
            if chunk.len() != expected_chunk_bytes {
                return Err(GridCorruptReason::FreeSet);
            }
            let chunk_index_u32 = u32::try_from(chunk_index).expect("chunk index fits u32");
            let stored_index = u32::from_le_bytes(read_array(&chunk[0..4]));
            let stored_count = u32::from_le_bytes(read_array(&chunk[4..8]));
            let stored_max = u64::from_le_bytes(read_array(&chunk[8..16]));
            let stored_allocated = u64::from_le_bytes(read_array(&chunk[16..24]));
            if stored_index != chunk_index_u32
                || stored_count != expected_chunks_u32
                || stored_max != block_count_max
                || stored_allocated != expected_allocated_count
            {
                return Err(GridCorruptReason::FreeSet);
            }
            let body = &chunk[FREE_SET_CHUNK_HEADER_SIZE..];
            let (word_chunks, remainder) = body.as_chunks::<8>();
            assert!(remainder.is_empty());
            for &word_bytes in word_chunks {
                committed.push(u64::from_le_bytes(word_bytes));
            }
        }
        assert_eq!(committed.len(), expected_words);
        let valid_mask = last_word_mask(block_count_max);
        let &last_word = committed.last().expect("free set has at least one word");
        if (last_word & !valid_mask) != 0 {
            return Err(GridCorruptReason::FreeSet);
        }
        let actual_popcount: u64 = committed
            .iter()
            .map(|word| u64::from(word.count_ones()))
            .sum();
        if actual_popcount != expected_allocated_count {
            return Err(GridCorruptReason::FreeSet);
        }
        let reserved =
            reserved_words::ReservedWords::from_words(block_count_max, committed.clone());
        assert_eq!(
            reserved.first_free_word().is_none(),
            expected_allocated_count == block_count_max
        );
        Ok(FreeSet {
            block_count_max,
            committed,
            reserved,
            released: vec![0; expected_words],
            committed_count: expected_allocated_count,
            reserved_count: expected_allocated_count,
            released_count: 0,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GridSuperblock {
    sequence: u64,
    checkpoint: GridCheckpoint,
}

fn superblock_slot_for_sequence(sequence: u64) -> usize {
    assert!(sequence >= 1);
    (sequence % SUPERBLOCK_SLOTS_COUNT as u64) as usize
}

fn encode_grid_superblock(copy_index: u32, superblock: &GridSuperblock) -> crate::storage::Sector {
    assert!((copy_index as usize) < SUPERBLOCK_COPIES_COUNT);
    assert!(superblock.sequence >= 1);
    assert_eq!(
        (copy_index as usize) / SUPERBLOCK_MIRRORS_COUNT,
        superblock_slot_for_sequence(superblock.sequence)
    );
    let checkpoint = &superblock.checkpoint;
    let free_set_count =
        u32::try_from(checkpoint.free_set_pointers.len()).expect("free set pointers fit in u32");

    let mut sector = crate::storage::Sector::ZERO;
    let bytes = sector.as_bytes_mut();
    bytes[0..4].copy_from_slice(&GRID_SUPERBLOCK_MAGIC);
    bytes[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    bytes[8..12].copy_from_slice(&copy_index.to_le_bytes());
    bytes[12..16].copy_from_slice(&free_set_count.to_le_bytes());
    bytes[16..24].copy_from_slice(&superblock.sequence.to_le_bytes());
    bytes[24..32].copy_from_slice(&checkpoint.block_count_max.to_le_bytes());
    bytes[32..40].copy_from_slice(&checkpoint.allocated_count.to_le_bytes());
    let (header, free_set_out) = bytes[..SUPERBLOCK_BODY_SIZE].split_at_mut(SUPERBLOCK_FIXED_SIZE);
    let user_root_out = header[40..80]
        .as_mut_array()
        .expect("the user root field holds one block pointer");
    checkpoint.encode_pointers(user_root_out, free_set_out);
    let checksum = sha256_bytes(&bytes[..SUPERBLOCK_BODY_SIZE]);
    bytes[SUPERBLOCK_BODY_SIZE..].copy_from_slice(&checksum);
    sector
}

fn decode_grid_superblock(
    expected_copy_index: u32,
    sector: &crate::storage::Sector,
) -> Option<GridSuperblock> {
    assert!((expected_copy_index as usize) < SUPERBLOCK_COPIES_COUNT);
    let bytes = sector.as_bytes();
    if bytes[0..4] != GRID_SUPERBLOCK_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(read_array(&bytes[4..8]));
    if version != FORMAT_VERSION {
        return None;
    }
    let stored_checksum = read_array::<DIGEST_SIZE>(&bytes[SUPERBLOCK_BODY_SIZE..]);
    if sha256_bytes(&bytes[..SUPERBLOCK_BODY_SIZE]) != stored_checksum {
        return None;
    }
    let copy_index = u32::from_le_bytes(read_array(&bytes[8..12]));
    if copy_index != expected_copy_index {
        return None;
    }
    let sequence = u64::from_le_bytes(read_array(&bytes[16..24]));
    if sequence == 0
        || (expected_copy_index as usize) / SUPERBLOCK_MIRRORS_COUNT
            != superblock_slot_for_sequence(sequence)
    {
        return None;
    }
    let raw = RawGridCheckpoint {
        block_count_max: u64::from_le_bytes(read_array(&bytes[24..32])),
        allocated_count: u64::from_le_bytes(read_array(&bytes[32..40])),
        free_set_count: u32::from_le_bytes(read_array(&bytes[12..16])),
        user_root: read_array(&bytes[40..80]),
        free_set_pointers: &bytes[SUPERBLOCK_FIXED_SIZE..SUPERBLOCK_BODY_SIZE],
    };
    let checkpoint = GridCheckpoint::decode(raw, GRID_BLOCKS_MAX)?;
    Some(GridSuperblock {
        sequence,
        checkpoint,
    })
}

fn write_grid_superblock_copy<S: crate::storage::Storage>(
    storage: &mut S,
    file: crate::storage::FileId,
    copy_index: u32,
    superblock: &GridSuperblock,
) -> Result<(), crate::storage::StorageError> {
    let sector = encode_grid_superblock(copy_index, superblock);
    storage.write_sectors(file, u64::from(copy_index), &[sector])?;
    storage.sync(file)?;
    Ok(())
}

fn write_grid_superblock_slot<S: crate::storage::Storage>(
    storage: &mut S,
    file: crate::storage::FileId,
    superblock: &GridSuperblock,
) -> Result<(), crate::storage::StorageError> {
    let slot = superblock_slot_for_sequence(superblock.sequence);
    let first_copy = u32::try_from(slot * SUPERBLOCK_MIRRORS_COUNT).expect("copy index fits u32");
    for mirror in 0..SUPERBLOCK_MIRRORS_COUNT as u32 {
        write_grid_superblock_copy(storage, file, first_copy + mirror, superblock)?;
    }
    Ok(())
}

fn read_grid_superblock_copy<S: crate::storage::Storage>(
    storage: &S,
    file: crate::storage::FileId,
    copy_index: u32,
) -> Result<Option<GridSuperblock>, GridError> {
    assert!((copy_index as usize) < SUPERBLOCK_COPIES_COUNT);
    let mut sector_buf = [crate::storage::Sector::ZERO; 1];
    match storage.read_sectors(file, u64::from(copy_index), &mut sector_buf) {
        Ok(()) => Ok(decode_grid_superblock(copy_index, &sector_buf[0])),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(GridError::Io(error)),
    }
}

fn read_run_into_with(
    block_count_max: u64,
    start: BlockAddress,
    block_count: usize,
    scratch: &mut crate::storage::AlignedSectorBuf,
    read_fn: impl FnOnce(
        u64,
        crate::storage::AlignedReadBuffer<'_>,
    ) -> Result<(), crate::storage::StorageError>,
) -> Result<&[[u8; BLOCK_SIZE]], GridError> {
    assert!((1..=GRID_IO_BATCH_BLOCKS_MAX).contains(&block_count));
    let last = start.get() + (block_count as u64) - 1;
    if last > block_count_max {
        return Err(GridError::Corrupt(GridCorruptReason::AddressOutOfBounds));
    }
    match read_fn(
        block_start_sector(start),
        scratch.read_buffer(block_count * BLOCK_SECTORS),
    ) {
        Ok(()) => {
            let (blocks, _) = scratch.as_bytes().as_chunks::<BLOCK_SIZE>();
            Ok(&blocks[..block_count])
        }
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(GridError::Corrupt(GridCorruptReason::BlockTruncated))
        }
        Err(error) => Err(GridError::Io(error)),
    }
}

fn read_block_into_with_storage<'a, S: crate::storage::Storage + ?Sized>(
    storage: &S,
    file: crate::storage::FileId,
    block_count_max: u64,
    pointer: BlockPointer,
    expected_kind: UserBlockKind,
    scratch: &'a mut crate::storage::AlignedSectorBuf,
) -> Result<&'a [u8], GridError> {
    let blocks = read_run_into_with(
        block_count_max,
        pointer.address,
        1,
        scratch,
        |start, out| storage.read_aligned_bytes(file, start, out),
    )?;
    verified_user_payload(&blocks[0], pointer, expected_kind)
}

fn read_block_run_with_storage<S: crate::storage::Storage + ?Sized>(
    storage: &S,
    file: crate::storage::FileId,
    block_count_max: u64,
    run: &[BlockRead],
    scratch: &mut RunScratch,
) -> Vec<Result<Vec<u8>, GridError>> {
    assert!(run.len() <= GRID_IO_BATCH_BLOCKS_MAX);
    assert!(run.array_windows().all(|[a, b]| b.follows(a)));
    assert_eq!(
        scratch.0.as_bytes().len(),
        GRID_IO_BATCH_BLOCKS_MAX * BLOCK_SIZE
    );
    if run.len() > 1
        && let Ok(blocks) = read_run_into_with(
            block_count_max,
            run[0].pointer.address,
            run.len(),
            &mut scratch.0,
            |start, out| storage.read_aligned_bytes(file, start, out),
        )
    {
        return run
            .iter()
            .zip(blocks)
            .map(|(read, block)| {
                verified_user_payload(block, read.pointer, read.kind).map(<[u8]>::to_vec)
            })
            .collect();
    }
    run.iter()
        .map(|read| {
            read_block_into_with_storage(
                storage,
                file,
                block_count_max,
                read.pointer,
                read.kind,
                &mut scratch.0,
            )
            .map(<[u8]>::to_vec)
        })
        .collect()
}

fn read_block_with_storage<S: crate::storage::Storage + ?Sized>(
    storage: &S,
    file: crate::storage::FileId,
    block_count_max: u64,
    pointer: BlockPointer,
    expected_kind: UserBlockKind,
) -> Result<Vec<u8>, GridError> {
    let mut scratch = crate::storage::AlignedSectorBuf::new(BLOCK_SECTORS);
    let payload = read_block_into_with_storage(
        storage,
        file,
        block_count_max,
        pointer,
        expected_kind,
        &mut scratch,
    )?;
    Ok(payload.to_vec())
}

#[cfg(any(test, fuzzing))]
fn read_user_block_with_storage<S: crate::storage::Storage + ?Sized>(
    storage: &S,
    file: crate::storage::FileId,
    block_count_max: u64,
    pointer: BlockPointer,
) -> Result<(UserBlockKind, Vec<u8>), GridError> {
    let sectors = read_block_sectors(storage, file, block_count_max, pointer.address)?;
    let header = verify_block_sectors(&sectors, pointer, ExpectedBlockKind::AnyUser)
        .map_err(GridError::Corrupt)?;
    let payload_len = usize::try_from(header.payload_len).expect("u32 fits in usize");
    let payload = extract_block_payload(&sectors, payload_len);
    match header.kind {
        BlockKind::User(kind) => Ok((kind, payload)),
        BlockKind::FreeSet => Err(GridError::Corrupt(GridCorruptReason::BlockKindMismatch)),
    }
}

fn read_block_sectors<S: crate::storage::Storage + ?Sized>(
    storage: &S,
    file: crate::storage::FileId,
    block_count_max: u64,
    address: BlockAddress,
) -> Result<crate::storage::AlignedSectorBuf, GridError> {
    let mut buf = crate::storage::AlignedSectorBuf::new(BLOCK_SECTORS);
    read_run_into_with(block_count_max, address, 1, &mut buf, |start, out| {
        storage.read_aligned_bytes(file, start, out)
    })?;
    Ok(buf)
}

fn contiguous_run_len(
    pointers: &[BlockPointer],
    start_index: usize,
    block_count_max: u64,
) -> usize {
    assert!(start_index < pointers.len());
    let start_address = pointers[start_index].address;
    let mut run_len = 1usize;
    while run_len < GRID_IO_BATCH_BLOCKS_MAX && start_index + run_len < pointers.len() {
        let expected_next = start_address
            .get()
            .checked_add(u64::try_from(run_len).expect("run_len fits in u64"));
        let next_address = pointers[start_index + run_len].address.get();
        if expected_next == Some(next_address) && next_address <= block_count_max {
            run_len += 1;
        } else {
            break;
        }
    }
    assert!(run_len >= 1);
    assert!(run_len <= GRID_IO_BATCH_BLOCKS_MAX);
    assert!(start_index + run_len <= pointers.len());
    run_len
}

fn read_blocks_into_with(
    block_count_max: u64,
    pointers: &[BlockPointer],
    expected_kind: UserBlockKind,
    scratch: &mut RunScratch,
    mut read_fn: impl FnMut(
        u64,
        crate::storage::AlignedReadBuffer<'_>,
    ) -> Result<(), crate::storage::StorageError>,
) -> Result<Vec<Vec<u8>>, GridError> {
    assert_eq!(
        scratch.0.as_bytes().len(),
        GRID_IO_BATCH_BLOCKS_MAX * BLOCK_SIZE
    );
    if pointers.is_empty() {
        return Ok(Vec::new());
    }
    let mut payloads = Vec::with_capacity(pointers.len());
    let mut index = 0usize;
    while index < pointers.len() {
        let run_len = contiguous_run_len(pointers, index, block_count_max);
        let blocks = read_run_into_with(
            block_count_max,
            pointers[index].address,
            run_len,
            &mut scratch.0,
            &mut read_fn,
        )?;
        assert_eq!(blocks.len(), run_len);
        for (block, &pointer) in blocks.iter().zip(&pointers[index..index + run_len]) {
            payloads.push(verified_user_payload(block, pointer, expected_kind)?.to_vec());
        }
        index += run_len;
    }
    assert_eq!(payloads.len(), pointers.len());
    Ok(payloads)
}

fn recycle_tail_bufs(
    out: &mut std::collections::VecDeque<Vec<u8>>,
    initial_len: usize,
    free_bufs: &mut Vec<Vec<u8>>,
) {
    assert!(initial_len <= out.len());
    let to_recycle = out.len() - initial_len;
    let initial_free_len = free_bufs.len();
    for _ in 0..to_recycle {
        let mut buf = out.pop_back().expect("tail buffer present");
        buf.clear();
        free_bufs.push(buf);
    }
    assert_eq!(out.len(), initial_len);
    assert_eq!(free_bufs.len(), initial_free_len + to_recycle);
}

fn push_pooled_payload(
    payload: &[u8],
    free_bufs: &mut Vec<Vec<u8>>,
    out: &mut std::collections::VecDeque<Vec<u8>>,
) {
    assert!(payload.len() <= BLOCK_PAYLOAD_MAX);
    let initial_out_len = out.len();
    let mut buf = free_bufs
        .pop()
        .unwrap_or_else(|| Vec::with_capacity(BLOCK_PAYLOAD_MAX));
    buf.clear();
    buf.extend_from_slice(payload);
    assert_eq!(buf.len(), payload.len());
    out.push_back(buf);
    assert_eq!(out.len(), initial_out_len + 1);
}

fn read_blocks_pooled_with(
    block_count_max: u64,
    pointers: &[BlockPointer],
    expected_kind: UserBlockKind,
    scratch: &mut RunScratch,
    free_bufs: &mut Vec<Vec<u8>>,
    out: &mut std::collections::VecDeque<Vec<u8>>,
    mut read_fn: impl FnMut(
        u64,
        crate::storage::AlignedReadBuffer<'_>,
    ) -> Result<(), crate::storage::StorageError>,
) -> Result<(), GridError> {
    assert_eq!(
        scratch.0.as_bytes().len(),
        GRID_IO_BATCH_BLOCKS_MAX * BLOCK_SIZE
    );
    if pointers.is_empty() {
        return Ok(());
    }
    let initial_out_len = out.len();
    let mut index = 0usize;
    while index < pointers.len() {
        let run_len = contiguous_run_len(pointers, index, block_count_max);
        let blocks = match read_run_into_with(
            block_count_max,
            pointers[index].address,
            run_len,
            &mut scratch.0,
            &mut read_fn,
        ) {
            Ok(blocks) => blocks,
            Err(error) => {
                recycle_tail_bufs(out, initial_out_len, free_bufs);
                return Err(error);
            }
        };
        assert_eq!(blocks.len(), run_len);
        for (block, &pointer) in blocks.iter().zip(&pointers[index..index + run_len]) {
            let payload = match verified_user_payload(block, pointer, expected_kind) {
                Ok(payload) => payload,
                Err(error) => {
                    recycle_tail_bufs(out, initial_out_len, free_bufs);
                    return Err(error);
                }
            };
            push_pooled_payload(payload, free_bufs, out);
        }
        index += run_len;
    }
    assert_eq!(out.len(), initial_out_len + pointers.len());
    Ok(())
}

fn read_blocks_with(
    block_count_max: u64,
    pointers: &[BlockPointer],
    expected_kind: UserBlockKind,
    read_fn: impl FnMut(
        u64,
        crate::storage::AlignedReadBuffer<'_>,
    ) -> Result<(), crate::storage::StorageError>,
) -> Result<Vec<Vec<u8>>, GridError> {
    if pointers.is_empty() {
        return Ok(Vec::new());
    }
    let mut scratch = RunScratch::new();
    let payloads = read_blocks_into_with(
        block_count_max,
        pointers,
        expected_kind,
        &mut scratch,
        read_fn,
    )?;
    assert_eq!(payloads.len(), pointers.len());
    Ok(payloads)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockRead {
    pub(crate) pointer: BlockPointer,
    pub(crate) kind: UserBlockKind,
}

impl BlockRead {
    fn follows(&self, previous: &BlockRead) -> bool {
        previous.pointer.address.get() + 1 == self.pointer.address.get()
    }
}

#[derive(Debug)]
pub(crate) struct RunScratch(crate::storage::AlignedSectorBuf);

impl RunScratch {
    pub(crate) fn new() -> RunScratch {
        let buf = crate::storage::AlignedSectorBuf::new(GRID_IO_BATCH_BLOCKS_MAX * BLOCK_SECTORS);
        assert_eq!(buf.as_bytes().len(), GRID_IO_BATCH_BLOCKS_MAX * BLOCK_SIZE);
        RunScratch(buf)
    }

    pub(crate) fn read_block<'a, G: GridBlockReader + ?Sized>(
        &'a mut self,
        grid: &G,
        pointer: BlockPointer,
        expected_kind: UserBlockKind,
    ) -> Result<&'a [u8], GridError> {
        assert_eq!(
            self.0.as_bytes().len(),
            GRID_IO_BATCH_BLOCKS_MAX * BLOCK_SIZE
        );
        grid.read_block_into(pointer, expected_kind, &mut self.0)
    }
}

pub(crate) fn read_blocks_coalesced<G: GridReader + Sync>(
    grid: &G,
    reads: &[BlockRead],
    scratch: &mut RunScratch,
    worker_count: usize,
) -> Vec<Result<Vec<u8>, GridError>> {
    assert!(worker_count >= 1);
    assert_eq!(
        scratch.0.as_bytes().len(),
        GRID_IO_BATCH_BLOCKS_MAX * BLOCK_SIZE
    );
    let mut order: Vec<usize> = (0..reads.len()).collect();
    order.sort_by_key(|&index| reads[index].pointer.address);
    let runs: Vec<&[usize]> = order
        .chunk_by(|&previous, &next| reads[next].follows(&reads[previous]))
        .flat_map(|contiguous| contiguous.chunks(GRID_IO_BATCH_BLOCKS_MAX))
        .collect();
    let next_run = std::sync::atomic::AtomicUsize::new(0);
    let run_worker = |scratch: &mut RunScratch| {
        let mut run = Vec::with_capacity(GRID_IO_BATCH_BLOCKS_MAX);
        let mut payloads = Vec::new();
        while let Some(&indices) =
            runs.get(next_run.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
        {
            run.clear();
            run.extend(indices.iter().map(|&index| reads[index]));
            let results = grid.read_block_run(&run, scratch);
            assert_eq!(results.len(), indices.len());
            payloads.extend(indices.iter().copied().zip(results));
        }
        payloads
    };
    let mut payloads = std::thread::scope(|scope| {
        let spawned: Vec<_> = (1..worker_count.min(runs.len()))
            .map_while(|index| {
                std::thread::Builder::new()
                    .name(format!("grid-read-{index}"))
                    .spawn_scoped(scope, || run_worker(&mut RunScratch::new()))
                    .ok()
            })
            .collect();
        let mut payloads = run_worker(scratch);
        for worker in spawned {
            match worker.join() {
                Ok(output) => payloads.extend(output),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        payloads
    });
    payloads.sort_unstable_by_key(|&(index, _)| index);
    assert_eq!(payloads.len(), reads.len());
    payloads.into_iter().map(|(_, payload)| payload).collect()
}

#[derive(Clone, Debug)]
pub(crate) struct OwnedGridBlockReader {
    block_count_max: u64,
    reader: std::sync::Arc<dyn crate::storage::SectorReader>,
}

impl GridBlockReader for OwnedGridBlockReader {
    fn read_block_into<'a>(
        &self,
        pointer: BlockPointer,
        expected_kind: UserBlockKind,
        scratch: &'a mut crate::storage::AlignedSectorBuf,
    ) -> Result<&'a [u8], GridError> {
        let blocks = read_run_into_with(
            self.block_count_max,
            pointer.address,
            1,
            scratch,
            |start, out| self.reader.read_aligned_bytes(start, out),
        )?;
        verified_user_payload(&blocks[0], pointer, expected_kind)
    }

    fn read_blocks_into(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
        scratch: &mut RunScratch,
    ) -> Result<Vec<Vec<u8>>, GridError> {
        read_blocks_into_with(
            self.block_count_max,
            pointers,
            expected_kind,
            scratch,
            |start, out| self.reader.read_aligned_bytes(start, out),
        )
    }

    fn read_blocks_pooled(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
        scratch: &mut RunScratch,
        free_bufs: &mut Vec<Vec<u8>>,
        out: &mut std::collections::VecDeque<Vec<u8>>,
    ) -> Result<(), GridError> {
        read_blocks_pooled_with(
            self.block_count_max,
            pointers,
            expected_kind,
            scratch,
            free_bufs,
            out,
            |start, out| self.reader.read_aligned_bytes(start, out),
        )
    }

    #[cfg(test)]
    fn read_blocks(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
    ) -> Result<Vec<Vec<u8>>, GridError> {
        read_blocks_with(
            self.block_count_max,
            pointers,
            expected_kind,
            |start, out| self.reader.read_aligned_bytes(start, out),
        )
    }
}

#[derive(Debug, Default)]
struct RunWriter {
    buffers: [Option<crate::storage::AlignedSectorBuf>; WRITE_BATCH_BLOCKS_MAX],
}

impl Clone for RunWriter {
    fn clone(&self) -> RunWriter {
        RunWriter::default()
    }
}

impl RunWriter {
    fn write_one<S: crate::storage::Storage + ?Sized>(
        &mut self,
        storage: &mut S,
        file: crate::storage::FileId,
        address: BlockAddress,
        kind: BlockKind,
        payload: &[u8],
    ) -> Result<BlockPointer, crate::storage::StorageError> {
        assert!(payload.len() <= BLOCK_PAYLOAD_MAX);
        let buf = self.buffers[0]
            .get_or_insert_with(|| crate::storage::AlignedSectorBuf::new(BLOCK_SECTORS));
        assert_eq!(buf.as_bytes().len(), BLOCK_SIZE);
        let pointer = encode_block_into(buf.as_bytes_mut(), kind, address, payload);
        storage.write_aligned_bytes(file, block_start_sector(address), buf)?;
        Ok(pointer)
    }

    fn write<'a, S: crate::storage::Storage + ?Sized>(
        &mut self,
        storage: &mut S,
        file: crate::storage::FileId,
        start_address: BlockAddress,
        blocks: impl ExactSizeIterator<Item = (BlockKind, &'a [u8])>,
        pointers: &mut Vec<BlockPointer>,
    ) -> Result<(), crate::storage::StorageError> {
        let run_len = blocks.len();
        assert!(run_len >= 1);
        assert!(run_len <= WRITE_BATCH_BLOCKS_MAX);
        let buf = self.buffers[run_len - 1]
            .get_or_insert_with(|| crate::storage::AlignedSectorBuf::new(run_len * BLOCK_SECTORS));
        let (slots, remainder) = buf.as_bytes_mut().as_chunks_mut::<BLOCK_SIZE>();
        assert!(remainder.is_empty());
        assert_eq!(slots.len(), run_len);
        let pointers_before = pointers.len();
        for ((slot, (kind, payload)), address) in
            slots.iter_mut().zip(blocks).zip(start_address.get()..)
        {
            let address =
                BlockAddress::new(address).expect("contiguous address within block_count_max");
            pointers.push(encode_block_into(slot, kind, address, payload));
        }
        assert_eq!(pointers.len(), pointers_before + run_len);
        storage.write_aligned_bytes(file, block_start_sector(start_address), buf)
    }
}

fn write_free_set<S: crate::storage::Storage + ?Sized>(
    storage: &mut S,
    file: crate::storage::FileId,
    prepared: &PreparedFreeSet,
    writer: &mut RunWriter,
) -> Result<crate::storage::Unsynced<Vec<BlockPointer>>, crate::storage::StorageError> {
    assert_eq!(prepared.new_addresses.len(), prepared.chunks.len());
    let mut pointers = Vec::with_capacity(prepared.new_addresses.len());
    let mut chunks = prepared.chunks.iter();
    let runs = prepared
        .new_addresses
        .chunk_by(|previous, next| previous.get() + 1 == next.get())
        .flat_map(|contiguous| contiguous.chunks(WRITE_BATCH_BLOCKS_MAX));
    for run in runs {
        let blocks = chunks
            .by_ref()
            .take(run.len())
            .map(|chunk| (BlockKind::FreeSet, chunk.as_slice()));
        writer.write(storage, file, run[0], blocks, &mut pointers)?;
    }
    assert_eq!(pointers.len(), prepared.new_addresses.len());
    Ok(crate::storage::Unsynced::new(pointers, vec![file]))
}

#[derive(Clone, Debug)]
struct GridInner {
    sequence: u64,
    user_root: Option<BlockPointer>,
    free_set: FreeSet,
    free_set_pointers: Vec<BlockPointer>,
    run_writer: RunWriter,
}

impl GridInner {
    fn write_block<S: crate::storage::Storage + ?Sized>(
        &mut self,
        storage: &mut S,
        file: crate::storage::FileId,
        kind: UserBlockKind,
        payload: &[u8],
    ) -> Result<BlockPointer, crate::storage::StorageError> {
        let address = self
            .free_set
            .peek_available()
            .expect("available headroom guarantees a free block address");
        assert!(!self.free_set.is_committed(address));
        assert!(!self.free_set.is_acquired_uncommitted(address));
        let pointer =
            self.run_writer
                .write_one(storage, file, address, BlockKind::User(kind), payload)?;
        self.free_set.acquire_specific(address);
        Ok(pointer)
    }

    fn write_blocks<S: crate::storage::Storage + ?Sized>(
        &mut self,
        storage: &mut S,
        file: crate::storage::FileId,
        blocks: &[(UserBlockKind, &[u8])],
        mut on_run_written: impl FnMut(),
    ) -> Result<Vec<BlockPointer>, crate::storage::StorageError> {
        for &(_, payload) in blocks {
            assert!(payload.len() <= BLOCK_PAYLOAD_MAX);
        }
        let mut pointers = Vec::with_capacity(blocks.len());
        while pointers.len() < blocks.len() {
            let written = pointers.len();
            let max_run = (blocks.len() - written).min(WRITE_BATCH_BLOCKS_MAX);
            let (start_address, run_len) = self
                .free_set
                .peek_contiguous_available(max_run)
                .expect("available headroom guarantees a free block address");
            assert!(run_len >= 1);
            assert!(run_len <= max_run);
            for address in (start_address.get()..).take(run_len) {
                let address =
                    BlockAddress::new(address).expect("contiguous address within block_count_max");
                assert!(!self.free_set.is_committed(address));
                assert!(!self.free_set.is_acquired_uncommitted(address));
            }
            let run = blocks[written..written + run_len]
                .iter()
                .map(|&(kind, payload)| (BlockKind::User(kind), payload));
            self.run_writer
                .write(storage, file, start_address, run, &mut pointers)?;
            for pointer in &pointers[written..] {
                self.free_set.acquire_specific(pointer.address);
            }
            on_run_written();
        }
        assert_eq!(pointers.len(), blocks.len());
        Ok(pointers)
    }

    fn release_block(&mut self, address: BlockAddress) {
        assert!(address.get() <= self.free_set.block_count_max);
        assert!(!self.is_free_set_block(address));
        self.free_set.release(address);
    }

    fn write_checkpoint<S: crate::storage::Storage + ?Sized>(
        &mut self,
        storage: &mut S,
        file: crate::storage::FileId,
        user_root: Option<BlockPointer>,
        check_before_write: impl FnOnce(&PreparedFreeSet),
    ) -> Result<
        crate::storage::Unsynced<(PreparedFreeSet, Vec<BlockPointer>)>,
        crate::storage::StorageError,
    > {
        let block_count_max = self.free_set.block_count_max;
        if let Some(root) = user_root {
            assert!(root.address.get() <= block_count_max);
            assert!(self.free_set.is_allocated(root.address));
            assert!(!self.is_free_set_block(root.address));
        }
        let old_free_set_addresses: Vec<BlockAddress> = self
            .free_set_pointers
            .iter()
            .map(|pointer| pointer.address)
            .collect();
        let prepared = self
            .free_set
            .prepare_checkpoint(&old_free_set_addresses)
            .expect("reserved headroom guarantees free set checkpoint space");
        check_before_write(&prepared);
        if let Some(root) = user_root {
            let (word_index, mask) = bit_position(root.address, block_count_max);
            assert_ne!(prepared.next_committed[word_index] & mask, 0);
        }
        let free_set_pointers = write_free_set(storage, file, &prepared, &mut self.run_writer)?;
        Ok(free_set_pointers.map(|pointers| (prepared, pointers)))
    }

    fn is_free_set_block(&self, address: BlockAddress) -> bool {
        self.free_set_pointers
            .iter()
            .any(|pointer| pointer.address == address)
    }
}

#[derive(Clone, Debug)]
enum GridState {
    Ready(Box<GridInner>),
    NeedsRecovery,
}

#[derive(Debug)]
pub(crate) struct Grid<S: crate::storage::Storage> {
    storage: S,
    file: crate::storage::FileId,
    block_count_max: u64,
    state: GridState,
}

#[cfg_attr(
    not(any(test, fuzzing)),
    expect(
        dead_code,
        reason = "wired to bridge forest storage in follow-up slices of #123"
    )
)]
impl<S: crate::storage::Storage> Grid<S> {
    pub(crate) fn open(
        mut storage: S,
        file: crate::storage::FileId,
        block_count_max: u64,
    ) -> Result<Grid<S>, GridError> {
        assert!(block_count_max >= GRID_BLOCKS_MIN);
        assert!(block_count_max <= GRID_BLOCKS_MAX);
        assert!(block_count_max > (2 * free_set_chunk_count(block_count_max)) as u64);

        let mut copies: [Option<GridSuperblock>; SUPERBLOCK_COPIES_COUNT] =
            [None, None, None, None];
        for (copy_index, slot) in copies.iter_mut().enumerate() {
            let copy_index_u32 = u32::try_from(copy_index).expect("copy index fits u32");
            *slot = read_grid_superblock_copy(&storage, file, copy_index_u32)?;
        }

        let best = copies
            .iter()
            .filter_map(Option::as_ref)
            .max_by_key(|superblock| superblock.sequence)
            .cloned();

        match best {
            Some(active) => {
                for copy in copies.iter().filter_map(Option::as_ref) {
                    if copy.sequence == active.sequence && copy != &active {
                        return Err(GridError::Corrupt(GridCorruptReason::Superblock));
                    }
                }
                if active.checkpoint.block_count_max != block_count_max {
                    return Err(GridError::Corrupt(GridCorruptReason::CapacityMismatch));
                }

                let mut chunk_payloads =
                    Vec::with_capacity(active.checkpoint.free_set_pointers.len());
                for &pointer in &active.checkpoint.free_set_pointers {
                    let sectors =
                        read_block_sectors(&storage, file, block_count_max, pointer.address)?;
                    let header =
                        verify_block_sectors(&sectors, pointer, ExpectedBlockKind::FreeSet)
                            .map_err(GridError::Corrupt)?;
                    chunk_payloads
                        .push(extract_block_payload(&sectors, header.payload_len as usize));
                }
                let chunk_refs: Vec<&[u8]> = chunk_payloads.iter().map(Vec::as_slice).collect();
                let free_set = FreeSet::decode_checkpoint(
                    active.checkpoint.block_count_max,
                    active.checkpoint.allocated_count,
                    &chunk_refs,
                )
                .map_err(GridError::Corrupt)?;

                for &pointer in &active.checkpoint.free_set_pointers {
                    if !free_set.is_allocated(pointer.address) {
                        return Err(GridError::Corrupt(GridCorruptReason::FreeSet));
                    }
                }
                if let Some(root) = active.checkpoint.user_root
                    && !free_set.is_allocated(root.address)
                {
                    return Err(GridError::Corrupt(GridCorruptReason::FreeSet));
                }
                assert!(free_set.available_count() >= free_set.chunk_count() as u64);

                let active_slot = superblock_slot_for_sequence(active.sequence);
                let first_copy = active_slot * SUPERBLOCK_MIRRORS_COUNT;
                for mirror in 0..SUPERBLOCK_MIRRORS_COUNT {
                    let copy_index = first_copy + mirror;
                    if copies[copy_index].as_ref() != Some(&active) {
                        let copy_index_u32 =
                            u32::try_from(copy_index).expect("copy index fits u32");
                        write_grid_superblock_copy(&mut storage, file, copy_index_u32, &active)?;
                    }
                }

                Ok(Grid {
                    storage,
                    file,
                    block_count_max,
                    state: GridState::Ready(Box::new(GridInner {
                        sequence: active.sequence,
                        user_root: active.checkpoint.user_root,
                        free_set,
                        free_set_pointers: active.checkpoint.free_set_pointers,
                        run_writer: RunWriter::default(),
                    })),
                })
            }
            None => {
                if storage.file_bytes(file)? != 0 {
                    return Err(GridError::Corrupt(GridCorruptReason::Superblock));
                }
                let mut free_set = FreeSet::new(block_count_max);
                let mut run_writer = RunWriter::default();
                let prepared = free_set
                    .prepare_checkpoint(&[])
                    .expect("fresh grid has space for initial free set");
                let free_set_pointers =
                    write_free_set(&mut storage, file, &prepared, &mut run_writer)?
                        .sync(&mut storage)?;

                let initial_superblock = GridSuperblock {
                    sequence: 1,
                    checkpoint: GridCheckpoint {
                        block_count_max,
                        allocated_count: prepared.next_allocated_count,
                        user_root: None,
                        free_set_pointers: free_set_pointers.clone(),
                    },
                };
                write_grid_superblock_slot(&mut storage, file, &initial_superblock)?;
                free_set.apply_checkpoint(prepared);

                Ok(Grid {
                    storage,
                    file,
                    block_count_max,
                    state: GridState::Ready(Box::new(GridInner {
                        sequence: 1,
                        user_root: None,
                        free_set,
                        free_set_pointers,
                        run_writer,
                    })),
                })
            }
        }
    }

    fn ready_inner(&self) -> &GridInner {
        match &self.state {
            GridState::Ready(inner) => inner,
            GridState::NeedsRecovery => {
                panic!("grid needs recovery after failed superblock write")
            }
        }
    }

    fn ready_inner_mut(&mut self) -> &mut GridInner {
        match &mut self.state {
            GridState::Ready(inner) => inner,
            GridState::NeedsRecovery => {
                panic!("grid needs recovery after failed superblock write")
            }
        }
    }

    pub(crate) fn needs_recovery(&self) -> bool {
        matches!(self.state, GridState::NeedsRecovery)
    }

    pub(crate) fn into_storage(self) -> S {
        self.storage
    }

    pub(crate) fn sequence(&self) -> u64 {
        self.ready_inner().sequence
    }

    #[cfg(test)]
    pub(crate) fn block_count_max(&self) -> u64 {
        self.block_count_max
    }

    pub(crate) fn user_root(&self) -> Option<BlockPointer> {
        self.ready_inner().user_root
    }

    pub(crate) fn free_set(&self) -> &FreeSet {
        &self.ready_inner().free_set
    }

    pub(crate) fn free_set_pointers(&self) -> &[BlockPointer] {
        &self.ready_inner().free_set_pointers
    }

    pub(crate) fn storage(&self) -> &S {
        &self.storage
    }

    pub(crate) fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    pub(crate) fn write_block(
        &mut self,
        kind: UserBlockKind,
        payload: &[u8],
    ) -> Result<BlockPointer, GridWriteError> {
        assert!(payload.len() <= BLOCK_PAYLOAD_MAX);
        let GridState::Ready(inner) = &mut self.state else {
            return Err(GridWriteError::NeedsRecovery);
        };
        let reserved_headroom = inner.free_set.chunk_count() as u64;
        if inner.free_set.available_count() <= reserved_headroom {
            return Err(GridWriteError::NoSpace);
        }
        inner
            .write_block(&mut self.storage, self.file, kind, payload)
            .map_err(GridWriteError::Io)
    }

    pub(crate) fn write_blocks(
        &mut self,
        blocks: &[(UserBlockKind, &[u8])],
    ) -> Result<Vec<BlockPointer>, GridWriteError> {
        let GridState::Ready(inner) = &mut self.state else {
            return Err(GridWriteError::NeedsRecovery);
        };
        let reserved_headroom = inner.free_set.chunk_count() as u64;
        let needed = u64::try_from(blocks.len()).expect("block count fits in u64");
        if inner
            .free_set
            .available_count()
            .saturating_sub(reserved_headroom)
            < needed
        {
            return Err(GridWriteError::NoSpace);
        }
        inner
            .write_blocks(&mut self.storage, self.file, blocks, || {})
            .map_err(GridWriteError::Io)
    }

    pub(crate) fn read_block_into<'a>(
        &self,
        pointer: BlockPointer,
        expected_kind: UserBlockKind,
        scratch: &'a mut crate::storage::AlignedSectorBuf,
    ) -> Result<&'a [u8], GridError> {
        read_block_into_with_storage(
            &self.storage,
            self.file,
            self.block_count_max,
            pointer,
            expected_kind,
            scratch,
        )
    }

    pub(crate) fn read_block(
        &self,
        pointer: BlockPointer,
        expected_kind: UserBlockKind,
    ) -> Result<Vec<u8>, GridError> {
        read_block_with_storage(
            &self.storage,
            self.file,
            self.block_count_max,
            pointer,
            expected_kind,
        )
    }

    pub(crate) fn read_blocks_into(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
        scratch: &mut RunScratch,
    ) -> Result<Vec<Vec<u8>>, GridError> {
        read_blocks_into_with(
            self.block_count_max,
            pointers,
            expected_kind,
            scratch,
            |start, out| self.storage.read_aligned_bytes(self.file, start, out),
        )
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn read_blocks_pooled(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
        scratch: &mut RunScratch,
        free_bufs: &mut Vec<Vec<u8>>,
        out: &mut std::collections::VecDeque<Vec<u8>>,
    ) -> Result<(), GridError> {
        read_blocks_pooled_with(
            self.block_count_max,
            pointers,
            expected_kind,
            scratch,
            free_bufs,
            out,
            |start, out| self.storage.read_aligned_bytes(self.file, start, out),
        )
    }

    pub(crate) fn read_blocks(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
    ) -> Result<Vec<Vec<u8>>, GridError> {
        read_blocks_with(
            self.block_count_max,
            pointers,
            expected_kind,
            |start, out| self.storage.read_aligned_bytes(self.file, start, out),
        )
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn read_user_block(
        &self,
        pointer: BlockPointer,
    ) -> Result<(UserBlockKind, Vec<u8>), GridError> {
        read_user_block_with_storage(&self.storage, self.file, self.block_count_max, pointer)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn verify_block(
        &self,
        pointer: BlockPointer,
        expected_kind: ExpectedBlockKind,
    ) -> Result<BlockHeader, GridError> {
        let sectors = read_block_sectors(
            &self.storage,
            self.file,
            self.block_count_max,
            pointer.address,
        )?;
        verify_block_sectors(&sectors, pointer, expected_kind).map_err(GridError::Corrupt)
    }

    pub(crate) fn release_block(&mut self, address: BlockAddress) {
        self.ready_inner_mut().release_block(address);
    }

    pub(crate) fn rollback(&mut self) {
        self.ready_inner_mut().free_set.rollback();
    }

    pub(crate) fn checkpoint(
        &mut self,
        user_root: Option<BlockPointer>,
    ) -> Result<u64, GridCheckpointError> {
        let GridState::Ready(inner) = &mut self.state else {
            return Err(GridCheckpointError::NeedsRecovery);
        };
        let next_sequence = inner.sequence.checked_add(1);
        assert!(next_sequence.is_some());
        let next_sequence = next_sequence.unwrap_or(u64::MAX);

        let (prepared, new_free_set_pointers) = inner
            .write_checkpoint(&mut self.storage, self.file, user_root, |_| {})?
            .sync(&mut self.storage)?;

        let next_superblock = GridSuperblock {
            sequence: next_sequence,
            checkpoint: GridCheckpoint {
                block_count_max: self.block_count_max,
                allocated_count: prepared.next_allocated_count,
                user_root,
                free_set_pointers: new_free_set_pointers.clone(),
            },
        };
        match write_grid_superblock_slot(&mut self.storage, self.file, &next_superblock) {
            Ok(()) => {
                inner.free_set.apply_checkpoint(prepared);
                inner.free_set_pointers = new_free_set_pointers;
                inner.user_root = user_root;
                inner.sequence = next_sequence;
                Ok(next_sequence)
            }
            Err(error) => {
                self.state = GridState::NeedsRecovery;
                Err(GridCheckpointError::Io(error))
            }
        }
    }
}

pub(crate) trait GridBlockReader {
    fn read_block_into<'a>(
        &self,
        pointer: BlockPointer,
        expected_kind: UserBlockKind,
        scratch: &'a mut crate::storage::AlignedSectorBuf,
    ) -> Result<&'a [u8], GridError>;

    fn read_block(
        &self,
        pointer: BlockPointer,
        expected_kind: UserBlockKind,
    ) -> Result<Vec<u8>, GridError> {
        let mut scratch = crate::storage::AlignedSectorBuf::new(BLOCK_SECTORS);
        Ok(self
            .read_block_into(pointer, expected_kind, &mut scratch)?
            .to_vec())
    }

    fn read_blocks_into(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
        scratch: &mut RunScratch,
    ) -> Result<Vec<Vec<u8>>, GridError> {
        assert_eq!(
            scratch.0.as_bytes().len(),
            GRID_IO_BATCH_BLOCKS_MAX * BLOCK_SIZE
        );
        let mut payloads = Vec::with_capacity(pointers.len());
        for &pointer in pointers {
            payloads.push(scratch.read_block(self, pointer, expected_kind)?.to_vec());
        }
        assert_eq!(payloads.len(), pointers.len());
        Ok(payloads)
    }

    fn read_blocks_pooled(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
        scratch: &mut RunScratch,
        free_bufs: &mut Vec<Vec<u8>>,
        out: &mut std::collections::VecDeque<Vec<u8>>,
    ) -> Result<(), GridError> {
        assert_eq!(
            scratch.0.as_bytes().len(),
            GRID_IO_BATCH_BLOCKS_MAX * BLOCK_SIZE
        );
        let initial_out_len = out.len();
        for &pointer in pointers {
            let payload = match scratch.read_block(self, pointer, expected_kind) {
                Ok(payload) => payload,
                Err(error) => {
                    recycle_tail_bufs(out, initial_out_len, free_bufs);
                    return Err(error);
                }
            };
            push_pooled_payload(payload, free_bufs, out);
        }
        assert_eq!(out.len(), initial_out_len + pointers.len());
        Ok(())
    }

    #[cfg(test)]
    fn read_blocks(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
    ) -> Result<Vec<Vec<u8>>, GridError> {
        if pointers.is_empty() {
            return Ok(Vec::new());
        }
        let mut scratch = RunScratch::new();
        self.read_blocks_into(pointers, expected_kind, &mut scratch)
    }
}

pub(crate) trait GridReader: GridBlockReader {
    fn read_block_run(
        &self,
        run: &[BlockRead],
        scratch: &mut RunScratch,
    ) -> Vec<Result<Vec<u8>, GridError>>;

    #[cfg(any(test, fuzzing))]
    fn read_user_block(&self, pointer: BlockPointer)
    -> Result<(UserBlockKind, Vec<u8>), GridError>;

    fn free_set(&self) -> &FreeSet;

    fn free_set_pointers(&self) -> &[BlockPointer];

    fn user_root(&self) -> Option<BlockPointer>;
}

pub(crate) trait GridWriter {
    fn write_block(
        &mut self,
        kind: UserBlockKind,
        payload: &[u8],
    ) -> Result<BlockPointer, GridWriteError>;

    fn write_blocks(
        &mut self,
        blocks: &[(UserBlockKind, &[u8])],
    ) -> Result<Vec<BlockPointer>, GridWriteError> {
        let mut pointers = Vec::with_capacity(blocks.len());
        for &(kind, payload) in blocks {
            pointers.push(self.write_block(kind, payload)?);
        }
        Ok(pointers)
    }
}

#[cfg(any(test, fuzzing))]
impl<S: crate::storage::Storage> GridBlockReader for Grid<S> {
    fn read_block_into<'a>(
        &self,
        pointer: BlockPointer,
        expected_kind: UserBlockKind,
        scratch: &'a mut crate::storage::AlignedSectorBuf,
    ) -> Result<&'a [u8], GridError> {
        Grid::read_block_into(self, pointer, expected_kind, scratch)
    }

    fn read_blocks_into(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
        scratch: &mut RunScratch,
    ) -> Result<Vec<Vec<u8>>, GridError> {
        Grid::read_blocks_into(self, pointers, expected_kind, scratch)
    }

    fn read_blocks_pooled(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
        scratch: &mut RunScratch,
        free_bufs: &mut Vec<Vec<u8>>,
        out: &mut std::collections::VecDeque<Vec<u8>>,
    ) -> Result<(), GridError> {
        Grid::read_blocks_pooled(self, pointers, expected_kind, scratch, free_bufs, out)
    }

    #[cfg(test)]
    fn read_blocks(
        &self,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
    ) -> Result<Vec<Vec<u8>>, GridError> {
        Grid::read_blocks(self, pointers, expected_kind)
    }
}

#[cfg(any(test, fuzzing))]
impl<S: crate::storage::Storage> GridReader for Grid<S> {
    fn read_block_run(
        &self,
        run: &[BlockRead],
        scratch: &mut RunScratch,
    ) -> Vec<Result<Vec<u8>, GridError>> {
        read_block_run_with_storage(&self.storage, self.file, self.block_count_max, run, scratch)
    }

    fn read_user_block(
        &self,
        pointer: BlockPointer,
    ) -> Result<(UserBlockKind, Vec<u8>), GridError> {
        Grid::read_user_block(self, pointer)
    }

    fn free_set(&self) -> &FreeSet {
        Grid::free_set(self)
    }

    fn free_set_pointers(&self) -> &[BlockPointer] {
        Grid::free_set_pointers(self)
    }

    fn user_root(&self) -> Option<BlockPointer> {
        Grid::user_root(self)
    }
}

#[cfg(any(test, fuzzing))]
impl<S: crate::storage::Storage> GridWriter for Grid<S> {
    fn write_block(
        &mut self,
        kind: UserBlockKind,
        payload: &[u8],
    ) -> Result<BlockPointer, GridWriteError> {
        Grid::write_block(self, kind, payload)
    }

    fn write_blocks(
        &mut self,
        blocks: &[(UserBlockKind, &[u8])],
    ) -> Result<Vec<BlockPointer>, GridWriteError> {
        Grid::write_blocks(self, blocks)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GridCheckpoint {
    pub(crate) block_count_max: u64,
    pub(crate) allocated_count: u64,
    pub(crate) user_root: Option<BlockPointer>,
    pub(crate) free_set_pointers: Vec<BlockPointer>,
}

pub(crate) struct RawGridCheckpoint<'a> {
    pub(crate) block_count_max: u64,
    pub(crate) allocated_count: u64,
    pub(crate) free_set_count: u32,
    pub(crate) user_root: [u8; BLOCK_POINTER_SIZE],
    pub(crate) free_set_pointers: &'a [u8],
}

impl GridCheckpoint {
    pub(crate) fn encode_pointers(
        &self,
        user_root_out: &mut [u8; BLOCK_POINTER_SIZE],
        free_set_out: &mut [u8],
    ) {
        assert!(self.block_count_max >= GRID_BLOCKS_MIN);
        assert!(self.block_count_max <= GRID_BLOCKS_MAX);
        let expected_chunks = free_set_chunk_count(self.block_count_max);
        assert_eq!(self.free_set_pointers.len(), expected_chunks);
        assert!(
            self.allocated_count >= (expected_chunks as u64) + u64::from(self.user_root.is_some())
        );
        assert!(self.allocated_count <= self.block_count_max - (expected_chunks as u64));
        if let Some(root) = self.user_root {
            assert!(root.address.get() <= self.block_count_max);
            assert!(
                !self
                    .free_set_pointers
                    .iter()
                    .any(|pointer| pointer.address == root.address)
            );
        }
        *user_root_out = self
            .user_root
            .map_or([0; BLOCK_POINTER_SIZE], BlockPointer::to_bytes);

        let (used, unused) = free_set_out.split_at_mut(expected_chunks * BLOCK_POINTER_SIZE);
        let (slots, _) = used.as_chunks_mut::<BLOCK_POINTER_SIZE>();
        for (index, (pointer, slot)) in self.free_set_pointers.iter().zip(slots).enumerate() {
            assert!(pointer.address.get() <= self.block_count_max);
            assert!(
                !self.free_set_pointers[..index]
                    .iter()
                    .any(|existing| existing.address == pointer.address)
            );
            *slot = pointer.to_bytes();
        }
        unused.fill(0);
    }

    pub(crate) fn decode(
        raw: RawGridCheckpoint<'_>,
        block_count_max_limit: u64,
    ) -> Option<GridCheckpoint> {
        assert!(block_count_max_limit >= GRID_BLOCKS_MIN);
        assert!(block_count_max_limit <= GRID_BLOCKS_MAX);
        let (slots, _) = raw.free_set_pointers.as_chunks::<BLOCK_POINTER_SIZE>();
        assert!(free_set_chunk_count(block_count_max_limit) <= slots.len());

        let block_count_max = raw.block_count_max;
        if !(GRID_BLOCKS_MIN..=block_count_max_limit).contains(&block_count_max) {
            return None;
        }
        let expected_chunks = free_set_chunk_count(block_count_max);
        if raw.free_set_count as usize != expected_chunks {
            return None;
        }
        let user_root = if raw.user_root == [0; BLOCK_POINTER_SIZE] {
            None
        } else {
            let root = BlockPointer::from_bytes(&raw.user_root)?;
            if root.address.get() > block_count_max {
                return None;
            }
            Some(root)
        };
        let min_allocated = (expected_chunks as u64) + u64::from(user_root.is_some());
        let max_allocated = block_count_max - (expected_chunks as u64);
        if raw.allocated_count < min_allocated || raw.allocated_count > max_allocated {
            return None;
        }
        let mut free_set_pointers: Vec<BlockPointer> = Vec::with_capacity(expected_chunks);
        for slot in &slots[..expected_chunks] {
            let pointer = BlockPointer::from_bytes(slot)?;
            if pointer.address.get() > block_count_max {
                return None;
            }
            if user_root.is_some_and(|root| root.address == pointer.address) {
                return None;
            }
            if free_set_pointers
                .iter()
                .any(|existing| existing.address == pointer.address)
            {
                return None;
            }
            free_set_pointers.push(pointer);
        }
        let unused = &raw.free_set_pointers[expected_chunks * BLOCK_POINTER_SIZE..];
        if !unused.iter().all(|&byte| byte == 0) {
            return None;
        }
        Some(GridCheckpoint {
            block_count_max,
            allocated_count: raw.allocated_count,
            user_root,
            free_set_pointers,
        })
    }
}

#[must_use]
#[derive(Debug)]
pub(crate) struct PreparedGridCheckpoint {
    prepared: PreparedFreeSet,
    checkpoint: GridCheckpoint,
    prepare_epoch: u64,
}

impl PreparedGridCheckpoint {
    pub(crate) fn checkpoint(&self) -> &GridCheckpoint {
        &self.checkpoint
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ExternalGrid {
    file: crate::storage::FileId,
    block_count_max: u64,
    inner: GridInner,
    needs_recovery: bool,
    mutation_epoch: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct ExternalGridRef<'a> {
    grid: &'a ExternalGrid,
    storage: &'a dyn crate::storage::Storage,
}

pub(crate) struct ExternalGridMut<'a> {
    grid: &'a mut ExternalGrid,
    storage: &'a mut dyn crate::storage::Storage,
}

impl ExternalGrid {
    pub(crate) fn new_empty(file: crate::storage::FileId, block_count_max: u64) -> ExternalGrid {
        assert!(block_count_max >= GRID_BLOCKS_MIN);
        assert!(block_count_max <= GRID_BLOCKS_MAX);
        assert!(block_count_max > (2 * free_set_chunk_count(block_count_max)) as u64);
        ExternalGrid {
            file,
            block_count_max,
            inner: GridInner {
                sequence: 0,
                user_root: None,
                free_set: FreeSet::new(block_count_max),
                free_set_pointers: Vec::new(),
                run_writer: RunWriter::default(),
            },
            needs_recovery: false,
            mutation_epoch: 0,
        }
    }

    pub(crate) fn open(
        storage: &dyn crate::storage::Storage,
        file: crate::storage::FileId,
        checkpoint: &GridCheckpoint,
    ) -> Result<ExternalGrid, GridError> {
        let block_count_max = checkpoint.block_count_max;
        if !(GRID_BLOCKS_MIN..=GRID_BLOCKS_MAX).contains(&block_count_max) {
            return Err(GridError::Corrupt(GridCorruptReason::CapacityMismatch));
        }
        let expected_chunks = free_set_chunk_count(block_count_max);
        assert!(expected_chunks >= 1);
        assert!(expected_chunks <= FREE_SET_POINTERS_MAX);
        if checkpoint.free_set_pointers.len() != expected_chunks {
            return Err(GridError::Corrupt(GridCorruptReason::FreeSet));
        }
        let mut chunk_payloads = Vec::with_capacity(expected_chunks);
        let mut scratch = crate::storage::AlignedSectorBuf::new(BLOCK_SECTORS);
        for &pointer in &checkpoint.free_set_pointers {
            let blocks = read_run_into_with(
                block_count_max,
                pointer.address,
                1,
                &mut scratch,
                |start, out| storage.read_aligned_bytes(file, start, out),
            )?;
            let header = verify_block_bytes(&blocks[0], pointer, ExpectedBlockKind::FreeSet)
                .map_err(GridError::Corrupt)?;
            let payload_len = usize::try_from(header.payload_len).expect("u32 fits in usize");
            chunk_payloads.push(block_payload_slice(&blocks[0], payload_len).to_vec());
        }
        let chunk_refs: Vec<&[u8]> = chunk_payloads.iter().map(Vec::as_slice).collect();
        let free_set =
            FreeSet::decode_checkpoint(block_count_max, checkpoint.allocated_count, &chunk_refs)
                .map_err(GridError::Corrupt)?;
        for &pointer in &checkpoint.free_set_pointers {
            if !free_set.is_allocated(pointer.address) {
                return Err(GridError::Corrupt(GridCorruptReason::FreeSet));
            }
        }
        if let Some(root) = checkpoint.user_root {
            if root.address.get() > block_count_max {
                return Err(GridError::Corrupt(GridCorruptReason::AddressOutOfBounds));
            }
            if checkpoint
                .free_set_pointers
                .iter()
                .any(|pointer| pointer.address == root.address)
            {
                return Err(GridError::Corrupt(GridCorruptReason::FreeSet));
            }
            if !free_set.is_allocated(root.address) {
                return Err(GridError::Corrupt(GridCorruptReason::FreeSet));
            }
        }
        if free_set.available_count() < free_set.chunk_count() as u64 {
            return Err(GridError::Corrupt(GridCorruptReason::FreeSet));
        }
        Ok(ExternalGrid {
            file,
            block_count_max,
            inner: GridInner {
                sequence: 0,
                user_root: checkpoint.user_root,
                free_set,
                free_set_pointers: checkpoint.free_set_pointers.clone(),
                run_writer: RunWriter::default(),
            },
            needs_recovery: false,
            mutation_epoch: 0,
        })
    }

    pub(crate) fn needs_recovery(&self) -> bool {
        self.needs_recovery
    }

    pub(crate) fn clone_taking_write_scratch(&mut self) -> ExternalGrid {
        assert!(!self.needs_recovery);
        let mut cloned = self.clone();
        cloned.inner.run_writer = std::mem::take(&mut self.inner.run_writer);
        cloned
    }

    pub(crate) fn as_reader<'a>(
        &'a self,
        storage: &'a dyn crate::storage::Storage,
    ) -> ExternalGridRef<'a> {
        ExternalGridRef {
            grid: self,
            storage,
        }
    }

    pub(crate) fn block_reader(
        &self,
        storage: &dyn crate::storage::Storage,
    ) -> Option<OwnedGridBlockReader> {
        assert!(!self.needs_recovery);
        let reader = storage.sector_reader(self.file)?;
        Some(self.block_reader_with_sector_reader(reader))
    }

    pub(crate) fn block_reader_with_sector_reader(
        &self,
        reader: std::sync::Arc<dyn crate::storage::SectorReader>,
    ) -> OwnedGridBlockReader {
        assert!(!self.needs_recovery);
        OwnedGridBlockReader {
            block_count_max: self.block_count_max,
            reader,
        }
    }

    pub(crate) fn as_writer<'a>(
        &'a mut self,
        storage: &'a mut dyn crate::storage::Storage,
    ) -> ExternalGridMut<'a> {
        ExternalGridMut {
            grid: self,
            storage,
        }
    }

    pub(crate) fn user_root(&self) -> Option<BlockPointer> {
        assert!(!self.needs_recovery);
        self.inner.user_root
    }

    pub(crate) fn free_set(&self) -> &FreeSet {
        assert!(!self.needs_recovery);
        &self.inner.free_set
    }

    pub(crate) fn free_set_pointers(&self) -> &[BlockPointer] {
        assert!(!self.needs_recovery);
        &self.inner.free_set_pointers
    }

    pub(crate) fn writable_block_count(&self) -> u64 {
        assert!(!self.needs_recovery);
        let chunks = u64::try_from(self.inner.free_set.chunk_count()).expect("chunk count fits");
        let headroom = if self.inner.free_set_pointers.is_empty() {
            chunks.checked_mul(2).expect("chunk headroom fits")
        } else {
            chunks
        };
        self.inner
            .free_set
            .available_count()
            .saturating_sub(headroom)
    }

    fn check_write_capacity(&self, count: usize) -> Result<(), GridWriteError> {
        if self.needs_recovery {
            return Err(GridWriteError::NeedsRecovery);
        }
        let available = self.writable_block_count();
        if u64::try_from(count).expect("block count fits in u64") > available {
            return Err(GridWriteError::NoSpace);
        }
        Ok(())
    }

    pub(crate) fn write_block(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        kind: UserBlockKind,
        payload: &[u8],
    ) -> Result<BlockPointer, GridWriteError> {
        assert!(payload.len() <= BLOCK_PAYLOAD_MAX);
        self.check_write_capacity(1)?;
        let pointer = self.inner.write_block(storage, self.file, kind, payload)?;
        self.mutation_epoch = self
            .mutation_epoch
            .checked_add(1)
            .expect("grid mutation epoch fits in u64");
        Ok(pointer)
    }

    pub(crate) fn write_blocks(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        blocks: &[(UserBlockKind, &[u8])],
    ) -> Result<Vec<BlockPointer>, GridWriteError> {
        self.check_write_capacity(blocks.len())?;
        self.inner
            .write_blocks(storage, self.file, blocks, || {
                self.mutation_epoch = self
                    .mutation_epoch
                    .checked_add(1)
                    .expect("grid mutation epoch fits in u64");
            })
            .map_err(GridWriteError::Io)
    }

    pub(crate) fn read_block_into<'a>(
        &self,
        storage: &dyn crate::storage::Storage,
        pointer: BlockPointer,
        expected_kind: UserBlockKind,
        scratch: &'a mut crate::storage::AlignedSectorBuf,
    ) -> Result<&'a [u8], GridError> {
        assert!(!self.needs_recovery);
        read_block_into_with_storage(
            storage,
            self.file,
            self.block_count_max,
            pointer,
            expected_kind,
            scratch,
        )
    }

    #[cfg(test)]
    pub(crate) fn read_block(
        &self,
        storage: &dyn crate::storage::Storage,
        pointer: BlockPointer,
        expected_kind: UserBlockKind,
    ) -> Result<Vec<u8>, GridError> {
        assert!(!self.needs_recovery);
        read_block_with_storage(
            storage,
            self.file,
            self.block_count_max,
            pointer,
            expected_kind,
        )
    }

    pub(crate) fn read_blocks_into(
        &self,
        storage: &dyn crate::storage::Storage,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
        scratch: &mut RunScratch,
    ) -> Result<Vec<Vec<u8>>, GridError> {
        assert!(!self.needs_recovery);
        read_blocks_into_with(
            self.block_count_max,
            pointers,
            expected_kind,
            scratch,
            |start, out| storage.read_aligned_bytes(self.file, start, out),
        )
    }

    pub(crate) fn read_blocks_pooled(
        &self,
        storage: &dyn crate::storage::Storage,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
        scratch: &mut RunScratch,
        free_bufs: &mut Vec<Vec<u8>>,
        out: &mut std::collections::VecDeque<Vec<u8>>,
    ) -> Result<(), GridError> {
        assert!(!self.needs_recovery);
        read_blocks_pooled_with(
            self.block_count_max,
            pointers,
            expected_kind,
            scratch,
            free_bufs,
            out,
            |start, out| storage.read_aligned_bytes(self.file, start, out),
        )
    }

    #[cfg(test)]
    pub(crate) fn read_blocks(
        &self,
        storage: &dyn crate::storage::Storage,
        pointers: &[BlockPointer],
        expected_kind: UserBlockKind,
    ) -> Result<Vec<Vec<u8>>, GridError> {
        assert!(!self.needs_recovery);
        read_blocks_with(
            self.block_count_max,
            pointers,
            expected_kind,
            |start, out| storage.read_aligned_bytes(self.file, start, out),
        )
    }

    fn read_block_run(
        &self,
        storage: &dyn crate::storage::Storage,
        run: &[BlockRead],
        scratch: &mut RunScratch,
    ) -> Vec<Result<Vec<u8>, GridError>> {
        assert!(!self.needs_recovery);
        read_block_run_with_storage(storage, self.file, self.block_count_max, run, scratch)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn read_user_block(
        &self,
        storage: &dyn crate::storage::Storage,
        pointer: BlockPointer,
    ) -> Result<(UserBlockKind, Vec<u8>), GridError> {
        assert!(!self.needs_recovery);
        read_user_block_with_storage(storage, self.file, self.block_count_max, pointer)
    }

    pub(crate) fn release_block(&mut self, address: BlockAddress) {
        assert!(!self.needs_recovery);
        self.inner.release_block(address);
        self.mutation_epoch = self
            .mutation_epoch
            .checked_add(1)
            .expect("grid mutation epoch fits in u64");
    }

    pub(crate) fn rollback(&mut self) {
        assert!(!self.needs_recovery);
        self.inner.free_set.rollback();
        self.mutation_epoch = self
            .mutation_epoch
            .checked_add(1)
            .expect("grid mutation epoch fits in u64");
    }

    pub(crate) fn prepare_checkpoint(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        user_root: Option<BlockPointer>,
    ) -> Result<PreparedGridCheckpoint, GridCheckpointError> {
        let written = self.write_checkpoint(storage, user_root)?;
        Ok(written.sync(storage)?)
    }

    pub(crate) fn write_checkpoint(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        user_root: Option<BlockPointer>,
    ) -> Result<crate::storage::Unsynced<PreparedGridCheckpoint>, GridCheckpointError> {
        if self.needs_recovery {
            return Err(GridCheckpointError::NeedsRecovery);
        }
        let chunk_count =
            u64::try_from(self.inner.free_set.chunk_count()).expect("chunk count fits");
        let written = self
            .inner
            .write_checkpoint(storage, self.file, user_root, |prepared| {
                assert!(prepared.next_allocated_count <= self.block_count_max - chunk_count);
            })?;
        Ok(
            written.map(|(prepared, free_set_pointers)| PreparedGridCheckpoint {
                checkpoint: GridCheckpoint {
                    block_count_max: self.block_count_max,
                    allocated_count: prepared.next_allocated_count,
                    user_root,
                    free_set_pointers,
                },
                prepared,
                prepare_epoch: self.mutation_epoch,
            }),
        )
    }

    pub(crate) fn finish_checkpoint(&mut self, prepared: PreparedGridCheckpoint) {
        assert!(!self.needs_recovery);
        assert_eq!(prepared.prepare_epoch, self.mutation_epoch);
        assert_eq!(prepared.checkpoint.block_count_max, self.block_count_max);
        self.inner.free_set.apply_checkpoint(prepared.prepared);
        self.inner.free_set_pointers = prepared.checkpoint.free_set_pointers;
        self.inner.user_root = prepared.checkpoint.user_root;
        self.mutation_epoch = self
            .mutation_epoch
            .checked_add(1)
            .expect("grid mutation epoch fits in u64");
    }

    pub(crate) fn mark_needs_recovery(&mut self) {
        self.needs_recovery = true;
    }
}

macro_rules! impl_external_grid_reader {
    ($ty:ty) => {
        impl GridBlockReader for $ty {
            fn read_block_into<'a>(
                &self,
                pointer: BlockPointer,
                expected_kind: UserBlockKind,
                scratch: &'a mut crate::storage::AlignedSectorBuf,
            ) -> Result<&'a [u8], GridError> {
                self.grid
                    .read_block_into(self.storage, pointer, expected_kind, scratch)
            }

            fn read_blocks_into(
                &self,
                pointers: &[BlockPointer],
                expected_kind: UserBlockKind,
                scratch: &mut RunScratch,
            ) -> Result<Vec<Vec<u8>>, GridError> {
                self.grid
                    .read_blocks_into(self.storage, pointers, expected_kind, scratch)
            }

            fn read_blocks_pooled(
                &self,
                pointers: &[BlockPointer],
                expected_kind: UserBlockKind,
                scratch: &mut RunScratch,
                free_bufs: &mut Vec<Vec<u8>>,
                out: &mut std::collections::VecDeque<Vec<u8>>,
            ) -> Result<(), GridError> {
                self.grid.read_blocks_pooled(
                    self.storage,
                    pointers,
                    expected_kind,
                    scratch,
                    free_bufs,
                    out,
                )
            }

            #[cfg(test)]
            fn read_blocks(
                &self,
                pointers: &[BlockPointer],
                expected_kind: UserBlockKind,
            ) -> Result<Vec<Vec<u8>>, GridError> {
                self.grid.read_blocks(self.storage, pointers, expected_kind)
            }
        }

        impl GridReader for $ty {
            fn read_block_run(
                &self,
                run: &[BlockRead],
                scratch: &mut RunScratch,
            ) -> Vec<Result<Vec<u8>, GridError>> {
                self.grid.read_block_run(self.storage, run, scratch)
            }

            #[cfg(any(test, fuzzing))]
            fn read_user_block(
                &self,
                pointer: BlockPointer,
            ) -> Result<(UserBlockKind, Vec<u8>), GridError> {
                self.grid.read_user_block(self.storage, pointer)
            }

            fn free_set(&self) -> &FreeSet {
                self.grid.free_set()
            }

            fn free_set_pointers(&self) -> &[BlockPointer] {
                self.grid.free_set_pointers()
            }

            fn user_root(&self) -> Option<BlockPointer> {
                self.grid.user_root()
            }
        }
    };
}

impl_external_grid_reader!(ExternalGridRef<'_>);
impl_external_grid_reader!(ExternalGridMut<'_>);

impl GridWriter for ExternalGridMut<'_> {
    fn write_block(
        &mut self,
        kind: UserBlockKind,
        payload: &[u8],
    ) -> Result<BlockPointer, GridWriteError> {
        self.grid.write_block(self.storage, kind, payload)
    }

    fn write_blocks(
        &mut self,
        blocks: &[(UserBlockKind, &[u8])],
    ) -> Result<Vec<BlockPointer>, GridWriteError> {
        self.grid.write_blocks(self.storage, blocks)
    }
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScrubReport {
    pub(crate) blocks_checked: usize,
    pub(crate) blocks_corrupt: usize,
    pub(crate) io_errors: usize,
    pub(crate) completed_tour: bool,
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScrubFault {
    Corrupt {
        pointer: BlockPointer,
        reason: GridCorruptReason,
    },
    Io {
        pointer: BlockPointer,
        error: crate::storage::StorageError,
    },
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Scrubber {
    blocks_per_step_max: usize,
    cursor: usize,
    tours_completed: u64,
    total_blocks_checked: u64,
}

#[cfg(any(test, fuzzing))]
impl Scrubber {
    pub(crate) fn new(blocks_per_step_max: usize) -> Scrubber {
        assert!(blocks_per_step_max >= 1);
        assert!(blocks_per_step_max <= SCRUB_BLOCKS_PER_STEP_MAX);
        Scrubber {
            blocks_per_step_max,
            cursor: 0,
            tours_completed: 0,
            total_blocks_checked: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn tours_completed(&self) -> u64 {
        self.tours_completed
    }

    #[cfg(test)]
    pub(crate) fn total_blocks_checked(&self) -> u64 {
        self.total_blocks_checked
    }

    pub(crate) fn step<S: crate::storage::Storage>(
        &mut self,
        grid: &Grid<S>,
        user_targets: &[BlockPointer],
        faults: &mut Vec<ScrubFault>,
    ) -> ScrubReport {
        let free_set_pointers = grid.free_set_pointers();
        let total = free_set_pointers.len().checked_add(user_targets.len());
        assert!(total.is_some());
        let total = total.unwrap_or(usize::MAX);
        assert!(total >= 1);
        if self.cursor >= total {
            self.cursor = 0;
        }
        let remaining = total - self.cursor;
        let budget = self.blocks_per_step_max.min(remaining);
        assert!(budget >= 1);
        assert!(budget <= self.blocks_per_step_max);

        let mut blocks_checked = 0usize;
        let mut blocks_corrupt = 0usize;
        let mut io_errors = 0usize;

        for offset in 0..budget {
            let index = self.cursor + offset;
            let (pointer, expected_kind) = if index < free_set_pointers.len() {
                (free_set_pointers[index], ExpectedBlockKind::FreeSet)
            } else {
                (
                    user_targets[index - free_set_pointers.len()],
                    ExpectedBlockKind::AnyUser,
                )
            };
            let outcome = grid.verify_block(pointer, expected_kind);
            blocks_checked += 1;
            match outcome {
                Ok(_) => {}
                Err(GridError::Corrupt(reason)) => {
                    blocks_corrupt += 1;
                    faults.push(ScrubFault::Corrupt { pointer, reason });
                }
                Err(GridError::Io(error)) => {
                    io_errors += 1;
                    faults.push(ScrubFault::Io { pointer, error });
                }
            }
        }

        self.cursor += budget;
        self.total_blocks_checked = self
            .total_blocks_checked
            .saturating_add(blocks_checked as u64);
        let completed_tour = if self.cursor == total {
            self.cursor = 0;
            self.tours_completed = self.tours_completed.saturating_add(1);
            true
        } else {
            false
        };

        assert_eq!(blocks_checked, budget);
        ScrubReport {
            blocks_checked,
            blocks_corrupt,
            io_errors,
            completed_tour,
        }
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod sim {
    use crate::storage::Storage;

    #[cfg(test)]
    #[derive(Clone, Debug)]
    pub(crate) enum RecordedOp {
        WriteSector {
            file: crate::storage::FileId,
            sector: u64,
            data: Box<crate::storage::Sector>,
        },
        Truncate {
            file: crate::storage::FileId,
            sector_count: u64,
        },
        Sync {
            file: crate::storage::FileId,
        },
    }

    #[derive(Clone, Debug)]
    enum PendingOp {
        WriteSector {
            sector: u64,
            data: Box<crate::storage::Sector>,
        },
        Truncate {
            byte_len: usize,
        },
    }

    #[derive(Clone, Debug, Default)]
    struct SimFile {
        durable: Vec<u8>,
        pending: Vec<PendingOp>,
        overlay: Option<Vec<u8>>,
    }

    impl SimFile {
        fn from_durable(durable: Vec<u8>) -> SimFile {
            SimFile {
                durable,
                pending: Vec::new(),
                overlay: None,
            }
        }

        fn visible(&mut self) -> &[u8] {
            if self.pending.is_empty() {
                assert!(self.overlay.is_none());
                return &self.durable;
            }
            self.overlay.get_or_insert_with(|| {
                let mut bytes = self.durable.clone();
                for op in &self.pending {
                    apply_pending_op(&mut bytes, op);
                }
                bytes
            })
        }

        fn push(&mut self, op: PendingOp) {
            if let Some(overlay) = &mut self.overlay {
                apply_pending_op(overlay, &op);
            }
            self.pending.push(op);
        }

        fn durable_mut(&mut self) -> &mut Vec<u8> {
            self.overlay = None;
            &mut self.durable
        }

        fn sync(&mut self) {
            if let Some(overlay) = self.overlay.take() {
                self.durable = overlay;
                self.pending.clear();
                return;
            }
            for op in self.pending.drain(..) {
                apply_pending_op(&mut self.durable, &op);
            }
        }
    }

    fn apply_pending_op(target: &mut Vec<u8>, op: &PendingOp) {
        match op {
            PendingOp::WriteSector { sector, data } => {
                let offset = (*sector as usize) * crate::storage::SECTOR_SIZE;
                let end = offset + crate::storage::SECTOR_SIZE;
                if target.len() < end {
                    target.resize(end, 0);
                }
                target[offset..end].copy_from_slice(data.as_bytes());
            }
            PendingOp::Truncate { byte_len } => {
                target.resize(*byte_len, 0);
            }
        }
    }

    fn apply_torn_sector_write(
        target: &mut Vec<u8>,
        sector: u64,
        data: &crate::storage::Sector,
        limit: usize,
    ) {
        let offset = (sector as usize) * crate::storage::SECTOR_SIZE;
        let written = limit.min(crate::storage::SECTOR_SIZE);
        let end = offset + written;
        if target.len() < end {
            target.resize(end, 0);
        }
        target[offset..end].copy_from_slice(&data.as_bytes()[..written]);
    }

    #[cfg(test)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct TracedBlockRead {
        pub(crate) start: super::BlockAddress,
        pub(crate) blocks: usize,
        pub(crate) thread: std::thread::ThreadId,
        pub(crate) thread_buf_allocs: usize,
    }

    #[cfg(test)]
    impl TracedBlockRead {
        fn new(start_sector: u64, sector_count: usize) -> TracedBlockRead {
            assert!(sector_count.is_multiple_of(super::BLOCK_SECTORS));
            let data_sector = start_sector - super::GRID_DATA_START_SECTOR;
            assert!(data_sector.is_multiple_of(super::BLOCK_SECTORS as u64));
            TracedBlockRead {
                start: super::BlockAddress::new(data_sector / super::BLOCK_SECTORS as u64 + 1)
                    .unwrap(),
                blocks: sector_count / super::BLOCK_SECTORS,
                thread: std::thread::current().id(),
                thread_buf_allocs: crate::storage::aligned_buf_allocs(),
            }
        }
    }

    #[derive(Clone, Debug)]
    struct SimState {
        files: std::collections::BTreeMap<crate::storage::FileId, SimFile>,
        #[cfg(test)]
        block_reads: Option<Vec<TracedBlockRead>>,
        #[cfg(test)]
        record_ops: bool,
        #[cfg(test)]
        ops: Vec<RecordedOp>,
        fail_at: Option<(usize, std::io::ErrorKind)>,
        op_count: usize,
        phantom_next_write: bool,
        misdirect_next_write: Option<u64>,
    }

    impl SimState {
        fn new(#[cfg(test)] record_ops: bool) -> SimState {
            SimState {
                files: std::collections::BTreeMap::new(),
                #[cfg(test)]
                block_reads: None,
                #[cfg(test)]
                record_ops,
                #[cfg(test)]
                ops: Vec::new(),
                fail_at: None,
                op_count: 0,
                phantom_next_write: false,
                misdirect_next_write: None,
            }
        }

        fn file(&self, file: crate::storage::FileId) -> Option<&SimFile> {
            self.files.get(&file)
        }

        fn file_mut(&mut self, file: crate::storage::FileId) -> &mut SimFile {
            self.files.entry(file).or_default()
        }

        fn maybe_fail(
            &mut self,
            file: crate::storage::FileId,
            operation: crate::storage::Operation,
        ) -> Result<(), crate::storage::StorageError> {
            let current = self.op_count;
            self.op_count += 1;
            if let Some((target, kind)) = self.fail_at
                && current >= target
            {
                let io = std::io::Error::new(kind, "injected grid sim fault");
                return Err(crate::storage::StorageError::from_io(file, operation, &io));
            }
            Ok(())
        }
    }

    #[derive(Clone, Debug)]
    pub(crate) struct SimStorage {
        #[cfg(test)]
        block_writes: Option<Vec<(u64, usize)>>,
        state: std::sync::Arc<std::sync::Mutex<SimState>>,
    }

    impl SimStorage {
        pub(crate) fn new() -> SimStorage {
            #[cfg(test)]
            let state = SimState::new(false);
            #[cfg(not(test))]
            let state = SimState::new();
            SimStorage {
                #[cfg(test)]
                block_writes: None,
                state: std::sync::Arc::new(std::sync::Mutex::new(state)),
            }
        }

        #[cfg(test)]
        pub(crate) fn with_trace() -> SimStorage {
            SimStorage {
                #[cfg(test)]
                block_writes: None,
                state: std::sync::Arc::new(std::sync::Mutex::new(SimState::new(true))),
            }
        }

        fn lock_state(&self) -> std::sync::MutexGuard<'_, SimState> {
            match self.state.lock() {
                Ok(guard) => guard,
                Err(_) => panic!("sim storage mutex poisoned"),
            }
        }

        pub(crate) fn reboot(&self) -> SimStorage {
            let state = self.lock_state();
            let mut files = std::collections::BTreeMap::new();
            for (&key, file) in &state.files {
                files.insert(key, SimFile::from_durable(file.durable.clone()));
            }
            SimStorage {
                #[cfg(test)]
                block_writes: None,
                state: std::sync::Arc::new(std::sync::Mutex::new(SimState {
                    files,
                    #[cfg(test)]
                    block_reads: None,
                    #[cfg(test)]
                    record_ops: state.record_ops,
                    #[cfg(test)]
                    ops: Vec::new(),
                    fail_at: None,
                    op_count: 0,
                    phantom_next_write: false,
                    misdirect_next_write: None,
                })),
            }
        }

        pub(crate) fn crash_with_faults(
            &self,
            file: crate::storage::FileId,
            flush_mask: u64,
            torn: Option<(usize, usize)>,
        ) -> SimStorage {
            let state = self.lock_state();
            let mut files = std::collections::BTreeMap::new();
            for (&key, sim_file) in &state.files {
                let mut durable = sim_file.durable.clone();
                if key == file {
                    for (index, op) in sim_file.pending.iter().enumerate() {
                        let bit = 1u64.checked_shl((index % 64) as u32).unwrap_or(0);
                        if let Some((torn_index, limit)) = torn
                            && index == torn_index
                        {
                            if let PendingOp::WriteSector { sector, data } = op {
                                apply_torn_sector_write(&mut durable, *sector, data, limit);
                            }
                            continue;
                        }
                        if (flush_mask & bit) != 0 {
                            apply_pending_op(&mut durable, op);
                        }
                    }
                }
                files.insert(key, SimFile::from_durable(durable));
            }
            SimStorage {
                #[cfg(test)]
                block_writes: None,
                state: std::sync::Arc::new(std::sync::Mutex::new(SimState {
                    files,
                    #[cfg(test)]
                    block_reads: None,
                    #[cfg(test)]
                    record_ops: state.record_ops,
                    #[cfg(test)]
                    ops: Vec::new(),
                    fail_at: None,
                    op_count: 0,
                    phantom_next_write: false,
                    misdirect_next_write: None,
                })),
            }
        }

        pub(crate) fn pending_count(&self, file: crate::storage::FileId) -> usize {
            let state = self.lock_state();
            state
                .file(file)
                .map_or(0, |sim_file| sim_file.pending.len())
        }

        #[cfg(test)]
        pub(crate) fn trace_block_writes(&mut self) {
            self.block_writes = Some(Vec::new());
        }

        #[cfg(test)]
        pub(crate) fn block_writes(&self) -> &[(u64, usize)] {
            self.block_writes
                .as_deref()
                .expect("block write tracing enabled")
        }

        #[cfg(test)]
        pub(crate) fn trace_block_reads(&self) {
            self.lock_state().block_reads = Some(Vec::new());
        }

        #[cfg(test)]
        pub(crate) fn take_block_reads(&self) -> Vec<TracedBlockRead> {
            self.lock_state()
                .block_reads
                .take()
                .expect("block read tracing enabled")
        }

        #[cfg(test)]
        pub(crate) fn clear_trace(&self) {
            self.lock_state().ops.clear();
        }

        #[cfg(test)]
        pub(crate) fn ops(&self) -> Vec<RecordedOp> {
            self.lock_state().ops.clone()
        }

        pub(crate) fn set_fail_at(&self, op_index: usize, kind: std::io::ErrorKind) {
            let mut state = self.lock_state();
            state.fail_at = Some((op_index, kind));
            state.op_count = 0;
        }

        pub(crate) fn clear_fail(&self) {
            self.lock_state().fail_at = None;
        }

        pub(crate) fn set_phantom_next_write(&self) {
            self.lock_state().phantom_next_write = true;
        }

        pub(crate) fn set_misdirect_next_write(&self, target_sector: u64) {
            self.lock_state().misdirect_next_write = Some(target_sector);
        }

        pub(crate) fn corrupt_bit(
            &self,
            file: crate::storage::FileId,
            byte_offset: usize,
            bit: u8,
        ) {
            let mut state = self.lock_state();
            let bytes = state.file_mut(file).durable_mut();
            assert!(byte_offset < bytes.len());
            bytes[byte_offset] ^= 1 << (bit % 8);
        }

        pub(crate) fn corrupt_block_bit(
            &self,
            file: crate::storage::FileId,
            address: super::BlockAddress,
            byte_in_block: usize,
            bit: u8,
        ) {
            assert!(byte_in_block < super::BLOCK_SIZE);
            let start = (super::block_start_sector(address) as usize) * crate::storage::SECTOR_SIZE;
            self.corrupt_bit(file, start + byte_in_block, bit);
        }

        pub(crate) fn copy_block(
            &self,
            file: crate::storage::FileId,
            src_address: super::BlockAddress,
            dst_address: super::BlockAddress,
        ) {
            let mut state = self.lock_state();
            let bytes = state.file_mut(file).durable_mut();
            let src_start =
                (super::block_start_sector(src_address) as usize) * crate::storage::SECTOR_SIZE;
            let dst_start =
                (super::block_start_sector(dst_address) as usize) * crate::storage::SECTOR_SIZE;
            let dst_end = dst_start + super::BLOCK_SIZE;
            assert!(src_start + super::BLOCK_SIZE <= bytes.len());
            if bytes.len() < dst_end {
                bytes.resize(dst_end, 0);
            }
            let copy = bytes[src_start..src_start + super::BLOCK_SIZE].to_vec();
            bytes[dst_start..dst_end].copy_from_slice(&copy);
        }

        pub(crate) fn write_raw_durable(
            &self,
            file: crate::storage::FileId,
            byte_offset: usize,
            raw: &[u8],
        ) {
            let mut state = self.lock_state();
            let bytes = state.file_mut(file).durable_mut();
            let end = byte_offset + raw.len();
            if bytes.len() < end {
                bytes.resize(end, 0);
            }
            bytes[byte_offset..end].copy_from_slice(raw);
        }

        #[cfg(test)]
        pub(crate) fn truncate_durable(&self, file: crate::storage::FileId, byte_len: usize) {
            let mut state = self.lock_state();
            state.file_mut(file).durable_mut().truncate(byte_len);
        }

        #[cfg(test)]
        pub(crate) fn apply_recorded_prefix(
            base: &SimStorage,
            ops: &[RecordedOp],
            stop_op: usize,
            torn_bytes: Option<usize>,
        ) -> SimStorage {
            let disk = base.reboot();
            {
                let mut state = disk.lock_state();
                for (index, op) in ops.iter().enumerate() {
                    if index > stop_op {
                        break;
                    }
                    if index == stop_op
                        && let Some(limit) = torn_bytes
                    {
                        if let RecordedOp::WriteSector { file, sector, data } = op {
                            apply_torn_sector_write(
                                state.file_mut(*file).durable_mut(),
                                *sector,
                                data,
                                limit,
                            );
                        }
                        break;
                    }
                    match op {
                        RecordedOp::WriteSector { file, sector, data } => {
                            apply_pending_op(
                                state.file_mut(*file).durable_mut(),
                                &PendingOp::WriteSector {
                                    sector: *sector,
                                    data: data.clone(),
                                },
                            );
                        }
                        RecordedOp::Truncate { file, sector_count } => {
                            let byte_len = (*sector_count as usize) * crate::storage::SECTOR_SIZE;
                            apply_pending_op(
                                state.file_mut(*file).durable_mut(),
                                &PendingOp::Truncate { byte_len },
                            );
                        }
                        RecordedOp::Sync { file } => {
                            state.file_mut(*file).sync();
                        }
                    }
                }
            }
            disk
        }
    }

    impl crate::storage::SegmentReader for SimStorage {
        fn read_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            assert!(matches!(
                file,
                crate::storage::FileId::BlockSegment(_) | crate::storage::FileId::UndoSegment(_)
            ));
            <SimStorage as Storage>::read_sectors(self, file, start_sector, out)
        }
    }

    #[derive(Clone, Debug)]
    struct SimIndexStorage(SimStorage);

    impl Storage for SimIndexStorage {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            assert!(file.is_index_file());
            self.0.read_sectors(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            assert!(file.is_index_file());
            self.0.write_sectors(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            assert!(file.is_index_file());
            self.0.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            assert!(file.is_index_file());
            self.0.truncate_sectors(file, sector_count)
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            assert!(file.is_index_file());
            self.0.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            kind: crate::storage::SegmentKind,
            max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            assert_eq!(kind, crate::storage::SegmentKind::Filter);
            self.0.remove_segments_above(kind, max_segment)
        }

        fn remove_segments_below(
            &mut self,
            _kind: crate::storage::SegmentKind,
            _min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            panic!("remove_segments_below is not used by off-lock index preparation");
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            self.0.block_sector_reader()
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            self.0.index_sector_reader()
        }
    }

    #[derive(Clone, Debug)]
    struct SimUtxoGridStorage(SimStorage);

    impl Storage for SimUtxoGridStorage {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            assert_eq!(file, crate::storage::FileId::UtxoGrid);
            self.0.read_sectors(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            assert_eq!(file, crate::storage::FileId::UtxoGrid);
            self.0.write_sectors(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            assert_eq!(file, crate::storage::FileId::UtxoGrid);
            self.0.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            assert_eq!(file, crate::storage::FileId::UtxoGrid);
            self.0.truncate_sectors(file, sector_count)
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            assert_eq!(file, crate::storage::FileId::UtxoGrid);
            self.0.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            _kind: crate::storage::SegmentKind,
            _max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            panic!("remove_segments_above is not used by off-lock utxo grid compaction");
        }

        fn remove_segments_below(
            &mut self,
            _kind: crate::storage::SegmentKind,
            _min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            panic!("remove_segments_below is not used by off-lock utxo grid compaction");
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            self.0.block_sector_reader()
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            self.0.index_sector_reader()
        }
    }

    #[derive(Clone, Debug)]
    struct SimBlockStorage(SimStorage);

    impl Storage for SimBlockStorage {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            assert!(file.is_block_storage_file());
            self.0.read_sectors(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            assert!(file.is_block_storage_file());
            self.0.write_sectors(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            assert!(file.is_block_storage_file());
            self.0.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            assert!(file.is_block_storage_file());
            self.0.truncate_sectors(file, sector_count)
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            assert!(file.is_block_storage_file());
            self.0.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            _kind: crate::storage::SegmentKind,
            _max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            panic!("remove_segments_above is not used by off-lock block staging or checkpoint");
        }

        fn remove_segments_below(
            &mut self,
            _kind: crate::storage::SegmentKind,
            _min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            panic!("remove_segments_below is not used by off-lock block staging or checkpoint");
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            self.0.block_sector_reader()
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            self.0.index_sector_reader()
        }
    }

    impl Storage for SimStorage {
        fn segment_reader(&self) -> Option<Box<dyn crate::storage::SegmentReader>> {
            Some(Box::new(self.clone()))
        }

        fn index_storage(&self, _name: crate::index::IndexName) -> Option<Box<dyn Storage>> {
            Some(Box::new(SimIndexStorage(self.clone())))
        }

        fn utxo_grid_storage(&self) -> Option<Box<dyn Storage>> {
            Some(Box::new(SimUtxoGridStorage(self.clone())))
        }

        fn block_storage(&self) -> Option<Box<dyn Storage>> {
            Some(Box::new(SimBlockStorage(self.clone())))
        }

        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            assert!(!out.is_empty());
            let mut state = self.lock_state();
            #[cfg(test)]
            if let Some(reads) = &mut state.block_reads {
                reads.push(TracedBlockRead::new(start_sector, out.len()));
            }
            state.maybe_fail(file, crate::storage::Operation::Read)?;
            let bytes: &[u8] = match state.files.get_mut(&file) {
                None => &[],
                Some(sim_file) => sim_file.visible(),
            };
            for (index, sector) in out.iter_mut().enumerate() {
                let offset = ((start_sector as usize) + index) * crate::storage::SECTOR_SIZE;
                let end = offset + crate::storage::SECTOR_SIZE;
                if end > bytes.len() {
                    let io = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
                    return Err(crate::storage::StorageError::from_io(
                        file,
                        crate::storage::Operation::Read,
                        &io,
                    ));
                }
                sector.as_bytes_mut().copy_from_slice(&bytes[offset..end]);
            }
            Ok(())
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            assert!(!data.is_empty());
            #[cfg(test)]
            if let Some(writes) = &mut self.block_writes {
                assert!(data.len().is_multiple_of(super::BLOCK_SECTORS));
                assert!(data.len() <= crate::storage::IO_CHUNK_SECTORS_MAX);
                writes.push((start_sector, data.len() / super::BLOCK_SECTORS));
            }
            let mut state = self.lock_state();
            state.maybe_fail(file, crate::storage::Operation::Write)?;
            if state.phantom_next_write {
                state.phantom_next_write = false;
                return Ok(());
            }
            let effective_start = state.misdirect_next_write.take().unwrap_or(start_sector);
            #[cfg(test)]
            let record_ops = state.record_ops;
            for (index, sector) in data.iter().enumerate() {
                let target_sector = effective_start + index as u64;
                #[cfg(test)]
                if record_ops {
                    state.ops.push(RecordedOp::WriteSector {
                        file,
                        sector: target_sector,
                        data: Box::new(*sector),
                    });
                }
                state.file_mut(file).push(PendingOp::WriteSector {
                    sector: target_sector,
                    data: Box::new(*sector),
                });
            }
            Ok(())
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            let mut state = self.lock_state();
            state.maybe_fail(file, crate::storage::Operation::Sync)?;
            #[cfg(test)]
            if state.record_ops {
                state.ops.push(RecordedOp::Sync { file });
            }
            state.file_mut(file).sync();
            Ok(())
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            let mut state = self.lock_state();
            state.maybe_fail(file, crate::storage::Operation::Truncate)?;
            #[cfg(test)]
            if state.record_ops {
                state.ops.push(RecordedOp::Truncate { file, sector_count });
            }
            let byte_len = (sector_count as usize) * crate::storage::SECTOR_SIZE;
            state.file_mut(file).push(PendingOp::Truncate { byte_len });
            Ok(())
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            let mut state = self.lock_state();
            state.maybe_fail(file, crate::storage::Operation::Metadata)?;
            let len = state
                .files
                .get_mut(&file)
                .map_or(0, |sim_file| sim_file.visible().len());
            Ok(len as u64)
        }

        fn remove_segments_above(
            &mut self,
            kind: crate::storage::SegmentKind,
            max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            let mut state = self.lock_state();
            state.maybe_fail(
                crate::storage::FileId::Directory,
                crate::storage::Operation::Remove,
            )?;
            state.files.retain(|&file, _| {
                !matches!(
                    (kind, file),
                    (
                        crate::storage::SegmentKind::Block,
                        crate::storage::FileId::BlockSegment(segment)
                    ) | (
                        crate::storage::SegmentKind::Undo,
                        crate::storage::FileId::UndoSegment(segment)
                    ) | (
                        crate::storage::SegmentKind::Filter,
                        crate::storage::FileId::FilterSegment(segment)
                    ) | (
                        crate::storage::SegmentKind::SwiftSyncRun,
                        crate::storage::FileId::SwiftSyncRun(segment)
                    ) if segment > max_segment
                )
            });
            Ok(())
        }

        fn remove_segments_below(
            &mut self,
            kind: crate::storage::SegmentKind,
            min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            assert!(matches!(
                kind,
                crate::storage::SegmentKind::Block
                    | crate::storage::SegmentKind::Undo
                    | crate::storage::SegmentKind::SwiftSyncRun
            ));
            let mut state = self.lock_state();
            state.maybe_fail(
                crate::storage::FileId::Directory,
                crate::storage::Operation::Remove,
            )?;
            state.files.retain(|&file, _| {
                !matches!(
                    (kind, file),
                    (
                        crate::storage::SegmentKind::Block,
                        crate::storage::FileId::BlockSegment(segment)
                    ) | (
                        crate::storage::SegmentKind::Undo,
                        crate::storage::FileId::UndoSegment(segment)
                    ) | (
                        crate::storage::SegmentKind::SwiftSyncRun,
                        crate::storage::FileId::SwiftSyncRun(segment)
                    ) if segment < min_segment
                )
            });
            Ok(())
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            std::sync::Arc::new(self.clone())
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            std::sync::Arc::new(self.clone())
        }
    }

    #[derive(Clone, Debug)]
    pub(crate) struct ReferenceModel {
        pub(crate) durable_sequence: u64,
        pub(crate) durable_root: Option<super::BlockPointer>,
        pub(crate) durable_blocks: std::collections::BTreeMap<
            super::BlockAddress,
            (super::UserBlockKind, super::BlockPointer, Vec<u8>),
        >,
        pub(crate) working_blocks: std::collections::BTreeMap<
            super::BlockAddress,
            (super::UserBlockKind, super::BlockPointer, Vec<u8>),
        >,
        pub(crate) working_released: std::collections::BTreeSet<super::BlockAddress>,
    }

    impl ReferenceModel {
        pub(crate) fn new() -> ReferenceModel {
            ReferenceModel {
                durable_sequence: 1,
                durable_root: None,
                durable_blocks: std::collections::BTreeMap::new(),
                working_blocks: std::collections::BTreeMap::new(),
                working_released: std::collections::BTreeSet::new(),
            }
        }

        pub(crate) fn verify_grid_matches_durable(&self, grid: &super::Grid<SimStorage>) {
            self.verify_grid_state(grid);
            for &(kind, pointer, ref payload) in self.durable_blocks.values() {
                let read = grid.read_block(pointer, kind);
                assert_eq!(read.as_ref().map(Vec::as_slice), Ok(payload.as_slice()));
            }
        }

        pub(crate) fn verify_grid_state(&self, grid: &super::Grid<SimStorage>) {
            assert_eq!(grid.sequence(), self.durable_sequence);
            assert_eq!(grid.user_root(), self.durable_root);
            let expected_allocated =
                (self.durable_blocks.len() + grid.free_set().chunk_count()) as u64;
            assert_eq!(grid.free_set().allocated_count(), expected_allocated);
            assert_eq!(grid.free_set().committed_count(), expected_allocated);
            assert_eq!(grid.free_set().pending_release_count(), 0);
            for &address in self.durable_blocks.keys() {
                assert!(grid.free_set().is_allocated(address));
                assert!(grid.free_set().is_committed(address));
            }
        }
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const STEPS_MAX: usize = 64;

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

    fn kind_from_byte(byte: u8) -> super::UserBlockKind {
        match byte % 5 {
            0 => super::UserBlockKind::Manifest,
            1 => super::UserBlockKind::TableIndex,
            2 => super::UserBlockKind::TableData,
            3 => super::UserBlockKind::Filter,
            _ => super::UserBlockKind::Forest,
        }
    }

    pub fn grid(data: &[u8]) {
        let mut cursor = data;
        let capacity = 8 + u64::from(next_byte(&mut cursor) % 24);
        let file = FILE;
        let storage = super::sim::SimStorage::new();
        let Ok(mut grid) = super::Grid::open(storage, file, capacity) else {
            panic!("fresh grid open must succeed");
        };
        let mut model = super::sim::ReferenceModel::new();
        let mut scrubber = super::Scrubber::new(1 + usize::from(next_byte(&mut cursor) % 4));
        let mut faults = Vec::new();
        let mut fault_steps_left = FAULT_STEPS_COUNT_MAX;

        for step in 0..STEPS_MAX {
            if cursor.is_empty() {
                break;
            }
            let op_byte = next_byte(&mut cursor);
            if op_byte >= FAULT_OP_MIN && fault_steps_left > 0 {
                fault_steps_left -= 1;
                match op_byte % 8 {
                    0..=1 => write_blocks_step(&mut grid, &mut model, &mut cursor),
                    2 => read_blocks_step(&grid, &model, &mut cursor),
                    3 => wrong_pointer_step(&grid, &model, &mut cursor),
                    4 => lost_write_step(&grid, &model, &mut cursor, capacity),
                    5 => scrub_fault_step(&grid, &model, &mut cursor, capacity),
                    6 => changed_superblock_step(&grid, &mut cursor, capacity),
                    _ => changed_free_set_step(&grid, &mut cursor, capacity),
                }
                continue;
            }
            match op_byte % 10 {
                0..=2 => {
                    let kind = kind_from_byte(next_byte(&mut cursor));
                    let size_class = next_byte(&mut cursor) % 6;
                    let len = match size_class {
                        0 => 0,
                        1 => 1,
                        2 => 64,
                        3 => 4032,
                        4 => 4097,
                        _ => usize::from(next_byte(&mut cursor)) * 255,
                    }
                    .min(super::BLOCK_PAYLOAD_MAX);
                    let fill = next_byte(&mut cursor);
                    let mut payload = vec![fill; len];
                    if !payload.is_empty() {
                        payload[0] = step as u8;
                    }
                    let inject_io = next_byte(&mut cursor).is_multiple_of(13);
                    if inject_io {
                        let io_kind = if next_byte(&mut cursor).is_multiple_of(2) {
                            std::io::ErrorKind::StorageFull
                        } else {
                            std::io::ErrorKind::Other
                        };
                        grid.storage().set_fail_at(0, io_kind);
                    }
                    let allocated_before = grid.free_set().allocated_count();
                    let write_result = grid.write_block(kind, &payload);
                    grid.storage().clear_fail();
                    match write_result {
                        Ok(pointer) => {
                            assert!(!model.durable_blocks.contains_key(&pointer.address));
                            assert!(!model.working_blocks.contains_key(&pointer.address));
                            assert!(!model.working_released.contains(&pointer.address));
                            let read_back = grid.read_block(pointer, kind);
                            assert_eq!(read_back.as_deref(), Ok(payload.as_slice()));
                            model
                                .working_blocks
                                .insert(pointer.address, (kind, pointer, payload));
                        }
                        Err(super::GridWriteError::NoSpace) => {
                            assert!(
                                grid.free_set().available_count()
                                    <= grid.free_set().chunk_count() as u64
                            );
                        }
                        Err(super::GridWriteError::Io(_)) => {
                            assert!(inject_io);
                            assert_eq!(grid.free_set().allocated_count(), allocated_before);
                        }
                        Err(super::GridWriteError::NeedsRecovery) => {
                            panic!("grid entered needs_recovery unexpectedly on write");
                        }
                    }
                }
                3 => {
                    if !model.working_blocks.is_empty() {
                        let pick = usize::from(next_byte(&mut cursor)) % model.working_blocks.len();
                        let (&address, &(kind, pointer, ref expected)) =
                            match model.working_blocks.iter().nth(pick) {
                                Some(entry) => entry,
                                None => continue,
                            };
                        assert!(grid.free_set().is_allocated(address));
                        let actual = grid.read_block(pointer, kind);
                        assert_eq!(actual.as_deref(), Ok(expected.as_slice()));
                    }
                }
                4 => {
                    if !model.working_blocks.is_empty() {
                        let pick = usize::from(next_byte(&mut cursor)) % model.working_blocks.len();
                        let address = match model.working_blocks.keys().nth(pick) {
                            Some(&addr) => addr,
                            None => continue,
                        };
                        grid.release_block(address);
                        model.working_blocks.remove(&address);
                        model.working_released.insert(address);
                        assert!(!grid.free_set().is_allocated(address));
                    }
                }
                5..=6 => {
                    let root = if model.working_blocks.is_empty()
                        || next_byte(&mut cursor).is_multiple_of(4)
                    {
                        None
                    } else {
                        let pick = usize::from(next_byte(&mut cursor)) % model.working_blocks.len();
                        model
                            .working_blocks
                            .values()
                            .nth(pick)
                            .map(|&(_, pointer, _)| pointer)
                    };
                    let inject_io = next_byte(&mut cursor).is_multiple_of(5);
                    if inject_io {
                        let fail_op = usize::from(next_byte(&mut cursor) % 8);
                        let io_kind = if next_byte(&mut cursor).is_multiple_of(2) {
                            std::io::ErrorKind::StorageFull
                        } else {
                            std::io::ErrorKind::Other
                        };
                        grid.storage().set_fail_at(fail_op, io_kind);
                    }
                    let prev_seq = model.durable_sequence;
                    let prev_root = model.durable_root;
                    let prev_blocks = model.durable_blocks.clone();
                    let next_blocks = model.working_blocks.clone();
                    match grid.checkpoint(root) {
                        Ok(sequence) => {
                            grid.storage().clear_fail();
                            assert_eq!(sequence, prev_seq + 1);
                            model.durable_sequence = sequence;
                            model.durable_root = root;
                            model.durable_blocks = next_blocks;
                            model.working_released.clear();
                            model.verify_grid_state(&grid);
                            verify_one_block(&grid, &model, sequence);
                        }
                        Err(super::GridCheckpointError::Io(_)) => {
                            assert!(inject_io);
                            if grid.needs_recovery() {
                                needs_recovery_check(&mut grid);
                            }
                            let crashed = grid.storage().reboot();
                            let Ok(reopened) = super::Grid::open(crashed, file, capacity) else {
                                panic!("reopen after failed checkpoint must succeed");
                            };
                            if reopened.sequence() == prev_seq + 1 {
                                model.durable_sequence = prev_seq + 1;
                                model.durable_root = root;
                                model.durable_blocks = next_blocks;
                            } else {
                                assert_eq!(reopened.sequence(), prev_seq);
                                model.durable_sequence = prev_seq;
                                model.durable_root = prev_root;
                                model.durable_blocks = prev_blocks;
                            }
                            model.working_blocks = model.durable_blocks.clone();
                            model.working_released.clear();
                            model.verify_grid_matches_durable(&reopened);
                            grid = reopened;
                        }
                        Err(super::GridCheckpointError::NeedsRecovery) => {
                            panic!("grid entered needs_recovery unexpectedly before checkpoint");
                        }
                    }
                }
                7 => {
                    let pending = grid.storage().pending_count(file);
                    let flush_mask = next_u64(&mut cursor);
                    let torn = if pending > 0 && next_byte(&mut cursor).is_multiple_of(2) {
                        let torn_index = usize::from(next_byte(&mut cursor)) % pending;
                        let limit = (usize::from(next_byte(&mut cursor)) * 17)
                            % crate::storage::SECTOR_SIZE;
                        Some((torn_index, limit))
                    } else {
                        None
                    };
                    let crashed = grid.storage().crash_with_faults(file, flush_mask, torn);
                    let Ok(reopened) = super::Grid::open(crashed, file, capacity) else {
                        panic!("reopen after out-of-order crash must succeed");
                    };
                    model.working_blocks = model.durable_blocks.clone();
                    model.working_released.clear();
                    model.verify_grid_matches_durable(&reopened);
                    grid = reopened;
                }
                8 => {
                    grid.rollback();
                    model.working_blocks = model.durable_blocks.clone();
                    model.working_released.clear();
                    model.verify_grid_state(&grid);
                    verify_one_block(&grid, &model, model.durable_sequence);
                }
                _ => {
                    let targets: Vec<super::BlockPointer> = model
                        .working_blocks
                        .values()
                        .map(|&(_, pointer, _)| pointer)
                        .collect();
                    faults.clear();
                    let report = scrubber.step(&grid, &targets, &mut faults);
                    assert_eq!(report.blocks_corrupt, 0);
                    assert_eq!(report.io_errors, 0);
                    assert!(faults.is_empty());

                    if !model.durable_blocks.is_empty() {
                        let probe_disk = grid.storage().reboot();
                        let pick = usize::from(next_byte(&mut cursor)) % model.durable_blocks.len();
                        let (&addr, &(kind, ptr, _)) = match model.durable_blocks.iter().nth(pick) {
                            Some(entry) => entry,
                            None => continue,
                        };
                        if model.durable_blocks.len() >= 2
                            && next_byte(&mut cursor).is_multiple_of(2)
                        {
                            let other_pick = (pick + 1) % model.durable_blocks.len();
                            if let Some((&other_addr, _)) =
                                model.durable_blocks.iter().nth(other_pick)
                            {
                                probe_disk.copy_block(file, other_addr, addr);
                            }
                        } else {
                            let byte_in_block =
                                (usize::from(next_byte(&mut cursor)) * 257) % super::BLOCK_SIZE;
                            let bit = next_byte(&mut cursor) % 8;
                            probe_disk.corrupt_block_bit(file, addr, byte_in_block, bit);
                        }
                        let Ok(probe_grid) = super::Grid::open(probe_disk, file, capacity) else {
                            panic!("probe open must succeed when only user block is bitrotted");
                        };
                        assert!(matches!(
                            probe_grid.read_block(ptr, kind),
                            Err(super::GridError::Corrupt(_))
                        ));
                    }
                }
            }
        }

        for &(kind, pointer, ref payload) in model.working_blocks.values() {
            if model.durable_blocks.contains_key(&pointer.address) {
                continue;
            }
            assert_eq!(
                grid.read_block(pointer, kind).as_deref(),
                Ok(payload.as_slice())
            );
        }
        let Ok(reopened) = super::Grid::open(grid.storage().reboot(), file, capacity) else {
            panic!("the last reopen must succeed");
        };
        model.verify_grid_matches_durable(&reopened);
    }

    type SimGrid = super::Grid<super::sim::SimStorage>;

    const FAULT_OP_MIN: u8 = 240;

    const FAULT_STEPS_COUNT_MAX: usize = 4;

    const FILE: crate::storage::FileId = crate::storage::FileId::Reorg;

    fn verify_one_block(grid: &SimGrid, model: &super::sim::ReferenceModel, sequence: u64) {
        let Some(count) = std::num::NonZeroU64::new(model.durable_blocks.len() as u64) else {
            return;
        };
        let pick = usize::try_from(sequence % count).expect("the grid holds at most 31 blocks");
        let (kind, pointer, payload) = model
            .durable_blocks
            .values()
            .nth(pick)
            .expect("the pick is below the count");
        assert_eq!(
            grid.read_block(*pointer, *kind).as_deref(),
            Ok(payload.as_slice())
        );
    }

    fn needs_recovery_check(grid: &mut SimGrid) {
        let kind = super::UserBlockKind::Manifest;
        assert_eq!(
            grid.write_block(kind, &[]),
            Err(super::GridWriteError::NeedsRecovery)
        );
        assert_eq!(
            grid.write_blocks(&[(kind, &[])]),
            Err(super::GridWriteError::NeedsRecovery)
        );
        assert_eq!(
            grid.checkpoint(None),
            Err(super::GridCheckpointError::NeedsRecovery)
        );
    }

    fn write_blocks_step(
        grid: &mut SimGrid,
        model: &mut super::sim::ReferenceModel,
        cursor: &mut &[u8],
    ) {
        let kind = kind_from_byte(next_byte(cursor));
        let count = usize::from(next_byte(cursor) % 12);
        let payloads: Vec<Vec<u8>> = (0..count)
            .map(|index| {
                let length = usize::from(next_byte(cursor));
                vec![u8::try_from(index).expect("the count is below 12"); length]
            })
            .collect();
        let blocks: Vec<(super::UserBlockKind, &[u8])> = payloads
            .iter()
            .map(|payload| (kind, payload.as_slice()))
            .collect();
        let fail_byte = next_byte(cursor);
        let inject_io = fail_byte.is_multiple_of(5);
        if inject_io {
            grid.storage()
                .set_fail_at(usize::from(fail_byte / 5) % 4, std::io::ErrorKind::Other);
        }
        let headroom = grid.free_set().chunk_count() as u64;
        let writable = grid.free_set().available_count().saturating_sub(headroom);
        let allocated_before = grid.free_set().allocated_count();
        let result = grid.write_blocks(&blocks);
        grid.storage().clear_fail();
        match result {
            Ok(pointers) => {
                assert!(count as u64 <= writable);
                assert_eq!(pointers.len(), count);
                assert_eq!(
                    grid.free_set().allocated_count(),
                    allocated_before + count as u64
                );
                assert_eq!(grid.read_blocks(&pointers, kind), Ok(payloads.clone()));
                for (pointer, payload) in pointers.into_iter().zip(payloads) {
                    assert!(!model.durable_blocks.contains_key(&pointer.address));
                    assert!(!model.working_released.contains(&pointer.address));
                    let replaced = model
                        .working_blocks
                        .insert(pointer.address, (kind, pointer, payload));
                    assert_eq!(replaced, None);
                }
            }
            Err(super::GridWriteError::NoSpace) => assert!(count as u64 > writable),
            Err(super::GridWriteError::Io(_)) => {
                assert!(inject_io);
                assert!(grid.free_set().allocated_count() >= allocated_before);
                grid.rollback();
                model.working_blocks = model.durable_blocks.clone();
                model.working_released.clear();
                model.verify_grid_state(grid);
            }
            Err(super::GridWriteError::NeedsRecovery) => {
                panic!("grid entered needs_recovery unexpectedly on write");
            }
        }
    }

    fn read_blocks_step(grid: &SimGrid, model: &super::sim::ReferenceModel, cursor: &mut &[u8]) {
        let kind = kind_from_byte(next_byte(cursor));
        let blocks: Vec<(super::BlockPointer, &Vec<u8>)> = model
            .working_blocks
            .values()
            .filter(|(block_kind, _, _)| *block_kind == kind)
            .map(|(_, pointer, payload)| (*pointer, payload))
            .collect();
        if blocks.is_empty() {
            assert_eq!(grid.read_blocks(&[], kind), Ok(Vec::new()));
            return;
        }
        let start = usize::from(next_byte(cursor)) % blocks.len();
        let step = 1 + usize::from(next_byte(cursor) % 3);
        let picked: Vec<(super::BlockPointer, &Vec<u8>)> =
            blocks[start..].iter().copied().step_by(step).collect();
        let mut pointers: Vec<super::BlockPointer> =
            picked.iter().map(|&(pointer, _)| pointer).collect();
        let read = grid
            .read_blocks(&pointers, kind)
            .expect("the picked blocks are intact");
        assert!(read.iter().eq(picked.iter().map(|&(_, payload)| payload)));
        let (first, payload) = picked[0];
        assert_eq!(grid.read_user_block(first), Ok((kind, payload.clone())));

        let last = pointers.len() - 1;
        pointers[last].checksum[0] ^= 1;
        assert_eq!(
            grid.read_blocks(&pointers, kind),
            corrupt(super::GridCorruptReason::BlockChecksumMismatch)
        );
    }

    fn corrupt<T>(reason: super::GridCorruptReason) -> Result<T, super::GridError> {
        Err(super::GridError::Corrupt(reason))
    }

    fn wrong_pointer_step(grid: &SimGrid, model: &super::sim::ReferenceModel, cursor: &mut &[u8]) {
        let pick = usize::from(next_byte(cursor)) % model.working_blocks.len().max(1);
        let other_kind = kind_from_byte(next_byte(cursor));
        let free_set_pointer = grid.free_set_pointers()[0];
        assert_eq!(
            grid.read_user_block(free_set_pointer),
            corrupt(super::GridCorruptReason::BlockKindMismatch)
        );
        let Some(&(kind, pointer, _)) = model.working_blocks.values().nth(pick) else {
            return;
        };
        if other_kind != kind {
            assert_eq!(
                grid.read_block(pointer, other_kind),
                corrupt(super::GridCorruptReason::BlockKindMismatch)
            );
        }
        let bit = next_byte(cursor);
        let mut wrong_checksum = pointer;
        wrong_checksum.checksum[usize::from(bit % 32)] ^= 1 << (bit >> 5);
        assert_eq!(
            grid.read_block(wrong_checksum, kind),
            corrupt(super::GridCorruptReason::BlockChecksumMismatch)
        );
        let wrong_address = super::BlockPointer {
            address: free_set_pointer.address,
            ..pointer
        };
        assert_eq!(
            grid.read_block(wrong_address, kind),
            corrupt(super::GridCorruptReason::BlockChecksumMismatch)
        );
        let outside = super::BlockPointer {
            address: super::BlockAddress::new(grid.block_count_max + 1 + u64::from(bit))
                .expect("the address is not zero"),
            ..pointer
        };
        assert_eq!(
            grid.read_block(outside, kind),
            corrupt(super::GridCorruptReason::AddressOutOfBounds)
        );
    }

    fn probe(grid: &SimGrid, capacity: u64) -> SimGrid {
        super::Grid::open(grid.storage().reboot(), FILE, capacity)
            .expect("the durable state is valid")
    }

    fn lost_write_step(
        grid: &SimGrid,
        model: &super::sim::ReferenceModel,
        cursor: &mut &[u8],
        capacity: u64,
    ) {
        let mut probe = probe(grid, capacity);
        let kind = kind_from_byte(next_byte(cursor));
        let pick = usize::from(next_byte(cursor)) % model.durable_blocks.len().max(1);
        let target = model.durable_blocks.values().nth(pick);
        match target {
            Some(&(_, pointer, _)) if next_byte(cursor).is_multiple_of(2) => probe
                .storage()
                .set_misdirect_next_write(super::block_start_sector(pointer.address)),
            _ => probe.storage().set_phantom_next_write(),
        }
        assert_eq!(probe.storage().pending_count(FILE), 0);
        let byte = next_byte(cursor);
        let lost = match probe.write_block(kind, &[byte, !byte]) {
            Ok(lost) => lost,
            Err(error) => {
                assert_eq!(error, super::GridWriteError::NoSpace);
                return;
            }
        };
        assert!(matches!(
            probe.read_block(lost, kind),
            Err(super::GridError::Corrupt(_))
        ));
        if let Some(&(target_kind, pointer, ref payload)) = target {
            let read = probe.read_block(pointer, target_kind);
            if probe.storage().pending_count(FILE) == 0 {
                assert_eq!(read.as_ref(), Ok(payload));
            } else {
                assert_eq!(
                    read,
                    corrupt(super::GridCorruptReason::BlockAddressMismatch)
                );
            }
        }
    }

    fn scrub_fault_step(
        grid: &SimGrid,
        model: &super::sim::ReferenceModel,
        cursor: &mut &[u8],
        capacity: u64,
    ) {
        let probe = probe(grid, capacity);
        let targets: Vec<super::BlockPointer> = model
            .durable_blocks
            .values()
            .map(|&(_, pointer, _)| pointer)
            .collect();
        let mut scrubber = super::Scrubber::new(1 + usize::from(next_byte(cursor) % 4));
        let fault_byte = next_byte(cursor);
        let blocks: Vec<super::BlockPointer> = probe
            .free_set_pointers()
            .iter()
            .chain(&targets)
            .copied()
            .collect();
        let damaged = blocks[usize::from(fault_byte) % blocks.len()];
        let fails = fault_byte >= 0xe0;
        if fails {
            probe
                .storage()
                .set_fail_at(usize::from(fault_byte % 4), std::io::ErrorKind::Other);
        } else {
            let byte_in_block = usize::from(next_byte(cursor)) * 257 % super::BLOCK_SIZE;
            probe
                .storage()
                .corrupt_block_bit(FILE, damaged.address, byte_in_block, fault_byte);
        }
        let mut faults = Vec::new();
        let mut checked = 0;
        let mut found = 0;
        for _ in 0..blocks.len() {
            let report = scrubber.step(&probe, &targets, &mut faults);
            checked += report.blocks_checked;
            found += report.blocks_corrupt + report.io_errors;
            if report.completed_tour {
                break;
            }
        }
        assert_eq!(checked, blocks.len());
        assert_eq!(found, faults.len());
        if fails {
            assert_eq!(
                faults.len(),
                blocks.len().saturating_sub(usize::from(fault_byte % 4))
            );
            assert!(
                faults
                    .iter()
                    .all(|fault| matches!(fault, super::ScrubFault::Io { .. }))
            );
        } else {
            assert!(matches!(
                faults.as_slice(),
                [super::ScrubFault::Corrupt { pointer, .. }] if *pointer == damaged
            ));
        }
    }

    fn superblock_sectors(
        storage: &super::sim::SimStorage,
    ) -> [crate::storage::Sector; super::SUPERBLOCK_COPIES_COUNT] {
        use crate::storage::Storage;

        let mut sectors = [crate::storage::Sector::ZERO; super::SUPERBLOCK_COPIES_COUNT];
        for (index, sector) in sectors.iter_mut().enumerate() {
            let start = u64::try_from(index).expect("there are four copies");
            match storage.read_sectors(FILE, start, std::slice::from_mut(sector)) {
                Ok(()) => {}
                Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof),
            }
        }
        sectors
    }

    fn write_signed_superblock(
        storage: &super::sim::SimStorage,
        index: usize,
        mut sector: crate::storage::Sector,
    ) {
        let bytes = sector.as_bytes_mut();
        let checksum = super::sha256_bytes(&bytes[..super::SUPERBLOCK_BODY_SIZE]);
        bytes[super::SUPERBLOCK_BODY_SIZE..].copy_from_slice(&checksum);
        storage.write_raw_durable(FILE, index * crate::storage::SECTOR_SIZE, bytes);
    }

    fn changed_superblock_step(grid: &SimGrid, cursor: &mut &[u8], capacity: u64) {
        let storage = grid.storage().reboot();
        let sectors = superblock_sectors(&storage);
        let mask = next_byte(cursor);
        let offset_byte = usize::from(next_byte(cursor));
        let offset = if mask & 0x80 == 0 {
            offset_byte % (super::SUPERBLOCK_FIXED_SIZE + super::BLOCK_POINTER_SIZE)
        } else {
            offset_byte * 16 % super::SUPERBLOCK_BODY_SIZE
        };
        let value = next_byte(cursor);
        for (index, sector) in sectors.iter().enumerate() {
            if mask & (1 << index) == 0 {
                continue;
            }
            let mut sector = *sector;
            sector.as_bytes_mut()[offset] = value;
            write_signed_superblock(&storage, index, sector);
        }
        if mask & 0x70 == 0x70 {
            assert_eq!(
                super::Grid::open(storage, FILE, capacity + 1)
                    .map(|_| ())
                    .map_err(|error| matches!(error, super::GridError::Corrupt(_))),
                Err(true)
            );
            return;
        }
        match super::Grid::open(storage, FILE, capacity) {
            Ok(opened) => {
                let free_set = opened.free_set();
                assert_eq!(free_set.allocated_count(), free_set.committed_count());
                for pointer in opened.free_set_pointers().iter().chain(&opened.user_root()) {
                    assert!(free_set.is_allocated(pointer.address));
                }
                assert_eq!(
                    super::Grid::open(opened.storage().reboot(), FILE, capacity)
                        .expect("an opened grid opens again")
                        .sequence(),
                    opened.sequence()
                );
            }
            Err(super::GridError::Corrupt(_)) => assert_ne!(mask & 0x0f, 0),
            Err(super::GridError::Io(error)) => panic!("the open gave {error}"),
        }
    }

    fn changed_free_set_step(grid: &SimGrid, cursor: &mut &[u8], capacity: u64) {
        let storage = grid.storage().reboot();
        let opened = super::Grid::open(storage.reboot(), FILE, capacity)
            .expect("the durable state is valid");
        let pointer = opened.free_set_pointers()[0];
        let mut block = super::read_block_sectors(&storage, FILE, capacity, pointer.address)
            .expect("the free set block is intact");
        let bytes = block.as_bytes_mut();
        let payload_length = usize::try_from(u32::from_le_bytes(super::read_array(&bytes[12..16])))
            .expect("a u32 fits in usize");
        let selector = next_byte(cursor);
        let offset_byte = usize::from(next_byte(cursor));
        let bit = 1 << (selector >> 5);
        let (offset, reason) = match selector % 4 {
            0 => (
                super::BLOCK_HEADER_SIZE + offset_byte % payload_length,
                Some(super::GridCorruptReason::FreeSet),
            ),
            1 => (
                super::BLOCK_HEADER_SIZE + payload_length + offset_byte * 128,
                Some(super::GridCorruptReason::BlockPadding),
            ),
            2 => (offset_byte % 32, None),
            _ => (12 + offset_byte % 4, None),
        };
        bytes[offset] ^= bit;
        let checksum = super::compute_block_checksum(bytes);
        bytes[32..64].copy_from_slice(&checksum);
        let start = usize::try_from(super::block_start_sector(pointer.address))
            .expect("the grid is small")
            * crate::storage::SECTOR_SIZE;
        storage.write_raw_durable(FILE, start, bytes);
        let slot = super::superblock_slot_for_sequence(opened.sequence());
        for (index, sector) in superblock_sectors(&storage).into_iter().enumerate() {
            if index / super::SUPERBLOCK_MIRRORS_COUNT == slot {
                let mut sector = sector;
                sector.as_bytes_mut()[super::SUPERBLOCK_FIXED_SIZE + 8
                    ..super::SUPERBLOCK_FIXED_SIZE + super::BLOCK_POINTER_SIZE]
                    .copy_from_slice(&checksum);
                write_signed_superblock(&storage, index, sector);
            }
        }
        let error = super::Grid::open(storage, FILE, capacity)
            .map(|_| ())
            .expect_err("the free set block is changed");
        match reason {
            Some(reason) => assert_eq!(error, super::GridError::Corrupt(reason)),
            None => assert!(matches!(error, super::GridError::Corrupt(_))),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::grid::GridBlockReader;

    fn addr(raw: u64) -> super::BlockAddress {
        super::BlockAddress::new(raw).unwrap()
    }

    fn resign_block(block: &mut crate::storage::AlignedSectorBuf) -> [u8; super::DIGEST_SIZE] {
        let bytes = block.as_bytes_mut();
        let checksum = super::compute_block_checksum(bytes);
        bytes[32..64].copy_from_slice(&checksum);
        checksum
    }

    fn resign_superblock(sector: &mut crate::storage::Sector) {
        let checksum = super::sha256_bytes(&sector.as_bytes()[..super::SUPERBLOCK_BODY_SIZE]);
        sector.as_bytes_mut()[super::SUPERBLOCK_BODY_SIZE..].copy_from_slice(&checksum);
    }

    fn next_rng(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn block_encode_verify_and_reject_every_malformed_field() {
        assert_eq!(super::BlockAddress::new(0), None);
        assert_eq!(super::BlockAddress::new(super::GRID_BLOCKS_MAX + 1), None);
        assert_eq!(super::BlockAddress::new(1).unwrap().get(), 1);
        assert_eq!(
            super::BlockAddress::new(super::GRID_BLOCKS_MAX)
                .unwrap()
                .get(),
            super::GRID_BLOCKS_MAX
        );

        assert_eq!(super::block_start_sector(addr(1)), 16);
        assert_eq!(super::block_start_sector(addr(2)), 32);
        assert_eq!(super::block_start_sector(addr(3)), 48);

        let kinds = [
            (super::BlockKind::FreeSet, super::ExpectedBlockKind::FreeSet),
            (
                super::BlockKind::User(super::UserBlockKind::Manifest),
                super::ExpectedBlockKind::User(super::UserBlockKind::Manifest),
            ),
            (
                super::BlockKind::User(super::UserBlockKind::TableIndex),
                super::ExpectedBlockKind::User(super::UserBlockKind::TableIndex),
            ),
            (
                super::BlockKind::User(super::UserBlockKind::TableData),
                super::ExpectedBlockKind::User(super::UserBlockKind::TableData),
            ),
            (
                super::BlockKind::User(super::UserBlockKind::Filter),
                super::ExpectedBlockKind::User(super::UserBlockKind::Filter),
            ),
            (
                super::BlockKind::User(super::UserBlockKind::Forest),
                super::ExpectedBlockKind::User(super::UserBlockKind::Forest),
            ),
        ];
        for (index, &(kind, expected_kind)) in kinds.iter().enumerate() {
            assert_eq!(super::BlockKind::from_u32(kind.to_u32()), Some(kind));
            let address = addr((index as u64) + 1);
            let payload: Vec<u8> = (0..(index * 1300 + 7)).map(|b| (b % 251) as u8).collect();
            let (sectors, pointer) = super::encode_block(kind, address, &payload);
            let header = super::verify_block_sectors(&sectors, pointer, expected_kind).unwrap();
            assert_eq!(header.kind, kind);
            assert_eq!(header.address, address);
            assert_eq!(header.payload_len as usize, payload.len());
            assert_eq!(header.checksum, pointer.checksum);
            assert_eq!(
                super::extract_block_payload(&sectors, header.payload_len as usize),
                payload
            );
        }
        assert_eq!(super::BlockKind::from_u32(0), None);
        assert_eq!(super::BlockKind::from_u32(7), None);

        for &len in &[
            0usize,
            1,
            crate::storage::SECTOR_SIZE - super::BLOCK_HEADER_SIZE,
            crate::storage::SECTOR_SIZE - super::BLOCK_HEADER_SIZE + 1,
            crate::storage::SECTOR_SIZE,
            super::BLOCK_PAYLOAD_MAX,
        ] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
            let (sectors, pointer) = super::encode_block(
                super::BlockKind::User(super::UserBlockKind::TableData),
                addr(42),
                &payload,
            );
            let header = super::verify_block_sectors(
                &sectors,
                pointer,
                super::ExpectedBlockKind::User(super::UserBlockKind::TableData),
            )
            .unwrap();
            assert_eq!(header.payload_len as usize, len);
            assert_eq!(super::extract_block_payload(&sectors, len), payload);
        }

        let payload = vec![0x5Au8; 5000];
        let (valid_sectors, valid_pointer) = super::encode_block(
            super::BlockKind::User(super::UserBlockKind::TableData),
            addr(7),
            &payload,
        );
        assert!(
            super::verify_block_sectors(
                &valid_sectors,
                valid_pointer,
                super::ExpectedBlockKind::AnyUser
            )
            .is_ok()
        );
        assert_eq!(
            super::verify_block_sectors(
                &valid_sectors,
                valid_pointer,
                super::ExpectedBlockKind::FreeSet
            ),
            Err(super::GridCorruptReason::BlockKindMismatch)
        );

        let (fs_sectors, fs_pointer) =
            super::encode_block(super::BlockKind::FreeSet, addr(3), b"fs");
        assert_eq!(
            super::verify_block_sectors(&fs_sectors, fs_pointer, super::ExpectedBlockKind::AnyUser),
            Err(super::GridCorruptReason::BlockKindMismatch)
        );

        let mut bad_magic = valid_sectors.clone();
        bad_magic.as_bytes_mut()[0] ^= 1;
        assert_eq!(
            super::verify_block_sectors(
                &bad_magic,
                valid_pointer,
                super::ExpectedBlockKind::User(super::UserBlockKind::TableData)
            ),
            Err(super::GridCorruptReason::BlockHeader)
        );

        let mut bad_version = valid_sectors.clone();
        bad_version.as_bytes_mut()[4..8].copy_from_slice(&2u32.to_le_bytes());
        let bad_version_ptr = super::BlockPointer {
            address: valid_pointer.address,
            checksum: resign_block(&mut bad_version),
        };
        assert_eq!(
            super::verify_block_sectors(
                &bad_version,
                bad_version_ptr,
                super::ExpectedBlockKind::AnyUser
            ),
            Err(super::GridCorruptReason::BlockHeader)
        );

        let mut bad_kind_code = valid_sectors.clone();
        bad_kind_code.as_bytes_mut()[8..12].copy_from_slice(&99u32.to_le_bytes());
        let bad_kind_ptr = super::BlockPointer {
            address: valid_pointer.address,
            checksum: resign_block(&mut bad_kind_code),
        };
        assert_eq!(
            super::verify_block_sectors(
                &bad_kind_code,
                bad_kind_ptr,
                super::ExpectedBlockKind::AnyUser
            ),
            Err(super::GridCorruptReason::BlockHeader)
        );

        let mut bad_len = valid_sectors.clone();
        bad_len.as_bytes_mut()[12..16]
            .copy_from_slice(&((super::BLOCK_PAYLOAD_MAX as u32) + 1).to_le_bytes());
        let bad_len_ptr = super::BlockPointer {
            address: valid_pointer.address,
            checksum: resign_block(&mut bad_len),
        };
        assert_eq!(
            super::verify_block_sectors(&bad_len, bad_len_ptr, super::ExpectedBlockKind::AnyUser),
            Err(super::GridCorruptReason::BlockHeader)
        );

        let mut bad_address = valid_sectors.clone();
        bad_address.as_bytes_mut()[16..24].copy_from_slice(&8u64.to_le_bytes());
        let bad_addr_ptr = super::BlockPointer {
            address: valid_pointer.address,
            checksum: resign_block(&mut bad_address),
        };
        assert_eq!(
            super::verify_block_sectors(
                &bad_address,
                bad_addr_ptr,
                super::ExpectedBlockKind::AnyUser
            ),
            Err(super::GridCorruptReason::BlockAddressMismatch)
        );

        let mut zero_address = valid_sectors.clone();
        zero_address.as_bytes_mut()[16..24].copy_from_slice(&0u64.to_le_bytes());
        let zero_addr_ptr = super::BlockPointer {
            address: valid_pointer.address,
            checksum: resign_block(&mut zero_address),
        };
        assert_eq!(
            super::verify_block_sectors(
                &zero_address,
                zero_addr_ptr,
                super::ExpectedBlockKind::AnyUser
            ),
            Err(super::GridCorruptReason::BlockAddressMismatch)
        );

        let mut bad_reserved = valid_sectors.clone();
        bad_reserved.as_bytes_mut()[24] = 1;
        let bad_res_ptr = super::BlockPointer {
            address: valid_pointer.address,
            checksum: resign_block(&mut bad_reserved),
        };
        assert_eq!(
            super::verify_block_sectors(
                &bad_reserved,
                bad_res_ptr,
                super::ExpectedBlockKind::AnyUser
            ),
            Err(super::GridCorruptReason::BlockHeader)
        );

        let mut wrong_parent_checksum = valid_pointer;
        wrong_parent_checksum.checksum[0] ^= 0x80;
        assert_eq!(
            super::verify_block_sectors(
                &valid_sectors,
                wrong_parent_checksum,
                super::ExpectedBlockKind::AnyUser
            ),
            Err(super::GridCorruptReason::BlockChecksumMismatch)
        );

        let mut bitrot_payload = valid_sectors.clone();
        bitrot_payload.sectors_mut()[1][100] ^= 0x04;
        assert_eq!(
            super::verify_block_sectors(
                &bitrot_payload,
                valid_pointer,
                super::ExpectedBlockKind::AnyUser
            ),
            Err(super::GridCorruptReason::BlockChecksumMismatch)
        );

        let mut bitrot_last_sector = valid_sectors.clone();
        bitrot_last_sector.sectors_mut()[super::BLOCK_SECTORS - 1]
            [crate::storage::SECTOR_SIZE - 1] ^= 0x01;
        assert_eq!(
            super::verify_block_sectors(
                &bitrot_last_sector,
                valid_pointer,
                super::ExpectedBlockKind::AnyUser
            ),
            Err(super::GridCorruptReason::BlockChecksumMismatch)
        );

        assert_eq!(
            super::verify_block_sectors(
                &valid_sectors,
                valid_pointer,
                super::ExpectedBlockKind::User(super::UserBlockKind::Filter)
            ),
            Err(super::GridCorruptReason::BlockKindMismatch)
        );

        let mut bad_pad_mid = valid_sectors.clone();
        bad_pad_mid.sectors_mut()[1][crate::storage::SECTOR_SIZE - 1] = 1;
        let bad_pad_mid_ptr = super::BlockPointer {
            address: valid_pointer.address,
            checksum: resign_block(&mut bad_pad_mid),
        };
        assert_eq!(
            super::verify_block_sectors(
                &bad_pad_mid,
                bad_pad_mid_ptr,
                super::ExpectedBlockKind::AnyUser
            ),
            Err(super::GridCorruptReason::BlockPadding)
        );

        let (small_sectors, small_ptr) = super::encode_block(
            super::BlockKind::User(super::UserBlockKind::Filter),
            addr(9),
            &[0x11, 0x22],
        );
        let mut bad_pad_sector0 = small_sectors;
        bad_pad_sector0.sectors_mut()[0][super::BLOCK_HEADER_SIZE + 2] = 0xff;
        let bad_pad_s0_ptr = super::BlockPointer {
            address: small_ptr.address,
            checksum: resign_block(&mut bad_pad_sector0),
        };
        assert_eq!(
            super::verify_block_sectors(
                &bad_pad_sector0,
                bad_pad_s0_ptr,
                super::ExpectedBlockKind::AnyUser
            ),
            Err(super::GridCorruptReason::BlockPadding)
        );
    }

    #[test]
    fn is_zero_sees_each_byte() {
        for length in 0..=40 {
            let mut bytes = vec![0; length];
            assert!(super::is_zero(&bytes));
            assert_eq!(super::is_zero(&vec![0x80; length]), length == 0);
            for index in 0..length {
                bytes[index] = 0x80;
                assert!(!super::is_zero(&bytes), "byte {index} of {length}");
                bytes[index] = 0;
            }
        }
    }

    #[test]
    fn free_set_double_buffering_rollback_and_checkpoint_codec() {
        let mut fs = super::FreeSet::new(70);
        assert_eq!(fs.block_count_max(), 70);
        assert_eq!(fs.chunk_count(), 1);
        assert_eq!(fs.allocated_count(), 0);
        assert_eq!(fs.committed_count(), 0);
        assert_eq!(fs.pending_release_count(), 0);
        assert_eq!(fs.available_count(), 70);

        let mut acquired = Vec::new();
        for expected in 1..=70u64 {
            let acquired_addr = fs.acquire().unwrap();
            assert_eq!(acquired_addr, addr(expected));
            assert!(fs.is_allocated(acquired_addr));
            assert!(fs.is_acquired_uncommitted(acquired_addr));
            assert!(!fs.is_committed(acquired_addr));
            assert!(!fs.is_pending_release(acquired_addr));
            acquired.push(acquired_addr);
        }
        assert_eq!(fs.acquire(), None);
        assert!(fs.prepare_checkpoint(&[]).is_none());
        assert_eq!(fs.available_count(), 0);
        assert_eq!(fs.allocated_count(), 70);

        fs.rollback();
        assert_eq!(fs.allocated_count(), 0);
        assert_eq!(fs.available_count(), 70);
        assert!(!fs.is_allocated(addr(1)));
        assert!(!fs.is_acquired_uncommitted(addr(1)));

        let a1 = fs.acquire().unwrap();
        let a2 = fs.acquire().unwrap();
        let a3 = fs.acquire().unwrap();
        assert_eq!((a1, a2, a3), (addr(1), addr(2), addr(3)));
        assert!(fs.is_acquired_uncommitted(a2));
        fs.commit_working();
        assert!(!fs.is_acquired_uncommitted(a2));
        assert_eq!(fs.committed_count(), 3);
        assert_eq!(fs.allocated_count(), 3);
        assert_eq!(fs.available_count(), 67);
        assert!(fs.is_committed(addr(2)));

        fs.release(a2);
        assert!(!fs.is_allocated(a2));
        assert!(fs.is_committed(a2));
        assert!(fs.is_pending_release(a2));
        assert_eq!(fs.allocated_count(), 2);
        assert_eq!(fs.pending_release_count(), 1);
        assert_eq!(fs.available_count(), 67);

        let a4 = fs.acquire().unwrap();
        assert_eq!(a4, addr(4));

        fs.rollback();
        assert!(fs.is_allocated(a2));
        assert!(!fs.is_pending_release(a2));
        assert!(!fs.is_allocated(a4));
        assert_eq!(fs.allocated_count(), 3);
        assert_eq!(fs.available_count(), 67);

        fs.release(a2);
        let a4_again = fs.acquire().unwrap();
        assert_eq!(a4_again, addr(4));
        fs.commit_working();
        assert_eq!(fs.committed_count(), 3);
        assert_eq!(fs.pending_release_count(), 0);
        assert!(!fs.is_allocated(a2));
        let reused = fs.acquire().unwrap();
        assert_eq!(reused, a2);
        fs.commit_working();

        let encoded = fs.encode_checkpoint();
        let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
        let decoded = super::FreeSet::decode_checkpoint(70, fs.committed_count(), &refs).unwrap();
        assert_eq!(decoded, fs);

        assert_eq!(
            super::FreeSet::decode_checkpoint(0, 0, &refs),
            Err(super::GridCorruptReason::FreeSet)
        );
        assert_eq!(
            super::FreeSet::decode_checkpoint(super::GRID_BLOCKS_MAX + 1, 0, &refs),
            Err(super::GridCorruptReason::FreeSet)
        );
        assert_eq!(
            super::FreeSet::decode_checkpoint(70, 71, &refs),
            Err(super::GridCorruptReason::FreeSet)
        );
        assert_eq!(
            super::FreeSet::decode_checkpoint(70, fs.committed_count(), &[]),
            Err(super::GridCorruptReason::FreeSet)
        );

        let short_chunk = vec![0u8; super::FREE_SET_CHUNK_HEADER_SIZE - 1];
        assert_eq!(
            super::FreeSet::decode_checkpoint(70, fs.committed_count(), &[&short_chunk]),
            Err(super::GridCorruptReason::FreeSet)
        );

        let mut bad_idx = encoded[0].clone();
        bad_idx[0..4].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            super::FreeSet::decode_checkpoint(70, fs.committed_count(), &[&bad_idx]),
            Err(super::GridCorruptReason::FreeSet)
        );

        let mut bad_cnt = encoded[0].clone();
        bad_cnt[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            super::FreeSet::decode_checkpoint(70, fs.committed_count(), &[&bad_cnt]),
            Err(super::GridCorruptReason::FreeSet)
        );

        let mut bad_max = encoded[0].clone();
        bad_max[8..16].copy_from_slice(&71u64.to_le_bytes());
        assert_eq!(
            super::FreeSet::decode_checkpoint(70, fs.committed_count(), &[&bad_max]),
            Err(super::GridCorruptReason::FreeSet)
        );

        let mut bad_alloc = encoded[0].clone();
        bad_alloc[16..24].copy_from_slice(&(fs.committed_count() + 1).to_le_bytes());
        assert_eq!(
            super::FreeSet::decode_checkpoint(70, fs.committed_count(), &[&bad_alloc]),
            Err(super::GridCorruptReason::FreeSet)
        );

        let mut bad_body_len = encoded[0].clone();
        bad_body_len.push(0);
        assert_eq!(
            super::FreeSet::decode_checkpoint(70, fs.committed_count(), &[&bad_body_len]),
            Err(super::GridCorruptReason::FreeSet)
        );

        let mut bad_trailing_bit = encoded[0].clone();
        bad_trailing_bit[16..24].copy_from_slice(&(fs.committed_count() + 1).to_le_bytes());
        let last_word_offset = super::FREE_SET_CHUNK_HEADER_SIZE + 8;
        let bad_word = 1u64 << 6;
        bad_trailing_bit[last_word_offset..last_word_offset + 8]
            .copy_from_slice(&bad_word.to_le_bytes());
        assert_eq!(
            super::FreeSet::decode_checkpoint(70, fs.committed_count() + 1, &[&bad_trailing_bit]),
            Err(super::GridCorruptReason::FreeSet)
        );

        let mut bad_popcount = encoded[0].clone();
        bad_popcount[16..24].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(
            super::FreeSet::decode_checkpoint(70, 3, &[&bad_popcount]),
            Err(super::GridCorruptReason::FreeSet)
        );

        let mut word1_fs = super::FreeSet::new(70);
        assert_eq!(word1_fs.first_free_word(), Some(0));
        for _ in 0..64 {
            word1_fs.acquire().unwrap();
        }
        assert_eq!(word1_fs.first_free_word(), Some(1));
        let prepared_word1 = word1_fs.prepare_checkpoint(&[]).unwrap();
        assert_eq!(prepared_word1.new_addresses, vec![addr(65)]);
        for expected in 65..=69u64 {
            assert_eq!(word1_fs.acquire(), Some(addr(expected)));
        }
        assert_eq!(word1_fs.first_free_word(), Some(1));
        let prepared_last = word1_fs.prepare_checkpoint(&[]).unwrap();
        assert_eq!(prepared_last.new_addresses, vec![addr(70)]);
        assert_eq!(word1_fs.acquire(), Some(addr(70)));
        assert_eq!(word1_fs.first_free_word(), None);
        assert_eq!(word1_fs.peek_available(), None);
        assert_eq!(word1_fs.acquire(), None);
        assert!(word1_fs.prepare_checkpoint(&[]).is_none());
        word1_fs.commit_working();
        assert_eq!(word1_fs.first_free_word(), None);
        let word1_encoded = word1_fs.encode_checkpoint();
        let word1_refs: Vec<&[u8]> = word1_encoded.iter().map(Vec::as_slice).collect();
        let word1_decoded =
            super::FreeSet::decode_checkpoint(70, word1_fs.committed_count(), &word1_refs).unwrap();
        assert_eq!(word1_decoded.first_free_word(), None);
        assert_eq!(word1_decoded, word1_fs);

        let multi_cap = super::FREE_SET_CHUNK_BITS_MAX + 65;
        let mut multi_fs = super::FreeSet::new(multi_cap);
        assert_eq!(multi_fs.chunk_count(), 2);
        let prepared_multi = multi_fs.prepare_checkpoint(&[]).unwrap();
        assert_eq!(prepared_multi.new_addresses, vec![addr(1), addr(2)]);
        for raw in 1..=63u64 {
            multi_fs.acquire_specific(addr(raw));
        }
        for raw in 65..=128u64 {
            multi_fs.acquire_specific(addr(raw));
        }
        let prepared_across_full = multi_fs.prepare_checkpoint(&[]).unwrap();
        assert_eq!(
            prepared_across_full.new_addresses,
            vec![addr(64), addr(129)]
        );
        multi_fs.rollback();
        let m1 = multi_fs.acquire().unwrap();
        assert_eq!(m1, addr(1));
        multi_fs.commit_working();
        let multi_encoded = multi_fs.encode_checkpoint();
        assert_eq!(multi_encoded.len(), 2);
        let multi_refs: Vec<&[u8]> = multi_encoded.iter().map(Vec::as_slice).collect();
        let multi_decoded =
            super::FreeSet::decode_checkpoint(multi_cap, multi_fs.committed_count(), &multi_refs)
                .unwrap();
        assert_eq!(multi_decoded, multi_fs);
        assert_eq!(
            super::FreeSet::decode_checkpoint(
                multi_cap,
                multi_fs.committed_count(),
                &[multi_refs[1], multi_refs[0]]
            ),
            Err(super::GridCorruptReason::FreeSet)
        );

        let mut exact_64 = super::FreeSet::new(64);
        for _ in 0..64 {
            exact_64.acquire().unwrap();
        }
        assert_eq!(exact_64.first_free_word(), None);
        assert_eq!(exact_64.peek_available(), None);
        exact_64.commit_working();
        assert_eq!(exact_64.first_free_word(), None);
        let exact_encoded = exact_64.encode_checkpoint();
        let exact_refs: Vec<&[u8]> = exact_encoded.iter().map(Vec::as_slice).collect();
        let exact_decoded = super::FreeSet::decode_checkpoint(64, 64, &exact_refs).unwrap();
        assert_eq!(exact_decoded.first_free_word(), None);
        assert_eq!(exact_decoded, exact_64);
    }

    #[test]
    fn free_set_first_free_word_cursor_across_transitions() {
        let mut fs = super::FreeSet::new(192);
        assert_eq!(fs.first_free_word(), Some(0));

        for raw in 65..=128u64 {
            fs.acquire_specific(addr(raw));
        }
        assert_eq!(fs.first_free_word(), Some(0));

        for expected in 1..=64u64 {
            assert_eq!(fs.acquire(), Some(addr(expected)));
        }
        assert_eq!(fs.first_free_word(), Some(2));
        assert_eq!(fs.peek_available(), Some(addr(129)));

        let prepared = fs.prepare_checkpoint(&[]).unwrap();
        assert_eq!(prepared.new_addresses, vec![addr(129)]);
        fs.apply_checkpoint(prepared);
        assert_eq!(fs.first_free_word(), Some(2));
        assert_eq!(fs.peek_available(), Some(addr(130)));

        fs.release(addr(10));
        assert_eq!(fs.first_free_word(), Some(2));
        assert_eq!(fs.peek_available(), Some(addr(130)));
        assert_eq!(fs.acquire(), Some(addr(130)));
        for expected in 131..=192u64 {
            assert_eq!(fs.acquire(), Some(addr(expected)));
        }
        assert_eq!(fs.first_free_word(), None);
        assert_eq!(fs.peek_available(), None);
        assert_eq!(fs.acquire(), None);

        fs.rollback();
        assert_eq!(fs.first_free_word(), Some(2));
        assert_eq!(fs.peek_available(), Some(addr(130)));

        fs.release(addr(10));
        let prepared_after_release = fs.prepare_checkpoint(&[addr(129)]).unwrap();
        assert_eq!(prepared_after_release.new_addresses, vec![addr(130)]);
        fs.apply_checkpoint(prepared_after_release);
        assert_eq!(fs.first_free_word(), Some(0));
        assert_eq!(fs.peek_available(), Some(addr(10)));

        assert_eq!(fs.acquire(), Some(addr(10)));
        assert_eq!(fs.first_free_word(), Some(2));
        assert_eq!(fs.peek_available(), Some(addr(129)));
        fs.commit_working();
        assert_eq!(fs.first_free_word(), Some(2));

        fs.release(addr(64));
        assert_eq!(fs.first_free_word(), Some(2));
        fs.commit_working();
        assert_eq!(fs.first_free_word(), Some(0));
        assert_eq!(fs.peek_available(), Some(addr(64)));

        assert_eq!(fs.acquire(), Some(addr(64)));
        assert_eq!(fs.first_free_word(), Some(2));
        assert_eq!(fs.acquire(), Some(addr(129)));
        for expected in 131..=192u64 {
            assert_eq!(fs.acquire(), Some(addr(expected)));
        }
        assert_eq!(fs.first_free_word(), None);
        assert_eq!(fs.peek_available(), None);
        fs.commit_working();
        assert_eq!(fs.first_free_word(), None);

        let encoded = fs.encode_checkpoint();
        let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
        let decoded = super::FreeSet::decode_checkpoint(192, 192, &refs).unwrap();
        assert_eq!(decoded.first_free_word(), None);
        assert_eq!(decoded, fs);

        let mut partial = super::FreeSet::new(70);
        for raw in 65..=70u64 {
            partial.acquire_specific(addr(raw));
        }
        assert_eq!(partial.first_free_word(), Some(0));
        for expected in 1..=64u64 {
            assert_eq!(partial.acquire(), Some(addr(expected)));
        }
        assert_eq!(partial.first_free_word(), None);
        assert_eq!(partial.peek_available(), None);
        partial.commit_working();
        assert_eq!(partial.first_free_word(), None);

        partial.release(addr(70));
        assert_eq!(partial.first_free_word(), None);
        assert_eq!(partial.peek_available(), None);
        partial.commit_working();
        assert_eq!(partial.first_free_word(), Some(1));
        assert_eq!(partial.peek_available(), Some(addr(70)));

        let prepared_partial = partial.prepare_checkpoint(&[addr(65)]).unwrap();
        assert_eq!(prepared_partial.new_addresses, vec![addr(70)]);
        partial.apply_checkpoint(prepared_partial);
        assert_eq!(partial.first_free_word(), Some(1));
        assert_eq!(partial.peek_available(), Some(addr(65)));

        assert_eq!(partial.acquire(), Some(addr(65)));
        assert_eq!(partial.first_free_word(), None);
        partial.rollback();
        assert_eq!(partial.first_free_word(), Some(1));
        assert_eq!(partial.peek_available(), Some(addr(65)));

        for boundary_cap in [1u64, 63u64] {
            let mut boundary = super::FreeSet::new(boundary_cap);
            assert_eq!(boundary.first_free_word(), Some(0));
            for expected in 1..=boundary_cap {
                assert_eq!(boundary.acquire(), Some(addr(expected)));
            }
            assert_eq!(boundary.first_free_word(), None);
            assert_eq!(boundary.peek_available(), None);
            boundary.commit_working();
            assert_eq!(boundary.first_free_word(), None);
            let encoded = boundary.encode_checkpoint();
            let refs: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
            let decoded =
                super::FreeSet::decode_checkpoint(boundary_cap, boundary_cap, &refs).unwrap();
            assert_eq!(decoded.first_free_word(), None);
            assert_eq!(decoded, boundary);
        }
    }

    #[test]
    fn grid_superblock_decode_rejects_every_malformed_field() {
        let valid_sb = super::GridSuperblock {
            sequence: 5,
            checkpoint: super::GridCheckpoint {
                block_count_max: 64,
                allocated_count: 3,
                user_root: Some(super::BlockPointer {
                    address: addr(2),
                    checksum: [0xAB; 32],
                }),
                free_set_pointers: vec![super::BlockPointer {
                    address: addr(1),
                    checksum: [0xCD; 32],
                }],
            },
        };
        let valid_sector = super::encode_grid_superblock(2, &valid_sb);
        assert_eq!(
            super::decode_grid_superblock(2, &valid_sector),
            Some(valid_sb.clone())
        );

        let mut bad_magic = valid_sector;
        bad_magic.as_bytes_mut()[0] ^= 1;
        assert_eq!(super::decode_grid_superblock(2, &bad_magic), None);

        let mut bad_version = valid_sector;
        bad_version.as_bytes_mut()[4..8].copy_from_slice(&2u32.to_le_bytes());
        resign_superblock(&mut bad_version);
        assert_eq!(super::decode_grid_superblock(2, &bad_version), None);

        let mut bad_checksum = valid_sector;
        bad_checksum.as_bytes_mut()[super::SUPERBLOCK_BODY_SIZE] ^= 1;
        assert_eq!(super::decode_grid_superblock(2, &bad_checksum), None);

        assert_eq!(super::decode_grid_superblock(3, &valid_sector), None);

        let mut bad_seq = valid_sector;
        bad_seq.as_bytes_mut()[16..24].copy_from_slice(&0u64.to_le_bytes());
        resign_superblock(&mut bad_seq);
        assert_eq!(super::decode_grid_superblock(2, &bad_seq), None);

        let mut bad_slot_parity = valid_sector;
        bad_slot_parity.as_bytes_mut()[16..24].copy_from_slice(&6u64.to_le_bytes());
        resign_superblock(&mut bad_slot_parity);
        assert_eq!(super::decode_grid_superblock(2, &bad_slot_parity), None);

        let mut bad_cap_low = valid_sector;
        bad_cap_low.as_bytes_mut()[24..32]
            .copy_from_slice(&(super::GRID_BLOCKS_MIN - 1).to_le_bytes());
        resign_superblock(&mut bad_cap_low);
        assert_eq!(super::decode_grid_superblock(2, &bad_cap_low), None);

        let mut bad_cap_high = valid_sector;
        bad_cap_high.as_bytes_mut()[24..32]
            .copy_from_slice(&(super::GRID_BLOCKS_MAX + 1).to_le_bytes());
        resign_superblock(&mut bad_cap_high);
        assert_eq!(super::decode_grid_superblock(2, &bad_cap_high), None);

        let mut bad_fs_count = valid_sector;
        bad_fs_count.as_bytes_mut()[12..16].copy_from_slice(&2u32.to_le_bytes());
        resign_superblock(&mut bad_fs_count);
        assert_eq!(super::decode_grid_superblock(2, &bad_fs_count), None);

        let mut bad_alloc_low = valid_sector;
        bad_alloc_low.as_bytes_mut()[32..40].copy_from_slice(&1u64.to_le_bytes());
        resign_superblock(&mut bad_alloc_low);
        assert_eq!(super::decode_grid_superblock(2, &bad_alloc_low), None);

        let mut bad_alloc_no_headroom = valid_sector;
        bad_alloc_no_headroom.as_bytes_mut()[32..40].copy_from_slice(&64u64.to_le_bytes());
        resign_superblock(&mut bad_alloc_no_headroom);
        assert_eq!(
            super::decode_grid_superblock(2, &bad_alloc_no_headroom),
            None
        );

        let mut bad_root_collides_fs = valid_sector;
        bad_root_collides_fs.as_bytes_mut()[40..48].copy_from_slice(&1u64.to_le_bytes());
        resign_superblock(&mut bad_root_collides_fs);
        assert_eq!(
            super::decode_grid_superblock(2, &bad_root_collides_fs),
            None
        );

        let mut bad_null_root_checksum = valid_sector;
        bad_null_root_checksum.as_bytes_mut()[40..48].copy_from_slice(&0u64.to_le_bytes());
        resign_superblock(&mut bad_null_root_checksum);
        assert_eq!(
            super::decode_grid_superblock(2, &bad_null_root_checksum),
            None
        );

        let mut valid_null_root = valid_sector;
        valid_null_root.as_bytes_mut()[40..80].fill(0);
        valid_null_root.as_bytes_mut()[32..40].copy_from_slice(&1u64.to_le_bytes());
        resign_superblock(&mut valid_null_root);
        let decoded_null = super::decode_grid_superblock(2, &valid_null_root).unwrap();
        assert_eq!(decoded_null.checkpoint.user_root, None);
        assert_eq!(decoded_null.checkpoint.allocated_count, 1);

        let mut bad_null_root_zero_alloc = valid_null_root;
        bad_null_root_zero_alloc.as_bytes_mut()[32..40].copy_from_slice(&0u64.to_le_bytes());
        resign_superblock(&mut bad_null_root_zero_alloc);
        assert_eq!(
            super::decode_grid_superblock(2, &bad_null_root_zero_alloc),
            None
        );

        let mut bad_root_oob = valid_sector;
        bad_root_oob.as_bytes_mut()[40..48].copy_from_slice(&65u64.to_le_bytes());
        resign_superblock(&mut bad_root_oob);
        assert_eq!(super::decode_grid_superblock(2, &bad_root_oob), None);

        let mut bad_fs_ptr_zero = valid_sector;
        bad_fs_ptr_zero.as_bytes_mut()
            [super::SUPERBLOCK_FIXED_SIZE..super::SUPERBLOCK_FIXED_SIZE + 8]
            .copy_from_slice(&0u64.to_le_bytes());
        resign_superblock(&mut bad_fs_ptr_zero);
        assert_eq!(super::decode_grid_superblock(2, &bad_fs_ptr_zero), None);

        let mut bad_fs_ptr_oob = valid_sector;
        bad_fs_ptr_oob.as_bytes_mut()
            [super::SUPERBLOCK_FIXED_SIZE..super::SUPERBLOCK_FIXED_SIZE + 8]
            .copy_from_slice(&65u64.to_le_bytes());
        resign_superblock(&mut bad_fs_ptr_oob);
        assert_eq!(super::decode_grid_superblock(2, &bad_fs_ptr_oob), None);

        let mut bad_reserved = valid_sector;
        bad_reserved.as_bytes_mut()[super::SUPERBLOCK_FIXED_SIZE + super::BLOCK_POINTER_SIZE] = 1;
        resign_superblock(&mut bad_reserved);
        assert_eq!(super::decode_grid_superblock(2, &bad_reserved), None);

        let max_headroom_sb = super::GridSuperblock {
            sequence: 6,
            checkpoint: super::GridCheckpoint {
                block_count_max: 64,
                allocated_count: 63,
                user_root: Some(super::BlockPointer {
                    address: addr(64),
                    checksum: [0xEF; 32],
                }),
                free_set_pointers: vec![super::BlockPointer {
                    address: addr(63),
                    checksum: [0x12; 32],
                }],
            },
        };
        let max_headroom_sector = super::encode_grid_superblock(1, &max_headroom_sb);
        assert_eq!(
            super::decode_grid_superblock(1, &max_headroom_sector),
            Some(max_headroom_sb)
        );

        let max_fs_addr_sb = super::GridSuperblock {
            sequence: 6,
            checkpoint: super::GridCheckpoint {
                block_count_max: 64,
                allocated_count: 63,
                user_root: Some(super::BlockPointer {
                    address: addr(63),
                    checksum: [0xEF; 32],
                }),
                free_set_pointers: vec![super::BlockPointer {
                    address: addr(64),
                    checksum: [0x12; 32],
                }],
            },
        };
        let max_fs_addr_sector = super::encode_grid_superblock(1, &max_fs_addr_sb);
        assert_eq!(
            super::decode_grid_superblock(1, &max_fs_addr_sector),
            Some(max_fs_addr_sb)
        );

        let multi_sb = super::GridSuperblock {
            sequence: 2,
            checkpoint: super::GridCheckpoint {
                block_count_max: super::FREE_SET_CHUNK_BITS_MAX + 1,
                allocated_count: 2,
                user_root: None,
                free_set_pointers: vec![
                    super::BlockPointer {
                        address: addr(1),
                        checksum: [0x11; 32],
                    },
                    super::BlockPointer {
                        address: addr(2),
                        checksum: [0x22; 32],
                    },
                ],
            },
        };
        let encoded_multi = super::encode_grid_superblock(0, &multi_sb);
        let second_offset = super::SUPERBLOCK_FIXED_SIZE + super::BLOCK_POINTER_SIZE;
        assert_eq!(
            &encoded_multi.as_bytes()[second_offset..second_offset + 8],
            &2u64.to_le_bytes()
        );
        assert_eq!(
            super::decode_grid_superblock(0, &encoded_multi),
            Some(multi_sb)
        );
        let mut dup_fs_ptr = encoded_multi;
        dup_fs_ptr.as_bytes_mut()[second_offset..second_offset + 8]
            .copy_from_slice(&1u64.to_le_bytes());
        resign_superblock(&mut dup_fs_ptr);
        assert_eq!(super::decode_grid_superblock(0, &dup_fs_ptr), None);
    }

    #[test]
    fn grid_cow_allocation_deferred_release_headroom_and_error_paths() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 6u64;
        let mut grid = super::Grid::open(super::sim::SimStorage::new(), file, capacity).unwrap();
        assert_eq!(grid.sequence(), 1);
        assert_eq!(grid.block_count_max(), capacity);
        assert_eq!(grid.user_root(), None);
        assert_eq!(grid.free_set().allocated_count(), 1);
        assert_eq!(grid.free_set_pointers().len(), 1);

        let mut ptrs = Vec::new();
        for idx in 0..4u8 {
            let payload = vec![idx + 10; 100 + usize::from(idx) * 1024];
            let ptr = grid
                .write_block(super::UserBlockKind::TableData, &payload)
                .unwrap();
            assert_eq!(
                grid.read_block(ptr, super::UserBlockKind::TableData)
                    .unwrap(),
                payload
            );
            ptrs.push((ptr, payload));
        }

        assert_eq!(
            grid.write_block(super::UserBlockKind::TableData, b"full"),
            Err(super::GridWriteError::NoSpace)
        );

        let seq2 = grid.checkpoint(Some(ptrs[0].0)).unwrap();
        assert_eq!(seq2, 2);
        assert_eq!(grid.user_root(), Some(ptrs[0].0));
        assert_eq!(grid.free_set().allocated_count(), 5);

        grid.release_block(ptrs[1].0.address);
        grid.release_block(ptrs[2].0.address);
        assert_eq!(
            grid.write_block(super::UserBlockKind::Filter, b"blocked"),
            Err(super::GridWriteError::NoSpace)
        );
        assert_eq!(
            grid.read_block(ptrs[1].0, super::UserBlockKind::TableData)
                .unwrap(),
            ptrs[1].1
        );

        let seq3 = grid.checkpoint(Some(ptrs[3].0)).unwrap();
        assert_eq!(seq3, 3);
        assert_eq!(grid.free_set().allocated_count(), 3);
        assert_eq!(grid.free_set().pending_release_count(), 0);

        let reused1 = grid
            .write_block(super::UserBlockKind::Filter, b"reused-1")
            .unwrap();
        let reused2 = grid
            .write_block(super::UserBlockKind::Forest, b"reused-2")
            .unwrap();
        assert_ne!(reused1.address, reused2.address);
        grid.checkpoint(Some(reused2)).unwrap();

        let disk = grid.storage().reboot();
        assert_eq!(
            super::Grid::open(disk.clone(), file, capacity + 1).unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::CapacityMismatch)
        );

        let reopened = super::Grid::open(disk, file, capacity).unwrap();
        assert_eq!(reopened.sequence(), 4);
        assert_eq!(reopened.user_root(), Some(reused2));
        assert_eq!(
            reopened
                .read_block(reused1, super::UserBlockKind::Filter)
                .unwrap(),
            b"reused-1"
        );
        assert_eq!(
            reopened
                .read_block(reused2, super::UserBlockKind::Forest)
                .unwrap(),
            b"reused-2"
        );
        assert_eq!(
            reopened.read_block(
                super::BlockPointer {
                    address: addr(capacity + 1),
                    checksum: [0; 32],
                },
                super::UserBlockKind::Filter,
            ),
            Err(super::GridError::Corrupt(
                super::GridCorruptReason::AddressOutOfBounds
            ))
        );

        let trunc_grid = super::Grid::open(reopened.storage().reboot(), file, capacity).unwrap();
        trunc_grid.storage().truncate_durable(
            file,
            (super::block_start_sector(reused2.address) as usize) * crate::storage::SECTOR_SIZE
                + crate::storage::SECTOR_SIZE,
        );
        assert_eq!(
            trunc_grid.read_block(reused2, super::UserBlockKind::Forest),
            Err(super::GridError::Corrupt(
                super::GridCorruptReason::BlockTruncated
            ))
        );

        let non_empty_without_sb = super::sim::SimStorage::new();
        non_empty_without_sb.write_raw_durable(file, 0, &[0u8; 64]);
        assert_eq!(
            super::Grid::open(non_empty_without_sb, file, capacity).unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::Superblock)
        );
    }

    #[test]
    fn grid_open_rejects_inconsistent_free_set_pointers_and_user_root() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 8u64;
        let mut grid = super::Grid::open(super::sim::SimStorage::new(), file, capacity).unwrap();
        let p1 = grid
            .write_block(super::UserBlockKind::Manifest, b"root")
            .unwrap();
        grid.checkpoint(Some(p1)).unwrap();

        let disk_bad_fs = grid.storage().reboot();
        let fs_addr = grid.free_set_pointers()[0].address;
        let mut empty_fs = super::FreeSet::new(capacity);
        let a_other = empty_fs.acquire().unwrap();
        assert_ne!(a_other, fs_addr);
        empty_fs.commit_working();
        let forged_chunks = empty_fs.encode_checkpoint();
        let (forged_block, forged_ptr) =
            super::encode_block(super::BlockKind::FreeSet, fs_addr, &forged_chunks[0]);
        disk_bad_fs.write_raw_durable(
            file,
            (super::block_start_sector(fs_addr) as usize) * crate::storage::SECTOR_SIZE,
            forged_block.as_bytes(),
        );
        let forged_sb = super::GridSuperblock {
            sequence: 10,
            checkpoint: super::GridCheckpoint {
                block_count_max: capacity,
                allocated_count: 1,
                user_root: None,
                free_set_pointers: vec![forged_ptr],
            },
        };
        let sb_sector = super::encode_grid_superblock(0, &forged_sb);
        disk_bad_fs.write_raw_durable(file, 0, sb_sector.as_bytes());
        assert_eq!(
            super::Grid::open(disk_bad_fs, file, capacity).unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::FreeSet)
        );

        let disk_bad_root = grid.storage().reboot();
        let mut two_alloc_fs = super::FreeSet::new(capacity);
        for _ in 0..capacity {
            two_alloc_fs.acquire().unwrap();
        }
        let unalloc_root_addr = if fs_addr == addr(1) { addr(2) } else { addr(1) };
        let other_alloc_addr = if fs_addr != addr(3) && unalloc_root_addr != addr(3) {
            addr(3)
        } else {
            addr(4)
        };
        for raw in 1..=capacity {
            let candidate = addr(raw);
            if candidate != fs_addr && candidate != other_alloc_addr {
                two_alloc_fs.release(candidate);
            }
        }
        two_alloc_fs.commit_working();
        let chunks = two_alloc_fs.encode_checkpoint();
        let (fs_block, fs_ptr) =
            super::encode_block(super::BlockKind::FreeSet, fs_addr, &chunks[0]);
        disk_bad_root.write_raw_durable(
            file,
            (super::block_start_sector(fs_addr) as usize) * crate::storage::SECTOR_SIZE,
            fs_block.as_bytes(),
        );
        let sb_bad_root = super::GridSuperblock {
            sequence: 11,
            checkpoint: super::GridCheckpoint {
                block_count_max: capacity,
                allocated_count: 2,
                user_root: Some(super::BlockPointer {
                    address: unalloc_root_addr,
                    checksum: [0x99; 32],
                }),
                free_set_pointers: vec![fs_ptr],
            },
        };
        let sb_sector = super::encode_grid_superblock(2, &sb_bad_root);
        disk_bad_root.write_raw_durable(
            file,
            2 * crate::storage::SECTOR_SIZE,
            sb_sector.as_bytes(),
        );
        assert_eq!(
            super::Grid::open(disk_bad_root, file, capacity).unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::FreeSet)
        );
    }

    #[test]
    fn grid_open_rejects_divergent_mirrors_and_does_not_heal_before_validating_free_set() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 16u64;
        let mut grid =
            super::Grid::open(super::sim::SimStorage::with_trace(), file, capacity).unwrap();
        let p1 = grid
            .write_block(super::UserBlockKind::TableData, b"v1")
            .unwrap();
        let p2 = grid
            .write_block(super::UserBlockKind::TableData, b"v2")
            .unwrap();
        grid.checkpoint(Some(p1)).unwrap();

        let divergent_disk = grid.storage().reboot();
        let forged_mirror1 = super::GridSuperblock {
            sequence: 2,
            checkpoint: super::GridCheckpoint {
                block_count_max: capacity,
                allocated_count: grid.free_set().committed_count(),
                user_root: Some(p2),
                free_set_pointers: grid.free_set_pointers().to_vec(),
            },
        };
        let mirror1_sector = super::encode_grid_superblock(1, &forged_mirror1);
        divergent_disk.write_raw_durable(
            file,
            crate::storage::SECTOR_SIZE,
            mirror1_sector.as_bytes(),
        );
        assert_eq!(
            super::Grid::open(divergent_disk.clone(), file, capacity).unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::Superblock)
        );
        assert!(divergent_disk.ops().is_empty());

        let corrupt_fs_disk = grid.storage().reboot();
        corrupt_fs_disk.corrupt_bit(file, crate::storage::SECTOR_SIZE, 0);
        corrupt_fs_disk.corrupt_block_bit(
            file,
            grid.free_set_pointers()[0].address,
            super::BLOCK_HEADER_SIZE + 3,
            1,
        );
        assert_eq!(
            super::Grid::open(corrupt_fs_disk.clone(), file, capacity).unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::BlockChecksumMismatch)
        );
        assert!(corrupt_fs_disk.ops().is_empty());
    }

    #[test]
    fn grid_checkpoint_failure_before_superblock_stays_ready_and_during_superblock_requires_recovery()
     {
        let file = crate::storage::FileId::Reorg;
        let capacity = 8u64;
        let mut grid = super::Grid::open(super::sim::SimStorage::new(), file, capacity).unwrap();
        let p1 = grid
            .write_block(super::UserBlockKind::TableData, b"first")
            .unwrap();
        grid.checkpoint(Some(p1)).unwrap();
        let p2 = grid
            .write_block(super::UserBlockKind::TableData, b"second")
            .unwrap();

        grid.storage()
            .set_fail_at(0, std::io::ErrorKind::StorageFull);
        assert!(matches!(
            grid.checkpoint(Some(p2)),
            Err(super::GridCheckpointError::Io(_))
        ));
        grid.storage().clear_fail();
        assert!(!grid.needs_recovery());
        assert_eq!(grid.sequence(), 2);
        let seq3 = grid.checkpoint(Some(p2)).unwrap();
        assert_eq!(seq3, 3);
        assert_eq!(grid.user_root(), Some(p2));

        let p3 = grid
            .write_block(super::UserBlockKind::TableData, b"third")
            .unwrap();
        grid.storage()
            .set_fail_at(4, std::io::ErrorKind::StorageFull);
        assert!(matches!(
            grid.checkpoint(Some(p3)),
            Err(super::GridCheckpointError::Io(_))
        ));
        grid.storage().clear_fail();
        assert!(grid.needs_recovery());
        assert_eq!(
            grid.write_block(super::UserBlockKind::TableData, b"blocked"),
            Err(super::GridWriteError::NeedsRecovery)
        );
        assert_eq!(
            grid.checkpoint(None),
            Err(super::GridCheckpointError::NeedsRecovery)
        );

        let recovered = super::Grid::open(grid.into_storage(), file, capacity).unwrap();
        assert!(!recovered.needs_recovery());
        assert_eq!(recovered.sequence(), 4);
        assert_eq!(recovered.user_root(), Some(p3));
        assert_eq!(
            recovered
                .read_block(p3, super::UserBlockKind::TableData)
                .unwrap(),
            b"third"
        );
    }

    #[test]
    #[should_panic]
    fn grid_checkpoint_rejects_free_set_pointer_as_user_root() {
        let file = crate::storage::FileId::Reorg;
        let mut grid = super::Grid::open(super::sim::SimStorage::new(), file, 8).unwrap();
        let fs_ptr = grid.free_set_pointers()[0];
        let _ = grid.checkpoint(Some(fs_ptr));
    }

    #[test]
    fn grid_release_rejects_free_set_block() {
        let file = crate::storage::FileId::Reorg;
        let mut grid = super::Grid::open(super::sim::SimStorage::new(), file, 8).unwrap();
        let free_set_address = grid.free_set_pointers()[0].address;
        let released = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            grid.release_block(free_set_address);
        }));
        assert!(released.is_err());
    }

    #[test]
    fn mirrored_superblock_survives_bitrot_and_heals_damaged_mirror() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 16u64;
        let mut grid =
            super::Grid::open(super::sim::SimStorage::with_trace(), file, capacity).unwrap();
        let p1 = grid
            .write_block(super::UserBlockKind::TableData, b"v1")
            .unwrap();
        grid.checkpoint(Some(p1)).unwrap();
        let p2 = grid
            .write_block(super::UserBlockKind::TableData, b"v2")
            .unwrap();
        grid.checkpoint(Some(p2)).unwrap();
        assert_eq!(grid.sequence(), 3);

        let damaged_m0 = grid.storage().reboot();
        damaged_m0.corrupt_bit(file, 2 * crate::storage::SECTOR_SIZE, 0);
        let healed = super::Grid::open(damaged_m0, file, capacity).unwrap();
        assert_eq!(healed.sequence(), 3);
        assert_eq!(healed.user_root(), Some(p2));

        let verify_slot0_untouched = healed.storage().reboot();
        verify_slot0_untouched.corrupt_bit(file, 2 * crate::storage::SECTOR_SIZE, 0);
        verify_slot0_untouched.corrupt_bit(file, 3 * crate::storage::SECTOR_SIZE, 0);
        let slot0_still_prev = super::Grid::open(verify_slot0_untouched, file, capacity).unwrap();
        assert_eq!(slot0_still_prev.sequence(), 2);
        assert_eq!(slot0_still_prev.user_root(), Some(p1));

        let clean_reopen = super::Grid::open(healed.storage().reboot(), file, capacity).unwrap();
        assert!(clean_reopen.storage().ops().is_empty());

        let destroy_m1 = healed.storage().reboot();
        destroy_m1.corrupt_bit(file, 3 * crate::storage::SECTOR_SIZE, 0);
        let healed_m1 = super::Grid::open(destroy_m1, file, capacity).unwrap();
        assert_eq!(healed_m1.sequence(), 3);
        assert_eq!(healed_m1.user_root(), Some(p2));

        let verify_m1_healed = healed_m1.storage().reboot();
        verify_m1_healed.corrupt_bit(file, 2 * crate::storage::SECTOR_SIZE, 0);
        let from_healed_m1 = super::Grid::open(verify_m1_healed, file, capacity).unwrap();
        assert_eq!(from_healed_m1.sequence(), 3);
        assert_eq!(from_healed_m1.user_root(), Some(p2));

        let fallback_disk = grid.storage().reboot();
        fallback_disk.corrupt_bit(file, 2 * crate::storage::SECTOR_SIZE, 0);
        fallback_disk.corrupt_bit(file, 3 * crate::storage::SECTOR_SIZE, 0);
        let fallback = super::Grid::open(fallback_disk, file, capacity).unwrap();
        assert_eq!(fallback.sequence(), 2);
        assert_eq!(fallback.user_root(), Some(p1));
        assert_eq!(
            fallback
                .read_block(p1, super::UserBlockKind::TableData)
                .unwrap(),
            b"v1"
        );

        let damaged_slot0_m0 = grid.storage().reboot();
        damaged_slot0_m0.corrupt_bit(file, 2 * crate::storage::SECTOR_SIZE, 0);
        damaged_slot0_m0.corrupt_bit(file, 3 * crate::storage::SECTOR_SIZE, 0);
        damaged_slot0_m0.corrupt_bit(file, 0, 0);
        let slot0_healed = super::Grid::open(damaged_slot0_m0, file, capacity).unwrap();
        assert_eq!(slot0_healed.sequence(), 2);
        let destroy_slot0_m1 = slot0_healed.storage().reboot();
        destroy_slot0_m1.corrupt_bit(file, crate::storage::SECTOR_SIZE, 0);
        let from_healed_slot0 = super::Grid::open(destroy_slot0_m1, file, capacity).unwrap();
        assert_eq!(from_healed_slot0.sequence(), 2);

        let all_corrupt = grid.storage().reboot();
        for copy in 0..super::SUPERBLOCK_COPIES_COUNT {
            all_corrupt.corrupt_bit(file, copy * crate::storage::SECTOR_SIZE, 0);
        }
        assert_eq!(
            super::Grid::open(all_corrupt, file, capacity).unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::Superblock)
        );

        let io_fail = grid.storage().reboot();
        io_fail.set_fail_at(0, std::io::ErrorKind::PermissionDenied);
        let io_err = super::Grid::open(io_fail, file, capacity).unwrap_err();
        assert!(matches!(io_err, super::GridError::Io(_)));
        assert!(io_err.to_string().contains("read:"), "{io_err}");
    }

    #[test]
    fn crash_at_every_op_and_torn_byte_during_checkpoint_is_atomic() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 16u64;
        let mut grid =
            super::Grid::open(super::sim::SimStorage::with_trace(), file, capacity).unwrap();
        let p1 = grid
            .write_block(super::UserBlockKind::Manifest, b"gen-1")
            .unwrap();
        let p2 = grid
            .write_block(super::UserBlockKind::TableData, &[0x22; 9000])
            .unwrap();
        grid.checkpoint(Some(p1)).unwrap();

        let before_disk = grid.storage().reboot();
        grid.storage().clear_trace();

        grid.release_block(p2.address);
        let p3 = grid
            .write_block(super::UserBlockKind::Filter, &[0x33; 12000])
            .unwrap();
        let p4 = grid
            .write_block(super::UserBlockKind::Forest, &[0x44; 4500])
            .unwrap();
        grid.checkpoint(Some(p3)).unwrap();

        let ops = grid.storage().ops();
        assert!(!ops.is_empty());

        let torn_offsets = [0usize, 1, 32, 64, 2048, 4064, 4095];
        for (op_index, op) in ops.iter().enumerate() {
            let crashed =
                super::sim::SimStorage::apply_recorded_prefix(&before_disk, &ops, op_index, None);
            let reopened = super::Grid::open(crashed, file, capacity).unwrap();
            assert!(reopened.sequence() == 2 || reopened.sequence() == 3);
            if reopened.sequence() == 2 {
                assert_eq!(reopened.user_root(), Some(p1));
                assert_eq!(reopened.free_set().allocated_count(), 3);
                assert_eq!(
                    reopened
                        .read_block(p1, super::UserBlockKind::Manifest)
                        .unwrap(),
                    b"gen-1"
                );
                assert_eq!(
                    reopened
                        .read_block(p2, super::UserBlockKind::TableData)
                        .unwrap(),
                    vec![0x22; 9000]
                );
            } else {
                assert_eq!(reopened.user_root(), Some(p3));
                assert_eq!(reopened.free_set().allocated_count(), 4);
                assert_eq!(
                    reopened
                        .read_block(p1, super::UserBlockKind::Manifest)
                        .unwrap(),
                    b"gen-1"
                );
                assert_eq!(
                    reopened
                        .read_block(p3, super::UserBlockKind::Filter)
                        .unwrap(),
                    vec![0x33; 12000]
                );
                assert_eq!(
                    reopened
                        .read_block(p4, super::UserBlockKind::Forest)
                        .unwrap(),
                    vec![0x44; 4500]
                );
            }

            if matches!(op, super::sim::RecordedOp::WriteSector { .. }) {
                for &limit in &torn_offsets {
                    let torn = super::sim::SimStorage::apply_recorded_prefix(
                        &before_disk,
                        &ops,
                        op_index,
                        Some(limit),
                    );
                    let reopened = super::Grid::open(torn, file, capacity).unwrap();
                    assert!(reopened.sequence() == 2 || reopened.sequence() == 3);
                    if reopened.sequence() == 2 {
                        assert_eq!(reopened.free_set().allocated_count(), 3);
                        assert_eq!(
                            reopened
                                .read_block(p2, super::UserBlockKind::TableData)
                                .unwrap(),
                            vec![0x22; 9000]
                        );
                    } else {
                        assert_eq!(reopened.free_set().allocated_count(), 4);
                        assert_eq!(
                            reopened
                                .read_block(p3, super::UserBlockKind::Filter)
                                .unwrap(),
                            vec![0x33; 12000]
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn bitrot_misdirected_writes_and_phantom_writes_are_detected() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 16u64;
        let mut grid = super::Grid::open(super::sim::SimStorage::new(), file, capacity).unwrap();
        let pa = grid
            .write_block(super::UserBlockKind::TableData, b"block-A")
            .unwrap();
        let pb = grid
            .write_block(super::UserBlockKind::TableData, b"block-B")
            .unwrap();
        grid.checkpoint(Some(pa)).unwrap();

        let bitrot_disk = grid.storage().reboot();
        bitrot_disk.corrupt_block_bit(file, pa.address, super::BLOCK_HEADER_SIZE + 2, 3);
        let bitrot_grid = super::Grid::open(bitrot_disk, file, capacity).unwrap();
        assert_eq!(
            bitrot_grid.read_block(pa, super::UserBlockKind::TableData),
            Err(super::GridError::Corrupt(
                super::GridCorruptReason::BlockChecksumMismatch
            ))
        );

        let misdirected_disk = grid.storage().reboot();
        misdirected_disk.copy_block(file, pb.address, pa.address);
        let misdirected_grid = super::Grid::open(misdirected_disk, file, capacity).unwrap();
        assert_eq!(
            misdirected_grid.read_block(pa, super::UserBlockKind::TableData),
            Err(super::GridError::Corrupt(
                super::GridCorruptReason::BlockAddressMismatch
            ))
        );

        let fs_bitrot_disk = grid.storage().reboot();
        let fs_addr = grid.free_set_pointers()[0].address;
        fs_bitrot_disk.corrupt_block_bit(file, fs_addr, super::BLOCK_HEADER_SIZE + 5, 1);
        assert_eq!(
            super::Grid::open(fs_bitrot_disk, file, capacity).unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::BlockChecksumMismatch)
        );

        let addr_a = pa.address;
        grid.release_block(addr_a);
        grid.checkpoint(Some(pb)).unwrap();
        let mut reused_a = None;
        for step in 0..capacity {
            let payload = format!("fresh-{step}");
            let ptr = grid
                .write_block(super::UserBlockKind::TableData, payload.as_bytes())
                .unwrap();
            if ptr.address == addr_a {
                reused_a = Some(ptr);
                break;
            }
        }
        let reused_ptr = reused_a.unwrap();
        assert_ne!(reused_ptr.checksum, pa.checksum);
        assert_eq!(
            grid.read_block(pa, super::UserBlockKind::TableData),
            Err(super::GridError::Corrupt(
                super::GridCorruptReason::BlockChecksumMismatch
            ))
        );

        grid.storage().set_phantom_next_write();
        let phantom_ptr = grid
            .write_block(super::UserBlockKind::TableData, b"phantom-lost")
            .unwrap();
        assert!(matches!(
            grid.read_block(phantom_ptr, super::UserBlockKind::TableData),
            Err(super::GridError::Corrupt(_))
        ));

        grid.storage().set_misdirect_next_write(999);
        let misdir_ptr = grid
            .write_block(super::UserBlockKind::TableData, b"misdirected-live")
            .unwrap();
        assert!(matches!(
            grid.read_block(misdir_ptr, super::UserBlockKind::TableData),
            Err(super::GridError::Corrupt(_))
        ));
    }

    #[test]
    fn scrubber_runs_bounded_tours_and_reports_corrupt_and_io_faults() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 16u64;
        let mut grid = super::Grid::open(super::sim::SimStorage::new(), file, capacity).unwrap();
        let mut targets = Vec::new();
        for i in 0..5u8 {
            let ptr = grid
                .write_block(super::UserBlockKind::TableData, &[i; 256])
                .unwrap();
            targets.push(ptr);
        }
        grid.checkpoint(Some(targets[0])).unwrap();

        let mut scrubber = super::Scrubber::new(2);
        let mut faults = Vec::new();
        let r1 = scrubber.step(&grid, &targets, &mut faults);
        assert_eq!(r1.blocks_checked, 2);
        assert_eq!(r1.blocks_corrupt, 0);
        assert_eq!(r1.io_errors, 0);
        assert!(!r1.completed_tour);
        assert_eq!(scrubber.tours_completed(), 0);
        assert_eq!(scrubber.total_blocks_checked(), 2);

        let r2 = scrubber.step(&grid, &targets, &mut faults);
        assert_eq!(r2.blocks_checked, 2);
        assert!(!r2.completed_tour);

        let r3 = scrubber.step(&grid, &targets, &mut faults);
        assert_eq!(r3.blocks_checked, 2);
        assert!(r3.completed_tour);
        assert_eq!(scrubber.tours_completed(), 1);
        assert_eq!(scrubber.total_blocks_checked(), 6);
        assert!(faults.is_empty());

        let mut shrink_scrubber = super::Scrubber::new(2);
        let _ = shrink_scrubber.step(&grid, &targets, &mut faults);
        let _ = shrink_scrubber.step(&grid, &targets, &mut faults);
        let r_shrunk = shrink_scrubber.step(&grid, &targets[..1], &mut faults);
        assert_eq!(r_shrunk.blocks_checked, 2);
        assert!(r_shrunk.completed_tour);
        assert_eq!(shrink_scrubber.tours_completed(), 1);

        let mut bad_targets = targets.clone();
        bad_targets.push(grid.free_set_pointers()[0]);
        let disk = grid.storage().reboot();
        disk.corrupt_block_bit(file, targets[2].address, super::BLOCK_HEADER_SIZE, 0);
        let corrupt_grid = super::Grid::open(disk, file, capacity).unwrap();
        let mut fault_scrubber = super::Scrubber::new(16);
        faults.clear();
        let report = fault_scrubber.step(&corrupt_grid, &bad_targets, &mut faults);
        assert_eq!(report.blocks_checked, 7);
        assert_eq!(report.blocks_corrupt, 2);
        assert_eq!(report.io_errors, 0);
        assert!(report.completed_tour);
        assert_eq!(
            faults,
            vec![
                super::ScrubFault::Corrupt {
                    pointer: targets[2],
                    reason: super::GridCorruptReason::BlockChecksumMismatch,
                },
                super::ScrubFault::Corrupt {
                    pointer: grid.free_set_pointers()[0],
                    reason: super::GridCorruptReason::BlockKindMismatch,
                },
            ]
        );

        let fs_corrupt_disk = grid.storage().reboot();
        let fs_ptr = grid.free_set_pointers()[0];
        let mut fs_scrubber = super::Scrubber::new(16);
        let fs_grid = super::Grid::open(fs_corrupt_disk, file, capacity).unwrap();
        fs_grid
            .storage()
            .corrupt_block_bit(file, fs_ptr.address, super::BLOCK_HEADER_SIZE + 1, 2);
        faults.clear();
        let fs_report = fs_scrubber.step(&fs_grid, &[], &mut faults);
        assert_eq!(fs_report.blocks_checked, 1);
        assert_eq!(fs_report.blocks_corrupt, 1);
        assert_eq!(
            faults,
            vec![super::ScrubFault::Corrupt {
                pointer: fs_ptr,
                reason: super::GridCorruptReason::BlockChecksumMismatch,
            }]
        );

        grid.storage().set_fail_at(0, std::io::ErrorKind::Other);
        let mut io_scrubber = super::Scrubber::new(2);
        faults.clear();
        let io_report = io_scrubber.step(&grid, &targets, &mut faults);
        assert_eq!(io_report.blocks_checked, 2);
        assert_eq!(io_report.blocks_corrupt, 0);
        assert_eq!(io_report.io_errors, 2);
        assert_eq!(faults.len(), 2);
        assert!(matches!(faults[0], super::ScrubFault::Io { .. }));
        grid.storage().clear_fail();
    }

    #[test]
    fn vopr_deterministic_simulation_has_zero_leaks_across_faults() {
        let file = crate::storage::FileId::Reorg;
        for seed_index in 1..=6u64 {
            let mut rng = seed_index.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let capacity = 10 + (next_rng(&mut rng) % 14);
            let mut grid =
                super::Grid::open(super::sim::SimStorage::new(), file, capacity).unwrap();
            let mut model = super::sim::ReferenceModel::new();
            let mut scrubber = super::Scrubber::new(3);
            let mut faults = Vec::new();

            for step in 0..80u64 {
                let roll = next_rng(&mut rng) % 100;
                if roll < 38 {
                    let kind = match next_rng(&mut rng) % 5 {
                        0 => super::UserBlockKind::Manifest,
                        1 => super::UserBlockKind::TableIndex,
                        2 => super::UserBlockKind::TableData,
                        3 => super::UserBlockKind::Filter,
                        _ => super::UserBlockKind::Forest,
                    };
                    let len = match next_rng(&mut rng) % 6 {
                        0 => 0,
                        1 => 1,
                        2 => 64,
                        3 => 4032,
                        4 => 8193,
                        _ => (next_rng(&mut rng) as usize % 20_000) + 1,
                    };
                    let byte = (next_rng(&mut rng) & 0xff) as u8;
                    let mut payload = vec![byte; len];
                    if !payload.is_empty() {
                        payload[0] = (step & 0xff) as u8;
                    }
                    let inject_io = next_rng(&mut rng).is_multiple_of(19);
                    if inject_io {
                        let io_kind = if next_rng(&mut rng).is_multiple_of(2) {
                            std::io::ErrorKind::StorageFull
                        } else {
                            std::io::ErrorKind::Other
                        };
                        grid.storage().set_fail_at(0, io_kind);
                    }
                    let alloc_before = grid.free_set().allocated_count();
                    let write_result = grid.write_block(kind, &payload);
                    grid.storage().clear_fail();
                    match write_result {
                        Ok(ptr) => {
                            assert!(!model.durable_blocks.contains_key(&ptr.address));
                            assert!(!model.working_blocks.contains_key(&ptr.address));
                            assert!(!model.working_released.contains(&ptr.address));
                            assert_eq!(grid.read_block(ptr, kind).unwrap(), payload);
                            model
                                .working_blocks
                                .insert(ptr.address, (kind, ptr, payload));
                        }
                        Err(super::GridWriteError::NoSpace) => {
                            assert!(
                                grid.free_set().available_count()
                                    <= grid.free_set().chunk_count() as u64
                            );
                        }
                        Err(super::GridWriteError::Io(_)) => {
                            assert!(inject_io);
                            assert_eq!(grid.free_set().allocated_count(), alloc_before);
                        }
                        Err(super::GridWriteError::NeedsRecovery) => {
                            panic!("unexpected needs_recovery on write");
                        }
                    }
                } else if roll < 58 && !model.working_blocks.is_empty() {
                    let pick = (next_rng(&mut rng) as usize) % model.working_blocks.len();
                    let addr = *model.working_blocks.keys().nth(pick).unwrap();
                    grid.release_block(addr);
                    model.working_blocks.remove(&addr);
                    model.working_released.insert(addr);
                    assert!(!grid.free_set().is_allocated(addr));
                } else if roll < 76 {
                    let root = if model.working_blocks.is_empty()
                        || next_rng(&mut rng).is_multiple_of(4)
                    {
                        None
                    } else {
                        let pick = (next_rng(&mut rng) as usize) % model.working_blocks.len();
                        model
                            .working_blocks
                            .values()
                            .nth(pick)
                            .map(|&(_, ptr, _)| ptr)
                    };
                    let inject_io = next_rng(&mut rng).is_multiple_of(6);
                    if inject_io {
                        let fail_at = (next_rng(&mut rng) % 6) as usize;
                        let io_kind = if next_rng(&mut rng).is_multiple_of(2) {
                            std::io::ErrorKind::StorageFull
                        } else {
                            std::io::ErrorKind::Other
                        };
                        grid.storage().set_fail_at(fail_at, io_kind);
                    }
                    let prev_seq = model.durable_sequence;
                    let prev_root = model.durable_root;
                    let prev_blocks = model.durable_blocks.clone();
                    let next_blocks = model.working_blocks.clone();
                    match grid.checkpoint(root) {
                        Ok(seq) => {
                            grid.storage().clear_fail();
                            assert_eq!(seq, prev_seq + 1);
                            model.durable_sequence = seq;
                            model.durable_root = root;
                            model.durable_blocks = next_blocks;
                            model.working_released.clear();
                            model.verify_grid_matches_durable(&grid);
                        }
                        Err(super::GridCheckpointError::Io(_)) => {
                            assert!(inject_io);
                            let crashed = grid.storage().reboot();
                            let reopened = super::Grid::open(crashed, file, capacity).unwrap();
                            if reopened.sequence() == prev_seq + 1 {
                                model.durable_sequence = prev_seq + 1;
                                model.durable_root = root;
                                model.durable_blocks = next_blocks;
                            } else {
                                assert_eq!(reopened.sequence(), prev_seq);
                                model.durable_sequence = prev_seq;
                                model.durable_root = prev_root;
                                model.durable_blocks = prev_blocks;
                            }
                            model.working_blocks = model.durable_blocks.clone();
                            model.working_released.clear();
                            model.verify_grid_matches_durable(&reopened);
                            grid = reopened;
                        }
                        Err(super::GridCheckpointError::NeedsRecovery) => {
                            panic!("unexpected needs_recovery before checkpoint");
                        }
                    }
                } else if roll < 88 {
                    let pending = grid.storage().pending_count(file);
                    let flush_mask = next_rng(&mut rng);
                    let torn = if pending > 0 {
                        let torn_index = (next_rng(&mut rng) as usize) % pending;
                        let limit = (next_rng(&mut rng) as usize) % crate::storage::SECTOR_SIZE;
                        Some((torn_index, limit))
                    } else {
                        None
                    };
                    let crashed = grid.storage().crash_with_faults(file, flush_mask, torn);
                    let reopened = super::Grid::open(crashed, file, capacity).unwrap();
                    model.working_blocks = model.durable_blocks.clone();
                    model.working_released.clear();
                    model.verify_grid_matches_durable(&reopened);
                    grid = reopened;
                } else if roll < 94 {
                    grid.rollback();
                    model.working_blocks = model.durable_blocks.clone();
                    model.working_released.clear();
                    model.verify_grid_matches_durable(&grid);
                } else {
                    let targets: Vec<super::BlockPointer> = model
                        .working_blocks
                        .values()
                        .map(|&(_, ptr, _)| ptr)
                        .collect();
                    faults.clear();
                    let report = scrubber.step(&grid, &targets, &mut faults);
                    assert_eq!(report.blocks_corrupt, 0);
                    assert_eq!(report.io_errors, 0);
                    assert!(faults.is_empty());
                }
            }

            let final_disk = grid.storage().reboot();
            let final_grid = super::Grid::open(final_disk, file, capacity).unwrap();
            model.verify_grid_matches_durable(&final_grid);
        }
    }

    #[test]
    fn posix_storage_grid_roundtrips_and_recovers() {
        let dir = std::env::temp_dir().join(format!("elo-grid-posix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = crate::storage::FileId::Reorg;
        let capacity = 16u64;

        let expected_payload: Vec<u8> = (0..10_000).map(|i| ((i * 17 + 3) & 0xff) as u8).collect();
        let saved_pointer;
        {
            let storage = crate::storage::PosixStorage::open(&dir).unwrap();
            let mut grid = super::Grid::open(storage, file, capacity).unwrap();
            let ptr = grid
                .write_block(super::UserBlockKind::TableData, &expected_payload)
                .unwrap();
            grid.checkpoint(Some(ptr)).unwrap();
            saved_pointer = ptr;
            let mut scrubber = super::Scrubber::new(4);
            let mut faults = Vec::new();
            let report = scrubber.step(&grid, &[ptr], &mut faults);
            assert_eq!(report.blocks_checked, 2);
            assert_eq!(report.blocks_corrupt, 0);
            assert!(report.completed_tour);
        }

        {
            let storage = crate::storage::PosixStorage::open(&dir).unwrap();
            let grid = super::Grid::open(storage, file, capacity).unwrap();
            assert_eq!(grid.sequence(), 2);
            assert_eq!(grid.user_root(), Some(saved_pointer));
            assert_eq!(
                grid.read_block(saved_pointer, super::UserBlockKind::TableData)
                    .unwrap(),
                expected_payload
            );
        }

        {
            let mut storage = crate::storage::PosixStorage::open(&dir).unwrap();
            let mut ext = super::ExternalGrid::new_empty(crate::storage::FileId::UtxoGrid, 16);
            let empty_ptr = ext
                .write_block(&mut storage, super::UserBlockKind::Manifest, &[])
                .unwrap();
            let full_payload: Vec<u8> = (0..super::BLOCK_PAYLOAD_MAX)
                .map(|i| ((i * 37 + 19) & 0xff) as u8)
                .collect();
            let full_ptr = ext
                .write_block(&mut storage, super::UserBlockKind::TableData, &full_payload)
                .unwrap();
            let prepared = ext
                .prepare_checkpoint(&mut storage, Some(full_ptr))
                .unwrap();
            let checkpoint = prepared.checkpoint().clone();
            ext.finish_checkpoint(prepared);

            let reopened =
                super::ExternalGrid::open(&storage, crate::storage::FileId::UtxoGrid, &checkpoint)
                    .unwrap();
            assert_eq!(
                reopened
                    .read_block(&storage, empty_ptr, super::UserBlockKind::Manifest)
                    .unwrap(),
                Vec::<u8>::new()
            );
            assert_eq!(
                reopened
                    .read_block(&storage, full_ptr, super::UserBlockKind::TableData)
                    .unwrap(),
                full_payload
            );
            let reader = reopened.block_reader(&storage).unwrap();
            assert_eq!(
                reader
                    .read_block(empty_ptr, super::UserBlockKind::Manifest)
                    .unwrap(),
                Vec::<u8>::new()
            );
            assert_eq!(
                reader
                    .read_block(full_ptr, super::UserBlockKind::TableData)
                    .unwrap(),
                full_payload
            );
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn grid_error_and_corrupt_reason_displays_are_non_empty() {
        for reason in [
            super::GridCorruptReason::Superblock,
            super::GridCorruptReason::CapacityMismatch,
            super::GridCorruptReason::AddressOutOfBounds,
            super::GridCorruptReason::BlockTruncated,
            super::GridCorruptReason::BlockHeader,
            super::GridCorruptReason::BlockKindMismatch,
            super::GridCorruptReason::BlockAddressMismatch,
            super::GridCorruptReason::BlockPadding,
            super::GridCorruptReason::BlockChecksumMismatch,
            super::GridCorruptReason::FreeSet,
        ] {
            assert!(!reason.to_string().is_empty());
            let err = super::GridError::Corrupt(reason);
            assert!(err.to_string().contains(&reason.to_string()));
        }
        let io_err = crate::storage::StorageError::from_io(
            crate::storage::FileId::Reorg,
            crate::storage::Operation::Read,
            &std::io::Error::other("boom"),
        );
        let wrapped = super::GridError::from(io_err);
        assert_eq!(wrapped.to_string(), io_err.to_string());

        assert!(!super::GridWriteError::NoSpace.to_string().is_empty());
        assert!(!super::GridWriteError::NeedsRecovery.to_string().is_empty());
        assert_eq!(
            super::GridWriteError::from(io_err).to_string(),
            io_err.to_string()
        );

        assert!(
            !super::GridCheckpointError::NeedsRecovery
                .to_string()
                .is_empty()
        );
        assert_eq!(
            super::GridCheckpointError::from(io_err).to_string(),
            io_err.to_string()
        );
    }

    #[test]
    fn read_user_block_returns_kind_and_rejects_free_set_or_bitrot() {
        let file = crate::storage::FileId::Reorg;
        let capacity = 16u64;
        let mut grid = super::Grid::open(super::sim::SimStorage::new(), file, capacity).unwrap();
        let data_ptr = grid
            .write_block(super::UserBlockKind::TableData, b"table-data")
            .unwrap();
        let index_ptr = grid
            .write_block(super::UserBlockKind::TableIndex, b"table-index")
            .unwrap();
        grid.checkpoint(Some(data_ptr)).unwrap();

        assert_eq!(
            grid.read_user_block(data_ptr),
            Ok((super::UserBlockKind::TableData, b"table-data".to_vec()))
        );
        assert_eq!(
            grid.read_user_block(index_ptr),
            Ok((super::UserBlockKind::TableIndex, b"table-index".to_vec()))
        );
        let free_set_ptr = grid.free_set_pointers()[0];
        assert_eq!(
            grid.read_user_block(free_set_ptr),
            Err(super::GridError::Corrupt(
                super::GridCorruptReason::BlockKindMismatch
            ))
        );

        let corrupt_disk = grid.storage().reboot();
        corrupt_disk.corrupt_block_bit(file, data_ptr.address, super::BLOCK_HEADER_SIZE, 0);
        let corrupt_grid = super::Grid::open(corrupt_disk, file, capacity).unwrap();
        assert_eq!(
            corrupt_grid.read_user_block(data_ptr),
            Err(super::GridError::Corrupt(
                super::GridCorruptReason::BlockChecksumMismatch
            ))
        );
    }

    #[test]
    fn external_grid_open_headroom_release_rollback_and_reader_pointers() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 8;
        let chunks = super::free_set_chunk_count(capacity);
        let mut storage = super::sim::SimStorage::new();
        let mut grid = super::ExternalGrid::new_empty(file, capacity);

        let p1 = grid
            .write_block(&mut storage, super::UserBlockKind::TableData, b"block-1")
            .unwrap();
        let avail_after_write = grid.free_set().available_count();
        grid.rollback();
        assert_eq!(grid.free_set().available_count(), avail_after_write + 1);
        let p1_again = grid
            .write_block(&mut storage, super::UserBlockKind::TableData, b"block-1")
            .unwrap();
        assert_eq!(p1_again.address, p1.address);

        let p2 = grid
            .write_block(&mut storage, super::UserBlockKind::TableData, b"block-2")
            .unwrap();
        let prep1 = grid
            .prepare_checkpoint(&mut storage, Some(p1_again))
            .unwrap();
        let cp1 = prep1.checkpoint().clone();
        grid.finish_checkpoint(prep1);
        assert_eq!(cp1.allocated_count, (chunks + 2) as u64);

        let reader = grid.as_reader(&storage);
        assert_eq!(
            super::GridReader::free_set_pointers(&reader),
            cp1.free_set_pointers.as_slice()
        );

        grid.release_block(p2.address);
        let prep2 = grid
            .prepare_checkpoint(&mut storage, Some(p1_again))
            .unwrap();
        let cp2 = prep2.checkpoint().clone();
        grid.finish_checkpoint(prep2);
        assert_eq!(cp2.allocated_count, (chunks + 1) as u64);

        let mut full_storage = super::sim::SimStorage::new();
        let mut full_grid = super::ExternalGrid::new_empty(file, capacity);
        let max_user_blocks = capacity - (2 * chunks as u64);
        let mut last_ptr = None;
        for i in 0..max_user_blocks {
            last_ptr = Some(
                full_grid
                    .write_block(
                        &mut full_storage,
                        super::UserBlockKind::TableData,
                        &i.to_le_bytes(),
                    )
                    .unwrap(),
            );
        }
        assert_eq!(
            full_grid.write_block(
                &mut full_storage,
                super::UserBlockKind::TableData,
                b"overflow",
            ),
            Err(super::GridWriteError::NoSpace)
        );
        let prep_exact = full_grid
            .prepare_checkpoint(&mut full_storage, last_ptr)
            .unwrap();
        let cp_exact = prep_exact.checkpoint().clone();
        full_grid.finish_checkpoint(prep_exact);
        assert_eq!(cp_exact.allocated_count, capacity - chunks as u64);
        let reopened_exact = super::ExternalGrid::open(&full_storage, file, &cp_exact).unwrap();
        assert_eq!(reopened_exact.free_set().available_count(), chunks as u64);

        let mut max_root_fs = super::FreeSet::new(capacity);
        let max_addr = super::BlockAddress::new(capacity).unwrap();
        for idx in 0..chunks {
            max_root_fs.acquire_specific(super::BlockAddress::new((idx + 1) as u64).unwrap());
        }
        max_root_fs.acquire_specific(max_addr);
        max_root_fs.commit_working();
        let max_root_chunks = max_root_fs.encode_checkpoint();
        let mut max_root_storage = super::sim::SimStorage::new();
        let mut max_root_ptrs = Vec::new();
        for (idx, chunk) in max_root_chunks.iter().enumerate() {
            let addr = super::BlockAddress::new((idx + 1) as u64).unwrap();
            let (block, ptr) = super::encode_block(super::BlockKind::FreeSet, addr, chunk);
            crate::storage::Storage::write_aligned_bytes(
                &mut max_root_storage,
                file,
                super::block_start_sector(addr),
                &block,
            )
            .unwrap();
            max_root_ptrs.push(ptr);
        }
        let max_root_cp = super::GridCheckpoint {
            block_count_max: capacity,
            allocated_count: (chunks + 1) as u64,
            user_root: Some(super::BlockPointer {
                address: max_addr,
                checksum: [0xCD; 32],
            }),
            free_set_pointers: max_root_ptrs,
        };
        let reopened_max_root =
            super::ExternalGrid::open(&max_root_storage, file, &max_root_cp).unwrap();
        assert_eq!(reopened_max_root.user_root(), max_root_cp.user_root);

        let mut oob_root_cp = cp_exact.clone();
        oob_root_cp.user_root = Some(super::BlockPointer {
            address: super::BlockAddress::new(capacity + 1).unwrap(),
            checksum: [0xAB; 32],
        });
        assert_eq!(
            super::ExternalGrid::open(&full_storage, file, &oob_root_cp).unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::AddressOutOfBounds)
        );

        let mut aliased_root_cp = cp_exact.clone();
        aliased_root_cp.user_root = Some(cp_exact.free_set_pointers[0]);
        assert_eq!(
            super::ExternalGrid::open(&full_storage, file, &aliased_root_cp).unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::FreeSet)
        );

        let mut under_headroom = cp_exact.clone();
        let mut over_fs = super::FreeSet::new(capacity);
        for raw in 1..=(capacity - chunks as u64 + 1) {
            over_fs.acquire_specific(super::BlockAddress::new(raw).unwrap());
        }
        over_fs.commit_working();
        let chunk_data = over_fs.encode_checkpoint();
        let mut bad_ptrs = Vec::new();
        for (idx, chunk) in chunk_data.iter().enumerate() {
            let addr = super::BlockAddress::new((idx + 1) as u64).unwrap();
            let (block, ptr) = super::encode_block(super::BlockKind::FreeSet, addr, chunk);
            crate::storage::Storage::write_aligned_bytes(
                &mut full_storage,
                file,
                super::block_start_sector(addr),
                &block,
            )
            .unwrap();
            bad_ptrs.push(ptr);
        }
        under_headroom.allocated_count = capacity - chunks as u64 + 1;
        under_headroom.free_set_pointers = bad_ptrs;
        under_headroom.user_root = None;
        assert_eq!(
            super::ExternalGrid::open(&full_storage, file, &under_headroom).unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::FreeSet)
        );
    }

    #[test]
    fn batched_grid_io_coalesces_contiguous_runs_and_falls_back_on_gaps() {
        #[derive(Debug)]
        struct RecordingStorage {
            inner: super::sim::SimStorage,
            read_sector_counts: std::sync::Mutex<Vec<usize>>,
            write_sector_counts: Vec<usize>,
        }

        impl RecordingStorage {
            fn new() -> RecordingStorage {
                RecordingStorage {
                    inner: super::sim::SimStorage::new(),
                    read_sector_counts: std::sync::Mutex::new(Vec::new()),
                    write_sector_counts: Vec::new(),
                }
            }

            fn clear_counts(&mut self) {
                self.read_sector_counts.lock().unwrap().clear();
                self.write_sector_counts.clear();
            }
        }

        impl crate::storage::Storage for RecordingStorage {
            fn read_sectors(
                &self,
                file: crate::storage::FileId,
                start_sector: u64,
                out: &mut [crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                self.read_sector_counts.lock().unwrap().push(out.len());
                self.inner.read_sectors(file, start_sector, out)
            }

            fn write_sectors(
                &mut self,
                file: crate::storage::FileId,
                start_sector: u64,
                data: &[crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                self.write_sector_counts.push(data.len());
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
        let capacity = 32u64;
        let mut storage = RecordingStorage::new();
        let mut grid = super::ExternalGrid::new_empty(file, capacity);

        let owned_payloads: Vec<Vec<u8>> = (0..6u8)
            .map(|i| vec![i.wrapping_mul(37).wrapping_add(11); 1024 + (i as usize) * 300])
            .collect();
        let batch_blocks: Vec<(super::UserBlockKind, &[u8])> = owned_payloads
            .iter()
            .map(|p| (super::UserBlockKind::TableData, p.as_slice()))
            .collect();

        let ptrs = grid.write_blocks(&mut storage, &batch_blocks).unwrap();
        assert_eq!(ptrs.len(), 6);
        assert_eq!(
            storage.write_sector_counts,
            vec![4 * super::BLOCK_SECTORS, 2 * super::BLOCK_SECTORS]
        );
        for (idx, ptr) in ptrs.iter().enumerate() {
            assert_eq!(ptr.address.get(), (idx + 1) as u64);
        }

        storage.clear_counts();
        let read_back = grid
            .read_blocks(&storage, &ptrs, super::UserBlockKind::TableData)
            .unwrap();
        assert_eq!(read_back, owned_payloads);
        assert_eq!(
            *storage.read_sector_counts.lock().unwrap(),
            vec![4 * super::BLOCK_SECTORS, 2 * super::BLOCK_SECTORS]
        );

        storage.clear_counts();
        let scattered = [ptrs[0], ptrs[2], ptrs[4], ptrs[1]];
        let scattered_payloads = grid
            .read_blocks(&storage, &scattered, super::UserBlockKind::TableData)
            .unwrap();
        assert_eq!(
            scattered_payloads,
            vec![
                owned_payloads[0].clone(),
                owned_payloads[2].clone(),
                owned_payloads[4].clone(),
                owned_payloads[1].clone(),
            ]
        );
        assert_eq!(
            *storage.read_sector_counts.lock().unwrap(),
            vec![
                super::BLOCK_SECTORS,
                super::BLOCK_SECTORS,
                super::BLOCK_SECTORS,
                super::BLOCK_SECTORS
            ]
        );

        let prepared = grid
            .prepare_checkpoint(&mut storage, Some(ptrs[0]))
            .unwrap();
        grid.finish_checkpoint(prepared);
        grid.release_block(ptrs[1].address);
        grid.release_block(ptrs[3].address);
        let prepared2 = grid
            .prepare_checkpoint(&mut storage, Some(ptrs[0]))
            .unwrap();
        grid.finish_checkpoint(prepared2);

        storage.clear_counts();
        let frag_blocks = &batch_blocks[..5];
        let frag_ptrs = grid.write_blocks(&mut storage, frag_blocks).unwrap();
        assert_eq!(frag_ptrs.len(), 5);
        assert_eq!(frag_ptrs[0].address.get(), 2);
        assert_eq!(frag_ptrs[1].address.get(), 4);
        assert_eq!(frag_ptrs[2].address.get(), 7);
        assert_eq!(frag_ptrs[3].address.get(), 9);
        assert_eq!(frag_ptrs[4].address.get(), 10);
        assert_eq!(
            storage.write_sector_counts,
            vec![
                super::BLOCK_SECTORS,
                super::BLOCK_SECTORS,
                super::BLOCK_SECTORS,
                2 * super::BLOCK_SECTORS
            ]
        );

        let huge_batch: Vec<(super::UserBlockKind, &[u8])> =
            vec![(super::UserBlockKind::TableData, b"x"); 64];
        let before_available = grid.free_set().available_count();
        assert_eq!(
            grid.write_blocks(&mut storage, &huge_batch).unwrap_err(),
            super::GridWriteError::NoSpace
        );
        assert_eq!(grid.free_set().available_count(), before_available);

        let mut bad_ptr = ptrs[2];
        bad_ptr.checksum[0] ^= 0xff;
        assert_eq!(
            grid.read_blocks(
                &storage,
                &[ptrs[0], bad_ptr],
                super::UserBlockKind::TableData
            )
            .unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::BlockChecksumMismatch)
        );

        let oob_ptr = super::BlockPointer {
            address: super::BlockAddress::new(capacity + 1).unwrap(),
            checksum: [0u8; 32],
        };
        assert_eq!(
            grid.read_blocks(&storage, &[oob_ptr], super::UserBlockKind::TableData)
                .unwrap_err(),
            super::GridError::Corrupt(super::GridCorruptReason::AddressOutOfBounds)
        );

        let dir = std::env::temp_dir().join(format!("elo-grid-batch-posix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut posix = crate::storage::PosixStorage::open(&dir).unwrap();
            let mut pgrid = super::ExternalGrid::new_empty(file, capacity);
            let pptr = pgrid.write_blocks(&mut posix, &batch_blocks).unwrap();
            let pread = pgrid
                .read_blocks(&posix, &pptr, super::UserBlockKind::TableData)
                .unwrap();
            assert_eq!(pread, owned_payloads);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn batched_grid_writes_stop_at_capacity_and_reserve_checkpoint_space() {
        let mut free_set = super::FreeSet::new(65);
        for _ in 0..63 {
            free_set.acquire().unwrap();
        }
        assert_eq!(
            free_set.peek_contiguous_available(super::WRITE_BATCH_BLOCKS_MAX),
            Some((super::BlockAddress::new(64).unwrap(), 2))
        );

        let mut storage = super::sim::SimStorage::new();
        storage.trace_block_writes();
        let mut grid = super::ExternalGrid::new_empty(crate::storage::FileId::TxidGrid, 6);
        let batch = [(super::UserBlockKind::TableData, &[1u8][..]); 5];
        assert_eq!(
            grid.write_blocks(&mut storage, &batch),
            Err(super::GridWriteError::NoSpace)
        );
        assert!(storage.block_writes().is_empty());
        let pointers = grid.write_blocks(&mut storage, &batch[..4]).unwrap();
        assert_eq!(pointers.len(), 4);
        assert_eq!(grid.free_set().available_count(), 2);
        let checkpoint = grid
            .prepare_checkpoint(&mut storage, Some(pointers[0]))
            .unwrap();
        grid.finish_checkpoint(checkpoint);
        assert_eq!(grid.free_set().available_count(), 1);
        assert_eq!(
            grid.write_blocks(&mut storage, &batch[..1]),
            Err(super::GridWriteError::NoSpace)
        );
        grid.mark_needs_recovery();
        assert_eq!(
            grid.write_blocks(&mut storage, &[]),
            Err(super::GridWriteError::NeedsRecovery)
        );
        assert_eq!(storage.block_writes().len(), 2);
    }

    #[test]
    fn external_grid_rejects_checkpoint_prepared_before_partially_written_batch() {
        let mut storage = super::sim::SimStorage::new();
        let mut grid = super::ExternalGrid::new_empty(crate::storage::FileId::UtxoGrid, 80);
        let prepared = grid.prepare_checkpoint(&mut storage, None).unwrap();

        storage.set_fail_at(1, std::io::ErrorKind::StorageFull);
        let batch =
            [(super::UserBlockKind::TableData, &[1u8][..]); super::WRITE_BATCH_BLOCKS_MAX + 1];
        assert!(matches!(
            grid.write_blocks(&mut storage, &batch),
            Err(super::GridWriteError::Io(_))
        ));

        let finished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            grid.finish_checkpoint(prepared);
        }));
        assert!(finished.is_err());
    }

    #[test]
    fn external_grid_batched_writes_contiguous_fragmented_headroom_and_mid_batch_rollback() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 80u64;
        let mut storage = super::sim::SimStorage::new();
        storage.trace_block_writes();
        let mut grid = super::ExternalGrid::new_empty(file, capacity);

        let empty_ptrs = grid.write_blocks(&mut storage, &[]).unwrap();
        assert!(empty_ptrs.is_empty());
        assert!(storage.block_writes().is_empty());

        let payloads: Vec<Vec<u8>> = (0..10usize)
            .map(|i| vec![(i as u8).wrapping_mul(17); (9 - i) * 111])
            .collect();
        let kinds = [
            super::UserBlockKind::Filter,
            super::UserBlockKind::TableData,
            super::UserBlockKind::TableIndex,
            super::UserBlockKind::Manifest,
            super::UserBlockKind::Forest,
        ];
        let batch: Vec<(super::UserBlockKind, &[u8])> = payloads
            .iter()
            .enumerate()
            .map(|(i, p)| (kinds[i % kinds.len()], p.as_slice()))
            .collect();
        let ptrs = grid.write_blocks(&mut storage, &batch).unwrap();
        assert_eq!(ptrs.len(), 10);
        assert_eq!(
            storage.block_writes(),
            vec![
                (
                    super::block_start_sector(super::BlockAddress::new(1).unwrap()),
                    4
                ),
                (
                    super::block_start_sector(super::BlockAddress::new(5).unwrap()),
                    4
                ),
                (
                    super::block_start_sector(super::BlockAddress::new(9).unwrap()),
                    2
                ),
            ]
        );
        for (i, &ptr) in ptrs.iter().enumerate() {
            assert_eq!(ptr.address.get(), (i + 1) as u64);
            let read_back = grid
                .read_block(&storage, ptr, kinds[i % kinds.len()])
                .unwrap();
            assert_eq!(read_back, payloads[i]);
        }

        let prep = grid
            .prepare_checkpoint(&mut storage, Some(ptrs[0]))
            .unwrap();
        grid.finish_checkpoint(prep);
        for raw in [2u64, 4, 5, 7, 8, 9] {
            grid.release_block(super::BlockAddress::new(raw).unwrap());
        }
        let prep2 = grid
            .prepare_checkpoint(&mut storage, Some(ptrs[0]))
            .unwrap();
        grid.finish_checkpoint(prep2);

        storage.trace_block_writes();
        let frag_payloads: Vec<Vec<u8>> = (0..6usize)
            .map(|i| vec![0xA0 + (i as u8); 64 + i * 33])
            .collect();
        let frag_batch: Vec<(super::UserBlockKind, &[u8])> = frag_payloads
            .iter()
            .map(|p| (super::UserBlockKind::TableData, p.as_slice()))
            .collect();
        let frag_ptrs = grid.write_blocks(&mut storage, &frag_batch).unwrap();
        assert_eq!(frag_ptrs.len(), 6);
        let frag_addrs: Vec<u64> = frag_ptrs.iter().map(|p| p.address.get()).collect();
        assert_eq!(frag_addrs, vec![2, 4, 5, 7, 8, 9]);
        assert_eq!(
            storage.block_writes(),
            vec![
                (
                    super::block_start_sector(super::BlockAddress::new(2).unwrap()),
                    1
                ),
                (
                    super::block_start_sector(super::BlockAddress::new(4).unwrap()),
                    2
                ),
                (
                    super::block_start_sector(super::BlockAddress::new(7).unwrap()),
                    3
                ),
            ]
        );
        for (i, &ptr) in frag_ptrs.iter().enumerate() {
            let read_back = grid
                .read_block(&storage, ptr, super::UserBlockKind::TableData)
                .unwrap();
            assert_eq!(read_back, frag_payloads[i]);
        }

        let prep3 = grid
            .prepare_checkpoint(&mut storage, Some(ptrs[0]))
            .unwrap();
        grid.finish_checkpoint(prep3);

        let before_err_avail = grid.free_set().available_count();
        storage.trace_block_writes();
        storage.set_fail_at(1, std::io::ErrorKind::WriteZero);
        let err = grid.write_blocks(&mut storage, &batch).unwrap_err();
        assert!(matches!(err, super::GridWriteError::Io(_)));
        assert_eq!(storage.block_writes().len(), 2);
        assert_eq!(grid.free_set().available_count(), before_err_avail - 4);
        grid.rollback();
        assert_eq!(grid.free_set().available_count(), before_err_avail);

        storage.clear_fail();
        let chunks = super::free_set_chunk_count(capacity) as u64;
        let usable = grid.free_set().available_count() - chunks;
        let over_payload = vec![0x55u8; 16];
        let over_batch: Vec<(super::UserBlockKind, &[u8])> = (0..(usable as usize + 1))
            .map(|_| (super::UserBlockKind::TableData, over_payload.as_slice()))
            .collect();
        storage.trace_block_writes();
        assert_eq!(
            grid.write_blocks(&mut storage, &over_batch),
            Err(super::GridWriteError::NoSpace)
        );
        assert!(storage.block_writes().is_empty());
        assert_eq!(grid.free_set().available_count(), before_err_avail);

        let mut boundary_storage = super::sim::SimStorage::new();
        let mut boundary_grid = super::ExternalGrid::new_empty(file, 128);
        let fill_payload = vec![0x11u8; 8];
        let fill_batch: Vec<(super::UserBlockKind, &[u8])> = (0..62)
            .map(|_| (super::UserBlockKind::TableData, fill_payload.as_slice()))
            .collect();
        boundary_grid
            .write_blocks(&mut boundary_storage, &fill_batch)
            .unwrap();
        boundary_storage.trace_block_writes();
        let cross_batch: Vec<(super::UserBlockKind, &[u8])> = (0..4)
            .map(|_| (super::UserBlockKind::TableData, fill_payload.as_slice()))
            .collect();
        let cross_ptrs = boundary_grid
            .write_blocks(&mut boundary_storage, &cross_batch)
            .unwrap();
        let cross_addrs: Vec<u64> = cross_ptrs.iter().map(|p| p.address.get()).collect();
        assert_eq!(cross_addrs, vec![63, 64, 65, 66]);
        assert_eq!(
            boundary_storage.block_writes(),
            vec![(
                super::block_start_sector(super::BlockAddress::new(63).unwrap()),
                4
            )]
        );
    }

    #[test]
    fn coalesced_reads_keep_request_order_and_split_runs_at_gaps_and_repeats() {
        let mut storage = super::sim::SimStorage::new();
        let mut grid = super::ExternalGrid::new_empty(crate::storage::FileId::UtxoGrid, 64);
        let payloads: Vec<Vec<u8>> = (0..12u8)
            .map(|tag| vec![tag; 100 + usize::from(tag)])
            .collect();
        let written: Vec<super::BlockRead> = payloads
            .iter()
            .enumerate()
            .map(|(index, payload)| {
                let kind = if index % 2 == 0 {
                    super::UserBlockKind::TableIndex
                } else {
                    super::UserBlockKind::Filter
                };
                let pointer = grid.write_block(&mut storage, kind, payload).unwrap();
                assert_eq!(pointer.address.get(), index as u64 + 1);
                super::BlockRead { pointer, kind }
            })
            .collect();
        let order = [9usize, 0, 11, 3, 1, 2, 4, 2, 5, 6];
        let requested = order.map(|index| written[index]);
        let expected = order.map(|index| Ok(payloads[index].clone()));

        let mut scratch = super::RunScratch::new();
        for worker_count in [1, 3, 64] {
            storage.trace_block_reads();
            let results = super::read_blocks_coalesced(
                &grid.as_reader(&storage),
                &requested,
                &mut scratch,
                worker_count,
            );
            assert_eq!(results, expected);
            let mut runs: Vec<(u64, usize)> = storage
                .take_block_reads()
                .iter()
                .map(|read| (read.start.get(), read.blocks))
                .collect();
            runs.sort_unstable();
            assert_eq!(runs, [(1, 3), (3, 4), (7, 1), (10, 1), (12, 1)]);
        }
        assert!(
            super::read_blocks_coalesced(&grid.as_reader(&storage), &[], &mut scratch, 4)
                .is_empty()
        );
    }

    #[test]
    fn coalesced_read_errors_stay_on_the_block_that_caused_them() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 12;
        let mut storage = super::sim::SimStorage::new();
        let mut grid = super::ExternalGrid::new_empty(file, capacity);
        let kind = super::UserBlockKind::Filter;
        let mut reads: Vec<super::BlockRead> = (0..7u8)
            .map(|tag| super::BlockRead {
                pointer: grid.write_block(&mut storage, kind, &[tag; 64]).unwrap(),
                kind,
            })
            .collect();
        crate::storage::Storage::sync(&mut storage, file).unwrap();
        storage.corrupt_block_bit(file, reads[1].pointer.address, super::BLOCK_HEADER_SIZE, 0);
        reads[2].kind = super::UserBlockKind::TableIndex;
        reads.extend([8, capacity, capacity + 1].map(|raw| super::BlockRead {
            pointer: super::BlockPointer {
                address: super::BlockAddress::new(raw).unwrap(),
                checksum: [0; 32],
            },
            kind,
        }));
        let corrupt = |reason| Err(super::GridError::Corrupt(reason));
        let expected = [
            Ok(vec![0; 64]),
            corrupt(super::GridCorruptReason::BlockChecksumMismatch),
            corrupt(super::GridCorruptReason::BlockKindMismatch),
            Ok(vec![3; 64]),
            Ok(vec![4; 64]),
            Ok(vec![5; 64]),
            Ok(vec![6; 64]),
            corrupt(super::GridCorruptReason::BlockTruncated),
            corrupt(super::GridCorruptReason::BlockTruncated),
            corrupt(super::GridCorruptReason::AddressOutOfBounds),
        ];
        for (read, expected) in reads.iter().zip(&expected) {
            assert_eq!(
                &grid.read_block(&storage, read.pointer, read.kind),
                expected
            );
        }
        let mut scratch = super::RunScratch::new();
        for worker_count in [1, 3] {
            assert_eq!(
                super::read_blocks_coalesced(
                    &grid.as_reader(&storage),
                    &reads,
                    &mut scratch,
                    worker_count
                ),
                expected
            );
        }

        storage.set_fail_at(0, std::io::ErrorKind::Other);
        let failed =
            super::read_blocks_coalesced(&grid.as_reader(&storage), &reads[..4], &mut scratch, 1);
        assert_eq!(failed.len(), 4);
        for result in failed {
            assert!(matches!(result, Err(super::GridError::Io(_))));
        }
        storage.trace_block_reads();
        super::read_blocks_coalesced(&grid.as_reader(&storage), &reads[..1], &mut scratch, 1);
        assert_eq!(storage.take_block_reads().len(), 1);
    }

    #[test]
    fn block_address_set_reports_repeats_up_to_the_last_address() {
        let capacity = 130;
        let mut set = super::BlockAddressSet::new(capacity);
        for raw in [1, 64, 65, 128, 129, capacity] {
            let address = super::BlockAddress::new(raw).unwrap();
            assert!(set.insert(address), "{raw}");
            assert!(!set.insert(address), "{raw}");
            assert!(!set.insert(address), "{raw}");
        }
        assert!(set.insert(super::BlockAddress::new(2).unwrap()));
    }

    #[test]
    fn external_grid_checkpoint_writes_one_batch_per_contiguous_free_set_run() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 5 * super::FREE_SET_CHUNK_BITS_MAX + 1;
        assert_eq!(super::free_set_chunk_count(capacity), 6);
        let write = |start: u64, blocks: usize| {
            (
                super::block_start_sector(super::BlockAddress::new(start).unwrap()),
                blocks,
            )
        };
        let mut storage = super::sim::SimStorage::with_trace();
        let mut grid = super::ExternalGrid::new_empty(file, capacity);
        let payloads: Vec<(super::UserBlockKind, &[u8])> =
            vec![(super::UserBlockKind::TableData, b"block"); 9];
        let blocks = grid.write_blocks(&mut storage, &payloads).unwrap();

        storage.trace_block_writes();
        let first = grid
            .prepare_checkpoint(&mut storage, Some(blocks[0]))
            .unwrap();
        assert_eq!(storage.block_writes(), [write(10, 4), write(14, 2)]);
        grid.finish_checkpoint(first);
        for address in [2, 4, 5] {
            grid.release_block(super::BlockAddress::new(address).unwrap());
        }
        let second = grid
            .prepare_checkpoint(&mut storage, Some(blocks[0]))
            .unwrap();
        grid.finish_checkpoint(second);

        let syncs = |storage: &super::sim::SimStorage| {
            storage
                .ops()
                .iter()
                .filter(|op| matches!(op, super::sim::RecordedOp::Sync { .. }))
                .count()
        };
        assert_eq!(syncs(&storage), 2);
        storage.trace_block_writes();
        let third = grid
            .write_checkpoint(&mut storage, Some(blocks[0]))
            .unwrap();
        assert_eq!(
            storage.block_writes(),
            [write(2, 1), write(4, 2), write(10, 3)]
        );
        assert_eq!(syncs(&storage), 2);
        let third = third.sync(&mut storage).unwrap();
        assert_eq!(syncs(&storage), 3);
        let checkpoint = third.checkpoint().clone();
        grid.finish_checkpoint(third);
        let reopened = super::ExternalGrid::open(&storage.reboot(), file, &checkpoint).unwrap();
        assert_eq!(reopened.free_set(), grid.free_set());
    }

    #[test]
    fn batch_io_reuses_aligned_scratch_buffers_and_overwrites_slots() {
        let file = crate::storage::FileId::UtxoGrid;
        let capacity = 128;
        let mut storage = super::sim::SimStorage::new();
        let mut grid = super::ExternalGrid::new_empty(file, capacity);
        let kind = super::UserBlockKind::TableData;

        let large_payloads: Vec<Vec<u8>> = (0..4u8)
            .map(|i| vec![0xa0u8.wrapping_add(i); 4096])
            .collect();
        let large_batch: Vec<(super::UserBlockKind, &[u8])> = large_payloads
            .iter()
            .map(|p| (kind, p.as_slice()))
            .collect();
        let allocs_before_first_write = crate::storage::aligned_buf_allocs();
        let large_ptrs = grid.write_blocks(&mut storage, &large_batch).unwrap();
        let allocs_after_first_write = crate::storage::aligned_buf_allocs();
        assert_eq!(allocs_after_first_write - allocs_before_first_write, 1);

        let mut all_ptrs = large_ptrs;
        let mut all_payloads = large_payloads.clone();
        for round in 0..3u8 {
            let payloads: Vec<Vec<u8>> = (0..4u8)
                .map(|i| vec![round.wrapping_mul(17).wrapping_add(i); 19 + usize::from(i) * 7])
                .collect();
            let batch: Vec<(super::UserBlockKind, &[u8])> =
                payloads.iter().map(|p| (kind, p.as_slice())).collect();
            let before = crate::storage::aligned_buf_allocs();
            let ptrs = grid.write_blocks(&mut storage, &batch).unwrap();
            assert_eq!(crate::storage::aligned_buf_allocs() - before, 0);
            all_ptrs.extend(ptrs);
            all_payloads.extend(payloads);
        }

        let pair_payloads = vec![vec![0x55u8; 64], vec![0x66u8; 31]];
        let pair_batch: Vec<(super::UserBlockKind, &[u8])> =
            pair_payloads.iter().map(|p| (kind, p.as_slice())).collect();
        let before_pair = crate::storage::aligned_buf_allocs();
        let pair_ptrs_1 = grid.write_blocks(&mut storage, &pair_batch).unwrap();
        assert_eq!(crate::storage::aligned_buf_allocs() - before_pair, 1);
        let before_pair_2 = crate::storage::aligned_buf_allocs();
        let pair_ptrs_2 = grid.write_blocks(&mut storage, &pair_batch).unwrap();
        assert_eq!(crate::storage::aligned_buf_allocs() - before_pair_2, 0);
        all_ptrs.extend(pair_ptrs_1);
        all_ptrs.extend(pair_ptrs_2);
        all_payloads.extend(pair_payloads.clone());
        all_payloads.extend(pair_payloads.clone());

        let before_single = crate::storage::aligned_buf_allocs();
        let single_ptr_1 = grid.write_block(&mut storage, kind, b"single-one").unwrap();
        assert_eq!(crate::storage::aligned_buf_allocs() - before_single, 1);
        let before_single_2 = crate::storage::aligned_buf_allocs();
        let single_ptr_2 = grid.write_block(&mut storage, kind, b"two").unwrap();
        assert_eq!(crate::storage::aligned_buf_allocs() - before_single_2, 0);
        assert_eq!(
            grid.read_block(&storage, single_ptr_1, kind).unwrap(),
            b"single-one"
        );
        assert_eq!(
            grid.read_block(&storage, single_ptr_2, kind).unwrap(),
            b"two"
        );

        let before_clone = crate::storage::aligned_buf_allocs();
        let mut cloned_grid = grid.clone();
        assert_eq!(crate::storage::aligned_buf_allocs() - before_clone, 0);
        let mut cloned_storage = storage.clone();
        let before_cloned_write = crate::storage::aligned_buf_allocs();
        let cloned_ptrs = cloned_grid
            .write_blocks(&mut cloned_storage, &pair_batch)
            .unwrap();
        assert_eq!(
            crate::storage::aligned_buf_allocs() - before_cloned_write,
            1
        );
        assert_eq!(cloned_ptrs.len(), 2);

        let before_take_clone = crate::storage::aligned_buf_allocs();
        let mut transferred_grid = grid.clone_taking_write_scratch();
        let mut transferred_storage = storage.clone();
        let transferred_ptrs = transferred_grid
            .write_blocks(&mut transferred_storage, &pair_batch)
            .unwrap();
        let transferred_single = transferred_grid
            .write_block(&mut transferred_storage, kind, b"reused-after-take")
            .unwrap();
        assert_eq!(crate::storage::aligned_buf_allocs() - before_take_clone, 0);
        assert_eq!(transferred_ptrs.len(), 2);
        assert_eq!(
            transferred_grid
                .read_block(&transferred_storage, transferred_single, kind)
                .unwrap(),
            b"reused-after-take"
        );

        let mut scratch = super::RunScratch::new();
        storage.trace_block_reads();
        let before_empty = crate::storage::aligned_buf_allocs();
        assert_eq!(
            grid.read_blocks_into(&storage, &[], kind, &mut scratch)
                .unwrap(),
            Vec::<Vec<u8>>::new()
        );
        assert_eq!(crate::storage::aligned_buf_allocs() - before_empty, 0);
        assert!(storage.take_block_reads().is_empty());

        let reader = grid.as_reader(&storage);
        let before_reads = crate::storage::aligned_buf_allocs();
        for (chunk_ptrs, chunk_expected) in all_ptrs.chunks(4).zip(all_payloads.chunks(4)) {
            let read = reader
                .read_blocks_into(chunk_ptrs, kind, &mut scratch)
                .unwrap();
            assert_eq!(read, chunk_expected);
        }
        assert_eq!(crate::storage::aligned_buf_allocs() - before_reads, 0);

        let mut owned_grid = super::Grid::open(super::sim::SimStorage::new(), file, 64).unwrap();
        let before_grid_write_1 = crate::storage::aligned_buf_allocs();
        let owned_ptrs_1 = owned_grid.write_blocks(&large_batch).unwrap();
        assert_eq!(
            crate::storage::aligned_buf_allocs() - before_grid_write_1,
            1
        );
        let before_grid_write_2 = crate::storage::aligned_buf_allocs();
        let owned_ptrs_2 = owned_grid.write_blocks(&large_batch).unwrap();
        assert_eq!(
            crate::storage::aligned_buf_allocs() - before_grid_write_2,
            0
        );
        let before_grid_read = crate::storage::aligned_buf_allocs();
        assert_eq!(
            owned_grid
                .read_blocks_into(&owned_ptrs_1, kind, &mut scratch)
                .unwrap(),
            all_payloads[..4]
        );
        assert_eq!(
            owned_grid
                .read_blocks_into(&owned_ptrs_2, kind, &mut scratch)
                .unwrap(),
            all_payloads[..4]
        );
        assert_eq!(crate::storage::aligned_buf_allocs() - before_grid_read, 0);

        let dir = std::env::temp_dir().join(format!(
            "elo-grid-owned-reader-scratch-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut posix = crate::storage::PosixStorage::open(&dir).unwrap();
            let mut pgrid = super::ExternalGrid::new_empty(file, 64);
            let pptr = pgrid.write_blocks(&mut posix, &large_batch).unwrap();
            crate::storage::Storage::sync(&mut posix, file).unwrap();
            let owned_reader = pgrid.block_reader(&posix).unwrap();
            let before_owned_read = crate::storage::aligned_buf_allocs();
            assert_eq!(
                owned_reader
                    .read_blocks_into(&pptr, kind, &mut scratch)
                    .unwrap(),
                all_payloads[..4]
            );
            assert_eq!(
                owned_reader
                    .read_blocks_into(&[], kind, &mut scratch)
                    .unwrap(),
                Vec::<Vec<u8>>::new()
            );
            assert_eq!(crate::storage::aligned_buf_allocs() - before_owned_read, 0);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_blocks_pooled_reuses_buffers_across_batches_and_recycles_on_error() {
        let file = crate::storage::FileId::UtxoGrid;
        let kind = super::UserBlockKind::TableData;
        let mut storage = super::sim::SimStorage::new();
        let mut grid = super::ExternalGrid::new_empty(file, 64);

        let all_payloads: Vec<Vec<u8>> = (0..8u8)
            .map(|index| {
                vec![index.wrapping_mul(29).wrapping_add(7); 512 + usize::from(index) * 64]
            })
            .collect();
        let batch_refs: Vec<(super::UserBlockKind, &[u8])> = all_payloads
            .iter()
            .map(|payload| (kind, payload.as_slice()))
            .collect();
        let ptrs = grid.write_blocks(&mut storage, &batch_refs).unwrap();
        assert_eq!(ptrs.len(), 8);

        let mut scratch = super::RunScratch::new();
        let mut free_bufs = Vec::new();
        let mut out = std::collections::VecDeque::new();
        let reader = grid.as_reader(&storage);

        reader
            .read_blocks_pooled(&[], kind, &mut scratch, &mut free_bufs, &mut out)
            .unwrap();
        assert!(out.is_empty());
        assert!(free_bufs.is_empty());

        reader
            .read_blocks_pooled(&ptrs[..4], kind, &mut scratch, &mut free_bufs, &mut out)
            .unwrap();
        assert_eq!(out.len(), 4);
        let mut first_batch_ptrs = std::collections::BTreeSet::new();
        for (index, mut buf) in out.drain(..).enumerate() {
            assert_eq!(buf, all_payloads[index]);
            assert!(buf.capacity() >= super::BLOCK_PAYLOAD_MAX);
            first_batch_ptrs.insert(buf.as_ptr() as usize);
            buf.clear();
            free_bufs.push(buf);
        }
        assert_eq!(first_batch_ptrs.len(), 4);
        assert_eq!(free_bufs.len(), 4);

        reader
            .read_blocks_pooled(&ptrs[4..8], kind, &mut scratch, &mut free_bufs, &mut out)
            .unwrap();
        assert_eq!(out.len(), 4);
        assert!(free_bufs.is_empty());
        let mut second_batch_ptrs = std::collections::BTreeSet::new();
        for (index, mut buf) in out.drain(..).enumerate() {
            assert_eq!(buf, all_payloads[4 + index]);
            second_batch_ptrs.insert(buf.as_ptr() as usize);
            buf.clear();
            free_bufs.push(buf);
        }
        assert_eq!(second_batch_ptrs, first_batch_ptrs);

        let mut bad_ptr = ptrs[2];
        bad_ptr.checksum[0] ^= 0xff;
        let bad_batch = [ptrs[0], ptrs[1], bad_ptr, ptrs[3]];
        out.push_back(vec![0x55; 16]);
        let err = reader
            .read_blocks_pooled(&bad_batch, kind, &mut scratch, &mut free_bufs, &mut out)
            .unwrap_err();
        assert!(matches!(err, super::GridError::Corrupt(_)));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], vec![0x55; 16]);
        assert_eq!(free_bufs.len(), 4);
        let recycled_ptrs: std::collections::BTreeSet<usize> =
            free_bufs.iter().map(|buf| buf.as_ptr() as usize).collect();
        assert_eq!(recycled_ptrs, first_batch_ptrs);

        let oob_ptr = super::BlockPointer {
            address: super::BlockAddress::new(65).unwrap(),
            checksum: ptrs[0].checksum,
        };
        let multi_run_bad_batch = [ptrs[0], ptrs[1], oob_ptr];
        let err = reader
            .read_blocks_pooled(
                &multi_run_bad_batch,
                kind,
                &mut scratch,
                &mut free_bufs,
                &mut out,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            super::GridError::Corrupt(super::GridCorruptReason::AddressOutOfBounds)
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], vec![0x55; 16]);
        assert_eq!(free_bufs.len(), 4);
        let recycled_after_oob: std::collections::BTreeSet<usize> =
            free_bufs.iter().map(|buf| buf.as_ptr() as usize).collect();
        assert_eq!(recycled_after_oob, first_batch_ptrs);

        struct DefaultPooledReader<'a, R>(&'a R);
        impl<R: super::GridBlockReader> super::GridBlockReader for DefaultPooledReader<'_, R> {
            fn read_block_into<'a>(
                &self,
                pointer: super::BlockPointer,
                expected_kind: super::UserBlockKind,
                scratch: &'a mut crate::storage::AlignedSectorBuf,
            ) -> Result<&'a [u8], super::GridError> {
                self.0.read_block_into(pointer, expected_kind, scratch)
            }
        }
        let default_reader = DefaultPooledReader(&reader);
        out.clear();
        default_reader
            .read_blocks_pooled(&ptrs[..4], kind, &mut scratch, &mut free_bufs, &mut out)
            .unwrap();
        assert_eq!(out.len(), 4);
        for (index, mut buf) in out.drain(..).enumerate() {
            assert_eq!(buf, all_payloads[index]);
            assert!(first_batch_ptrs.contains(&(buf.as_ptr() as usize)));
            buf.clear();
            free_bufs.push(buf);
        }
        out.push_back(vec![0xaa; 8]);
        let err = default_reader
            .read_blocks_pooled(&bad_batch, kind, &mut scratch, &mut free_bufs, &mut out)
            .unwrap_err();
        assert!(matches!(err, super::GridError::Corrupt(_)));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], vec![0xaa; 8]);
        assert_eq!(free_bufs.len(), 4);
        let recycled_default: std::collections::BTreeSet<usize> =
            free_bufs.iter().map(|buf| buf.as_ptr() as usize).collect();
        assert_eq!(recycled_default, first_batch_ptrs);

        let mut owned_grid = super::Grid::open(super::sim::SimStorage::new(), file, 64).unwrap();
        let owned_ptrs = owned_grid.write_blocks(&batch_refs[..4]).unwrap();
        out.clear();
        owned_grid
            .read_blocks_pooled(&owned_ptrs, kind, &mut scratch, &mut free_bufs, &mut out)
            .unwrap();
        assert_eq!(out.len(), 4);
        for (index, mut buf) in out.drain(..).enumerate() {
            assert_eq!(buf, all_payloads[index]);
            assert!(first_batch_ptrs.contains(&(buf.as_ptr() as usize)));
            buf.clear();
            free_bufs.push(buf);
        }

        let dir = std::env::temp_dir().join(format!(
            "elo-grid-pooled-owned-reader-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut posix = crate::storage::PosixStorage::open(&dir).unwrap();
            let mut pgrid = super::ExternalGrid::new_empty(file, 64);
            let pptr = pgrid.write_blocks(&mut posix, &batch_refs[..4]).unwrap();
            crate::storage::Storage::sync(&mut posix, file).unwrap();
            let owned_reader = pgrid.block_reader(&posix).unwrap();
            owned_reader
                .read_blocks_pooled(&pptr, kind, &mut scratch, &mut free_bufs, &mut out)
                .unwrap();
            assert_eq!(out.len(), 4);
            for (index, buf) in out.drain(..).enumerate() {
                assert_eq!(buf, all_payloads[index]);
                assert!(first_batch_ptrs.contains(&(buf.as_ptr() as usize)));
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

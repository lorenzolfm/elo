use crate::serialize::Decode;
use std::os::unix::fs::FileExt;
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;

pub(crate) const SECTOR_SIZE: usize = 4096;

const HEADERS_PER_SECTOR: usize = 50;

const BLOCK_META_ROW_SIZE: usize = 128;

const BLOCK_METAS_PER_SECTOR: usize = 31;

const BLOCK_META_SECTOR_PAD_SIZE: usize = 32;

const FILTER_META_ROW_SIZE: usize = 128;

const FILTER_METAS_PER_SECTOR_U32: u32 = 31;

const FILTER_METAS_PER_SECTOR: usize = FILTER_METAS_PER_SECTOR_U32 as usize;

const FILTER_META_SECTOR_PAD_SIZE: usize = 32;

const TX_INDEX_HEIGHT_META_ROW_SIZE: usize = 40;

const TX_INDEX_HEIGHT_METAS_PER_SECTOR_U32: u32 = 100;

const TX_INDEX_HEIGHT_METAS_PER_SECTOR: usize = TX_INDEX_HEIGHT_METAS_PER_SECTOR_U32 as usize;

const TXPOS_DIR_ROW_SIZE: usize = 8;

const TXPOS_DIR_PER_SECTOR_U32: u32 = 500;

const TXPOS_DIR_PER_SECTOR: usize = TXPOS_DIR_PER_SECTOR_U32 as usize;

const TXPOS_DATA_HEADER_SIZE: usize = 72;

const TXPOS_DATA_PAYLOAD_MAX: usize = SECTOR_SIZE - TXPOS_DATA_HEADER_SIZE - DIGEST_SIZE;

const TXPOS_DATA_PACK_MAX: usize = 2976;

const TXPOS_DATA_TAIL_HEADER_SIZE: usize = 16;

const TXPOS_DATA_SECTORS_MAX: u64 = (u32::MAX as u64) + 1;

const HEADER_SECTOR_HEADER_SIZE: usize = 64;

const DIGEST_SIZE: usize = 32;

const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(HEADER_COUNT_MAX <= u32::MAX as u64);

const _: () = assert!(
    HEADER_SECTOR_HEADER_SIZE + HEADERS_PER_SECTOR * crate::block::BLOCK_HEADER_SIZE + DIGEST_SIZE
        == SECTOR_SIZE
);

const _: () = assert!(
    HEADER_SECTOR_HEADER_SIZE
        + BLOCK_METAS_PER_SECTOR * BLOCK_META_ROW_SIZE
        + BLOCK_META_SECTOR_PAD_SIZE
        + DIGEST_SIZE
        == SECTOR_SIZE
);

const _: () = assert!(
    HEADER_SECTOR_HEADER_SIZE
        + FILTER_METAS_PER_SECTOR * FILTER_META_ROW_SIZE
        + FILTER_META_SECTOR_PAD_SIZE
        + DIGEST_SIZE
        == SECTOR_SIZE
);

const _: () = assert!(
    HEADER_SECTOR_HEADER_SIZE
        + TX_INDEX_HEIGHT_METAS_PER_SECTOR * TX_INDEX_HEIGHT_META_ROW_SIZE
        + DIGEST_SIZE
        == SECTOR_SIZE
);

const _: () = assert!(
    HEADER_SECTOR_HEADER_SIZE + TXPOS_DIR_PER_SECTOR * TXPOS_DIR_ROW_SIZE + DIGEST_SIZE
        == SECTOR_SIZE
);

const _: () = assert!(TXPOS_DATA_PAYLOAD_MAX == 3992);
const _: () = assert!(TXPOS_DATA_PACK_MAX <= TXPOS_DATA_PAYLOAD_MAX);
const _: () = assert!(
    TXPOS_DATA_TAIL_HEADER_SIZE + TXPOS_DATA_PACK_MAX + crate::txindex::TXPOS_CHUNK_BYTES_MAX
        <= SECTOR_SIZE
);

const HEADER_SECTOR_MAGIC: [u8; 4] = *b"ELOH";

const BLOCK_META_SECTOR_MAGIC: [u8; 4] = *b"ELOM";

const FILTER_META_SECTOR_MAGIC: [u8; 4] = *b"ELOF";

const TXPOS_META_SECTOR_MAGIC: [u8; 4] = *b"ELOX";

const TXPOS_DIR_SECTOR_MAGIC: [u8; 4] = *b"ELOD";

const TXPOS_DATA_SECTOR_MAGIC: [u8; 4] = *b"ELOP";

const TXID_META_SECTOR_MAGIC: [u8; 4] = *b"ELOI";

#[derive(Clone, Copy)]
struct ChainedSectorLayout {
    magic: [u8; 4],
    entry_count: u32,
    row_size: usize,
}

impl ChainedSectorLayout {
    const fn new(magic: [u8; 4], entry_count: u32, row_size: usize) -> ChainedSectorLayout {
        assert!(entry_count > 0);
        assert!(row_size > 0);
        let layout = ChainedSectorLayout {
            magic,
            entry_count,
            row_size,
        };
        assert!(layout.payload_end() <= SECTOR_SIZE - DIGEST_SIZE);
        layout
    }

    const fn payload_end(self) -> usize {
        HEADER_SECTOR_HEADER_SIZE + self.entry_count as usize * self.row_size
    }
}

const HEADER_SECTOR_LAYOUT: ChainedSectorLayout = ChainedSectorLayout::new(
    HEADER_SECTOR_MAGIC,
    HEADERS_PER_SECTOR as u32,
    crate::block::BLOCK_HEADER_SIZE,
);

const BLOCK_META_SECTOR_LAYOUT: ChainedSectorLayout = ChainedSectorLayout::new(
    BLOCK_META_SECTOR_MAGIC,
    BLOCK_METAS_PER_SECTOR as u32,
    BLOCK_META_ROW_SIZE,
);

const FILTER_META_SECTOR_LAYOUT: ChainedSectorLayout = ChainedSectorLayout::new(
    FILTER_META_SECTOR_MAGIC,
    FILTER_METAS_PER_SECTOR_U32,
    FILTER_META_ROW_SIZE,
);

const TXPOS_META_SECTOR_LAYOUT: ChainedSectorLayout = ChainedSectorLayout::new(
    TXPOS_META_SECTOR_MAGIC,
    TX_INDEX_HEIGHT_METAS_PER_SECTOR_U32,
    TX_INDEX_HEIGHT_META_ROW_SIZE,
);

const TXPOS_DIR_SECTOR_LAYOUT: ChainedSectorLayout = ChainedSectorLayout::new(
    TXPOS_DIR_SECTOR_MAGIC,
    TXPOS_DIR_PER_SECTOR_U32,
    TXPOS_DIR_ROW_SIZE,
);

const TXID_META_SECTOR_LAYOUT: ChainedSectorLayout = ChainedSectorLayout::new(
    TXID_META_SECTOR_MAGIC,
    TX_INDEX_HEIGHT_METAS_PER_SECTOR_U32,
    TX_INDEX_HEIGHT_META_ROW_SIZE,
);

const SUPERBLOCK_MAGIC: [u8; 4] = *b"ELOS";

pub(crate) const LEGACY_V3_FORMAT_VERSION: u32 = 3;

pub(crate) const LEGACY_V4_FORMAT_VERSION: u32 = 4;

pub(crate) const FORMAT_VERSION: u32 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LegacyFormatVersion {
    V3,
    V4,
}

impl LegacyFormatVersion {
    pub(crate) const fn as_u32(self) -> u32 {
        match self {
            LegacyFormatVersion::V3 => LEGACY_V3_FORMAT_VERSION,
            LegacyFormatVersion::V4 => LEGACY_V4_FORMAT_VERSION,
        }
    }

    const fn from_u32(raw: u32) -> Option<LegacyFormatVersion> {
        match raw {
            LEGACY_V3_FORMAT_VERSION => Some(LegacyFormatVersion::V3),
            LEGACY_V4_FORMAT_VERSION => Some(LegacyFormatVersion::V4),
            _ => None,
        }
    }

    const fn as_format_version(self) -> FormatVersion {
        match self {
            LegacyFormatVersion::V3 => FormatVersion::V3,
            LegacyFormatVersion::V4 => FormatVersion::V4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MigrationTarget {
    V4,
    V5,
}

impl MigrationTarget {
    const fn as_format_version(self) -> FormatVersion {
        match self {
            MigrationTarget::V4 => FormatVersion::V4,
            MigrationTarget::V5 => FormatVersion::V5,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FormatVersion {
    V3,
    V4,
    V5,
}

impl FormatVersion {
    const fn from_u32(raw: u32) -> Option<FormatVersion> {
        match raw {
            LEGACY_V3_FORMAT_VERSION => Some(FormatVersion::V3),
            LEGACY_V4_FORMAT_VERSION => Some(FormatVersion::V4),
            FORMAT_VERSION => Some(FormatVersion::V5),
            _ => None,
        }
    }

    const fn as_u32(self) -> u32 {
        match self {
            FormatVersion::V3 => LEGACY_V3_FORMAT_VERSION,
            FormatVersion::V4 => LEGACY_V4_FORMAT_VERSION,
            FormatVersion::V5 => FORMAT_VERSION,
        }
    }

    const fn as_legacy(self) -> Option<LegacyFormatVersion> {
        match self {
            FormatVersion::V3 => Some(LegacyFormatVersion::V3),
            FormatVersion::V4 => Some(LegacyFormatVersion::V4),
            FormatVersion::V5 => None,
        }
    }

    const fn copy_sectors(self) -> u64 {
        match self {
            FormatVersion::V3 | FormatVersion::V4 => LEGACY_SUPERBLOCK_COPY_SECTORS,
            FormatVersion::V5 => SUPERBLOCK_COPY_SECTORS,
        }
    }
}

const SUPERBLOCK_SLOTS_COUNT: usize = 2;

const SUPERBLOCK_MIRRORS_COUNT: usize = 2;

const SUPERBLOCK_COPIES_COUNT: usize = 4;

const _: () = assert!(SUPERBLOCK_COPIES_COUNT == SUPERBLOCK_SLOTS_COUNT * SUPERBLOCK_MIRRORS_COUNT);

const LEGACY_SUPERBLOCK_COPY_SECTORS: u64 = 4;

pub(crate) const SUPERBLOCK_COPY_SECTORS: u64 = 8;

const SUPERBLOCK_FLAG_CLEAN: u32 = 0;

const SUPERBLOCK_FLAG_PENDING_REORG: u32 = 1;

const SUPERBLOCK_FLAG_PENDING_MIGRATION: u32 = 2;

const SUPERBLOCK_BODY_SIZE: usize = SECTOR_SIZE - DIGEST_SIZE;

const SUPERBLOCK_UTXO_OFFSET: usize = 504;

const LEGACY_SUPERBLOCK_USED_SIZE: usize = SUPERBLOCK_UTXO_OFFSET;

const SUPERBLOCK_GRID_HEADER_SIZE: usize = 64;

const SUPERBLOCK_FREE_SET_OFFSET: usize = SUPERBLOCK_UTXO_OFFSET + 72;

const SUPERBLOCK_TXPOS_OFFSET: usize = SUPERBLOCK_FREE_SET_OFFSET
    + crate::grid::FREE_SET_POINTERS_MAX * crate::grid::BLOCK_POINTER_SIZE;

const V4_SUPERBLOCK_USED_SIZE: usize = SUPERBLOCK_TXPOS_OFFSET;

const SUPERBLOCK_TXID_OFFSET: usize = SUPERBLOCK_TXPOS_OFFSET + 280;

const SUPERBLOCK_TXID_FREE_SET_OFFSET: usize = SUPERBLOCK_TXID_OFFSET + 192;

const SUPERBLOCK_USED_SIZE: usize = SUPERBLOCK_TXID_FREE_SET_OFFSET
    + crate::txindex::TXID_GRID_FREE_SET_POINTERS_MAX * crate::grid::BLOCK_POINTER_SIZE;

const _: () = assert!(SUPERBLOCK_TXPOS_OFFSET == 3136);
const _: () = assert!(SUPERBLOCK_TXID_OFFSET == 3416);
const _: () = assert!(SUPERBLOCK_TXID_FREE_SET_OFFSET == 3608);
const _: () = assert!(SUPERBLOCK_USED_SIZE == 3928);
const _: () = assert!(SUPERBLOCK_USED_SIZE <= SUPERBLOCK_BODY_SIZE);
const _: () = assert!(
    SUPERBLOCK_FREE_SET_OFFSET - (SUPERBLOCK_UTXO_OFFSET + 8) == SUPERBLOCK_GRID_HEADER_SIZE
);
const _: () = assert!(
    SUPERBLOCK_TXID_FREE_SET_OFFSET - (SUPERBLOCK_TXID_OFFSET + 128) == SUPERBLOCK_GRID_HEADER_SIZE
);

const _: () = assert!((HEADERS_PER_SECTOR - 1) * crate::block::BLOCK_HEADER_SIZE <= SECTOR_SIZE);

const _: () = assert!((BLOCK_METAS_PER_SECTOR - 1) * BLOCK_META_ROW_SIZE <= SECTOR_SIZE);

const _: () = assert!((FILTER_METAS_PER_SECTOR - 1) * FILTER_META_ROW_SIZE <= SECTOR_SIZE);

const HEADER_COUNT_MAX: u64 = 4_294_967_250;

const OPEN_INITIAL_SECTORS_MAX: usize = 1024;

const OPEN_INITIAL_HEADERS_MAX: usize = 51_200;

const _: () = assert!(OPEN_INITIAL_SECTORS_MAX >= 1);
const _: () = assert!(OPEN_INITIAL_HEADERS_MAX == OPEN_INITIAL_SECTORS_MAX * HEADERS_PER_SECTOR);

const REORG_REPLAY_CHUNK_SECTORS_MAX: usize = 64;

const _: () = assert!(REORG_REPLAY_CHUNK_SECTORS_MAX >= 1);
const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(HEADER_COUNT_MAX <= u32::MAX as u64);

const _: () = assert!(HEADER_COUNT_MAX <= u32::MAX as u64);
const _: () = assert!(HEADER_COUNT_MAX.is_multiple_of(HEADERS_PER_SECTOR as u64));

const _: () = assert!(SECTOR_SIZE.is_power_of_two());

const DEFAULT_SEGMENT_SECTORS_MAX: u32 = 65_536;

const _: () = assert!(
    (crate::transaction::BLOCK_WEIGHT_MAX / SECTOR_SIZE) < DEFAULT_SEGMENT_SECTORS_MAX as usize
);

const BLOCK_RAW_SIZE_MIN: u32 = (crate::block::BLOCK_HEADER_SIZE + 1) as u32;

const UNDO_RAW_SIZE_MIN: u32 = crate::utxo::UNDO_RAW_SIZE_MIN;

const UNDO_RAW_SIZE_MAX: usize = (DEFAULT_SEGMENT_SECTORS_MAX as usize) * SECTOR_SIZE;

const FILTER_RAW_SIZE_MIN: u32 = 1;

const FILTER_RAW_SIZE_MAX: usize = crate::blockfilter::FILTER_BYTES_MAX;

const _: () = assert!(FILTER_RAW_SIZE_MAX <= u32::MAX as usize);
const _: () = assert!((FILTER_RAW_SIZE_MAX / SECTOR_SIZE) < DEFAULT_SEGMENT_SECTORS_MAX as usize);

const _: () = assert!(
    size_of::<u32>()
        + 32
        + 5
        + (crate::transaction::TX_INPUTS_COUNT_MAX + 1)
            * (36
                + 4
                + 1
                + crate::utxo_forest::OUT_NUM_BYTES
                + 8
                + 3
                + crate::script::SCRIPT_SIZE_MAX)
        + 5
        <= UNDO_RAW_SIZE_MAX
);
const _: () = assert!(UNDO_RAW_SIZE_MAX <= u32::MAX as usize);
const _: () = assert!(crate::block::BLOCK_TRANSACTIONS_COUNT_MAX <= u32::MAX as usize);

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_DIRECT: i32 = 0o40000;

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_DIRECT: i32 = 0o200000;

const IO_CHUNK_SECTORS_MAX: usize = 64;
const IO_CHUNK_SECTORS_MAX_U64: u64 = IO_CHUNK_SECTORS_MAX as u64;
const READ_EINTR_RETRIES_MAX: usize = 1024;
const _: () = {
    assert!(usize::BITS <= u64::BITS);
    assert!(IO_CHUNK_SECTORS_MAX >= 1);
    assert!(IO_CHUNK_SECTORS_MAX as u64 == IO_CHUNK_SECTORS_MAX_U64);
    assert!(SECTOR_SIZE.is_power_of_two());
    assert!(align_of::<Sector>() >= SECTOR_SIZE);
    assert!(size_of::<Sector>() == SECTOR_SIZE);
};

fn aligned_buffer_offset(base_addr: usize) -> usize {
    let misalignment = base_addr & (SECTOR_SIZE - 1);
    let offset = (SECTOR_SIZE - misalignment) & (SECTOR_SIZE - 1);
    assert!(offset < SECTOR_SIZE);
    assert_eq!(base_addr.wrapping_add(offset) & (SECTOR_SIZE - 1), 0);
    offset
}

#[derive(Debug, Default)]
pub(crate) struct IoScratch {
    buffer: std::sync::Mutex<Option<AlignedSectorBuf>>,
}

pub(crate) struct AlignedReadBuffer<'a>(&'a mut [[u8; SECTOR_SIZE]]);

impl AlignedReadBuffer<'_> {
    fn reborrow(&mut self) -> AlignedReadBuffer<'_> {
        AlignedReadBuffer(self.0)
    }
}

pub(crate) struct AlignedSectorBuf {
    raw: Vec<u8>,
    aligned_start: usize,
    sector_count: usize,
}

impl std::fmt::Debug for AlignedSectorBuf {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AlignedSectorBuf")
            .field("sector_count", &self.sector_count)
            .finish_non_exhaustive()
    }
}

impl AlignedSectorBuf {
    pub(crate) fn new(sector_count: usize) -> AlignedSectorBuf {
        assert!(sector_count >= 1);
        let byte_len = sector_count
            .checked_mul(SECTOR_SIZE)
            .expect("aligned sector byte length fits in usize");
        let alloc_len = byte_len
            .checked_add(SECTOR_SIZE - 1)
            .expect("aligned sector allocation fits in usize");
        let raw = vec![0u8; alloc_len];
        let aligned_start = aligned_buffer_offset(raw.as_ptr().addr());
        assert!(aligned_start + byte_len <= raw.len());
        assert_eq!(
            raw[aligned_start..aligned_start + byte_len].as_ptr().addr() % SECTOR_SIZE,
            0
        );
        AlignedSectorBuf {
            raw,
            aligned_start,
            sector_count,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        let byte_len = self.sector_count * SECTOR_SIZE;
        let slice = &self.raw[self.aligned_start..self.aligned_start + byte_len];
        assert_eq!(slice.as_ptr().addr() % SECTOR_SIZE, 0);
        slice
    }

    pub(crate) fn as_bytes_mut(&mut self) -> &mut [u8] {
        self.as_slice_mut(self.sector_count)
    }

    fn as_slice_mut(&mut self, sector_count: usize) -> &mut [u8] {
        assert!(sector_count >= 1);
        assert!(sector_count <= self.sector_count);
        let byte_len = sector_count * SECTOR_SIZE;
        let slice = &mut self.raw[self.aligned_start..self.aligned_start + byte_len];
        assert_eq!(slice.as_ptr().addr() % SECTOR_SIZE, 0);
        slice
    }

    pub(crate) fn read_buffer(&mut self, sector_count: usize) -> AlignedReadBuffer<'_> {
        let (sectors, remainder) = self
            .as_slice_mut(sector_count)
            .as_chunks_mut::<SECTOR_SIZE>();
        assert!(remainder.is_empty());
        assert_eq!(sectors.len(), sector_count);
        AlignedReadBuffer(sectors)
    }

    fn sectors(&self) -> &[[u8; SECTOR_SIZE]] {
        let (sectors, remainder) = self.as_bytes().as_chunks::<SECTOR_SIZE>();
        assert!(remainder.is_empty());
        assert_eq!(sectors.len(), self.sector_count);
        sectors
    }

    #[cfg(test)]
    pub(crate) fn sectors_mut(&mut self) -> &mut [[u8; SECTOR_SIZE]] {
        self.read_buffer(self.sector_count).0
    }
}

#[cfg(test)]
impl Clone for AlignedSectorBuf {
    fn clone(&self) -> AlignedSectorBuf {
        let mut cloned = AlignedSectorBuf::new(self.sector_count);
        cloned.as_bytes_mut().copy_from_slice(self.as_bytes());
        cloned
    }
}

trait SectorBytes {
    fn sector_bytes(&self) -> &[u8; SECTOR_SIZE];
}

impl SectorBytes for Sector {
    fn sector_bytes(&self) -> &[u8; SECTOR_SIZE] {
        &self.0
    }
}

impl SectorBytes for [u8; SECTOR_SIZE] {
    fn sector_bytes(&self) -> &[u8; SECTOR_SIZE] {
        self
    }
}

#[repr(align(4096))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sector([u8; SECTOR_SIZE]);

impl Sector {
    pub(crate) const ZERO: Sector = Sector([0; SECTOR_SIZE]);

    pub(crate) fn as_bytes(&self) -> &[u8; SECTOR_SIZE] {
        &self.0
    }

    pub(crate) fn as_bytes_mut(&mut self) -> &mut [u8; SECTOR_SIZE] {
        &mut self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SegmentKind {
    Block,
    Undo,
    Filter,
}

impl SegmentKind {
    const fn dir_name(self) -> &'static str {
        match self {
            SegmentKind::Block => "blocks",
            SegmentKind::Undo => "undo",
            SegmentKind::Filter => "filters",
        }
    }

    const fn file_prefix(self) -> &'static str {
        match self {
            SegmentKind::Block => "blk",
            SegmentKind::Undo => "rev",
            SegmentKind::Filter => "fltr",
        }
    }

    fn file_name(self, segment: u32) -> String {
        format!("{}{segment:05}.dat", self.file_prefix())
    }

    const fn file_id(self, segment: u32) -> FileId {
        match self {
            SegmentKind::Block => FileId::BlockSegment(segment),
            SegmentKind::Undo => FileId::UndoSegment(segment),
            SegmentKind::Filter => FileId::FilterSegment(segment),
        }
    }

    const fn index(self) -> usize {
        match self {
            SegmentKind::Block => 0,
            SegmentKind::Undo => 1,
            SegmentKind::Filter => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FileId {
    Directory,
    Lock,
    Superblock,
    Headers,
    Reorg,
    BlockMeta,
    FilterMeta,
    TxposMeta,
    TxposDir,
    TxposData,
    TxidMeta,
    TxidGrid,
    UtxoGrid,
    BlockSegment(u32),
    UndoSegment(u32),
    FilterSegment(u32),
}

impl FileId {
    const fn name(self) -> &'static str {
        match self {
            FileId::Directory => "datadir",
            FileId::Lock => "lock",
            FileId::Superblock => "superblock",
            FileId::Headers => "headers",
            FileId::Reorg => "reorg",
            FileId::BlockMeta => "block_meta",
            FileId::FilterMeta => "filter_meta",
            FileId::TxposMeta => "txpos_meta",
            FileId::TxposDir => "txpos_dir",
            FileId::TxposData => "txpos_data",
            FileId::TxidMeta => "txid_meta",
            FileId::TxidGrid => "txid_grid",
            FileId::UtxoGrid => "utxo_grid",
            FileId::BlockSegment(_) => "block_segment",
            FileId::UndoSegment(_) => "undo_segment",
            FileId::FilterSegment(_) => "filter_segment",
        }
    }

    const fn is_lazy_file(self) -> bool {
        matches!(
            self,
            FileId::FilterMeta
                | FileId::TxposMeta
                | FileId::TxposDir
                | FileId::TxposData
                | FileId::TxidMeta
                | FileId::TxidGrid
        )
    }
}

impl std::fmt::Display for FileId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (kind, segment) = match *self {
            FileId::BlockSegment(segment) => (SegmentKind::Block, segment),
            FileId::UndoSegment(segment) => (SegmentKind::Undo, segment),
            FileId::FilterSegment(segment) => (SegmentKind::Filter, segment),
            other => return f.write_str(other.name()),
        };
        write!(f, "{}/{}", kind.dir_name(), kind.file_name(segment))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    CreateDir,
    Open,
    Lock,
    Read,
    Write,
    Sync,
    Truncate,
    Metadata,
    Remove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageError {
    file: FileId,
    operation: Operation,
    kind: std::io::ErrorKind,
    os_code: Option<i32>,
}

impl StorageError {
    pub(crate) fn from_io(
        file: FileId,
        operation: Operation,
        error: &std::io::Error,
    ) -> StorageError {
        StorageError {
            file,
            operation,
            kind: error.kind(),
            os_code: error.raw_os_error(),
        }
    }

    pub(crate) fn kind(self) -> std::io::ErrorKind {
        self.kind
    }

    fn superblock_sequence_overflow() -> StorageError {
        StorageError {
            file: FileId::Superblock,
            operation: Operation::Write,
            kind: std::io::ErrorKind::InvalidData,
            os_code: None,
        }
    }

    fn needs_recovery() -> StorageError {
        StorageError {
            file: FileId::Superblock,
            operation: Operation::Write,
            kind: std::io::ErrorKind::Other,
            os_code: None,
        }
    }
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let operation = match self.operation {
            Operation::CreateDir => "create directory",
            Operation::Open => "open",
            Operation::Lock => "lock",
            Operation::Read => "read",
            Operation::Write => "write",
            Operation::Sync => "sync",
            Operation::Truncate => "truncate",
            Operation::Metadata => "metadata",
            Operation::Remove => "remove",
        };
        match self.os_code {
            Some(code) => write!(
                f,
                "{} {operation}: {} (os error {code})",
                self.file, self.kind
            ),
            None => write!(f, "{} {operation}: {}", self.file, self.kind),
        }
    }
}

impl std::error::Error for StorageError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorruptReason {
    Superblock,
    HeaderSector,
    HeadersTruncated,
    ReorgStaging,
    GenesisMismatch,
    TipMismatch,
    BlockMetaSector,
    BlockMetaTruncated,
    FilterMetaSector,
    FilterMetaTruncated,
    TxposMetaSector,
    TxposMetaTruncated,
    TxposDirSector,
    TxposDirTruncated,
    TxposDataSector,
    TxposDataTruncated,
    TxidMetaSector,
    TxidMetaTruncated,
    TxidGrid,
    UtxoGrid,
    BlockData,
}

impl std::fmt::Display for CorruptReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CorruptReason::Superblock => write!(f, "no valid superblock copy"),
            CorruptReason::HeaderSector => write!(f, "corrupt header sector"),
            CorruptReason::HeadersTruncated => write!(f, "headers file is shorter than superblock"),
            CorruptReason::ReorgStaging => write!(f, "corrupt reorg staging data"),
            CorruptReason::GenesisMismatch => write!(f, "stored genesis does not match network"),
            CorruptReason::TipMismatch => write!(f, "stored tip does not match superblock"),
            CorruptReason::BlockMetaSector => write!(f, "corrupt block metadata sector"),
            CorruptReason::BlockMetaTruncated => {
                write!(f, "block metadata file is shorter than superblock")
            }
            CorruptReason::FilterMetaSector => write!(f, "corrupt filter metadata sector"),
            CorruptReason::FilterMetaTruncated => {
                write!(f, "filter metadata file is shorter than superblock")
            }
            CorruptReason::TxposMetaSector => write!(f, "corrupt txpos metadata sector"),
            CorruptReason::TxposMetaTruncated => {
                write!(f, "txpos metadata file is shorter than superblock")
            }
            CorruptReason::TxposDirSector => write!(f, "corrupt txpos directory sector"),
            CorruptReason::TxposDirTruncated => {
                write!(f, "txpos directory file is shorter than superblock")
            }
            CorruptReason::TxposDataSector => write!(f, "corrupt txpos data sector"),
            CorruptReason::TxposDataTruncated => {
                write!(f, "txpos data file is shorter than superblock")
            }
            CorruptReason::TxidMetaSector => write!(f, "corrupt txid metadata sector"),
            CorruptReason::TxidMetaTruncated => {
                write!(f, "txid metadata file is shorter than superblock")
            }
            CorruptReason::TxidGrid => write!(f, "corrupt txid grid"),
            CorruptReason::UtxoGrid => write!(f, "corrupt utxo grid"),
            CorruptReason::BlockData => write!(f, "corrupt stored block or undo data"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationEvent {
    Start {
        from: u32,
        to: u32,
        headers: usize,
        blocks: usize,
    },
    Replay {
        from: u32,
        to: u32,
        height: usize,
        blocks: usize,
    },
    Done {
        from: u32,
        to: u32,
        headers: usize,
        blocks: usize,
    },
    Recover {
        from: u32,
        to: u32,
        headers: usize,
        blocks: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    Io(StorageError),
    Locked,
    UnsupportedFormatVersion {
        expected: u32,
        found: u32,
    },
    WrongNetwork {
        expected: crate::chainparams::Network,
        found: [u8; crate::chainparams::MAGIC_SIZE],
    },
    Corrupt(CorruptReason),
    InvalidHeader(crate::chain::ExtendError),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Io(error) => write!(f, "{error}"),
            OpenError::Locked => write!(f, "data directory is locked by another process"),
            OpenError::UnsupportedFormatVersion { expected, found } => write!(
                f,
                "data directory has format version {found}, expected {expected}"
            ),
            OpenError::WrongNetwork { expected, found } => {
                match crate::chainparams::Network::from_magic(*found) {
                    Some(network) => write!(
                        f,
                        "data directory belongs to {}, not {}",
                        network.dir_name(),
                        expected.dir_name()
                    ),
                    None => write!(
                        f,
                        "data directory belongs to unknown network {:08x}, not {}",
                        u32::from_be_bytes(*found),
                        expected.dir_name()
                    ),
                }
            }
            OpenError::Corrupt(reason) => write!(f, "corrupt store: {reason}"),
            OpenError::InvalidHeader(error) => write!(f, "stored header failed check: {error}"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<StorageError> for OpenError {
    fn from(error: StorageError) -> OpenError {
        OpenError::Io(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadBlockError {
    Io(StorageError),
    Corrupt,
}

pub(crate) type BlockSectorReader = std::sync::Arc<dyn BlockRead>;

pub(crate) trait BlockRead: std::fmt::Debug + Send + Sync {
    fn read_meta_sector(&self, index: u64, sector: &mut Sector) -> Result<(), StorageError>;
    fn read_block_payload(&self, meta: &BlockMeta) -> Result<Vec<u8>, ReadBlockError>;
}

impl<T: Storage> BlockRead for T {
    fn read_meta_sector(&self, index: u64, sector: &mut Sector) -> Result<(), StorageError> {
        self.read_sectors(FileId::BlockMeta, index, std::slice::from_mut(sector))
    }

    fn read_block_payload(&self, meta: &BlockMeta) -> Result<Vec<u8>, ReadBlockError> {
        read_payload_sectors(
            self,
            FileId::BlockSegment(meta.blk_segment),
            meta.blk_sector,
            meta.blk_len,
        )
    }
}

fn read_aligned_via_sectors(
    out: AlignedReadBuffer<'_>,
    read: impl FnOnce(&mut [Sector]) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    let mut scratch = vec![Sector::ZERO; out.0.len()];
    read(&mut scratch)?;
    for (dst, src) in out.0.iter_mut().zip(&scratch) {
        dst.copy_from_slice(src.as_bytes());
    }
    Ok(())
}

pub(crate) trait SectorReader: std::fmt::Debug + Send + Sync {
    fn read_sectors(&self, start_sector: u64, out: &mut [Sector]) -> Result<(), StorageError>;

    fn read_aligned_bytes(
        &self,
        start_sector: u64,
        out: AlignedReadBuffer<'_>,
    ) -> Result<(), StorageError> {
        read_aligned_via_sectors(out, |scratch| self.read_sectors(start_sector, scratch))
    }
}

pub(crate) trait Storage: std::fmt::Debug + Send + Sync {
    fn io_scratch(&self) -> Option<&IoScratch> {
        None
    }

    fn read_sectors(
        &self,
        file: FileId,
        start_sector: u64,
        out: &mut [Sector],
    ) -> Result<(), StorageError>;

    fn read_aligned_bytes(
        &self,
        file: FileId,
        start_sector: u64,
        out: AlignedReadBuffer<'_>,
    ) -> Result<(), StorageError> {
        read_aligned_via_sectors(out, |scratch| {
            self.read_sectors(file, start_sector, scratch)
        })
    }

    fn sector_reader(&self, _file: FileId) -> Option<std::sync::Arc<dyn SectorReader>> {
        None
    }

    fn write_sectors(
        &mut self,
        file: FileId,
        start_sector: u64,
        data: &[Sector],
    ) -> Result<(), StorageError>;

    fn write_aligned_bytes(
        &mut self,
        file: FileId,
        start_sector: u64,
        data: &AlignedSectorBuf,
    ) -> Result<(), StorageError> {
        let mut scratch = vec![Sector::ZERO; data.sector_count];
        for (dst, src) in scratch.iter_mut().zip(data.sectors()) {
            dst.as_bytes_mut().copy_from_slice(src);
        }
        self.write_sectors(file, start_sector, &scratch)
    }

    fn write_padded_bytes(
        &mut self,
        file: FileId,
        start_sector: u64,
        data: &[u8],
    ) -> Result<(), StorageError> {
        let sectors = pad_bytes_to_sectors(data);
        self.write_sectors(file, start_sector, &sectors)
    }

    fn sync(&mut self, file: FileId) -> Result<(), StorageError>;

    fn truncate_sectors(&mut self, file: FileId, sector_count: u64) -> Result<(), StorageError>;

    fn file_bytes(&self, file: FileId) -> Result<u64, StorageError>;

    fn remove_segments_above(
        &mut self,
        kind: SegmentKind,
        max_segment: u32,
    ) -> Result<(), StorageError>;

    fn block_sector_reader(&self) -> BlockSectorReader;
}

#[derive(Debug)]
struct PosixBlockSectorReader {
    dir: std::path::PathBuf,
    block_meta: std::fs::File,
}

impl BlockRead for PosixBlockSectorReader {
    fn read_meta_sector(&self, index: u64, sector: &mut Sector) -> Result<(), StorageError> {
        read_sectors_from_handle(
            &self.block_meta,
            FileId::BlockMeta,
            index,
            std::slice::from_mut(sector),
            None,
        )
    }

    fn read_block_payload(&self, meta: &BlockMeta) -> Result<Vec<u8>, ReadBlockError> {
        let file = FileId::BlockSegment(meta.blk_segment);
        let path = self
            .dir
            .join(SegmentKind::Block.file_name(meta.blk_segment));
        let handle = match open_read_only_file(&path, file) {
            Ok(handle) => handle,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ReadBlockError::Corrupt);
            }
            Err(error) => return Err(ReadBlockError::Io(error)),
        };
        read_payload_chunks(None, meta.blk_sector, meta.blk_len, |start_sector, out| {
            read_aligned_bytes_from_handle(&handle, file, start_sector, out)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SegmentSyncState {
    Clean,
    Dirty,
}

#[derive(Debug)]
struct ActiveSegment {
    segment: u32,
    handle: std::fs::File,
    sync_state: SegmentSyncState,
}

#[derive(Debug)]
struct CachedReadSegment {
    segment: u32,
    handle: std::fs::File,
}

#[derive(Debug)]
struct PosixUtxoGridReader(std::fs::File);

impl SectorReader for PosixUtxoGridReader {
    fn read_sectors(&self, start_sector: u64, out: &mut [Sector]) -> Result<(), StorageError> {
        assert!(!out.is_empty());
        read_sectors_from_handle(&self.0, FileId::UtxoGrid, start_sector, out, None)
    }

    fn read_aligned_bytes(
        &self,
        start_sector: u64,
        out: AlignedReadBuffer<'_>,
    ) -> Result<(), StorageError> {
        read_aligned_bytes_from_handle(&self.0, FileId::UtxoGrid, start_sector, out)
    }
}

#[derive(Debug)]
pub(crate) struct PosixStorage {
    dir: std::path::PathBuf,
    _lock: std::fs::File,
    superblock: std::fs::File,
    headers: std::fs::File,
    reorg: std::fs::File,
    block_meta: std::fs::File,
    filter_meta: Option<std::fs::File>,
    txpos_meta: Option<std::fs::File>,
    txpos_dir: Option<std::fs::File>,
    txpos_data: Option<std::fs::File>,
    txid_meta: Option<std::fs::File>,
    txid_grid: Option<std::fs::File>,
    utxo_grid: std::sync::Arc<PosixUtxoGridReader>,
    active_block: Option<ActiveSegment>,
    active_undo: Option<ActiveSegment>,
    active_filter: Option<ActiveSegment>,
    block_sector_reader: BlockSectorReader,
    cached_read_segments: std::sync::Mutex<[Option<CachedReadSegment>; 3]>,
    io_scratch: IoScratch,
}

impl PosixStorage {
    pub(crate) fn open(dir: &std::path::Path) -> Result<PosixStorage, OpenError> {
        std::fs::create_dir_all(dir).map_err(|error| {
            StorageError::from_io(FileId::Directory, Operation::CreateDir, &error)
        })?;

        let lock_path = dir.join(FileId::Lock.name());
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|error| StorageError::from_io(FileId::Lock, Operation::Open, &error))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(OpenError::Locked),
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(OpenError::Io(StorageError::from_io(
                    FileId::Lock,
                    Operation::Lock,
                    &error,
                )));
            }
        }

        let blocks_dir = dir.join(SegmentKind::Block.dir_name());
        let undo_dir = dir.join(SegmentKind::Undo.dir_name());
        std::fs::create_dir_all(&blocks_dir).map_err(|error| {
            StorageError::from_io(FileId::Directory, Operation::CreateDir, &error)
        })?;
        std::fs::create_dir_all(&undo_dir).map_err(|error| {
            StorageError::from_io(FileId::Directory, Operation::CreateDir, &error)
        })?;

        let superblock = open_data_file(&dir.join(FileId::Superblock.name()), FileId::Superblock)?;
        let headers = open_data_file(&dir.join(FileId::Headers.name()), FileId::Headers)?;
        let reorg = open_data_file(&dir.join(FileId::Reorg.name()), FileId::Reorg)?;
        let block_meta = open_data_file(&dir.join(FileId::BlockMeta.name()), FileId::BlockMeta)?;
        let utxo_grid = open_data_file(&dir.join(FileId::UtxoGrid.name()), FileId::UtxoGrid)?;

        sync_dir(dir)?;
        sync_dir(&blocks_dir)?;
        sync_dir(&undo_dir)?;

        superblock
            .sync_all()
            .map_err(|error| StorageError::from_io(FileId::Superblock, Operation::Sync, &error))?;
        headers
            .sync_all()
            .map_err(|error| StorageError::from_io(FileId::Headers, Operation::Sync, &error))?;
        reorg
            .sync_all()
            .map_err(|error| StorageError::from_io(FileId::Reorg, Operation::Sync, &error))?;
        block_meta
            .sync_all()
            .map_err(|error| StorageError::from_io(FileId::BlockMeta, Operation::Sync, &error))?;
        utxo_grid
            .sync_all()
            .map_err(|error| StorageError::from_io(FileId::UtxoGrid, Operation::Sync, &error))?;

        let block_meta_reader =
            open_read_only_file(&dir.join(FileId::BlockMeta.name()), FileId::BlockMeta)?;
        let block_sector_reader = std::sync::Arc::new(PosixBlockSectorReader {
            dir: blocks_dir,
            block_meta: block_meta_reader,
        });

        Ok(PosixStorage {
            dir: dir.to_path_buf(),
            _lock: lock,
            superblock,
            headers,
            reorg,
            block_meta,
            filter_meta: None,
            txpos_meta: None,
            txpos_dir: None,
            txpos_data: None,
            txid_meta: None,
            txid_grid: None,
            utxo_grid: std::sync::Arc::new(PosixUtxoGridReader(utxo_grid)),
            active_block: None,
            active_undo: None,
            active_filter: None,
            block_sector_reader,
            cached_read_segments: std::sync::Mutex::new([None, None, None]),
            io_scratch: IoScratch::default(),
        })
    }

    fn segment_path(&self, kind: SegmentKind, segment: u32) -> std::path::PathBuf {
        self.dir.join(kind.dir_name()).join(kind.file_name(segment))
    }

    fn active_segment(&self, kind: SegmentKind) -> Option<&ActiveSegment> {
        match kind {
            SegmentKind::Block => self.active_block.as_ref(),
            SegmentKind::Undo => self.active_undo.as_ref(),
            SegmentKind::Filter => self.active_filter.as_ref(),
        }
    }

    fn active_segment_mut(&mut self, kind: SegmentKind) -> &mut Option<ActiveSegment> {
        match kind {
            SegmentKind::Block => &mut self.active_block,
            SegmentKind::Undo => &mut self.active_undo,
            SegmentKind::Filter => &mut self.active_filter,
        }
    }

    fn flush_active_segment_if_dirty(&mut self, kind: SegmentKind) -> Result<bool, StorageError> {
        if let Some(active) = self.active_segment_mut(kind)
            && active.sync_state == SegmentSyncState::Dirty
        {
            let file = kind.file_id(active.segment);
            active
                .handle
                .sync_all()
                .map_err(|error| StorageError::from_io(file, Operation::Sync, &error))?;
            active.sync_state = SegmentSyncState::Clean;
            return Ok(true);
        }
        Ok(false)
    }

    fn lazy_file(&self, file: FileId) -> &Option<std::fs::File> {
        match file {
            FileId::FilterMeta => &self.filter_meta,
            FileId::TxposMeta => &self.txpos_meta,
            FileId::TxposDir => &self.txpos_dir,
            FileId::TxposData => &self.txpos_data,
            FileId::TxidMeta => &self.txid_meta,
            FileId::TxidGrid => &self.txid_grid,
            _ => panic!("not a lazy file: {file:?}"),
        }
    }

    fn lazy_file_mut(&mut self, file: FileId) -> &mut Option<std::fs::File> {
        match file {
            FileId::FilterMeta => &mut self.filter_meta,
            FileId::TxposMeta => &mut self.txpos_meta,
            FileId::TxposDir => &mut self.txpos_dir,
            FileId::TxposData => &mut self.txpos_data,
            FileId::TxidMeta => &mut self.txid_meta,
            FileId::TxidGrid => &mut self.txid_grid,
            _ => panic!("not a lazy file: {file:?}"),
        }
    }

    fn ensure_lazy_file_open(&mut self, file: FileId) -> Result<&std::fs::File, StorageError> {
        assert!(file.is_lazy_file());
        if self.lazy_file(file).is_none() {
            let path = self.dir.join(file.name());
            let opened = open_data_file(&path, file)?;
            sync_dir(&self.dir)?;
            return Ok(self.lazy_file_mut(file).insert(opened));
        }
        Ok(self
            .lazy_file(file)
            .as_ref()
            .expect("lazy file checked open"))
    }

    fn ensure_segment_dir(&self, kind: SegmentKind) -> Result<std::path::PathBuf, StorageError> {
        let dir_path = self.dir.join(kind.dir_name());
        if kind == SegmentKind::Filter {
            std::fs::create_dir_all(&dir_path).map_err(|error| {
                StorageError::from_io(FileId::Directory, Operation::CreateDir, &error)
            })?;
            sync_dir(&self.dir)?;
        }
        Ok(dir_path)
    }

    fn lock_cached_read_segments(
        &self,
    ) -> std::sync::MutexGuard<'_, [Option<CachedReadSegment>; 3]> {
        self.cached_read_segments
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn invalidate_cached_read_segment(&self, kind: SegmentKind, segment: u32) {
        let mut cache = self.lock_cached_read_segments();
        if matches!(&cache[kind.index()], Some(cached) if cached.segment == segment) {
            cache[kind.index()] = None;
        }
    }

    fn invalidate_cached_read_segments_above(&self, kind: SegmentKind, max_segment: u32) {
        let mut cache = self.lock_cached_read_segments();
        if matches!(&cache[kind.index()], Some(cached) if cached.segment > max_segment) {
            cache[kind.index()] = None;
        }
    }

    fn ensure_segment_open_for_write(
        &mut self,
        kind: SegmentKind,
        segment: u32,
    ) -> Result<&std::fs::File, StorageError> {
        self.invalidate_cached_read_segment(kind, segment);
        let needs_open = match self.active_segment(kind) {
            Some(active) => active.segment != segment,
            None => true,
        };
        if needs_open {
            let _flushed = self.flush_active_segment_if_dirty(kind)?;
            let path = self.segment_path(kind, segment);
            let dir_path = self.ensure_segment_dir(kind)?;
            let handle = open_segment_file(&path, &dir_path, kind.file_id(segment))?;
            *self.active_segment_mut(kind) = Some(ActiveSegment {
                segment,
                handle,
                sync_state: SegmentSyncState::Dirty,
            });
        }
        let active = self
            .active_segment_mut(kind)
            .as_mut()
            .expect("active segment just opened");
        assert_eq!(active.segment, segment);
        active.sync_state = SegmentSyncState::Dirty;
        Ok(&active.handle)
    }

    fn sync_segment(&mut self, kind: SegmentKind, segment: u32) -> Result<(), StorageError> {
        let file = kind.file_id(segment);
        if let Some(active) = self.active_segment_mut(kind)
            && active.segment == segment
        {
            active
                .handle
                .sync_all()
                .map_err(|error| StorageError::from_io(file, Operation::Sync, &error))?;
            active.sync_state = SegmentSyncState::Clean;
            return Ok(());
        }
        let path = self.segment_path(kind, segment);
        let dir_path = self.ensure_segment_dir(kind)?;
        let handle = open_segment_file(&path, &dir_path, file)?;
        handle
            .sync_all()
            .map_err(|error| StorageError::from_io(file, Operation::Sync, &error))
    }

    fn fixed_file(&self, file: FileId) -> &std::fs::File {
        match file {
            FileId::Superblock => &self.superblock,
            FileId::Headers => &self.headers,
            FileId::Reorg => &self.reorg,
            FileId::BlockMeta => &self.block_meta,
            FileId::UtxoGrid => &self.utxo_grid.0,
            FileId::Directory
            | FileId::Lock
            | FileId::FilterMeta
            | FileId::TxposMeta
            | FileId::TxposDir
            | FileId::TxposData
            | FileId::TxidMeta
            | FileId::TxidGrid
            | FileId::BlockSegment(_)
            | FileId::UndoSegment(_)
            | FileId::FilterSegment(_) => {
                panic!("not a fixed data file: {file:?}")
            }
        }
    }

    fn with_lazy_read_handle<R>(
        &self,
        file: FileId,
        read: impl FnOnce(&std::fs::File) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        assert!(file.is_lazy_file());
        if let Some(handle) = self.lazy_file(file) {
            return read(handle);
        }
        let path = self.dir.join(file.name());
        let handle = match open_read_only_file(&path, file) {
            Ok(handle) => handle,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let eof = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
                return Err(StorageError::from_io(file, Operation::Read, &eof));
            }
            Err(error) => return Err(error),
        };
        read(&handle)
    }

    fn lazy_file_bytes(&self, file: FileId) -> Result<u64, StorageError> {
        assert!(file.is_lazy_file());
        if let Some(handle) = self.lazy_file(file) {
            let metadata = handle
                .metadata()
                .map_err(|error| StorageError::from_io(file, Operation::Metadata, &error))?;
            return Ok(metadata.len());
        }
        let path = self.dir.join(file.name());
        match std::fs::metadata(&path) {
            Ok(metadata) => Ok(metadata.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(error) => Err(StorageError::from_io(file, Operation::Metadata, &error)),
        }
    }

    fn with_segment_read_handle<R>(
        &self,
        kind: SegmentKind,
        segment: u32,
        read: impl FnOnce(&std::fs::File) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        let file = kind.file_id(segment);
        if let Some(active) = self.active_segment(kind)
            && active.segment == segment
        {
            return read(&active.handle);
        }
        let mut cache = self.lock_cached_read_segments();
        let slot = &mut cache[kind.index()];
        let cached = match slot {
            Some(cached) if cached.segment == segment => cached,
            _ => {
                let path = self.segment_path(kind, segment);
                let handle = match open_read_only_file(&path, file) {
                    Ok(handle) => handle,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        let eof = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
                        return Err(StorageError::from_io(file, Operation::Read, &eof));
                    }
                    Err(error) => return Err(error),
                };
                slot.insert(CachedReadSegment { segment, handle })
            }
        };
        read(&cached.handle)
    }

    fn with_read_handle<R>(
        &self,
        file: FileId,
        read: impl FnOnce(&std::fs::File) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        match file {
            file if file.is_lazy_file() => self.with_lazy_read_handle(file, read),
            FileId::BlockSegment(segment) => {
                self.with_segment_read_handle(SegmentKind::Block, segment, read)
            }
            FileId::UndoSegment(segment) => {
                self.with_segment_read_handle(SegmentKind::Undo, segment, read)
            }
            FileId::FilterSegment(segment) => {
                self.with_segment_read_handle(SegmentKind::Filter, segment, read)
            }
            other => read(self.fixed_file(other)),
        }
    }

    fn write_handle(&mut self, file: FileId) -> Result<(&std::fs::File, &IoScratch), StorageError> {
        let (kind, segment) = match file {
            FileId::BlockSegment(segment) => (SegmentKind::Block, segment),
            FileId::UndoSegment(segment) => (SegmentKind::Undo, segment),
            FileId::FilterSegment(segment) => (SegmentKind::Filter, segment),
            file if file.is_lazy_file() => {
                self.ensure_lazy_file_open(file)?;
                let handle = self
                    .lazy_file(file)
                    .as_ref()
                    .expect("lazy file just opened for write");
                return Ok((handle, &self.io_scratch));
            }
            other => return Ok((self.fixed_file(other), &self.io_scratch)),
        };
        self.ensure_segment_open_for_write(kind, segment)?;
        let active = self
            .active_segment(kind)
            .expect("segment just opened for write");
        assert_eq!(active.segment, segment);
        assert_eq!(active.sync_state, SegmentSyncState::Dirty);
        Ok((&active.handle, &self.io_scratch))
    }

    fn segment_file_bytes(&self, kind: SegmentKind, segment: u32) -> Result<u64, StorageError> {
        let file = kind.file_id(segment);
        if let Some(active) = self.active_segment(kind)
            && active.segment == segment
        {
            let metadata = active
                .handle
                .metadata()
                .map_err(|error| StorageError::from_io(file, Operation::Metadata, &error))?;
            return Ok(metadata.len());
        }
        let path = self.segment_path(kind, segment);
        match std::fs::metadata(&path) {
            Ok(metadata) => Ok(metadata.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(error) => Err(StorageError::from_io(file, Operation::Metadata, &error)),
        }
    }
}

#[cfg_attr(false, mutants::skip)]
fn open_segment_file(
    path: &std::path::Path,
    dir: &std::path::Path,
    file: FileId,
) -> Result<std::fs::File, StorageError> {
    let opened = open_data_file(path, file)?;
    sync_dir(dir)?;
    Ok(opened)
}

#[cfg_attr(false, mutants::skip)]
fn sync_dir(path: &std::path::Path) -> Result<(), StorageError> {
    let dir_file = std::fs::File::open(path)
        .map_err(|error| StorageError::from_io(FileId::Directory, Operation::Open, &error))?;
    dir_file
        .sync_all()
        .map_err(|error| StorageError::from_io(FileId::Directory, Operation::Sync, &error))
}

#[cfg_attr(false, mutants::skip)]
fn open_data_file(path: &std::path::Path, file: FileId) -> Result<std::fs::File, StorageError> {
    #[cfg(target_os = "linux")]
    {
        let direct = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(O_DIRECT)
            .open(path);
        match direct {
            Ok(opened) => Ok(opened),
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(path)
                    .map_err(|fallback| StorageError::from_io(file, Operation::Open, &fallback))
            }
            Err(error) => Err(StorageError::from_io(file, Operation::Open, &error)),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|error| StorageError::from_io(file, Operation::Open, &error))
    }
}

#[cfg_attr(false, mutants::skip)]
fn open_read_only_file(
    path: &std::path::Path,
    file: FileId,
) -> Result<std::fs::File, StorageError> {
    #[cfg(target_os = "linux")]
    {
        let direct = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECT)
            .open(path);
        match direct {
            Ok(opened) => Ok(opened),
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                std::fs::OpenOptions::new()
                    .read(true)
                    .open(path)
                    .map_err(|fallback| StorageError::from_io(file, Operation::Open, &fallback))
            }
            Err(error) => Err(StorageError::from_io(file, Operation::Open, &error)),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|error| StorageError::from_io(file, Operation::Open, &error))
    }
}

fn parse_segment_file_name(kind: SegmentKind, name: &str) -> Option<u32> {
    let rest = name.strip_prefix(kind.file_prefix())?;
    let digits = rest.strip_suffix(".dat")?;
    if digits.len() < 5
        || (digits.len() > 5 && digits.starts_with('0'))
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    digits.parse().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SectorByteRange {
    start_byte_offset: u64,
    sector_count: usize,
}

impl SectorByteRange {
    fn new(
        start_sector: u64,
        sector_count: usize,
        file: FileId,
        operation: Operation,
    ) -> Result<SectorByteRange, StorageError> {
        const { assert!(usize::BITS <= u64::BITS) };
        const { assert!(SECTOR_SIZE as u64 <= i64::MAX as u64) };
        assert!(sector_count >= 1);
        let invalid = || {
            let error = std::io::Error::from(std::io::ErrorKind::InvalidInput);
            StorageError::from_io(file, operation, &error)
        };
        let sector_count_u64 = u64::try_from(sector_count).expect("usize fits in u64");
        let end_sector = start_sector
            .checked_add(sector_count_u64)
            .ok_or_else(invalid)?;
        let end_byte_offset = end_sector
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or_else(invalid)?;
        if end_byte_offset > i64::MAX as u64 {
            return Err(invalid());
        }
        let start_byte_offset = start_sector
            .checked_mul(SECTOR_SIZE as u64)
            .expect("start byte offset fits below validated end byte offset");
        assert_eq!(start_byte_offset % SECTOR_SIZE as u64, 0);
        assert!(start_byte_offset < end_byte_offset);
        Ok(SectorByteRange {
            start_byte_offset,
            sector_count,
        })
    }

    fn byte_offset_at(&self, sector_offset: usize) -> u64 {
        assert!(sector_offset < self.sector_count);
        let byte_delta = u64::try_from(sector_offset)
            .expect("usize fits in u64")
            .checked_mul(SECTOR_SIZE as u64)
            .expect("sector offset within validated range fits in u64");
        let offset = self
            .start_byte_offset
            .checked_add(byte_delta)
            .expect("chunk byte offset within validated range fits in u64");
        assert_eq!(offset % SECTOR_SIZE as u64, 0);
        offset
    }
}

fn read_aligned_exact(
    file: FileId,
    base_offset: u64,
    buf: &mut [u8],
    mut read_at: impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
) -> Result<(), StorageError> {
    const { assert!(usize::BITS <= u64::BITS) };
    assert!(!buf.is_empty());
    assert_eq!(buf.len() % SECTOR_SIZE, 0);
    assert_eq!(buf.as_ptr().addr() % SECTOR_SIZE, 0);
    assert_eq!(base_offset % SECTOR_SIZE as u64, 0);
    assert!(buf.len() <= IO_CHUNK_SECTORS_MAX * SECTOR_SIZE);
    let mut filled_bytes = 0usize;
    let mut eintr_retries = 0usize;
    while filled_bytes < buf.len() {
        let filled_u64 = u64::try_from(filled_bytes).expect("usize fits in u64");
        let offset = base_offset
            .checked_add(filled_u64)
            .expect("validated chunk read offset fits in u64");
        assert_eq!(offset % SECTOR_SIZE as u64, 0);
        let remaining = &mut buf[filled_bytes..];
        assert_eq!(remaining.as_ptr().addr() % SECTOR_SIZE, 0);
        let read_bytes = match read_at(remaining, offset) {
            Ok(read_bytes) => read_bytes,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                if eintr_retries >= READ_EINTR_RETRIES_MAX {
                    return Err(StorageError::from_io(file, Operation::Read, &error));
                }
                eintr_retries += 1;
                continue;
            }
            Err(error) => return Err(StorageError::from_io(file, Operation::Read, &error)),
        };
        if read_bytes == 0 || !read_bytes.is_multiple_of(SECTOR_SIZE) {
            let eof = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
            return Err(StorageError::from_io(file, Operation::Read, &eof));
        }
        assert!(read_bytes >= SECTOR_SIZE);
        assert!(read_bytes <= remaining.len());
        filled_bytes += read_bytes;
    }
    assert_eq!(filled_bytes, buf.len());
    Ok(())
}

fn with_io_scratch<R>(
    scratch: Option<&IoScratch>,
    sector_count: usize,
    f: impl FnOnce(&mut AlignedSectorBuf) -> R,
) -> R {
    assert!(sector_count >= 1);
    if let Some(scratch) = scratch {
        let guard = match scratch.buffer.try_lock() {
            Ok(guard) => Some(guard),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        };
        if let Some(mut guard) = guard {
            let buf = guard.get_or_insert_with(|| AlignedSectorBuf::new(IO_CHUNK_SECTORS_MAX));
            assert_eq!(buf.sector_count, IO_CHUNK_SECTORS_MAX);
            return f(buf);
        }
    }
    let mut fallback = AlignedSectorBuf::new(sector_count.min(IO_CHUNK_SECTORS_MAX));
    f(&mut fallback)
}

fn read_aligned_bytes_from_handle(
    handle: &std::fs::File,
    file: FileId,
    start_sector: u64,
    out: AlignedReadBuffer<'_>,
) -> Result<(), StorageError> {
    let range = SectorByteRange::new(start_sector, out.0.len(), file, Operation::Read)?;
    for (chunk_index, out_chunk) in out.0.chunks_mut(IO_CHUNK_SECTORS_MAX).enumerate() {
        let sector_offset = chunk_index * IO_CHUNK_SECTORS_MAX;
        let base_offset = range.byte_offset_at(sector_offset);
        read_aligned_exact(
            file,
            base_offset,
            out_chunk.as_flattened_mut(),
            |remaining, offset| handle.read_at(remaining, offset),
        )?;
    }
    Ok(())
}

fn read_sectors_from_handle(
    handle: &std::fs::File,
    file: FileId,
    start_sector: u64,
    out: &mut [Sector],
    scratch: Option<&IoScratch>,
) -> Result<(), StorageError> {
    assert!(!out.is_empty());
    let range = SectorByteRange::new(start_sector, out.len(), file, Operation::Read)?;
    match out {
        [] => panic!("read_sectors requires at least one sector"),
        [single] => read_aligned_exact(
            file,
            range.byte_offset_at(0),
            single.as_bytes_mut(),
            |remaining, offset| handle.read_at(remaining, offset),
        ),
        many => with_io_scratch(scratch, many.len(), |chunk_buf| {
            for (chunk_index, out_chunk) in many.chunks_mut(IO_CHUNK_SECTORS_MAX).enumerate() {
                let sector_offset = chunk_index * IO_CHUNK_SECTORS_MAX;
                let base_offset = range.byte_offset_at(sector_offset);
                let buf = chunk_buf.as_slice_mut(out_chunk.len());
                read_aligned_exact(file, base_offset, buf, |remaining, offset| {
                    handle.read_at(remaining, offset)
                })?;
                let (sectors, remainder) = buf.as_chunks::<SECTOR_SIZE>();
                assert!(remainder.is_empty());
                assert_eq!(sectors.len(), out_chunk.len());
                for (dst, src) in out_chunk.iter_mut().zip(sectors) {
                    dst.as_bytes_mut().copy_from_slice(src);
                }
            }
            Ok(())
        }),
    }
}

fn sector_byte_offset(sector: u64) -> u64 {
    sector
        .checked_mul(SECTOR_SIZE as u64)
        .expect("sector byte offset fits in u64")
}

fn sectors_for_bytes(byte_len: u32) -> u32 {
    assert!(byte_len > 0);
    byte_len.div_ceil(SECTOR_SIZE as u32)
}

impl Storage for PosixStorage {
    fn io_scratch(&self) -> Option<&IoScratch> {
        Some(&self.io_scratch)
    }

    fn read_sectors(
        &self,
        file: FileId,
        start_sector: u64,
        out: &mut [Sector],
    ) -> Result<(), StorageError> {
        assert!(!out.is_empty());
        self.with_read_handle(file, |handle| {
            read_sectors_from_handle(handle, file, start_sector, out, self.io_scratch())
        })
    }

    fn read_aligned_bytes(
        &self,
        file: FileId,
        start_sector: u64,
        out: AlignedReadBuffer<'_>,
    ) -> Result<(), StorageError> {
        self.with_read_handle(file, |handle| {
            read_aligned_bytes_from_handle(handle, file, start_sector, out)
        })
    }

    fn block_sector_reader(&self) -> BlockSectorReader {
        self.block_sector_reader.clone()
    }

    fn sector_reader(&self, file: FileId) -> Option<std::sync::Arc<dyn SectorReader>> {
        match file {
            FileId::UtxoGrid => {
                Some(std::sync::Arc::clone(&self.utxo_grid) as std::sync::Arc<dyn SectorReader>)
            }
            _ => None,
        }
    }

    fn write_sectors(
        &mut self,
        file: FileId,
        start_sector: u64,
        data: &[Sector],
    ) -> Result<(), StorageError> {
        assert!(!data.is_empty());
        let range = SectorByteRange::new(start_sector, data.len(), file, Operation::Write)?;
        let (handle, scratch) = self.write_handle(file)?;
        match data {
            [] => panic!("write_sectors requires at least one sector"),
            [single] => {
                let bytes = single.as_bytes();
                assert_eq!(bytes.as_ptr().addr() % SECTOR_SIZE, 0);
                handle
                    .write_all_at(bytes, range.byte_offset_at(0))
                    .map_err(|error| StorageError::from_io(file, Operation::Write, &error))
            }
            many => with_io_scratch(Some(scratch), many.len(), |chunk_buf| {
                for (chunk_index, data_chunk) in many.chunks(IO_CHUNK_SECTORS_MAX).enumerate() {
                    let sector_offset = chunk_index * IO_CHUNK_SECTORS_MAX;
                    let offset = range.byte_offset_at(sector_offset);
                    let buf = chunk_buf.as_slice_mut(data_chunk.len());
                    let (sectors, remainder) = buf.as_chunks_mut::<SECTOR_SIZE>();
                    assert!(remainder.is_empty());
                    assert_eq!(sectors.len(), data_chunk.len());
                    for (dst, src) in sectors.iter_mut().zip(data_chunk) {
                        dst.copy_from_slice(src.as_bytes());
                    }
                    handle
                        .write_all_at(buf, offset)
                        .map_err(|error| StorageError::from_io(file, Operation::Write, &error))?;
                }
                Ok(())
            }),
        }
    }

    fn write_aligned_bytes(
        &mut self,
        file: FileId,
        start_sector: u64,
        data: &AlignedSectorBuf,
    ) -> Result<(), StorageError> {
        let range = SectorByteRange::new(start_sector, data.sector_count, file, Operation::Write)?;
        let (handle, _) = self.write_handle(file)?;
        for (chunk_index, chunk) in data.sectors().chunks(IO_CHUNK_SECTORS_MAX).enumerate() {
            let data_chunk = chunk.as_flattened();
            let sector_offset = chunk_index * IO_CHUNK_SECTORS_MAX;
            let offset = range.byte_offset_at(sector_offset);
            assert_eq!(data_chunk.as_ptr().addr() % SECTOR_SIZE, 0);
            handle
                .write_all_at(data_chunk, offset)
                .map_err(|error| StorageError::from_io(file, Operation::Write, &error))?;
        }
        Ok(())
    }

    fn write_padded_bytes(
        &mut self,
        file: FileId,
        start_sector: u64,
        data: &[u8],
    ) -> Result<(), StorageError> {
        assert!(!data.is_empty());
        let total_sectors = data.len().div_ceil(SECTOR_SIZE);
        let range = SectorByteRange::new(start_sector, total_sectors, file, Operation::Write)?;
        let (handle, scratch) = self.write_handle(file)?;
        with_io_scratch(Some(scratch), total_sectors, |chunk_buf| {
            for (chunk_index, data_chunk) in
                data.chunks(IO_CHUNK_SECTORS_MAX * SECTOR_SIZE).enumerate()
            {
                let sector_offset = chunk_index * IO_CHUNK_SECTORS_MAX;
                let chunk_sectors = data_chunk.len().div_ceil(SECTOR_SIZE);
                let offset = range.byte_offset_at(sector_offset);
                let buf = chunk_buf.as_slice_mut(chunk_sectors);
                buf[..data_chunk.len()].copy_from_slice(data_chunk);
                buf[data_chunk.len()..].fill(0);
                handle
                    .write_all_at(buf, offset)
                    .map_err(|error| StorageError::from_io(file, Operation::Write, &error))?;
            }
            Ok(())
        })
    }

    #[cfg_attr(false, mutants::skip)]
    fn sync(&mut self, file: FileId) -> Result<(), StorageError> {
        match file {
            file if file.is_lazy_file() => {
                if self.lazy_file(file).is_none() {
                    let exists = self.dir.join(file.name()).try_exists().map_err(|error| {
                        StorageError::from_io(file, Operation::Metadata, &error)
                    })?;
                    if !exists {
                        return Ok(());
                    }
                }
                self.ensure_lazy_file_open(file)?
                    .sync_all()
                    .map_err(|error| StorageError::from_io(file, Operation::Sync, &error))
            }
            FileId::BlockSegment(segment) => self.sync_segment(SegmentKind::Block, segment),
            FileId::UndoSegment(segment) => self.sync_segment(SegmentKind::Undo, segment),
            FileId::FilterSegment(segment) => self.sync_segment(SegmentKind::Filter, segment),
            other => self
                .fixed_file(other)
                .sync_all()
                .map_err(|error| StorageError::from_io(file, Operation::Sync, &error)),
        }
    }

    fn truncate_sectors(&mut self, file: FileId, sector_count: u64) -> Result<(), StorageError> {
        let byte_len = sector_byte_offset(sector_count);
        let handle = match file {
            file if file.is_lazy_file() => {
                if sector_count == 0 && self.lazy_file(file).is_none() {
                    let exists = self.dir.join(file.name()).try_exists().map_err(|error| {
                        StorageError::from_io(file, Operation::Metadata, &error)
                    })?;
                    if !exists {
                        return Ok(());
                    }
                }
                self.ensure_lazy_file_open(file)?
            }
            FileId::BlockSegment(segment) => {
                self.ensure_segment_open_for_write(SegmentKind::Block, segment)?
            }
            FileId::UndoSegment(segment) => {
                self.ensure_segment_open_for_write(SegmentKind::Undo, segment)?
            }
            FileId::FilterSegment(segment) => {
                self.ensure_segment_open_for_write(SegmentKind::Filter, segment)?
            }
            other => self.fixed_file(other),
        };
        handle
            .set_len(byte_len)
            .map_err(|error| StorageError::from_io(file, Operation::Truncate, &error))
    }

    fn file_bytes(&self, file: FileId) -> Result<u64, StorageError> {
        match file {
            file if file.is_lazy_file() => self.lazy_file_bytes(file),
            FileId::BlockSegment(segment) => self.segment_file_bytes(SegmentKind::Block, segment),
            FileId::UndoSegment(segment) => self.segment_file_bytes(SegmentKind::Undo, segment),
            FileId::FilterSegment(segment) => self.segment_file_bytes(SegmentKind::Filter, segment),
            other => {
                let metadata = self
                    .fixed_file(other)
                    .metadata()
                    .map_err(|error| StorageError::from_io(other, Operation::Metadata, &error))?;
                Ok(metadata.len())
            }
        }
    }

    fn remove_segments_above(
        &mut self,
        kind: SegmentKind,
        max_segment: u32,
    ) -> Result<(), StorageError> {
        self.invalidate_cached_read_segments_above(kind, max_segment);
        if matches!(
            self.active_segment(kind),
            Some(active) if active.segment > max_segment
        ) {
            *self.active_segment_mut(kind) = None;
        }
        let segment_dir = self.dir.join(kind.dir_name());
        let entries = match std::fs::read_dir(&segment_dir) {
            Ok(entries) => entries,
            Err(error)
                if kind == SegmentKind::Filter && error.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok(());
            }
            Err(error) => {
                return Err(StorageError::from_io(
                    FileId::Directory,
                    Operation::Read,
                    &error,
                ));
            }
        };
        let mut removed_any = false;
        for entry in entries {
            let entry = entry.map_err(|error| {
                StorageError::from_io(FileId::Directory, Operation::Read, &error)
            })?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(segment) = parse_segment_file_name(kind, name) else {
                continue;
            };
            if segment > max_segment {
                std::fs::remove_file(entry.path()).map_err(|error| {
                    StorageError::from_io(kind.file_id(segment), Operation::Remove, &error)
                })?;
                removed_any = true;
            }
        }
        if removed_any {
            sync_dir(&segment_dir)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockMeta {
    pub(crate) blk_segment: u32,
    pub(crate) blk_sector: u32,
    pub(crate) blk_len: u32,
    pub(crate) undo_segment: u32,
    pub(crate) undo_sector: u32,
    pub(crate) undo_len: u32,
    pub(crate) first_tx_num: u64,
    pub(crate) tx_count: u32,
    pub(crate) out_count: u32,
    pub(crate) first_out_num: u64,
    pub(crate) blk_digest: [u8; DIGEST_SIZE],
    pub(crate) undo_digest: [u8; DIGEST_SIZE],
}

impl BlockMeta {
    pub(crate) fn out_range(&self) -> crate::swiftsync::BlockOutRange {
        let out_count = std::num::NonZeroU32::new(self.out_count)
            .expect("stored block meta has nonzero out_count");
        crate::swiftsync::BlockOutRange::new(self.first_out_num, out_count)
            .expect("stored block meta out range is valid")
    }

    fn encode_into(&self, out: &mut [u8]) {
        assert_eq!(out.len(), BLOCK_META_ROW_SIZE);
        assert!(self.blk_len >= BLOCK_RAW_SIZE_MIN);
        assert!(self.blk_len as usize <= crate::transaction::BLOCK_WEIGHT_MAX);
        assert!(self.undo_len >= UNDO_RAW_SIZE_MIN);
        assert!(self.undo_len as usize <= UNDO_RAW_SIZE_MAX);
        assert!(self.tx_count >= 1);
        assert!(self.tx_count as usize <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
        assert!(self.out_count >= 1);
        assert!(self.out_count as usize <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
        assert!(
            self.blk_sector
                .checked_add(sectors_for_bytes(self.blk_len))
                .is_some()
        );
        assert!(
            self.undo_sector
                .checked_add(sectors_for_bytes(self.undo_len))
                .is_some()
        );
        assert!(
            self.first_tx_num
                .checked_add(u64::from(self.tx_count))
                .is_some()
        );
        assert!(
            self.first_out_num
                .checked_add(u64::from(self.out_count))
                .is_some_and(|end| end <= crate::utxo_forest::OUT_NUM_COUNT_MAX)
        );
        out[0..4].copy_from_slice(&self.blk_segment.to_le_bytes());
        out[4..8].copy_from_slice(&self.blk_sector.to_le_bytes());
        out[8..12].copy_from_slice(&self.blk_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.undo_segment.to_le_bytes());
        out[16..20].copy_from_slice(&self.undo_sector.to_le_bytes());
        out[20..24].copy_from_slice(&self.undo_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.first_tx_num.to_le_bytes());
        out[32..36].copy_from_slice(&self.tx_count.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_count.to_le_bytes());
        out[40..48].copy_from_slice(&self.first_out_num.to_le_bytes());
        out[48..80].copy_from_slice(&self.blk_digest);
        out[80..112].copy_from_slice(&self.undo_digest);
        out[112..128].fill(0);
    }

    fn decode(bytes: &[u8]) -> Option<BlockMeta> {
        assert_eq!(bytes.len(), BLOCK_META_ROW_SIZE);
        if !bytes[112..128].iter().all(|&byte| byte == 0) {
            return None;
        }
        let blk_segment = u32::from_le_bytes(read_array(&bytes[0..4]));
        let blk_sector = u32::from_le_bytes(read_array(&bytes[4..8]));
        let blk_len = u32::from_le_bytes(read_array(&bytes[8..12]));
        let undo_segment = u32::from_le_bytes(read_array(&bytes[12..16]));
        let undo_sector = u32::from_le_bytes(read_array(&bytes[16..20]));
        let undo_len = u32::from_le_bytes(read_array(&bytes[20..24]));
        let first_tx_num = u64::from_le_bytes(read_array(&bytes[24..32]));
        let tx_count = u32::from_le_bytes(read_array(&bytes[32..36]));
        let out_count = u32::from_le_bytes(read_array(&bytes[36..40]));
        let first_out_num = u64::from_le_bytes(read_array(&bytes[40..48]));
        let blk_digest = read_array::<DIGEST_SIZE>(&bytes[48..80]);
        let undo_digest = read_array::<DIGEST_SIZE>(&bytes[80..112]);
        if blk_len < BLOCK_RAW_SIZE_MIN
            || blk_len as usize > crate::transaction::BLOCK_WEIGHT_MAX
            || undo_len < UNDO_RAW_SIZE_MIN
            || undo_len as usize > UNDO_RAW_SIZE_MAX
            || tx_count == 0
            || tx_count as usize > crate::block::BLOCK_TRANSACTIONS_COUNT_MAX
            || out_count == 0
            || out_count as usize > crate::transaction::TX_OUTPUTS_COUNT_MAX
        {
            return None;
        }
        if blk_sector.checked_add(sectors_for_bytes(blk_len)).is_none()
            || undo_sector
                .checked_add(sectors_for_bytes(undo_len))
                .is_none()
            || first_tx_num.checked_add(u64::from(tx_count)).is_none()
            || first_out_num
                .checked_add(u64::from(out_count))
                .is_none_or(|end| end > crate::utxo_forest::OUT_NUM_COUNT_MAX)
        {
            return None;
        }
        Some(BlockMeta {
            blk_segment,
            blk_sector,
            blk_len,
            undo_segment,
            undo_sector,
            undo_len,
            first_tx_num,
            tx_count,
            out_count,
            first_out_num,
            blk_digest,
            undo_digest,
        })
    }

    fn blk_end_sector(&self) -> u32 {
        self.blk_sector
            .checked_add(sectors_for_bytes(self.blk_len))
            .expect("block end sector fits in u32")
    }

    fn undo_end_sector(&self) -> u32 {
        self.undo_sector
            .checked_add(sectors_for_bytes(self.undo_len))
            .expect("undo end sector fits in u32")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FilterMeta {
    pub(crate) filter_segment: u32,
    pub(crate) filter_sector: u32,
    pub(crate) filter_len: u32,
    pub(crate) block_hash: [u8; 32],
    pub(crate) filter_hash: [u8; 32],
    pub(crate) filter_header: [u8; 32],
}

impl FilterMeta {
    fn encode_into(&self, out: &mut [u8]) {
        assert_eq!(out.len(), FILTER_META_ROW_SIZE);
        assert!(self.filter_len >= FILTER_RAW_SIZE_MIN);
        assert!((self.filter_len as usize) <= FILTER_RAW_SIZE_MAX);
        assert!(
            self.filter_sector
                .checked_add(sectors_for_bytes(self.filter_len))
                .is_some()
        );
        out[0..4].copy_from_slice(&self.filter_segment.to_le_bytes());
        out[4..8].copy_from_slice(&self.filter_sector.to_le_bytes());
        out[8..12].copy_from_slice(&self.filter_len.to_le_bytes());
        out[12..16].fill(0);
        out[16..48].copy_from_slice(&self.block_hash);
        out[48..80].copy_from_slice(&self.filter_hash);
        out[80..112].copy_from_slice(&self.filter_header);
        out[112..128].fill(0);
    }

    fn decode(bytes: &[u8]) -> Option<FilterMeta> {
        assert_eq!(bytes.len(), FILTER_META_ROW_SIZE);
        if bytes[12..16] != [0; 4] || bytes[112..128] != [0; 16] {
            return None;
        }
        let filter_segment = u32::from_le_bytes(read_array(&bytes[0..4]));
        let filter_sector = u32::from_le_bytes(read_array(&bytes[4..8]));
        let filter_len = u32::from_le_bytes(read_array(&bytes[8..12]));
        let block_hash = read_array::<32>(&bytes[16..48]);
        let filter_hash = read_array::<32>(&bytes[48..80]);
        let filter_header = read_array::<32>(&bytes[80..112]);
        if filter_len < FILTER_RAW_SIZE_MIN || (filter_len as usize) > FILTER_RAW_SIZE_MAX {
            return None;
        }
        filter_sector.checked_add(sectors_for_bytes(filter_len))?;
        Some(FilterMeta {
            filter_segment,
            filter_sector,
            filter_len,
            block_hash,
            filter_hash,
            filter_header,
        })
    }

    fn filter_end_sector(&self) -> u32 {
        self.filter_sector
            .checked_add(sectors_for_bytes(self.filter_len))
            .expect("filter end sector fits in u32")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FilterTip {
    pub(crate) height: usize,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) filter_header: bitcoin_hashes::sha256d::Hash,
}

pub(crate) struct PendingFilter {
    filter: crate::blockfilter::BasicFilter,
    hash: bitcoin_hashes::sha256d::Hash,
    header: bitcoin_hashes::sha256d::Hash,
}

impl PendingFilter {
    pub(crate) fn new(
        filter: crate::blockfilter::BasicFilter,
        previous: bitcoin_hashes::sha256d::Hash,
    ) -> (Self, bitcoin_hashes::sha256d::Hash) {
        let hash = filter.filter_hash();
        let header = crate::blockfilter::filter_header(hash, previous);
        (
            Self {
                filter,
                hash,
                header,
            },
            header,
        )
    }

    pub(crate) fn record(&self) -> FilterRecord<'_> {
        FilterRecord {
            block_hash: *self.filter.block_hash().as_byte_array(),
            filter_hash: *self.hash.as_byte_array(),
            filter_header: *self.header.as_byte_array(),
            raw_filter: self.filter.as_bytes(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FilterRecord<'a> {
    block_hash: [u8; 32],
    filter_hash: [u8; 32],
    filter_header: [u8; 32],
    raw_filter: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NonEmptyFilterCursor {
    count: std::num::NonZeroU64,
    active_segment: u32,
    active_sectors: std::num::NonZeroU32,
    meta_full_sectors: u64,
    meta_last_digest: [u8; DIGEST_SIZE],
    tip_filter_header: [u8; 32],
    tip_block_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterCursor {
    Empty,
    Populated(NonEmptyFilterCursor),
}

impl FilterCursor {
    fn count(self) -> u64 {
        match self {
            FilterCursor::Empty => 0,
            FilterCursor::Populated(cursor) => cursor.count.get(),
        }
    }

    fn meta_full_sectors(self) -> u64 {
        match self {
            FilterCursor::Empty => 0,
            FilterCursor::Populated(cursor) => cursor.meta_full_sectors,
        }
    }

    fn meta_last_digest(self) -> [u8; DIGEST_SIZE] {
        match self {
            FilterCursor::Empty => [0; DIGEST_SIZE],
            FilterCursor::Populated(cursor) => cursor.meta_last_digest,
        }
    }

    fn active_segment(self) -> u32 {
        match self {
            FilterCursor::Empty => 0,
            FilterCursor::Populated(cursor) => cursor.active_segment,
        }
    }

    fn active_sectors(self) -> u32 {
        match self {
            FilterCursor::Empty => 0,
            FilterCursor::Populated(cursor) => cursor.active_sectors.get(),
        }
    }

    fn tip_filter_header(self) -> [u8; 32] {
        match self {
            FilterCursor::Empty => [0; 32],
            FilterCursor::Populated(cursor) => cursor.tip_filter_header,
        }
    }

    fn tip_block_hash(self) -> [u8; 32] {
        match self {
            FilterCursor::Empty => [0; 32],
            FilterCursor::Populated(cursor) => cursor.tip_block_hash,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TxIndexHeightMeta {
    pub(crate) block_hash: [u8; 32],
    pub(crate) end_tx_num: u64,
}

impl TxIndexHeightMeta {
    fn encode_into(&self, out: &mut [u8]) {
        assert_eq!(out.len(), TX_INDEX_HEIGHT_META_ROW_SIZE);
        assert!(self.end_tx_num >= 1);
        assert!(self.end_tx_num <= crate::txindex::TX_NUM_COUNT_MAX);
        out[0..32].copy_from_slice(&self.block_hash);
        out[32..40].copy_from_slice(&self.end_tx_num.to_le_bytes());
    }

    fn decode(bytes: &[u8]) -> Option<TxIndexHeightMeta> {
        assert_eq!(bytes.len(), TX_INDEX_HEIGHT_META_ROW_SIZE);
        let block_hash = read_array::<32>(&bytes[0..32]);
        let end_tx_num = u64::from_le_bytes(read_array(&bytes[32..40]));
        if end_tx_num == 0 || end_tx_num > crate::txindex::TX_NUM_COUNT_MAX {
            return None;
        }
        Some(TxIndexHeightMeta {
            block_hash,
            end_tx_num,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TxIndexTip {
    pub(crate) height: usize,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) tx_count: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TxposDirEntry {
    data_sector: u32,
    offset: u16,
    len: u16,
}

impl TxposDirEntry {
    fn encode_into(&self, out: &mut [u8]) {
        assert_eq!(out.len(), TXPOS_DIR_ROW_SIZE);
        assert!(self.len >= 1);
        assert!(usize::from(self.len) <= crate::txindex::TXPOS_CHUNK_BYTES_MAX);
        assert!(
            usize::from(self.offset)
                .checked_add(usize::from(self.len))
                .is_some_and(|end| end <= TXPOS_DATA_PAYLOAD_MAX)
        );
        out[0..4].copy_from_slice(&self.data_sector.to_le_bytes());
        out[4..6].copy_from_slice(&self.offset.to_le_bytes());
        out[6..8].copy_from_slice(&self.len.to_le_bytes());
    }

    fn decode(bytes: &[u8]) -> Option<TxposDirEntry> {
        assert_eq!(bytes.len(), TXPOS_DIR_ROW_SIZE);
        let data_sector = u32::from_le_bytes(read_array(&bytes[0..4]));
        let offset = u16::from_le_bytes(read_array(&bytes[4..6]));
        let len = u16::from_le_bytes(read_array(&bytes[6..8]));
        if len == 0 || usize::from(len) > crate::txindex::TXPOS_CHUNK_BYTES_MAX {
            return None;
        }
        let end = usize::from(offset).checked_add(usize::from(len))?;
        if end > TXPOS_DATA_PAYLOAD_MAX {
            return None;
        }
        Some(TxposDirEntry {
            data_sector,
            offset,
            len,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TxposDataTail {
    packed_chunks: Vec<Vec<u8>>,
    partial_txs: Vec<crate::txindex::TxPos>,
}

impl TxposDataTail {
    fn empty() -> TxposDataTail {
        TxposDataTail {
            packed_chunks: Vec::new(),
            partial_txs: Vec::new(),
        }
    }

    fn packed_bytes_len(&self) -> usize {
        self.packed_chunks
            .iter()
            .fold(0usize, |acc, chunk| acc + 2 + chunk.len())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TxposBlockRecord<'a> {
    pub(crate) block_hash: [u8; 32],
    pub(crate) positions: &'a [crate::txindex::TxPos],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TxidBlockRecord<'a> {
    pub(crate) block_hash: [u8; 32],
    pub(crate) keys: &'a [crate::txindex::TxidKey],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NonEmptyTxposCursor {
    height_count: std::num::NonZeroU64,
    tx_count: std::num::NonZeroU64,
    flushed_chunk_count: u64,
    data_full_sectors: u64,
    dir_full_sectors: u64,
    meta_full_sectors: u64,
    data_last_digest: [u8; DIGEST_SIZE],
    dir_last_digest: [u8; DIGEST_SIZE],
    meta_last_digest: [u8; DIGEST_SIZE],
    tip_block_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TxposCursor {
    Empty,
    Populated(NonEmptyTxposCursor),
}

impl TxposCursor {
    fn height_count(self) -> u64 {
        match self {
            TxposCursor::Empty => 0,
            TxposCursor::Populated(cursor) => cursor.height_count.get(),
        }
    }

    fn tx_count(self) -> u64 {
        match self {
            TxposCursor::Empty => 0,
            TxposCursor::Populated(cursor) => cursor.tx_count.get(),
        }
    }

    fn flushed_chunk_count(self) -> u64 {
        match self {
            TxposCursor::Empty => 0,
            TxposCursor::Populated(cursor) => cursor.flushed_chunk_count,
        }
    }

    fn data_full_sectors(self) -> u64 {
        match self {
            TxposCursor::Empty => 0,
            TxposCursor::Populated(cursor) => cursor.data_full_sectors,
        }
    }

    fn dir_full_sectors(self) -> u64 {
        match self {
            TxposCursor::Empty => 0,
            TxposCursor::Populated(cursor) => cursor.dir_full_sectors,
        }
    }

    fn meta_full_sectors(self) -> u64 {
        match self {
            TxposCursor::Empty => 0,
            TxposCursor::Populated(cursor) => cursor.meta_full_sectors,
        }
    }

    fn data_last_digest(self) -> [u8; DIGEST_SIZE] {
        match self {
            TxposCursor::Empty => [0; DIGEST_SIZE],
            TxposCursor::Populated(cursor) => cursor.data_last_digest,
        }
    }

    fn dir_last_digest(self) -> [u8; DIGEST_SIZE] {
        match self {
            TxposCursor::Empty => [0; DIGEST_SIZE],
            TxposCursor::Populated(cursor) => cursor.dir_last_digest,
        }
    }

    fn meta_last_digest(self) -> [u8; DIGEST_SIZE] {
        match self {
            TxposCursor::Empty => [0; DIGEST_SIZE],
            TxposCursor::Populated(cursor) => cursor.meta_last_digest,
        }
    }

    fn tip_block_hash(self) -> [u8; 32] {
        match self {
            TxposCursor::Empty => [0; 32],
            TxposCursor::Populated(cursor) => cursor.tip_block_hash,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NonEmptyTxidCursor {
    height_count: std::num::NonZeroU64,
    tx_count: std::num::NonZeroU64,
    meta_full_sectors: u64,
    meta_last_digest: [u8; DIGEST_SIZE],
    tip_block_hash: [u8; 32],
    grid: crate::grid::GridCheckpoint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TxidCursor {
    Empty,
    Populated(NonEmptyTxidCursor),
}

impl TxidCursor {
    fn height_count(&self) -> u64 {
        match self {
            TxidCursor::Empty => 0,
            TxidCursor::Populated(cursor) => cursor.height_count.get(),
        }
    }

    fn tx_count(&self) -> u64 {
        match self {
            TxidCursor::Empty => 0,
            TxidCursor::Populated(cursor) => cursor.tx_count.get(),
        }
    }

    fn meta_full_sectors(&self) -> u64 {
        match self {
            TxidCursor::Empty => 0,
            TxidCursor::Populated(cursor) => cursor.meta_full_sectors,
        }
    }

    fn meta_last_digest(&self) -> [u8; DIGEST_SIZE] {
        match self {
            TxidCursor::Empty => [0; DIGEST_SIZE],
            TxidCursor::Populated(cursor) => cursor.meta_last_digest,
        }
    }

    fn tip_block_hash(&self) -> [u8; 32] {
        match self {
            TxidCursor::Empty => [0; 32],
            TxidCursor::Populated(cursor) => cursor.tip_block_hash,
        }
    }

    fn grid(&self) -> Option<&crate::grid::GridCheckpoint> {
        match self {
            TxidCursor::Empty => None,
            TxidCursor::Populated(cursor) => Some(&cursor.grid),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockRecord<'a> {
    pub(crate) raw_block: &'a [u8],
    pub(crate) raw_undo: &'a [u8],
    pub(crate) tx_count: u32,
    pub(crate) out_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BlockCursor {
    height: u64,
    blk_active_segment: u32,
    blk_active_sectors: u32,
    undo_active_segment: u32,
    undo_active_sectors: u32,
    meta_full_sectors: u64,
    meta_last_digest: [u8; DIGEST_SIZE],
    next_tx_num: u64,
    next_out_num: u64,
}

impl BlockCursor {
    const EMPTY: BlockCursor = BlockCursor {
        height: 0,
        blk_active_segment: 0,
        blk_active_sectors: 0,
        undo_active_segment: 0,
        undo_active_sectors: 0,
        meta_full_sectors: 0,
        meta_last_digest: [0; DIGEST_SIZE],
        next_tx_num: 0,
        next_out_num: 0,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SuperblockSequence(std::num::NonZeroU64);

impl SuperblockSequence {
    const INITIAL: SuperblockSequence = SuperblockSequence(std::num::NonZeroU64::MIN);

    fn new(raw: u64) -> Option<SuperblockSequence> {
        std::num::NonZeroU64::new(raw).map(SuperblockSequence)
    }

    const fn get(self) -> u64 {
        self.0.get()
    }

    fn slot(self) -> usize {
        (self.get() % SUPERBLOCK_SLOTS_COUNT as u64) as usize
    }

    fn next(self) -> Result<SuperblockSequence, StorageError> {
        let next = self
            .0
            .checked_add(1)
            .ok_or_else(StorageError::superblock_sequence_overflow)?;
        assert!(next.get() > self.get());
        Ok(SuperblockSequence(next))
    }

    fn next_pending(self) -> Result<PendingSuperblockSequence, StorageError> {
        let next = self.next()?;
        let pending = PendingSuperblockSequence::new(next.get())
            .ok_or_else(StorageError::superblock_sequence_overflow)?;
        assert!(pending.get() > self.get());
        assert!(pending.get() < u64::MAX);
        Ok(pending)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PendingSuperblockSequence(std::num::NonZeroU64);

impl PendingSuperblockSequence {
    fn new(raw: u64) -> Option<PendingSuperblockSequence> {
        if raw < u64::MAX {
            std::num::NonZeroU64::new(raw).map(PendingSuperblockSequence)
        } else {
            None
        }
    }

    const fn get(self) -> u64 {
        self.0.get()
    }

    const fn as_sequence(self) -> SuperblockSequence {
        SuperblockSequence(self.0)
    }

    fn next_clean(self) -> SuperblockSequence {
        assert!(self.get() < u64::MAX);
        let next = self
            .0
            .checked_add(1)
            .expect("pending superblock sequence is below u64::MAX");
        assert!(next.get() > self.get());
        SuperblockSequence(next)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingReorg {
    sequence: PendingSuperblockSequence,
    start_sector: u64,
    sector_count: u64,
    staging_digest: [u8; DIGEST_SIZE],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SuperblockState {
    Clean {
        sequence: SuperblockSequence,
    },
    Pending(PendingReorg),
    PendingMigration {
        sequence: PendingSuperblockSequence,
        from: LegacyFormatVersion,
    },
}

impl SuperblockState {
    const fn sequence(self) -> SuperblockSequence {
        match self {
            SuperblockState::Clean { sequence } => sequence,
            SuperblockState::Pending(pending) => pending.sequence.as_sequence(),
            SuperblockState::PendingMigration { sequence, .. } => sequence.as_sequence(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UtxoCheckpoint {
    pub(crate) coins_count: u64,
    pub(crate) grid: Option<crate::grid::GridCheckpoint>,
}

impl UtxoCheckpoint {
    pub(crate) const EMPTY: UtxoCheckpoint = UtxoCheckpoint {
        coins_count: 0,
        grid: None,
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Superblock {
    state: SuperblockState,
    header_count: u64,
    full_sectors: u64,
    last_sector_digest: [u8; DIGEST_SIZE],
    tip_hash: [u8; 32],
    tip_work: crate::pow::Work,
    tail: Vec<crate::block::BlockHeader>,
    blocks: BlockCursor,
    block_meta_tail: Vec<BlockMeta>,
    filters: FilterCursor,
    filter_meta_tail: Vec<FilterMeta>,
    utxo: UtxoCheckpoint,
    txpos: TxposCursor,
    txpos_meta_tail: Vec<TxIndexHeightMeta>,
    txpos_dir_tail: Vec<TxposDirEntry>,
    txpos_data_tail: TxposDataTail,
    txid: TxidCursor,
    txid_meta_tail: Vec<TxIndexHeightMeta>,
}

impl Superblock {
    const fn sequence(&self) -> SuperblockSequence {
        self.state.sequence()
    }
}

enum DecodedSuperblock {
    Valid(Box<Superblock>),
    LegacyV4(Box<Superblock>),
    LegacyV3(Box<Superblock>),
    UnsupportedVersion(u32),
    WrongNetwork([u8; crate::chainparams::MAGIC_SIZE]),
    Corrupt,
}

fn sha256_bytes(bytes: &[u8]) -> [u8; DIGEST_SIZE] {
    bitcoin_hashes::sha256::Hash::hash(bytes).to_byte_array()
}

trait SectorRow: Sized {
    const LAYOUT: ChainedSectorLayout;
    const ROW_SIZE: usize = Self::LAYOUT.row_size;
    const PER_SECTOR: usize = Self::LAYOUT.entry_count as usize;

    fn encode_row(&self, out: &mut [u8]);
    fn decode_row(bytes: &[u8]) -> Option<Self>;
}

impl SectorRow for crate::block::BlockHeader {
    const LAYOUT: ChainedSectorLayout = HEADER_SECTOR_LAYOUT;

    fn encode_row(&self, out: &mut [u8]) {
        assert_eq!(out.len(), Self::ROW_SIZE);
        out.copy_from_slice(&self.to_bytes());
    }

    fn decode_row(bytes: &[u8]) -> Option<Self> {
        assert_eq!(bytes.len(), Self::ROW_SIZE);
        let mut slice = bytes;
        let header = crate::block::BlockHeader::decode(&mut slice).ok()?;
        assert!(slice.is_empty());
        Some(header)
    }
}

impl SectorRow for BlockMeta {
    const LAYOUT: ChainedSectorLayout = BLOCK_META_SECTOR_LAYOUT;

    fn encode_row(&self, out: &mut [u8]) {
        self.encode_into(out);
    }

    fn decode_row(bytes: &[u8]) -> Option<Self> {
        BlockMeta::decode(bytes)
    }
}

impl SectorRow for FilterMeta {
    const LAYOUT: ChainedSectorLayout = FILTER_META_SECTOR_LAYOUT;

    fn encode_row(&self, out: &mut [u8]) {
        self.encode_into(out);
    }

    fn decode_row(bytes: &[u8]) -> Option<Self> {
        FilterMeta::decode(bytes)
    }
}

fn encode_tail_sector<T: SectorRow>(tail: &[T]) -> Sector {
    assert!(tail.len() < T::PER_SECTOR);
    let mut sector = Sector::ZERO;
    let used_bytes = tail.len() * T::ROW_SIZE;
    let mut slots = sector.0[..used_bytes].chunks_exact_mut(T::ROW_SIZE);
    for (row, slot) in tail.iter().zip(&mut slots) {
        row.encode_row(slot);
    }
    assert!(slots.into_remainder().is_empty());
    sector
}

fn decode_tail_sector<T: SectorRow>(sector: &Sector, tail_count: usize) -> Option<Vec<T>> {
    assert!(tail_count < T::PER_SECTOR);
    let used_bytes = tail_count * T::ROW_SIZE;
    if !sector.0[used_bytes..].iter().all(|&byte| byte == 0) {
        return None;
    }
    let mut rows = Vec::with_capacity(tail_count);
    let chunks = sector.0[..used_bytes].chunks_exact(T::ROW_SIZE);
    assert!(chunks.remainder().is_empty());
    for chunk in chunks {
        rows.push(T::decode_row(chunk)?);
    }
    assert_eq!(rows.len(), tail_count);
    Some(rows)
}

fn encode_tx_index_height_meta_tail_sector(tail: &[TxIndexHeightMeta]) -> Sector {
    assert!(tail.len() < TX_INDEX_HEIGHT_METAS_PER_SECTOR);
    let mut sector = Sector::ZERO;
    for (index, meta) in tail.iter().enumerate() {
        let start = index * TX_INDEX_HEIGHT_META_ROW_SIZE;
        meta.encode_into(&mut sector.0[start..start + TX_INDEX_HEIGHT_META_ROW_SIZE]);
    }
    sector
}

fn decode_tx_index_height_meta_tail_sector(
    sector: &Sector,
    tail_count: usize,
) -> Option<Vec<TxIndexHeightMeta>> {
    assert!(tail_count < TX_INDEX_HEIGHT_METAS_PER_SECTOR);
    let used_bytes = tail_count * TX_INDEX_HEIGHT_META_ROW_SIZE;
    if !sector.0[used_bytes..].iter().all(|&byte| byte == 0) {
        return None;
    }
    let mut metas = Vec::with_capacity(tail_count);
    for index in 0..tail_count {
        let start = index * TX_INDEX_HEIGHT_META_ROW_SIZE;
        let meta =
            TxIndexHeightMeta::decode(&sector.0[start..start + TX_INDEX_HEIGHT_META_ROW_SIZE])?;
        metas.push(meta);
    }
    assert_eq!(metas.len(), tail_count);
    Some(metas)
}

fn encode_txpos_dir_tail_sector(tail: &[TxposDirEntry]) -> Sector {
    assert!(tail.len() < TXPOS_DIR_PER_SECTOR);
    let mut sector = Sector::ZERO;
    for (index, entry) in tail.iter().enumerate() {
        let start = index * TXPOS_DIR_ROW_SIZE;
        entry.encode_into(&mut sector.0[start..start + TXPOS_DIR_ROW_SIZE]);
    }
    sector
}

fn decode_txpos_dir_tail_sector(sector: &Sector, tail_count: usize) -> Option<Vec<TxposDirEntry>> {
    assert!(tail_count < TXPOS_DIR_PER_SECTOR);
    let used_bytes = tail_count * TXPOS_DIR_ROW_SIZE;
    if !sector.0[used_bytes..].iter().all(|&byte| byte == 0) {
        return None;
    }
    let mut entries = Vec::with_capacity(tail_count);
    for index in 0..tail_count {
        let start = index * TXPOS_DIR_ROW_SIZE;
        let entry = TxposDirEntry::decode(&sector.0[start..start + TXPOS_DIR_ROW_SIZE])?;
        entries.push(entry);
    }
    assert_eq!(entries.len(), tail_count);
    Some(entries)
}

fn encode_txpos_data_tail_sector(tail: &TxposDataTail) -> Sector {
    let packed_bytes_len = tail.packed_bytes_len();
    assert!(packed_bytes_len <= TXPOS_DATA_PACK_MAX);
    assert!(tail.partial_txs.len() < crate::txindex::TXPOS_CHUNK_TXS);
    let partial_bytes = if tail.partial_txs.is_empty() {
        Vec::new()
    } else {
        crate::txindex::encode_txpos_chunk(&tail.partial_txs)
    };
    assert!(partial_bytes.len() <= crate::txindex::TXPOS_CHUNK_BYTES_MAX);
    let mut sector = Sector::ZERO;
    sector.0[0..4].copy_from_slice(
        &u32::try_from(packed_bytes_len)
            .expect("packed bytes fit u32")
            .to_le_bytes(),
    );
    sector.0[4..8].copy_from_slice(
        &u32::try_from(tail.packed_chunks.len())
            .expect("packed chunks fit u32")
            .to_le_bytes(),
    );
    sector.0[8..12].copy_from_slice(
        &u32::try_from(partial_bytes.len())
            .expect("partial chunk fits u32")
            .to_le_bytes(),
    );
    sector.0[12..16].copy_from_slice(
        &u32::try_from(tail.partial_txs.len())
            .expect("partial txs fit u32")
            .to_le_bytes(),
    );
    let mut cursor = TXPOS_DATA_TAIL_HEADER_SIZE;
    for chunk in &tail.packed_chunks {
        let len_u16 = u16::try_from(chunk.len()).expect("chunk len fits u16");
        assert!(len_u16 >= 1);
        assert!(chunk.len() <= crate::txindex::TXPOS_CHUNK_BYTES_MAX);
        sector.0[cursor..cursor + 2].copy_from_slice(&len_u16.to_le_bytes());
        cursor += 2;
        sector.0[cursor..cursor + chunk.len()].copy_from_slice(chunk);
        cursor += chunk.len();
    }
    assert_eq!(cursor, TXPOS_DATA_TAIL_HEADER_SIZE + packed_bytes_len);
    sector.0[cursor..cursor + partial_bytes.len()].copy_from_slice(&partial_bytes);
    sector
}

fn decode_txpos_data_tail_sector(sector: &Sector) -> Option<TxposDataTail> {
    let packed_bytes_len = u32::from_le_bytes(read_array(&sector.0[0..4])) as usize;
    let packed_chunk_count = u32::from_le_bytes(read_array(&sector.0[4..8])) as usize;
    let partial_chunk_len = u32::from_le_bytes(read_array(&sector.0[8..12])) as usize;
    let partial_tx_count = u32::from_le_bytes(read_array(&sector.0[12..16])) as usize;
    if packed_bytes_len > TXPOS_DATA_PACK_MAX
        || partial_tx_count >= crate::txindex::TXPOS_CHUNK_TXS
        || (partial_tx_count == 0) != (partial_chunk_len == 0)
    {
        return None;
    }
    let packed_end = TXPOS_DATA_TAIL_HEADER_SIZE + packed_bytes_len;
    let total_end = packed_end.checked_add(partial_chunk_len)?;
    let trailing = sector.0.get(total_end..)?;
    if !trailing.iter().all(|&byte| byte == 0) {
        return None;
    }
    let mut packed_chunks = Vec::new();
    let mut rest = &sector.0[TXPOS_DATA_TAIL_HEADER_SIZE..packed_end];
    for _ in 0..packed_chunk_count {
        let (len_bytes, after_len) = rest.split_at_checked(2)?;
        let len = usize::from(u16::from_le_bytes(read_array(len_bytes)));
        let (chunk, next) = after_len.split_at_checked(len)?;
        let decoded = crate::txindex::decode_txpos_chunk(chunk).ok()?;
        if decoded.len() != crate::txindex::TXPOS_CHUNK_TXS {
            return None;
        }
        packed_chunks.push(chunk.to_vec());
        rest = next;
    }
    if !rest.is_empty() {
        return None;
    }
    let partial_txs = if partial_tx_count == 0 {
        Vec::new()
    } else {
        let decoded = crate::txindex::decode_txpos_chunk(&sector.0[packed_end..total_end]).ok()?;
        if decoded.len() != partial_tx_count {
            return None;
        }
        decoded
    };
    Some(TxposDataTail {
        packed_chunks,
        partial_txs,
    })
}

fn encode_superblock_common(
    format_version: FormatVersion,
    network: crate::chainparams::Network,
    copy_index: u32,
    superblock: &Superblock,
) -> (Sector, Sector, Sector, Sector) {
    let sequence = superblock.sequence();
    assert!((copy_index as usize) < SUPERBLOCK_COPIES_COUNT);
    if matches!(format_version, FormatVersion::V3 | FormatVersion::V4) {
        assert_eq!(superblock.txpos, TxposCursor::Empty);
        assert!(superblock.txpos_meta_tail.is_empty());
        assert!(superblock.txpos_dir_tail.is_empty());
        assert!(superblock.txpos_data_tail.packed_chunks.is_empty());
        assert!(superblock.txpos_data_tail.partial_txs.is_empty());
        assert_eq!(superblock.txid, TxidCursor::Empty);
        assert!(superblock.txid_meta_tail.is_empty());
    }
    if format_version == FormatVersion::V3 {
        assert_eq!(superblock.utxo, UtxoCheckpoint::EMPTY);
        assert!(!matches!(
            superblock.state,
            SuperblockState::PendingMigration { .. }
        ));
    }
    assert!(superblock.header_count >= 1);
    assert!(superblock.header_count <= HEADER_COUNT_MAX);
    assert!(superblock.blocks.height < superblock.header_count);
    assert!(superblock.filters.count() <= HEADER_COUNT_MAX);
    assert_eq!(
        superblock.full_sectors,
        superblock.header_count / HEADERS_PER_SECTOR as u64
    );
    assert_eq!(
        superblock.tail.len() as u64,
        superblock.header_count % HEADERS_PER_SECTOR as u64
    );
    assert_eq!(
        superblock.blocks.meta_full_sectors,
        superblock.blocks.height / BLOCK_METAS_PER_SECTOR as u64
    );
    assert_eq!(
        superblock.block_meta_tail.len() as u64,
        superblock.blocks.height % BLOCK_METAS_PER_SECTOR as u64
    );
    assert_eq!(
        superblock.filters.meta_full_sectors(),
        superblock.filters.count() / FILTER_METAS_PER_SECTOR as u64
    );
    assert_eq!(
        superblock.filter_meta_tail.len() as u64,
        superblock.filters.count() % FILTER_METAS_PER_SECTOR as u64
    );
    if superblock.full_sectors == 0 {
        assert_eq!(superblock.last_sector_digest, [0; DIGEST_SIZE]);
    }
    if superblock.blocks.meta_full_sectors == 0 {
        assert_eq!(superblock.blocks.meta_last_digest, [0; DIGEST_SIZE]);
    }
    if superblock.filters.meta_full_sectors() == 0 {
        assert_eq!(superblock.filters.meta_last_digest(), [0; DIGEST_SIZE]);
    }
    if superblock.blocks.height == 0 {
        assert_eq!(superblock.blocks.blk_active_segment, 0);
        assert_eq!(superblock.blocks.blk_active_sectors, 0);
        assert_eq!(superblock.blocks.undo_active_segment, 0);
        assert_eq!(superblock.blocks.undo_active_sectors, 0);
        assert_eq!(superblock.blocks.next_tx_num, 0);
        assert_eq!(superblock.blocks.next_out_num, 0);
        assert_eq!(superblock.utxo.coins_count, 0);
        if let Some(grid) = &superblock.utxo.grid {
            assert!(grid.user_root.is_none());
        }
    } else {
        assert!(superblock.blocks.blk_active_sectors >= 1);
        assert!(superblock.blocks.undo_active_sectors >= 1);
        assert!(superblock.blocks.next_tx_num >= superblock.blocks.height);
        assert!(superblock.blocks.next_out_num >= superblock.blocks.height);
        assert!(superblock.blocks.next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        assert!(superblock.utxo.coins_count <= superblock.blocks.next_out_num);
    }
    match superblock.filters {
        FilterCursor::Empty => {
            assert!(superblock.filter_meta_tail.is_empty());
        }
        FilterCursor::Populated(cursor) => {
            if let Some(last) = superblock.filter_meta_tail.last() {
                assert_eq!(last.filter_header, cursor.tip_filter_header);
                assert_eq!(last.block_hash, cursor.tip_block_hash);
                assert_eq!(last.filter_segment, cursor.active_segment);
                assert_eq!(last.filter_end_sector(), cursor.active_sectors.get());
            }
        }
    }
    match &superblock.utxo.grid {
        None => {
            assert_eq!(superblock.utxo.coins_count, 0);
        }
        Some(grid) => {
            assert!(grid.block_count_max >= crate::grid::GRID_BLOCKS_MIN);
            assert!(grid.block_count_max <= crate::grid::GRID_BLOCKS_MAX);
            let expected_chunks = crate::grid::free_set_chunk_count(grid.block_count_max);
            assert_eq!(grid.free_set_pointers.len(), expected_chunks);
            assert!(
                grid.allocated_count
                    >= (expected_chunks as u64) + u64::from(grid.user_root.is_some())
            );
            assert!(grid.allocated_count <= grid.block_count_max - (expected_chunks as u64));
            if grid.user_root.is_none() {
                assert_eq!(superblock.utxo.coins_count, 0);
            }
        }
    }
    let tail_sector = encode_tail_sector(&superblock.tail);
    let tail_digest = sha256_bytes(tail_sector.as_bytes());
    let meta_tail_sector = encode_tail_sector(&superblock.block_meta_tail);
    let meta_tail_digest = sha256_bytes(meta_tail_sector.as_bytes());
    let filter_meta_tail_sector = encode_tail_sector(&superblock.filter_meta_tail);
    let filter_meta_tail_digest = sha256_bytes(filter_meta_tail_sector.as_bytes());

    let mut meta = Sector::ZERO;
    meta.0[0..4].copy_from_slice(&SUPERBLOCK_MAGIC);
    meta.0[4..8].copy_from_slice(&format_version.as_u32().to_le_bytes());
    meta.0[8..12].copy_from_slice(&network.magic());
    meta.0[12..16].copy_from_slice(&copy_index.to_le_bytes());
    meta.0[16..24].copy_from_slice(&sequence.get().to_le_bytes());
    meta.0[24..32].copy_from_slice(&superblock.header_count.to_le_bytes());
    meta.0[32..40].copy_from_slice(&superblock.full_sectors.to_le_bytes());
    let tail_count = u32::try_from(superblock.tail.len()).expect("header tail count fits in u32");
    meta.0[40..44].copy_from_slice(&tail_count.to_le_bytes());
    let (flags, start_sector, sector_count, staging_digest) = match superblock.state {
        SuperblockState::Clean { .. } => (SUPERBLOCK_FLAG_CLEAN, 0, 0, [0; DIGEST_SIZE]),
        SuperblockState::Pending(pending) => {
            assert!(pending.sequence.get() < u64::MAX);
            assert!(pending.sector_count >= 1);
            assert_eq!(
                pending.start_sector + pending.sector_count,
                superblock.full_sectors
            );
            assert_eq!(pending.staging_digest, superblock.last_sector_digest);
            (
                SUPERBLOCK_FLAG_PENDING_REORG,
                pending.start_sector,
                pending.sector_count,
                pending.staging_digest,
            )
        }
        SuperblockState::PendingMigration { sequence, from } => {
            assert!(sequence.get() < u64::MAX);
            assert!(
                superblock.full_sectors > 0
                    || superblock.blocks.meta_full_sectors > 0
                    || superblock.filters.meta_full_sectors() > 0
            );
            let encoded_from = match format_version {
                FormatVersion::V3 => unreachable!("v3 cannot encode PendingMigration"),
                FormatVersion::V4 => {
                    assert_eq!(from, LegacyFormatVersion::V3);
                    0
                }
                FormatVersion::V5 => u64::from(from.as_u32()),
            };
            (
                SUPERBLOCK_FLAG_PENDING_MIGRATION,
                encoded_from,
                0,
                [0; DIGEST_SIZE],
            )
        }
    };
    meta.0[44..48].copy_from_slice(&flags.to_le_bytes());
    meta.0[48..80].copy_from_slice(&superblock.last_sector_digest);
    meta.0[80..112].copy_from_slice(&superblock.tip_hash);
    meta.0[112..144].copy_from_slice(&superblock.tip_work.to_be_bytes());
    meta.0[144..176].copy_from_slice(&tail_digest);
    meta.0[176..184].copy_from_slice(&start_sector.to_le_bytes());
    meta.0[184..192].copy_from_slice(&sector_count.to_le_bytes());
    meta.0[192..224].copy_from_slice(&staging_digest);

    let blocks = superblock.blocks;
    meta.0[224..232].copy_from_slice(&blocks.height.to_le_bytes());
    meta.0[232..236].copy_from_slice(&blocks.blk_active_segment.to_le_bytes());
    meta.0[236..240].copy_from_slice(&blocks.blk_active_sectors.to_le_bytes());
    meta.0[240..244].copy_from_slice(&blocks.undo_active_segment.to_le_bytes());
    meta.0[244..248].copy_from_slice(&blocks.undo_active_sectors.to_le_bytes());
    meta.0[248..256].copy_from_slice(&blocks.meta_full_sectors.to_le_bytes());
    let meta_tail_count =
        u32::try_from(superblock.block_meta_tail.len()).expect("block meta tail count fits in u32");
    meta.0[256..260].copy_from_slice(&meta_tail_count.to_le_bytes());
    meta.0[264..272].copy_from_slice(&blocks.next_tx_num.to_le_bytes());
    meta.0[272..280].copy_from_slice(&blocks.next_out_num.to_le_bytes());
    meta.0[280..312].copy_from_slice(&blocks.meta_last_digest);
    meta.0[312..344].copy_from_slice(&meta_tail_digest);

    let filters = superblock.filters;
    meta.0[344..352].copy_from_slice(&filters.count().to_le_bytes());
    meta.0[352..356].copy_from_slice(&filters.active_segment().to_le_bytes());
    meta.0[356..360].copy_from_slice(&filters.active_sectors().to_le_bytes());
    meta.0[360..368].copy_from_slice(&filters.meta_full_sectors().to_le_bytes());
    let filter_meta_tail_count = u32::try_from(superblock.filter_meta_tail.len())
        .expect("filter meta tail count fits in u32");
    meta.0[368..372].copy_from_slice(&filter_meta_tail_count.to_le_bytes());
    meta.0[376..408].copy_from_slice(&filters.meta_last_digest());
    meta.0[408..440].copy_from_slice(&filter_meta_tail_digest);
    meta.0[440..472].copy_from_slice(&filters.tip_filter_header());
    meta.0[472..504].copy_from_slice(&filters.tip_block_hash());

    (meta, tail_sector, meta_tail_sector, filter_meta_tail_sector)
}

fn encode_superblock_grid_checkpoint(
    out: &mut [u8],
    grid: &crate::grid::GridCheckpoint,
    max_pointers: usize,
) {
    assert_eq!(
        out.len(),
        SUPERBLOCK_GRID_HEADER_SIZE + max_pointers * crate::grid::BLOCK_POINTER_SIZE
    );
    assert!(out.iter().all(|&byte| byte == 0));
    assert!(grid.free_set_pointers.len() <= max_pointers);
    out[0..8].copy_from_slice(&grid.block_count_max.to_le_bytes());
    out[8..16].copy_from_slice(&grid.allocated_count.to_le_bytes());
    if let Some(root) = grid.user_root {
        assert!(root.address.get() <= grid.block_count_max);
        assert!(
            !grid
                .free_set_pointers
                .iter()
                .any(|pointer| pointer.address == root.address)
        );
        out[16..24].copy_from_slice(&root.address.get().to_le_bytes());
        out[24..56].copy_from_slice(&root.checksum);
    }
    let free_set_count =
        u32::try_from(grid.free_set_pointers.len()).expect("free set pointers fit in u32");
    out[56..60].copy_from_slice(&free_set_count.to_le_bytes());
    for (index, pointer) in grid.free_set_pointers.iter().enumerate() {
        assert!(pointer.address.get() <= grid.block_count_max);
        assert!(
            !grid.free_set_pointers[..index]
                .iter()
                .any(|existing| existing.address == pointer.address)
        );
        let offset = SUPERBLOCK_GRID_HEADER_SIZE + index * crate::grid::BLOCK_POINTER_SIZE;
        out[offset..offset + 8].copy_from_slice(&pointer.address.get().to_le_bytes());
        out[offset + 8..offset + crate::grid::BLOCK_POINTER_SIZE]
            .copy_from_slice(&pointer.checksum);
    }
}

fn encode_superblock_utxo(meta: &mut Sector, utxo: &UtxoCheckpoint) {
    assert!(
        meta.0[SUPERBLOCK_UTXO_OFFSET..SUPERBLOCK_TXPOS_OFFSET]
            .iter()
            .all(|&byte| byte == 0)
    );
    meta.0[SUPERBLOCK_UTXO_OFFSET..SUPERBLOCK_UTXO_OFFSET + 8]
        .copy_from_slice(&utxo.coins_count.to_le_bytes());
    let Some(grid) = &utxo.grid else {
        assert_eq!(utxo.coins_count, 0);
        return;
    };
    encode_superblock_grid_checkpoint(
        &mut meta.0[SUPERBLOCK_UTXO_OFFSET + 8..SUPERBLOCK_TXPOS_OFFSET],
        grid,
        crate::grid::FREE_SET_POINTERS_MAX,
    );
}

fn encode_legacy_v3_superblock(
    network: crate::chainparams::Network,
    copy_index: u32,
    superblock: &Superblock,
) -> [Sector; 4] {
    let (mut meta, tail_sector, meta_tail_sector, filter_meta_tail_sector) =
        encode_superblock_common(FormatVersion::V3, network, copy_index, superblock);
    let digest = sha256_bytes(&meta.0[..SUPERBLOCK_BODY_SIZE]);
    meta.0[SUPERBLOCK_BODY_SIZE..].copy_from_slice(&digest);
    [meta, tail_sector, meta_tail_sector, filter_meta_tail_sector]
}

fn encode_legacy_v4_superblock(
    network: crate::chainparams::Network,
    copy_index: u32,
    superblock: &Superblock,
) -> [Sector; 4] {
    let (mut meta, tail_sector, meta_tail_sector, filter_meta_tail_sector) =
        encode_superblock_common(FormatVersion::V4, network, copy_index, superblock);
    encode_superblock_utxo(&mut meta, &superblock.utxo);
    assert_eq!(&meta.0[4..8], &LEGACY_V4_FORMAT_VERSION.to_le_bytes());
    assert!(
        meta.0[V4_SUPERBLOCK_USED_SIZE..SUPERBLOCK_BODY_SIZE]
            .iter()
            .all(|&byte| byte == 0)
    );
    let digest = sha256_bytes(&meta.0[..SUPERBLOCK_BODY_SIZE]);
    meta.0[SUPERBLOCK_BODY_SIZE..].copy_from_slice(&digest);
    [meta, tail_sector, meta_tail_sector, filter_meta_tail_sector]
}

fn encode_superblock(
    network: crate::chainparams::Network,
    copy_index: u32,
    superblock: &Superblock,
) -> [Sector; 8] {
    let (mut meta, tail_sector, meta_tail_sector, filter_meta_tail_sector) =
        encode_superblock_common(FormatVersion::V5, network, copy_index, superblock);
    let txpos_meta_tail_sector =
        encode_tx_index_height_meta_tail_sector(&superblock.txpos_meta_tail);
    let txpos_meta_tail_digest = sha256_bytes(txpos_meta_tail_sector.as_bytes());
    let txpos_dir_tail_sector = encode_txpos_dir_tail_sector(&superblock.txpos_dir_tail);
    let txpos_dir_tail_digest = sha256_bytes(txpos_dir_tail_sector.as_bytes());
    let txpos_data_tail_sector = encode_txpos_data_tail_sector(&superblock.txpos_data_tail);
    let txpos_data_tail_digest = sha256_bytes(txpos_data_tail_sector.as_bytes());
    let txid_meta_tail_sector = encode_tx_index_height_meta_tail_sector(&superblock.txid_meta_tail);
    let txid_meta_tail_digest = sha256_bytes(txid_meta_tail_sector.as_bytes());

    assert!(superblock.txpos.height_count() <= HEADER_COUNT_MAX);
    assert!(superblock.txpos.tx_count() <= crate::txindex::TX_NUM_COUNT_MAX);
    assert_eq!(
        superblock.txpos.meta_full_sectors(),
        superblock.txpos.height_count() / TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64
    );
    assert_eq!(
        superblock.txpos_meta_tail.len() as u64,
        superblock.txpos.height_count() % TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64
    );
    assert_eq!(
        superblock.txpos.dir_full_sectors(),
        superblock.txpos.flushed_chunk_count() / TXPOS_DIR_PER_SECTOR as u64
    );
    assert_eq!(
        superblock.txpos_dir_tail.len() as u64,
        superblock.txpos.flushed_chunk_count() % TXPOS_DIR_PER_SECTOR as u64
    );
    assert_eq!(
        superblock.txpos.flushed_chunk_count() * (crate::txindex::TXPOS_CHUNK_TXS as u64)
            + (superblock.txpos_data_tail.packed_chunks.len() as u64)
                * (crate::txindex::TXPOS_CHUNK_TXS as u64)
            + (superblock.txpos_data_tail.partial_txs.len() as u64),
        superblock.txpos.tx_count()
    );
    assert_eq!(
        superblock.txpos.flushed_chunk_count() == 0,
        superblock.txpos.data_full_sectors() == 0
    );
    assert!(superblock.txpos.data_full_sectors() <= superblock.txpos.flushed_chunk_count());
    assert!(superblock.txpos.data_full_sectors() <= u64::from(u32::MAX) + 1);
    for entry in &superblock.txpos_dir_tail {
        assert!(u64::from(entry.data_sector) < superblock.txpos.data_full_sectors());
    }
    assert!(
        superblock.txpos.data_full_sectors() != 0
            || superblock.txpos.data_last_digest() == [0; DIGEST_SIZE]
    );
    assert!(
        superblock.txpos.dir_full_sectors() != 0
            || superblock.txpos.dir_last_digest() == [0; DIGEST_SIZE]
    );
    assert!(
        superblock.txpos.meta_full_sectors() != 0
            || superblock.txpos.meta_last_digest() == [0; DIGEST_SIZE]
    );
    assert!(match superblock.txpos {
        TxposCursor::Empty => {
            superblock.txpos_meta_tail.is_empty()
                && superblock.txpos_dir_tail.is_empty()
                && superblock.txpos_data_tail.packed_chunks.is_empty()
                && superblock.txpos_data_tail.partial_txs.is_empty()
        }
        TxposCursor::Populated(cursor) => {
            cursor.tx_count.get() >= cursor.height_count.get()
                && superblock.txpos_meta_tail.last().is_none_or(|last| {
                    last.block_hash == cursor.tip_block_hash
                        && last.end_tx_num == cursor.tx_count.get()
                })
        }
    });

    assert!(superblock.txid.height_count() <= HEADER_COUNT_MAX);
    assert!(superblock.txid.tx_count() <= crate::txindex::TX_NUM_COUNT_MAX);
    assert_eq!(
        superblock.txid.meta_full_sectors(),
        superblock.txid.height_count() / TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64
    );
    assert_eq!(
        superblock.txid_meta_tail.len() as u64,
        superblock.txid.height_count() % TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64
    );
    assert!(
        superblock.txid.meta_full_sectors() != 0
            || superblock.txid.meta_last_digest() == [0; DIGEST_SIZE]
    );
    assert!(match &superblock.txid {
        TxidCursor::Empty => superblock.txid_meta_tail.is_empty(),
        TxidCursor::Populated(cursor) => {
            cursor.tx_count.get() >= cursor.height_count.get()
                && cursor.grid.user_root.is_some()
                && cursor.grid.free_set_pointers.len()
                    <= crate::txindex::TXID_GRID_FREE_SET_POINTERS_MAX
                && cursor.grid.free_set_pointers.len()
                    == crate::grid::free_set_chunk_count(cursor.grid.block_count_max)
                && superblock.txid_meta_tail.last().is_none_or(|last| {
                    last.block_hash == cursor.tip_block_hash
                        && last.end_tx_num == cursor.tx_count.get()
                })
        }
    });

    encode_superblock_utxo(&mut meta, &superblock.utxo);

    let txpos = superblock.txpos;
    let txpos_meta_tail_count =
        u32::try_from(superblock.txpos_meta_tail.len()).expect("txpos meta tail count fits in u32");
    let txpos_dir_tail_count =
        u32::try_from(superblock.txpos_dir_tail.len()).expect("txpos dir tail count fits in u32");
    meta.0[SUPERBLOCK_TXPOS_OFFSET..SUPERBLOCK_TXPOS_OFFSET + 8]
        .copy_from_slice(&txpos.height_count().to_le_bytes());
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 8..SUPERBLOCK_TXPOS_OFFSET + 16]
        .copy_from_slice(&txpos.tx_count().to_le_bytes());
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 16..SUPERBLOCK_TXPOS_OFFSET + 24]
        .copy_from_slice(&txpos.flushed_chunk_count().to_le_bytes());
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 24..SUPERBLOCK_TXPOS_OFFSET + 32]
        .copy_from_slice(&txpos.data_full_sectors().to_le_bytes());
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 32..SUPERBLOCK_TXPOS_OFFSET + 40]
        .copy_from_slice(&txpos.dir_full_sectors().to_le_bytes());
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 40..SUPERBLOCK_TXPOS_OFFSET + 48]
        .copy_from_slice(&txpos.meta_full_sectors().to_le_bytes());
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 48..SUPERBLOCK_TXPOS_OFFSET + 52]
        .copy_from_slice(&txpos_meta_tail_count.to_le_bytes());
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 52..SUPERBLOCK_TXPOS_OFFSET + 56]
        .copy_from_slice(&txpos_dir_tail_count.to_le_bytes());
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 56..SUPERBLOCK_TXPOS_OFFSET + 88]
        .copy_from_slice(&txpos.data_last_digest());
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 88..SUPERBLOCK_TXPOS_OFFSET + 120]
        .copy_from_slice(&txpos.dir_last_digest());
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 120..SUPERBLOCK_TXPOS_OFFSET + 152]
        .copy_from_slice(&txpos.meta_last_digest());
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 152..SUPERBLOCK_TXPOS_OFFSET + 184]
        .copy_from_slice(&txpos_meta_tail_digest);
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 184..SUPERBLOCK_TXPOS_OFFSET + 216]
        .copy_from_slice(&txpos_dir_tail_digest);
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 216..SUPERBLOCK_TXPOS_OFFSET + 248]
        .copy_from_slice(&txpos_data_tail_digest);
    meta.0[SUPERBLOCK_TXPOS_OFFSET + 248..SUPERBLOCK_TXPOS_OFFSET + 280]
        .copy_from_slice(&txpos.tip_block_hash());

    let txid_meta_tail_count =
        u32::try_from(superblock.txid_meta_tail.len()).expect("txid meta tail count fits in u32");
    meta.0[SUPERBLOCK_TXID_OFFSET..SUPERBLOCK_TXID_OFFSET + 8]
        .copy_from_slice(&superblock.txid.height_count().to_le_bytes());
    meta.0[SUPERBLOCK_TXID_OFFSET + 8..SUPERBLOCK_TXID_OFFSET + 16]
        .copy_from_slice(&superblock.txid.tx_count().to_le_bytes());
    meta.0[SUPERBLOCK_TXID_OFFSET + 16..SUPERBLOCK_TXID_OFFSET + 24]
        .copy_from_slice(&superblock.txid.meta_full_sectors().to_le_bytes());
    meta.0[SUPERBLOCK_TXID_OFFSET + 24..SUPERBLOCK_TXID_OFFSET + 28]
        .copy_from_slice(&txid_meta_tail_count.to_le_bytes());
    meta.0[SUPERBLOCK_TXID_OFFSET + 32..SUPERBLOCK_TXID_OFFSET + 64]
        .copy_from_slice(&superblock.txid.meta_last_digest());
    meta.0[SUPERBLOCK_TXID_OFFSET + 64..SUPERBLOCK_TXID_OFFSET + 96]
        .copy_from_slice(&txid_meta_tail_digest);
    meta.0[SUPERBLOCK_TXID_OFFSET + 96..SUPERBLOCK_TXID_OFFSET + 128]
        .copy_from_slice(&superblock.txid.tip_block_hash());
    if let Some(grid) = superblock.txid.grid() {
        encode_superblock_grid_checkpoint(
            &mut meta.0[SUPERBLOCK_TXID_OFFSET + 128..SUPERBLOCK_USED_SIZE],
            grid,
            crate::txindex::TXID_GRID_FREE_SET_POINTERS_MAX,
        );
    }

    let digest = sha256_bytes(&meta.0[..SUPERBLOCK_BODY_SIZE]);
    meta.0[SUPERBLOCK_BODY_SIZE..].copy_from_slice(&digest);
    [
        meta,
        tail_sector,
        meta_tail_sector,
        filter_meta_tail_sector,
        txpos_meta_tail_sector,
        txpos_dir_tail_sector,
        txpos_data_tail_sector,
        txid_meta_tail_sector,
    ]
}

fn read_array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    assert_eq!(bytes.len(), N);
    let mut out = [0; N];
    out.copy_from_slice(bytes);
    out
}

fn decode_superblock_grid_checkpoint(
    bytes: &[u8],
    block_count_max_limit: u64,
    max_pointers: usize,
    require_user_root: bool,
) -> Option<Option<crate::grid::GridCheckpoint>> {
    assert_eq!(
        bytes.len(),
        SUPERBLOCK_GRID_HEADER_SIZE + max_pointers * crate::grid::BLOCK_POINTER_SIZE
    );
    assert!(block_count_max_limit >= crate::grid::GRID_BLOCKS_MIN);
    assert!(block_count_max_limit <= crate::grid::GRID_BLOCKS_MAX);
    assert!(crate::grid::free_set_chunk_count(block_count_max_limit) <= max_pointers);

    let block_count_max = u64::from_le_bytes(read_array(&bytes[0..8]));
    if block_count_max == 0 {
        if !bytes.iter().all(|&byte| byte == 0) {
            return None;
        }
        return Some(None);
    }
    if !(crate::grid::GRID_BLOCKS_MIN..=block_count_max_limit).contains(&block_count_max) {
        return None;
    }
    let allocated_count = u64::from_le_bytes(read_array(&bytes[8..16]));
    let root_raw_addr = u64::from_le_bytes(read_array(&bytes[16..24]));
    let root_checksum = read_array::<DIGEST_SIZE>(&bytes[24..56]);
    let free_set_count = u32::from_le_bytes(read_array(&bytes[56..60])) as usize;
    let expected_chunks = crate::grid::free_set_chunk_count(block_count_max);
    assert!(expected_chunks <= max_pointers);
    if free_set_count != expected_chunks {
        return None;
    }
    let user_root = if root_raw_addr == 0 {
        if require_user_root || root_checksum != [0; DIGEST_SIZE] {
            return None;
        }
        None
    } else {
        let address = crate::grid::BlockAddress::new(root_raw_addr)?;
        if address.get() > block_count_max {
            return None;
        }
        Some(crate::grid::BlockPointer {
            address,
            checksum: root_checksum,
        })
    };
    let min_allocated = (expected_chunks as u64) + u64::from(user_root.is_some());
    let max_allocated = block_count_max - (expected_chunks as u64);
    if allocated_count < min_allocated || allocated_count > max_allocated {
        return None;
    }
    let mut free_set_pointers = Vec::with_capacity(expected_chunks);
    for index in 0..expected_chunks {
        let offset = SUPERBLOCK_GRID_HEADER_SIZE + index * crate::grid::BLOCK_POINTER_SIZE;
        let raw_address = u64::from_le_bytes(read_array(&bytes[offset..offset + 8]));
        let checksum =
            read_array::<DIGEST_SIZE>(&bytes[offset + 8..offset + crate::grid::BLOCK_POINTER_SIZE]);
        let address = crate::grid::BlockAddress::new(raw_address)?;
        if address.get() > block_count_max {
            return None;
        }
        if let Some(root) = user_root
            && root.address == address
        {
            return None;
        }
        if free_set_pointers
            .iter()
            .any(|existing: &crate::grid::BlockPointer| existing.address == address)
        {
            return None;
        }
        free_set_pointers.push(crate::grid::BlockPointer { address, checksum });
    }
    let unused_start =
        SUPERBLOCK_GRID_HEADER_SIZE + expected_chunks * crate::grid::BLOCK_POINTER_SIZE;
    if !bytes[unused_start..].iter().all(|&byte| byte == 0) {
        return None;
    }
    Some(Some(crate::grid::GridCheckpoint {
        block_count_max,
        allocated_count,
        user_root,
        free_set_pointers,
    }))
}

fn decode_superblock(
    network: crate::chainparams::Network,
    expected_copy_index: u32,
    sectors: &[Sector; 8],
) -> DecodedSuperblock {
    decode_superblock_inner(
        network,
        expected_copy_index,
        &sectors[0],
        &sectors[1],
        &sectors[2],
        &sectors[3],
        Some([&sectors[4], &sectors[5], &sectors[6], &sectors[7]]),
    )
}

fn decode_legacy_superblock(
    network: crate::chainparams::Network,
    expected_copy_index: u32,
    sectors: &[Sector; 4],
) -> DecodedSuperblock {
    decode_superblock_inner(
        network,
        expected_copy_index,
        &sectors[0],
        &sectors[1],
        &sectors[2],
        &sectors[3],
        None,
    )
}

fn decode_superblock_inner(
    network: crate::chainparams::Network,
    expected_copy_index: u32,
    meta: &Sector,
    tail_sector: &Sector,
    meta_tail_sector: &Sector,
    filter_meta_tail_sector: &Sector,
    v5_tail_sectors: Option<[&Sector; 4]>,
) -> DecodedSuperblock {
    assert!((expected_copy_index as usize) < SUPERBLOCK_COPIES_COUNT);
    if meta.0[0..4] != SUPERBLOCK_MAGIC {
        return DecodedSuperblock::Corrupt;
    }
    let stored_digest = read_array::<DIGEST_SIZE>(&meta.0[SUPERBLOCK_BODY_SIZE..]);
    if sha256_bytes(&meta.0[..SUPERBLOCK_BODY_SIZE]) != stored_digest {
        return DecodedSuperblock::Corrupt;
    }
    let raw_version = u32::from_le_bytes(read_array(&meta.0[4..8]));
    let Some(version) = FormatVersion::from_u32(raw_version) else {
        return DecodedSuperblock::UnsupportedVersion(raw_version);
    };
    if version == FormatVersion::V5 && v5_tail_sectors.is_none() {
        return DecodedSuperblock::Corrupt;
    }
    let copy_index = u32::from_le_bytes(read_array(&meta.0[12..16]));
    if copy_index != expected_copy_index {
        return DecodedSuperblock::Corrupt;
    }
    let network_magic = read_array::<{ crate::chainparams::MAGIC_SIZE }>(&meta.0[8..12]);
    if network_magic != network.magic() {
        return DecodedSuperblock::WrongNetwork(network_magic);
    }
    if meta.0[260..264] != [0; 4] || meta.0[372..376] != [0; 4] {
        return DecodedSuperblock::Corrupt;
    }
    match version {
        FormatVersion::V3 => {
            if !meta.0[LEGACY_SUPERBLOCK_USED_SIZE..SUPERBLOCK_BODY_SIZE]
                .iter()
                .all(|&byte| byte == 0)
            {
                return DecodedSuperblock::Corrupt;
            }
        }
        FormatVersion::V4 => {
            if meta.0[SUPERBLOCK_UTXO_OFFSET + 68..SUPERBLOCK_FREE_SET_OFFSET] != [0; 4]
                || !meta.0[V4_SUPERBLOCK_USED_SIZE..SUPERBLOCK_BODY_SIZE]
                    .iter()
                    .all(|&byte| byte == 0)
            {
                return DecodedSuperblock::Corrupt;
            }
        }
        FormatVersion::V5 => {
            if meta.0[SUPERBLOCK_UTXO_OFFSET + 68..SUPERBLOCK_FREE_SET_OFFSET] != [0; 4]
                || meta.0[SUPERBLOCK_TXID_OFFSET + 28..SUPERBLOCK_TXID_OFFSET + 32] != [0; 4]
                || meta.0[SUPERBLOCK_TXID_OFFSET + 188..SUPERBLOCK_TXID_FREE_SET_OFFSET] != [0; 4]
                || !meta.0[SUPERBLOCK_USED_SIZE..SUPERBLOCK_BODY_SIZE]
                    .iter()
                    .all(|&byte| byte == 0)
            {
                return DecodedSuperblock::Corrupt;
            }
        }
    }
    let sequence = u64::from_le_bytes(read_array(&meta.0[16..24]));
    let header_count = u64::from_le_bytes(read_array(&meta.0[24..32]));
    let full_sectors = u64::from_le_bytes(read_array(&meta.0[32..40]));
    let tail_count = u32::from_le_bytes(read_array(&meta.0[40..44]));
    let flags = u32::from_le_bytes(read_array(&meta.0[44..48]));
    let last_sector_digest = read_array::<DIGEST_SIZE>(&meta.0[48..80]);
    let tip_hash = read_array::<32>(&meta.0[80..112]);
    let tip_work = crate::pow::Work::from_be_bytes(read_array::<32>(&meta.0[112..144]));
    let tail_digest = read_array::<DIGEST_SIZE>(&meta.0[144..176]);
    let reorg_start_sector = u64::from_le_bytes(read_array(&meta.0[176..184]));
    let reorg_sector_count = u64::from_le_bytes(read_array(&meta.0[184..192]));
    let reorg_staging_digest = read_array::<DIGEST_SIZE>(&meta.0[192..224]);

    let blocks_height = u64::from_le_bytes(read_array(&meta.0[224..232]));
    let blk_active_segment = u32::from_le_bytes(read_array(&meta.0[232..236]));
    let blk_active_sectors = u32::from_le_bytes(read_array(&meta.0[236..240]));
    let undo_active_segment = u32::from_le_bytes(read_array(&meta.0[240..244]));
    let undo_active_sectors = u32::from_le_bytes(read_array(&meta.0[244..248]));
    let meta_full_sectors = u64::from_le_bytes(read_array(&meta.0[248..256]));
    let meta_tail_count = u32::from_le_bytes(read_array(&meta.0[256..260]));
    let next_tx_num = u64::from_le_bytes(read_array(&meta.0[264..272]));
    let next_out_num = u64::from_le_bytes(read_array(&meta.0[272..280]));
    let meta_last_digest = read_array::<DIGEST_SIZE>(&meta.0[280..312]);
    let meta_tail_digest = read_array::<DIGEST_SIZE>(&meta.0[312..344]);

    let filter_count = u64::from_le_bytes(read_array(&meta.0[344..352]));
    let filter_active_segment = u32::from_le_bytes(read_array(&meta.0[352..356]));
    let filter_active_sectors = u32::from_le_bytes(read_array(&meta.0[356..360]));
    let filter_meta_full_sectors = u64::from_le_bytes(read_array(&meta.0[360..368]));
    let filter_meta_tail_count = u32::from_le_bytes(read_array(&meta.0[368..372]));
    let filter_meta_last_digest = read_array::<DIGEST_SIZE>(&meta.0[376..408]);
    let filter_meta_tail_digest = read_array::<DIGEST_SIZE>(&meta.0[408..440]);
    let filter_tip_header = read_array::<32>(&meta.0[440..472]);
    let filter_tip_block_hash = read_array::<32>(&meta.0[472..504]);

    let Some(sequence) = SuperblockSequence::new(sequence) else {
        return DecodedSuperblock::Corrupt;
    };
    let utxo_coins_count = u64::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_UTXO_OFFSET..SUPERBLOCK_UTXO_OFFSET + 8],
    ));
    let Some(utxo_grid) = decode_superblock_grid_checkpoint(
        &meta.0[SUPERBLOCK_UTXO_OFFSET + 8..SUPERBLOCK_TXPOS_OFFSET],
        crate::grid::GRID_BLOCKS_MAX,
        crate::grid::FREE_SET_POINTERS_MAX,
        false,
    ) else {
        return DecodedSuperblock::Corrupt;
    };
    if utxo_coins_count != 0
        && utxo_grid
            .as_ref()
            .is_none_or(|grid| grid.user_root.is_none())
    {
        return DecodedSuperblock::Corrupt;
    }

    if header_count == 0 || header_count > HEADER_COUNT_MAX {
        return DecodedSuperblock::Corrupt;
    }
    if full_sectors != header_count / HEADERS_PER_SECTOR as u64 {
        return DecodedSuperblock::Corrupt;
    }
    if u64::from(tail_count) != header_count % HEADERS_PER_SECTOR as u64 {
        return DecodedSuperblock::Corrupt;
    }
    if full_sectors == 0 && last_sector_digest != [0; DIGEST_SIZE] {
        return DecodedSuperblock::Corrupt;
    }
    if blocks_height >= header_count {
        return DecodedSuperblock::Corrupt;
    }
    if meta_full_sectors != blocks_height / BLOCK_METAS_PER_SECTOR as u64 {
        return DecodedSuperblock::Corrupt;
    }
    if u64::from(meta_tail_count) != blocks_height % BLOCK_METAS_PER_SECTOR as u64 {
        return DecodedSuperblock::Corrupt;
    }
    if meta_full_sectors == 0 && meta_last_digest != [0; DIGEST_SIZE] {
        return DecodedSuperblock::Corrupt;
    }
    if blocks_height == 0 {
        if blk_active_segment != 0
            || blk_active_sectors != 0
            || undo_active_segment != 0
            || undo_active_sectors != 0
            || next_tx_num != 0
            || next_out_num != 0
            || utxo_coins_count != 0
            || utxo_grid
                .as_ref()
                .is_some_and(|grid| grid.user_root.is_some())
        {
            return DecodedSuperblock::Corrupt;
        }
    } else if blk_active_sectors == 0
        || undo_active_sectors == 0
        || next_tx_num < blocks_height
        || next_out_num < blocks_height
        || next_out_num > crate::utxo_forest::OUT_NUM_COUNT_MAX
        || utxo_coins_count > next_out_num
    {
        return DecodedSuperblock::Corrupt;
    }
    if filter_count > HEADER_COUNT_MAX {
        return DecodedSuperblock::Corrupt;
    }
    if filter_meta_full_sectors != filter_count / FILTER_METAS_PER_SECTOR as u64 {
        return DecodedSuperblock::Corrupt;
    }
    if u64::from(filter_meta_tail_count) != filter_count % FILTER_METAS_PER_SECTOR as u64 {
        return DecodedSuperblock::Corrupt;
    }
    if filter_meta_full_sectors == 0 && filter_meta_last_digest != [0; DIGEST_SIZE] {
        return DecodedSuperblock::Corrupt;
    }
    let filters = match std::num::NonZeroU64::new(filter_count) {
        None => {
            if filter_active_segment != 0
                || filter_active_sectors != 0
                || filter_tip_header != [0; 32]
                || filter_tip_block_hash != [0; 32]
            {
                return DecodedSuperblock::Corrupt;
            }
            FilterCursor::Empty
        }
        Some(count) => {
            let Some(active_sectors) = std::num::NonZeroU32::new(filter_active_sectors) else {
                return DecodedSuperblock::Corrupt;
            };
            FilterCursor::Populated(NonEmptyFilterCursor {
                count,
                active_segment: filter_active_segment,
                active_sectors,
                meta_full_sectors: filter_meta_full_sectors,
                meta_last_digest: filter_meta_last_digest,
                tip_filter_header: filter_tip_header,
                tip_block_hash: filter_tip_block_hash,
            })
        }
    };
    let state = match flags {
        SUPERBLOCK_FLAG_CLEAN => {
            if reorg_start_sector != 0
                || reorg_sector_count != 0
                || reorg_staging_digest != [0; DIGEST_SIZE]
            {
                return DecodedSuperblock::Corrupt;
            }
            SuperblockState::Clean { sequence }
        }
        SUPERBLOCK_FLAG_PENDING_REORG => {
            let Some(pending_sequence) = PendingSuperblockSequence::new(sequence.get()) else {
                return DecodedSuperblock::Corrupt;
            };
            if reorg_sector_count == 0
                || reorg_start_sector.checked_add(reorg_sector_count) != Some(full_sectors)
                || reorg_staging_digest != last_sector_digest
            {
                return DecodedSuperblock::Corrupt;
            }
            SuperblockState::Pending(PendingReorg {
                sequence: pending_sequence,
                start_sector: reorg_start_sector,
                sector_count: reorg_sector_count,
                staging_digest: reorg_staging_digest,
            })
        }
        SUPERBLOCK_FLAG_PENDING_MIGRATION => {
            let from = match version {
                FormatVersion::V3 => return DecodedSuperblock::Corrupt,
                FormatVersion::V4 => {
                    if reorg_start_sector != 0 {
                        return DecodedSuperblock::Corrupt;
                    }
                    LegacyFormatVersion::V3
                }
                FormatVersion::V5 => {
                    let Ok(raw_from) = u32::try_from(reorg_start_sector) else {
                        return DecodedSuperblock::Corrupt;
                    };
                    let Some(from) = LegacyFormatVersion::from_u32(raw_from) else {
                        return DecodedSuperblock::Corrupt;
                    };
                    from
                }
            };
            let Some(pending_sequence) = PendingSuperblockSequence::new(sequence.get()) else {
                return DecodedSuperblock::Corrupt;
            };
            if reorg_sector_count != 0 || reorg_staging_digest != [0; DIGEST_SIZE] {
                return DecodedSuperblock::Corrupt;
            }
            if full_sectors == 0 && meta_full_sectors == 0 && filter_meta_full_sectors == 0 {
                return DecodedSuperblock::Corrupt;
            }
            SuperblockState::PendingMigration {
                sequence: pending_sequence,
                from,
            }
        }
        _ => return DecodedSuperblock::Corrupt,
    };
    if sha256_bytes(tail_sector.as_bytes()) != tail_digest {
        return DecodedSuperblock::Corrupt;
    }
    let Some(tail) =
        decode_tail_sector::<crate::block::BlockHeader>(tail_sector, tail_count as usize)
    else {
        return DecodedSuperblock::Corrupt;
    };
    if let Some(last) = tail.last()
        && *last.hash().as_byte_array() != tip_hash
    {
        return DecodedSuperblock::Corrupt;
    }
    if sha256_bytes(meta_tail_sector.as_bytes()) != meta_tail_digest {
        return DecodedSuperblock::Corrupt;
    }
    let Some(block_meta_tail) =
        decode_tail_sector::<BlockMeta>(meta_tail_sector, meta_tail_count as usize)
    else {
        return DecodedSuperblock::Corrupt;
    };
    if sha256_bytes(filter_meta_tail_sector.as_bytes()) != filter_meta_tail_digest {
        return DecodedSuperblock::Corrupt;
    }
    let Some(filter_meta_tail) =
        decode_tail_sector::<FilterMeta>(filter_meta_tail_sector, filter_meta_tail_count as usize)
    else {
        return DecodedSuperblock::Corrupt;
    };
    if let Some(last) = filter_meta_tail.last()
        && (last.filter_header != filter_tip_header
            || last.block_hash != filter_tip_block_hash
            || last.filter_segment != filter_active_segment
            || last.filter_end_sector() != filter_active_sectors)
    {
        return DecodedSuperblock::Corrupt;
    }
    let mut decoded = Box::new(Superblock {
        state,
        header_count,
        full_sectors,
        last_sector_digest,
        tip_hash,
        tip_work,
        tail,
        blocks: BlockCursor {
            height: blocks_height,
            blk_active_segment,
            blk_active_sectors,
            undo_active_segment,
            undo_active_sectors,
            meta_full_sectors,
            meta_last_digest,
            next_tx_num,
            next_out_num,
        },
        block_meta_tail,
        filters,
        filter_meta_tail,
        utxo: UtxoCheckpoint {
            coins_count: utxo_coins_count,
            grid: utxo_grid,
        },
        txpos: TxposCursor::Empty,
        txpos_meta_tail: Vec::new(),
        txpos_dir_tail: Vec::new(),
        txpos_data_tail: TxposDataTail::empty(),
        txid: TxidCursor::Empty,
        txid_meta_tail: Vec::new(),
    });
    if let Some(legacy_version) = version.as_legacy() {
        return match legacy_version {
            LegacyFormatVersion::V3 => DecodedSuperblock::LegacyV3(decoded),
            LegacyFormatVersion::V4 => DecodedSuperblock::LegacyV4(decoded),
        };
    }

    let [
        txpos_meta_tail_sector,
        txpos_dir_tail_sector,
        txpos_data_tail_sector,
        txid_meta_tail_sector,
    ] = v5_tail_sectors.expect("checked V5 tail sectors present");

    let txpos_height_count = u64::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET..SUPERBLOCK_TXPOS_OFFSET + 8],
    ));
    let txpos_tx_count = u64::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 8..SUPERBLOCK_TXPOS_OFFSET + 16],
    ));
    let txpos_flushed_chunks = u64::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 16..SUPERBLOCK_TXPOS_OFFSET + 24],
    ));
    let txpos_data_full_sectors = u64::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 24..SUPERBLOCK_TXPOS_OFFSET + 32],
    ));
    let txpos_dir_full_sectors = u64::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 32..SUPERBLOCK_TXPOS_OFFSET + 40],
    ));
    let txpos_meta_full_sectors = u64::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 40..SUPERBLOCK_TXPOS_OFFSET + 48],
    ));
    let txpos_meta_tail_count = u32::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 48..SUPERBLOCK_TXPOS_OFFSET + 52],
    ));
    let txpos_dir_tail_count = u32::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 52..SUPERBLOCK_TXPOS_OFFSET + 56],
    ));
    let txpos_data_last_digest = read_array::<DIGEST_SIZE>(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 56..SUPERBLOCK_TXPOS_OFFSET + 88],
    );
    let txpos_dir_last_digest = read_array::<DIGEST_SIZE>(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 88..SUPERBLOCK_TXPOS_OFFSET + 120],
    );
    let txpos_meta_last_digest = read_array::<DIGEST_SIZE>(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 120..SUPERBLOCK_TXPOS_OFFSET + 152],
    );
    let txpos_meta_tail_digest = read_array::<DIGEST_SIZE>(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 152..SUPERBLOCK_TXPOS_OFFSET + 184],
    );
    let txpos_dir_tail_digest = read_array::<DIGEST_SIZE>(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 184..SUPERBLOCK_TXPOS_OFFSET + 216],
    );
    let txpos_data_tail_digest = read_array::<DIGEST_SIZE>(
        &meta.0[SUPERBLOCK_TXPOS_OFFSET + 216..SUPERBLOCK_TXPOS_OFFSET + 248],
    );
    let txpos_tip_block_hash =
        read_array::<32>(&meta.0[SUPERBLOCK_TXPOS_OFFSET + 248..SUPERBLOCK_TXPOS_OFFSET + 280]);

    if txpos_height_count > HEADER_COUNT_MAX
        || txpos_tx_count > crate::txindex::TX_NUM_COUNT_MAX
        || txpos_meta_full_sectors != txpos_height_count / TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64
        || u64::from(txpos_meta_tail_count)
            != txpos_height_count % TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64
        || txpos_dir_full_sectors != txpos_flushed_chunks / TXPOS_DIR_PER_SECTOR as u64
        || u64::from(txpos_dir_tail_count) != txpos_flushed_chunks % TXPOS_DIR_PER_SECTOR as u64
        || (txpos_flushed_chunks == 0) != (txpos_data_full_sectors == 0)
        || txpos_data_full_sectors > txpos_flushed_chunks
        || txpos_data_full_sectors > TXPOS_DATA_SECTORS_MAX
        || (txpos_data_full_sectors == 0 && txpos_data_last_digest != [0; DIGEST_SIZE])
        || (txpos_dir_full_sectors == 0 && txpos_dir_last_digest != [0; DIGEST_SIZE])
        || (txpos_meta_full_sectors == 0 && txpos_meta_last_digest != [0; DIGEST_SIZE])
    {
        return DecodedSuperblock::Corrupt;
    }
    if sha256_bytes(txpos_meta_tail_sector.as_bytes()) != txpos_meta_tail_digest
        || sha256_bytes(txpos_dir_tail_sector.as_bytes()) != txpos_dir_tail_digest
        || sha256_bytes(txpos_data_tail_sector.as_bytes()) != txpos_data_tail_digest
    {
        return DecodedSuperblock::Corrupt;
    }
    let Some(txpos_meta_tail) = decode_tx_index_height_meta_tail_sector(
        txpos_meta_tail_sector,
        txpos_meta_tail_count as usize,
    ) else {
        return DecodedSuperblock::Corrupt;
    };
    let Some(txpos_dir_tail) =
        decode_txpos_dir_tail_sector(txpos_dir_tail_sector, txpos_dir_tail_count as usize)
    else {
        return DecodedSuperblock::Corrupt;
    };
    if txpos_dir_tail
        .iter()
        .any(|entry| u64::from(entry.data_sector) >= txpos_data_full_sectors)
    {
        return DecodedSuperblock::Corrupt;
    }
    let Some(txpos_data_tail) = decode_txpos_data_tail_sector(txpos_data_tail_sector) else {
        return DecodedSuperblock::Corrupt;
    };
    let expected_txpos_txs = txpos_flushed_chunks
        .checked_mul(crate::txindex::TXPOS_CHUNK_TXS as u64)
        .and_then(|value| {
            value.checked_add(
                (txpos_data_tail.packed_chunks.len() as u64)
                    * (crate::txindex::TXPOS_CHUNK_TXS as u64),
            )
        })
        .and_then(|value| value.checked_add(txpos_data_tail.partial_txs.len() as u64));
    if expected_txpos_txs != Some(txpos_tx_count) {
        return DecodedSuperblock::Corrupt;
    }
    let txpos = match std::num::NonZeroU64::new(txpos_height_count) {
        None => {
            if txpos_tx_count != 0 || txpos_tip_block_hash != [0; 32] {
                return DecodedSuperblock::Corrupt;
            }
            assert_eq!(txpos_flushed_chunks, 0);
            assert_eq!(txpos_data_full_sectors, 0);
            TxposCursor::Empty
        }
        Some(height_count) => {
            let Some(tx_count) = std::num::NonZeroU64::new(txpos_tx_count) else {
                return DecodedSuperblock::Corrupt;
            };
            if tx_count.get() < height_count.get() {
                return DecodedSuperblock::Corrupt;
            }
            if let Some(last) = txpos_meta_tail.last()
                && (last.block_hash != txpos_tip_block_hash || last.end_tx_num != tx_count.get())
            {
                return DecodedSuperblock::Corrupt;
            }
            TxposCursor::Populated(NonEmptyTxposCursor {
                height_count,
                tx_count,
                flushed_chunk_count: txpos_flushed_chunks,
                data_full_sectors: txpos_data_full_sectors,
                dir_full_sectors: txpos_dir_full_sectors,
                meta_full_sectors: txpos_meta_full_sectors,
                data_last_digest: txpos_data_last_digest,
                dir_last_digest: txpos_dir_last_digest,
                meta_last_digest: txpos_meta_last_digest,
                tip_block_hash: txpos_tip_block_hash,
            })
        }
    };

    let txid_height_count = u64::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXID_OFFSET..SUPERBLOCK_TXID_OFFSET + 8],
    ));
    let txid_tx_count = u64::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXID_OFFSET + 8..SUPERBLOCK_TXID_OFFSET + 16],
    ));
    let txid_meta_full_sectors = u64::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXID_OFFSET + 16..SUPERBLOCK_TXID_OFFSET + 24],
    ));
    let txid_meta_tail_count = u32::from_le_bytes(read_array(
        &meta.0[SUPERBLOCK_TXID_OFFSET + 24..SUPERBLOCK_TXID_OFFSET + 28],
    ));
    let txid_meta_last_digest = read_array::<DIGEST_SIZE>(
        &meta.0[SUPERBLOCK_TXID_OFFSET + 32..SUPERBLOCK_TXID_OFFSET + 64],
    );
    let txid_meta_tail_digest = read_array::<DIGEST_SIZE>(
        &meta.0[SUPERBLOCK_TXID_OFFSET + 64..SUPERBLOCK_TXID_OFFSET + 96],
    );
    let txid_tip_block_hash =
        read_array::<32>(&meta.0[SUPERBLOCK_TXID_OFFSET + 96..SUPERBLOCK_TXID_OFFSET + 128]);

    if txid_height_count > HEADER_COUNT_MAX
        || txid_tx_count > crate::txindex::TX_NUM_COUNT_MAX
        || txid_meta_full_sectors != txid_height_count / TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64
        || u64::from(txid_meta_tail_count)
            != txid_height_count % TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64
        || (txid_meta_full_sectors == 0 && txid_meta_last_digest != [0; DIGEST_SIZE])
    {
        return DecodedSuperblock::Corrupt;
    }
    if sha256_bytes(txid_meta_tail_sector.as_bytes()) != txid_meta_tail_digest {
        return DecodedSuperblock::Corrupt;
    }
    let Some(txid_meta_tail) = decode_tx_index_height_meta_tail_sector(
        txid_meta_tail_sector,
        txid_meta_tail_count as usize,
    ) else {
        return DecodedSuperblock::Corrupt;
    };
    let txid = match std::num::NonZeroU64::new(txid_height_count) {
        None => {
            if txid_tx_count != 0
                || txid_tip_block_hash != [0; 32]
                || !meta.0[SUPERBLOCK_TXID_OFFSET + 128..SUPERBLOCK_USED_SIZE]
                    .iter()
                    .all(|&byte| byte == 0)
            {
                return DecodedSuperblock::Corrupt;
            }
            TxidCursor::Empty
        }
        Some(height_count) => {
            let Some(tx_count) = std::num::NonZeroU64::new(txid_tx_count) else {
                return DecodedSuperblock::Corrupt;
            };
            if tx_count.get() < height_count.get() {
                return DecodedSuperblock::Corrupt;
            }
            const TXID_GRID_SUPERBLOCK_BLOCKS_MAX: u64 =
                (crate::txindex::TXID_GRID_FREE_SET_POINTERS_MAX as u64)
                    * crate::grid::FREE_SET_CHUNK_BITS_MAX;
            let Some(Some(grid)) = decode_superblock_grid_checkpoint(
                &meta.0[SUPERBLOCK_TXID_OFFSET + 128..SUPERBLOCK_USED_SIZE],
                TXID_GRID_SUPERBLOCK_BLOCKS_MAX,
                crate::txindex::TXID_GRID_FREE_SET_POINTERS_MAX,
                true,
            ) else {
                return DecodedSuperblock::Corrupt;
            };
            if let Some(last) = txid_meta_tail.last()
                && (last.block_hash != txid_tip_block_hash || last.end_tx_num != tx_count.get())
            {
                return DecodedSuperblock::Corrupt;
            }
            TxidCursor::Populated(NonEmptyTxidCursor {
                height_count,
                tx_count,
                meta_full_sectors: txid_meta_full_sectors,
                meta_last_digest: txid_meta_last_digest,
                tip_block_hash: txid_tip_block_hash,
                grid,
            })
        }
    };

    decoded.txpos = txpos;
    decoded.txpos_meta_tail = txpos_meta_tail;
    decoded.txpos_dir_tail = txpos_dir_tail;
    decoded.txpos_data_tail = txpos_data_tail;
    decoded.txid = txid;
    decoded.txid_meta_tail = txid_meta_tail;
    DecodedSuperblock::Valid(decoded)
}

fn encode_chained_sector(
    layout: ChainedSectorLayout,
    network: crate::chainparams::Network,
    sector_index: u64,
    prev_sector_digest: [u8; DIGEST_SIZE],
    write_payload: impl FnOnce(&mut [u8]),
) -> (Sector, [u8; DIGEST_SIZE]) {
    encode_chained_sector_versioned(
        FormatVersion::V5,
        layout,
        network,
        sector_index,
        prev_sector_digest,
        write_payload,
    )
}

fn encode_chained_sector_versioned(
    format_version: FormatVersion,
    layout: ChainedSectorLayout,
    network: crate::chainparams::Network,
    sector_index: u64,
    prev_sector_digest: [u8; DIGEST_SIZE],
    write_payload: impl FnOnce(&mut [u8]),
) -> (Sector, [u8; DIGEST_SIZE]) {
    assert!(sector_index != 0 || prev_sector_digest == [0; DIGEST_SIZE]);
    let mut sector = Sector::ZERO;
    sector.0[0..4].copy_from_slice(&layout.magic);
    sector.0[4..8].copy_from_slice(&format_version.as_u32().to_le_bytes());
    sector.0[8..12].copy_from_slice(&network.magic());
    sector.0[12..16].copy_from_slice(&layout.entry_count.to_le_bytes());
    sector.0[16..24].copy_from_slice(&sector_index.to_le_bytes());
    sector.0[24..56].copy_from_slice(&prev_sector_digest);
    let payload_end = layout.payload_end();
    write_payload(&mut sector.0[HEADER_SECTOR_HEADER_SIZE..payload_end]);
    let body_end = SECTOR_SIZE - DIGEST_SIZE;
    let digest = sha256_bytes(&sector.0[..body_end]);
    sector.0[body_end..].copy_from_slice(&digest);
    (sector, digest)
}

fn decode_chained_sector<B: SectorBytes>(
    layout: ChainedSectorLayout,
    network: crate::chainparams::Network,
    expected_sector_index: u64,
    expected_prev_digest: [u8; DIGEST_SIZE],
    sector: &B,
) -> Option<(&[u8], [u8; DIGEST_SIZE])> {
    decode_chained_sector_versioned(
        FormatVersion::V5,
        layout,
        network,
        expected_sector_index,
        expected_prev_digest,
        sector,
    )
}

fn decode_chained_sector_versioned<B: SectorBytes>(
    expected_version: FormatVersion,
    layout: ChainedSectorLayout,
    network: crate::chainparams::Network,
    expected_sector_index: u64,
    expected_prev_digest: [u8; DIGEST_SIZE],
    sector: &B,
) -> Option<(&[u8], [u8; DIGEST_SIZE])> {
    let bytes = sector.sector_bytes();
    if bytes[0..4] != layout.magic {
        return None;
    }
    let version = u32::from_le_bytes(read_array(&bytes[4..8]));
    if version != expected_version.as_u32() {
        return None;
    }
    let network_magic = read_array::<{ crate::chainparams::MAGIC_SIZE }>(&bytes[8..12]);
    if network_magic != network.magic() {
        return None;
    }
    let count = u32::from_le_bytes(read_array(&bytes[12..16]));
    if count != layout.entry_count {
        return None;
    }
    let sector_index = u64::from_le_bytes(read_array(&bytes[16..24]));
    if sector_index != expected_sector_index {
        return None;
    }
    let prev_digest = read_array::<DIGEST_SIZE>(&bytes[24..56]);
    if prev_digest != expected_prev_digest {
        return None;
    }
    let payload_end = layout.payload_end();
    let body_end = SECTOR_SIZE - DIGEST_SIZE;
    if !bytes[56..HEADER_SECTOR_HEADER_SIZE]
        .iter()
        .all(|&byte| byte == 0)
        || !bytes[payload_end..body_end].iter().all(|&byte| byte == 0)
    {
        return None;
    }
    let stored_digest = read_array::<DIGEST_SIZE>(&bytes[body_end..]);
    if sha256_bytes(&bytes[..body_end]) != stored_digest {
        return None;
    }
    Some((
        &bytes[HEADER_SECTOR_HEADER_SIZE..payload_end],
        stored_digest,
    ))
}

fn encode_chained_rows<T: SectorRow>(
    network: crate::chainparams::Network,
    sector_index: u64,
    prev_sector_digest: [u8; DIGEST_SIZE],
    rows: &[T],
) -> (Sector, [u8; DIGEST_SIZE]) {
    assert_eq!(rows.len(), T::PER_SECTOR);
    encode_chained_sector(
        T::LAYOUT,
        network,
        sector_index,
        prev_sector_digest,
        |payload| {
            let mut slots = payload.chunks_exact_mut(T::ROW_SIZE);
            assert_eq!(slots.len(), rows.len());
            for (row, slot) in rows.iter().zip(&mut slots) {
                row.encode_row(slot);
            }
            assert!(slots.into_remainder().is_empty());
        },
    )
}

#[cfg(any(test, fuzzing))]
fn decode_chained_rows<T: SectorRow>(
    network: crate::chainparams::Network,
    expected_sector_index: u64,
    expected_prev_digest: [u8; DIGEST_SIZE],
    sector: &Sector,
    out_rows: &mut Vec<T>,
) -> Option<[u8; DIGEST_SIZE]> {
    decode_chained_rows_versioned(
        FormatVersion::V5,
        network,
        expected_sector_index,
        expected_prev_digest,
        sector,
        out_rows,
    )
}

fn decode_chained_rows_versioned<T: SectorRow, B: SectorBytes>(
    expected_version: FormatVersion,
    network: crate::chainparams::Network,
    expected_sector_index: u64,
    expected_prev_digest: [u8; DIGEST_SIZE],
    sector: &B,
    out_rows: &mut Vec<T>,
) -> Option<[u8; DIGEST_SIZE]> {
    let (payload, stored_digest) = decode_chained_sector_versioned(
        expected_version,
        T::LAYOUT,
        network,
        expected_sector_index,
        expected_prev_digest,
        sector,
    )?;
    let rows = payload.chunks_exact(T::ROW_SIZE);
    assert!(rows.remainder().is_empty());
    assert_eq!(rows.len(), T::PER_SECTOR);
    for row in rows {
        out_rows.push(T::decode_row(row)?);
    }
    Some(stored_digest)
}

fn encode_tx_index_height_meta_sector(
    layout: ChainedSectorLayout,
    network: crate::chainparams::Network,
    sector_index: u64,
    prev_sector_digest: [u8; DIGEST_SIZE],
    metas: &[TxIndexHeightMeta],
) -> (Sector, [u8; DIGEST_SIZE]) {
    assert_eq!(metas.len(), TX_INDEX_HEIGHT_METAS_PER_SECTOR);
    encode_chained_sector(
        layout,
        network,
        sector_index,
        prev_sector_digest,
        |payload| {
            let (slots, remainder) = payload.as_chunks_mut::<TX_INDEX_HEIGHT_META_ROW_SIZE>();
            assert!(remainder.is_empty());
            assert_eq!(slots.len(), metas.len());
            for (meta, slot) in metas.iter().zip(slots) {
                meta.encode_into(slot);
            }
        },
    )
}

fn decode_tx_index_height_meta_sector<B: SectorBytes>(
    layout: ChainedSectorLayout,
    network: crate::chainparams::Network,
    expected_sector_index: u64,
    expected_prev_digest: [u8; DIGEST_SIZE],
    sector: &B,
    out_metas: &mut Vec<TxIndexHeightMeta>,
) -> Option<[u8; DIGEST_SIZE]> {
    let (payload, stored_digest) = decode_chained_sector(
        layout,
        network,
        expected_sector_index,
        expected_prev_digest,
        sector,
    )?;
    let (rows, remainder) = payload.as_chunks::<TX_INDEX_HEIGHT_META_ROW_SIZE>();
    assert!(remainder.is_empty());
    assert_eq!(rows.len(), TX_INDEX_HEIGHT_METAS_PER_SECTOR);
    for row in rows {
        let meta = TxIndexHeightMeta::decode(row)?;
        out_metas.push(meta);
    }
    Some(stored_digest)
}

fn encode_txpos_dir_sector(
    network: crate::chainparams::Network,
    sector_index: u64,
    prev_sector_digest: [u8; DIGEST_SIZE],
    entries: &[TxposDirEntry],
) -> (Sector, [u8; DIGEST_SIZE]) {
    assert_eq!(entries.len(), TXPOS_DIR_PER_SECTOR);
    encode_chained_sector(
        TXPOS_DIR_SECTOR_LAYOUT,
        network,
        sector_index,
        prev_sector_digest,
        |payload| {
            let (slots, remainder) = payload.as_chunks_mut::<TXPOS_DIR_ROW_SIZE>();
            assert!(remainder.is_empty());
            assert_eq!(slots.len(), entries.len());
            for (entry, slot) in entries.iter().zip(slots) {
                entry.encode_into(slot);
            }
        },
    )
}

fn decode_txpos_dir_sector<B: SectorBytes>(
    network: crate::chainparams::Network,
    expected_sector_index: u64,
    expected_prev_digest: [u8; DIGEST_SIZE],
    sector: &B,
    out_entries: &mut Vec<TxposDirEntry>,
) -> Option<[u8; DIGEST_SIZE]> {
    let (payload, stored_digest) = decode_chained_sector(
        TXPOS_DIR_SECTOR_LAYOUT,
        network,
        expected_sector_index,
        expected_prev_digest,
        sector,
    )?;
    let (rows, remainder) = payload.as_chunks::<TXPOS_DIR_ROW_SIZE>();
    assert!(remainder.is_empty());
    assert_eq!(rows.len(), TXPOS_DIR_PER_SECTOR);
    for row in rows {
        let entry = TxposDirEntry::decode(row)?;
        out_entries.push(entry);
    }
    Some(stored_digest)
}

fn encode_txpos_data_sector(
    network: crate::chainparams::Network,
    sector_index: u64,
    prev_sector_digest: [u8; DIGEST_SIZE],
    first_chunk_index: u64,
    chunks: &[Vec<u8>],
) -> (Sector, [u8; DIGEST_SIZE], Vec<TxposDirEntry>) {
    assert!(sector_index != 0 || prev_sector_digest == [0; DIGEST_SIZE]);
    assert!(!chunks.is_empty());
    let data_sector_u32 = u32::try_from(sector_index).expect("txpos data sector fits in u32");
    let mut sector = Sector::ZERO;
    sector.0[0..4].copy_from_slice(&TXPOS_DATA_SECTOR_MAGIC);
    sector.0[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    sector.0[8..12].copy_from_slice(&network.magic());
    sector.0[12..16].copy_from_slice(
        &u32::try_from(chunks.len())
            .expect("chunk count fits u32")
            .to_le_bytes(),
    );
    sector.0[16..24].copy_from_slice(&sector_index.to_le_bytes());
    sector.0[24..56].copy_from_slice(&prev_sector_digest);
    sector.0[64..72].copy_from_slice(&first_chunk_index.to_le_bytes());

    let mut dir_entries = Vec::with_capacity(chunks.len());
    let mut payload_offset = 0usize;
    for chunk in chunks {
        let len_u16 = u16::try_from(chunk.len()).expect("txpos chunk len fits u16");
        assert!(len_u16 >= 1);
        assert!(chunk.len() <= crate::txindex::TXPOS_CHUNK_BYTES_MAX);
        assert!(payload_offset + 2 + chunk.len() <= TXPOS_DATA_PACK_MAX);
        let abs = TXPOS_DATA_HEADER_SIZE + payload_offset;
        sector.0[abs..abs + 2].copy_from_slice(&len_u16.to_le_bytes());
        let data_offset = payload_offset + 2;
        sector.0[abs + 2..abs + 2 + chunk.len()].copy_from_slice(chunk);
        dir_entries.push(TxposDirEntry {
            data_sector: data_sector_u32,
            offset: u16::try_from(data_offset).expect("data offset fits u16"),
            len: len_u16,
        });
        payload_offset = data_offset + chunk.len();
    }
    let used_u32 = u32::try_from(payload_offset).expect("used bytes fit u32");
    sector.0[56..60].copy_from_slice(&used_u32.to_le_bytes());
    let body_end = SECTOR_SIZE - DIGEST_SIZE;
    let digest = sha256_bytes(&sector.0[..body_end]);
    sector.0[body_end..].copy_from_slice(&digest);
    (sector, digest, dir_entries)
}

fn decode_txpos_data_sector_chunks<B: SectorBytes>(
    network: crate::chainparams::Network,
    expected_sector_index: u64,
    expected_prev_digest: [u8; DIGEST_SIZE],
    sector: &B,
) -> Option<(u64, Vec<Vec<u8>>, [u8; DIGEST_SIZE])> {
    let bytes = sector.sector_bytes();
    if bytes[0..4] != TXPOS_DATA_SECTOR_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(read_array(&bytes[4..8]));
    if version != FORMAT_VERSION {
        return None;
    }
    let network_magic = read_array::<{ crate::chainparams::MAGIC_SIZE }>(&bytes[8..12]);
    if network_magic != network.magic() {
        return None;
    }
    let chunk_count = u32::from_le_bytes(read_array(&bytes[12..16])) as usize;
    let sector_index = u64::from_le_bytes(read_array(&bytes[16..24]));
    if chunk_count == 0
        || sector_index != expected_sector_index
        || u32::try_from(sector_index).is_err()
    {
        return None;
    }
    let prev_digest = read_array::<DIGEST_SIZE>(&bytes[24..56]);
    if prev_digest != expected_prev_digest {
        return None;
    }
    let used_bytes = u32::from_le_bytes(read_array(&bytes[56..60])) as usize;
    if bytes[60..64] != [0; 4] || used_bytes == 0 || used_bytes > TXPOS_DATA_PACK_MAX {
        return None;
    }
    let first_chunk_index = u64::from_le_bytes(read_array(&bytes[64..72]));
    let payload_end = TXPOS_DATA_HEADER_SIZE + used_bytes;
    let body_end = SECTOR_SIZE - DIGEST_SIZE;
    if !bytes[payload_end..body_end].iter().all(|&byte| byte == 0) {
        return None;
    }
    let stored_digest = read_array::<DIGEST_SIZE>(&bytes[body_end..]);
    if sha256_bytes(&bytes[..body_end]) != stored_digest {
        return None;
    }
    let mut chunks = Vec::new();
    let mut rest = &bytes[TXPOS_DATA_HEADER_SIZE..payload_end];
    for _ in 0..chunk_count {
        let (len_bytes, after_len) = rest.split_at_checked(2)?;
        let len = usize::from(u16::from_le_bytes(read_array(len_bytes)));
        if len == 0 || len > crate::txindex::TXPOS_CHUNK_BYTES_MAX {
            return None;
        }
        let (chunk, next) = after_len.split_at_checked(len)?;
        chunks.push(chunk.to_vec());
        rest = next;
    }
    if !rest.is_empty() {
        return None;
    }
    Some((first_chunk_index, chunks, stored_digest))
}

fn pad_bytes_to_sectors(bytes: &[u8]) -> Vec<Sector> {
    assert!(!bytes.is_empty());
    let sector_count = bytes.len().div_ceil(SECTOR_SIZE);
    let mut sectors = vec![Sector::ZERO; sector_count];
    for (index, chunk) in bytes.chunks(SECTOR_SIZE).enumerate() {
        sectors[index].0[..chunk.len()].copy_from_slice(chunk);
    }
    sectors
}

fn copy_start_sector_versioned(format_version: FormatVersion, copy_index: u32) -> u64 {
    assert!((copy_index as usize) < SUPERBLOCK_COPIES_COUNT);
    u64::from(copy_index) * format_version.copy_sectors()
}

#[cfg(test)]
fn copy_start_sector(copy_index: u32) -> u64 {
    copy_start_sector_versioned(FormatVersion::V5, copy_index)
}

fn write_superblock_copy_versioned(
    format_version: FormatVersion,
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    copy_index: u32,
    superblock: &Superblock,
) -> Result<(), StorageError> {
    let start = copy_start_sector_versioned(format_version, copy_index);
    match format_version.as_legacy() {
        Some(legacy_version) => {
            let [meta, tail, meta_tail, filter_meta_tail] = match legacy_version {
                LegacyFormatVersion::V3 => {
                    encode_legacy_v3_superblock(network, copy_index, superblock)
                }
                LegacyFormatVersion::V4 => {
                    encode_legacy_v4_superblock(network, copy_index, superblock)
                }
            };
            storage.write_sectors(
                FileId::Superblock,
                start + 1,
                &[tail, meta_tail, filter_meta_tail],
            )?;
            storage.write_sectors(FileId::Superblock, start, &[meta])?;
        }
        None => {
            let [
                meta,
                tail,
                meta_tail,
                filter_meta_tail,
                txpos_meta_tail,
                txpos_dir_tail,
                txpos_data_tail,
                txid_meta_tail,
            ] = encode_superblock(network, copy_index, superblock);
            storage.write_sectors(
                FileId::Superblock,
                start + 1,
                &[
                    tail,
                    meta_tail,
                    filter_meta_tail,
                    txpos_meta_tail,
                    txpos_dir_tail,
                    txpos_data_tail,
                    txid_meta_tail,
                ],
            )?;
            storage.write_sectors(FileId::Superblock, start, &[meta])?;
        }
    }
    storage.sync(FileId::Superblock)
}

fn write_superblock_slot(
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    superblock: &Superblock,
) -> Result<(), StorageError> {
    write_superblock_slot_versioned(FormatVersion::V5, storage, network, superblock)
}

fn write_superblock_slot_versioned(
    format_version: FormatVersion,
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    superblock: &Superblock,
) -> Result<(), StorageError> {
    let slot = superblock.sequence().slot();
    let first_copy = (slot * SUPERBLOCK_MIRRORS_COUNT) as u32;
    for mirror in 0..SUPERBLOCK_MIRRORS_COUNT as u32 {
        write_superblock_copy_versioned(
            format_version,
            storage,
            network,
            first_copy + mirror,
            superblock,
        )?;
    }
    Ok(())
}

fn for_each_sector_chunk(
    storage: &dyn Storage,
    file: FileId,
    total_sectors: u64,
    mut visit: impl FnMut(u64, &[u8; SECTOR_SIZE]) -> Result<(), OpenError>,
) -> Result<(), OpenError> {
    const { assert!(usize::BITS <= u64::BITS) };
    if total_sectors == 0 {
        return Ok(());
    }
    let buf_sector_count = usize::try_from(total_sectors.min(IO_CHUNK_SECTORS_MAX_U64))
        .expect("chunk sector count fits in usize");
    let mut sector_buf = AlignedSectorBuf::new(buf_sector_count);
    let mut sector_index = 0u64;
    let max_chunks = total_sectors.div_ceil(IO_CHUNK_SECTORS_MAX_U64);
    let mut chunk_count = 0u64;
    while sector_index < total_sectors {
        assert!(chunk_count < max_chunks);
        let remaining_sectors = total_sectors - sector_index;
        let chunk_sector_count = usize::try_from(remaining_sectors.min(IO_CHUNK_SECTORS_MAX_U64))
            .expect("chunk sector count fits in usize");
        assert!(chunk_sector_count >= 1);
        assert!(chunk_sector_count <= buf_sector_count);
        let mut buf = sector_buf.read_buffer(chunk_sector_count);
        storage.read_aligned_bytes(file, sector_index, buf.reborrow())?;
        let sectors = buf.0;
        for (offset, sector) in sectors.iter().enumerate() {
            let offset_u64 = u64::try_from(offset).expect("usize fits in u64");
            visit(sector_index + offset_u64, sector)?;
        }
        sector_index += u64::try_from(chunk_sector_count).expect("usize fits in u64");
        chunk_count += 1;
    }
    assert_eq!(sector_index, total_sectors);
    assert_eq!(chunk_count, max_chunks);
    Ok(())
}

fn read_superblock_copy(
    storage: &dyn Storage,
    network: crate::chainparams::Network,
    copy_index: u32,
) -> Result<DecodedSuperblock, StorageError> {
    let mut sectors = [Sector::ZERO; 8];
    let start = copy_start_sector_versioned(FormatVersion::V5, copy_index);
    match storage.read_sectors(FileId::Superblock, start, &mut sectors) {
        Ok(()) => Ok(decode_superblock(network, copy_index, &sectors)),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Ok(DecodedSuperblock::Corrupt)
        }
        Err(error) => Err(error),
    }
}

fn read_legacy_superblock_copy(
    storage: &dyn Storage,
    network: crate::chainparams::Network,
    copy_index: u32,
) -> Result<DecodedSuperblock, StorageError> {
    const {
        assert!(FormatVersion::V3.copy_sectors() == LEGACY_SUPERBLOCK_COPY_SECTORS);
        assert!(FormatVersion::V4.copy_sectors() == LEGACY_SUPERBLOCK_COPY_SECTORS);
    };
    assert!((copy_index as usize) < SUPERBLOCK_COPIES_COUNT);
    let mut sectors = [Sector::ZERO; 4];
    let start = u64::from(copy_index) * LEGACY_SUPERBLOCK_COPY_SECTORS;
    match storage.read_sectors(FileId::Superblock, start, &mut sectors) {
        Ok(()) => Ok(decode_legacy_superblock(network, copy_index, &sectors)),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Ok(DecodedSuperblock::Corrupt)
        }
        Err(error) => Err(error),
    }
}

#[derive(Debug)]
pub(crate) struct LoadedHeaders {
    pub(crate) headers: Vec<crate::block::BlockHeader>,
    pub(crate) tip_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) tip_work: crate::pow::Work,
    pub(crate) block_tx_counts: Vec<std::num::NonZeroU32>,
}

#[must_use]
#[derive(Debug)]
pub(crate) struct PreparedBlocksCommit {
    base_sequence: SuperblockSequence,
    staged_height: u64,
    new_blocks: BlockCursor,
    new_meta_digests: Vec<[u8; DIGEST_SIZE]>,
    new_meta_tail: Vec<BlockMeta>,
}

#[derive(Clone, Debug)]
struct StagedBlocks {
    blk_active_segment: u32,
    blk_active_sectors: u32,
    undo_active_segment: u32,
    undo_active_sectors: u32,
    next_tx_num: u64,
    next_out_num: u64,
    metas: Vec<BlockMeta>,
    touched_blk_segments: Vec<u32>,
    touched_undo_segments: Vec<u32>,
    blk_sealed_bytes: SealedSegmentBytes,
    undo_sealed_bytes: SealedSegmentBytes,
}

impl StagedBlocks {
    fn empty() -> StagedBlocks {
        let staged = StagedBlocks {
            blk_active_segment: BlockCursor::EMPTY.blk_active_segment,
            blk_active_sectors: BlockCursor::EMPTY.blk_active_sectors,
            undo_active_segment: BlockCursor::EMPTY.undo_active_segment,
            undo_active_sectors: BlockCursor::EMPTY.undo_active_sectors,
            next_tx_num: BlockCursor::EMPTY.next_tx_num,
            next_out_num: BlockCursor::EMPTY.next_out_num,
            metas: Vec::new(),
            touched_blk_segments: Vec::new(),
            touched_undo_segments: Vec::new(),
            blk_sealed_bytes: SealedSegmentBytes::default(),
            undo_sealed_bytes: SealedSegmentBytes::default(),
        };
        staged.assert_invariants();
        staged
    }

    fn from_storage(
        storage: &dyn Storage,
        cursor: BlockCursor,
    ) -> Result<StagedBlocks, StorageError> {
        let blk_sealed_bytes = SealedSegmentBytes::from_storage(
            storage,
            SegmentKind::Block,
            cursor.blk_active_segment,
        )?;
        let undo_sealed_bytes = SealedSegmentBytes::from_storage(
            storage,
            SegmentKind::Undo,
            cursor.undo_active_segment,
        )?;
        let staged = StagedBlocks {
            blk_active_segment: cursor.blk_active_segment,
            blk_active_sectors: cursor.blk_active_sectors,
            undo_active_segment: cursor.undo_active_segment,
            undo_active_sectors: cursor.undo_active_sectors,
            next_tx_num: cursor.next_tx_num,
            next_out_num: cursor.next_out_num,
            metas: Vec::new(),
            touched_blk_segments: Vec::new(),
            touched_undo_segments: Vec::new(),
            blk_sealed_bytes,
            undo_sealed_bytes,
        };
        staged.assert_invariants();
        Ok(staged)
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_invariants(&self) {
        assert_eq!(
            self.blk_sealed_bytes.segment_count(),
            self.blk_active_segment
        );
        assert_eq!(
            self.undo_sealed_bytes.segment_count(),
            self.undo_active_segment
        );
    }

    fn set_cursor_fields(&mut self, cursor: BlockCursor) {
        self.blk_active_segment = cursor.blk_active_segment;
        self.blk_active_sectors = cursor.blk_active_sectors;
        self.undo_active_segment = cursor.undo_active_segment;
        self.undo_active_sectors = cursor.undo_active_sectors;
        self.next_tx_num = cursor.next_tx_num;
        self.next_out_num = cursor.next_out_num;
        self.metas.clear();
        self.touched_blk_segments.clear();
        self.touched_undo_segments.clear();
    }

    fn reset_to_cursor_truncating(&mut self, cursor: BlockCursor) {
        self.assert_invariants();
        self.blk_sealed_bytes.truncate(cursor.blk_active_segment);
        self.undo_sealed_bytes.truncate(cursor.undo_active_segment);
        self.set_cursor_fields(cursor);
        self.assert_invariants();
    }

    fn commit_to_cursor(&mut self, cursor: BlockCursor) {
        self.assert_invariants();
        assert_eq!(cursor.blk_active_segment, self.blk_active_segment);
        assert_eq!(cursor.blk_active_sectors, self.blk_active_sectors);
        assert_eq!(cursor.undo_active_segment, self.undo_active_segment);
        assert_eq!(cursor.undo_active_sectors, self.undo_active_sectors);
        assert_eq!(cursor.next_tx_num, self.next_tx_num);
        assert_eq!(cursor.next_out_num, self.next_out_num);
        self.set_cursor_fields(cursor);
        self.assert_invariants();
    }

    #[cfg(test)]
    fn replace_with_appended_cursor(
        &mut self,
        base: BlockCursor,
        new_cursor: BlockCursor,
        sealed_blk_bytes: &[u64],
        sealed_undo_bytes: &[u64],
    ) {
        self.assert_invariants();
        assert!(self.metas.is_empty());
        assert_eq!(self.blk_active_segment, base.blk_active_segment);
        assert_eq!(self.undo_active_segment, base.undo_active_segment);
        self.blk_sealed_bytes.extend(sealed_blk_bytes);
        self.undo_sealed_bytes.extend(sealed_undo_bytes);
        self.set_cursor_fields(new_cursor);
        self.assert_invariants();
    }
}

#[derive(Debug)]
enum CommitPlan {
    Append {
        next_sequence: SuperblockSequence,
    },
    Truncate {
        next_sequence: SuperblockSequence,
    },
    StagedReorg {
        pending_sequence: PendingSuperblockSequence,
        next_sequence: SuperblockSequence,
    },
}

#[derive(Debug)]
pub(crate) struct HeaderCommitPlan {
    network: crate::chainparams::Network,
    expected_sequence: SuperblockSequence,
    expected_header_count: u64,
    commit_plan: CommitPlan,
    fork_height: usize,
    old_full_sectors: u64,
    kept_sectors: u64,
    new_header_count: u64,
    new_full_sectors: u64,
    new_sectors: Vec<Sector>,
    new_digests: Vec<[u8; DIGEST_SIZE]>,
    new_tail: Vec<crate::block::BlockHeader>,
    last_sector_digest: [u8; DIGEST_SIZE],
    new_tip_hash: [u8; 32],
    new_tip_work: crate::pow::Work,
    new_utxo: Option<UtxoCheckpoint>,
}

#[derive(Clone, Debug, Default)]
struct SealedSegmentBytes {
    sealed_bytes: Vec<u64>,
    sealed_total: u64,
}

impl SealedSegmentBytes {
    fn from_storage(
        storage: &dyn Storage,
        kind: SegmentKind,
        active_segment: u32,
    ) -> Result<SealedSegmentBytes, StorageError> {
        assert!(matches!(kind, SegmentKind::Block | SegmentKind::Undo));
        assert!(u64::from(active_segment) < HEADER_COUNT_MAX);
        let segment_count = usize::try_from(active_segment).expect("u32 fits in usize");
        let mut sealed_bytes = Vec::with_capacity(segment_count.min(OPEN_INITIAL_SECTORS_MAX));
        let mut sealed_total = 0_u64;
        for segment in 0..active_segment {
            let bytes = storage.file_bytes(kind.file_id(segment))?;
            sealed_bytes.push(bytes);
            sealed_total = sealed_total.saturating_add(bytes);
        }
        assert_eq!(sealed_bytes.len(), segment_count);
        Ok(SealedSegmentBytes {
            sealed_bytes,
            sealed_total,
        })
    }

    fn segment_count(&self) -> u32 {
        u32::try_from(self.sealed_bytes.len()).expect("sealed segment count fits in u32")
    }

    fn extend(&mut self, newly_sealed: &[u64]) {
        let old_len = self.sealed_bytes.len();
        let old_total = self.sealed_total;
        for &bytes in newly_sealed {
            self.sealed_bytes.push(bytes);
            self.sealed_total = self.sealed_total.saturating_add(bytes);
        }
        assert_eq!(self.sealed_bytes.len(), old_len + newly_sealed.len());
        assert!(self.sealed_total >= old_total);
    }

    fn truncate(&mut self, active_segment: u32) {
        let target_len = usize::try_from(active_segment).expect("u32 fits in usize");
        let old_total = self.sealed_total;
        assert!(target_len <= self.sealed_bytes.len());
        self.sealed_bytes.truncate(target_len);
        self.sealed_total = self
            .sealed_bytes
            .iter()
            .copied()
            .fold(0_u64, u64::saturating_add);
        assert_eq!(self.sealed_bytes.len(), target_len);
        assert!(self.sealed_total <= old_total);
    }

    fn total(&self) -> u64 {
        if self.sealed_bytes.is_empty() {
            assert_eq!(self.sealed_total, 0);
        }
        debug_assert_eq!(
            self.sealed_total,
            self.sealed_bytes
                .iter()
                .copied()
                .fold(0_u64, u64::saturating_add)
        );
        self.sealed_total
    }
}

pub(crate) const FILTER_WRITE_BUFFER_BYTES_DEFAULT: usize = 16 * 1024 * 1024;
pub(crate) const FILTER_WRITE_BUFFER_BLOCKS_DEFAULT: usize = 16_384;
pub(crate) const TXPOS_WRITE_BUFFER_ENTRIES_DEFAULT: usize = 262_144;
pub(crate) const TXID_WRITE_BUFFER_KEYS_DEFAULT: usize = 262_144;

const _: () = {
    assert!(FILTER_WRITE_BUFFER_BYTES_DEFAULT >= 1);
    assert!(FILTER_WRITE_BUFFER_BYTES_DEFAULT <= 64 * 1024 * 1024);
    assert!(FILTER_WRITE_BUFFER_BLOCKS_DEFAULT >= 1);
    assert!((FILTER_WRITE_BUFFER_BLOCKS_DEFAULT as u64) <= HEADER_COUNT_MAX);
    assert!(TXPOS_WRITE_BUFFER_ENTRIES_DEFAULT >= 1);
    assert!(TXPOS_WRITE_BUFFER_ENTRIES_DEFAULT <= crate::txindex::TXID_TABLE_KEYS_TARGET_DEFAULT);
    assert!(TXID_WRITE_BUFFER_KEYS_DEFAULT >= 1);
    assert!(TXID_WRITE_BUFFER_KEYS_DEFAULT <= crate::txindex::TXID_TABLE_KEYS_TARGET_DEFAULT);
};

mod filter_buffer {
    use super::{
        FILTER_RAW_SIZE_MAX, FILTER_RAW_SIZE_MIN, FILTER_WRITE_BUFFER_BLOCKS_DEFAULT,
        FILTER_WRITE_BUFFER_BYTES_DEFAULT, FilterMeta, HEADER_COUNT_MAX,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct FilterWriteBufferBudget {
        bytes: std::num::NonZeroUsize,
        blocks: std::num::NonZeroUsize,
    }

    impl FilterWriteBufferBudget {
        pub(super) const DEFAULT: FilterWriteBufferBudget = FilterWriteBufferBudget {
            bytes: std::num::NonZeroUsize::new(FILTER_WRITE_BUFFER_BYTES_DEFAULT)
                .expect("default filter write buffer byte budget is nonzero"),
            blocks: std::num::NonZeroUsize::new(FILTER_WRITE_BUFFER_BLOCKS_DEFAULT)
                .expect("default filter write buffer block budget is nonzero"),
        };

        #[cfg(test)]
        pub(super) fn new(bytes: usize, blocks: usize) -> FilterWriteBufferBudget {
            assert!(bytes >= 1);
            assert!(bytes <= 64 * 1024 * 1024);
            assert!(blocks >= 1);
            assert!((blocks as u64) <= HEADER_COUNT_MAX);
            FilterWriteBufferBudget {
                bytes: std::num::NonZeroUsize::new(bytes)
                    .expect("validated filter write buffer byte budget is nonzero"),
                blocks: std::num::NonZeroUsize::new(blocks)
                    .expect("validated filter write buffer block budget is nonzero"),
            }
        }

        pub(super) fn bytes(self) -> usize {
            let value = self.bytes.get();
            assert!(value <= 64 * 1024 * 1024);
            value
        }

        pub(super) fn blocks(self) -> usize {
            let value = self.blocks.get();
            assert!((value as u64) <= HEADER_COUNT_MAX);
            value
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct BufferedFilter {
        pub(super) block_hash: [u8; 32],
        pub(super) filter_hash: [u8; 32],
        pub(super) filter_header: [u8; 32],
        pub(super) raw_filter: Vec<u8>,
    }

    impl BufferedFilter {
        pub(super) fn as_meta(&self) -> FilterMeta {
            let filter_len = u32::try_from(self.raw_filter.len())
                .expect("buffered raw filter length fits in u32");
            assert!(filter_len >= FILTER_RAW_SIZE_MIN);
            assert!((filter_len as usize) <= FILTER_RAW_SIZE_MAX);
            FilterMeta {
                filter_segment: 0,
                filter_sector: 0,
                filter_len,
                block_hash: self.block_hash,
                filter_hash: self.filter_hash,
                filter_header: self.filter_header,
            }
        }
    }

    #[derive(Clone, Debug)]
    pub(super) struct FilterWriteBuffer {
        entries: Vec<BufferedFilter>,
        raw_bytes: usize,
        budget: FilterWriteBufferBudget,
    }

    impl Default for FilterWriteBuffer {
        fn default() -> FilterWriteBuffer {
            FilterWriteBuffer {
                entries: Vec::new(),
                raw_bytes: 0,
                budget: FilterWriteBufferBudget::DEFAULT,
            }
        }
    }

    impl FilterWriteBuffer {
        #[cfg_attr(false, mutants::skip)]
        pub(super) fn assert_invariants(&self) {
            let _ = self.budget.bytes();
            let _ = self.budget.blocks();
            let computed_bytes = self
                .entries
                .iter()
                .map(|entry| entry.raw_filter.len())
                .fold(0usize, usize::saturating_add);
            assert_eq!(self.raw_bytes, computed_bytes);
            assert_eq!(self.entries.is_empty(), self.raw_bytes == 0);
        }

        pub(super) fn is_empty(&self) -> bool {
            assert_eq!(self.entries.is_empty(), self.raw_bytes == 0);
            self.entries.is_empty()
        }

        pub(super) fn len(&self) -> usize {
            self.entries.len()
        }

        pub(super) fn raw_bytes(&self) -> usize {
            self.raw_bytes
        }

        pub(super) fn bytes_budget(&self) -> usize {
            self.budget.bytes()
        }

        pub(super) fn blocks_budget(&self) -> usize {
            self.budget.blocks()
        }

        pub(super) fn is_at_or_over_budget(&self) -> bool {
            self.raw_bytes >= self.budget.bytes() || self.entries.len() >= self.budget.blocks()
        }

        #[cfg(test)]
        pub(super) fn set_budget(&mut self, budget: FilterWriteBufferBudget) {
            self.budget = budget;
        }

        pub(super) fn last(&self) -> Option<&BufferedFilter> {
            self.entries.last()
        }

        pub(super) fn entry(&self, index: usize) -> &BufferedFilter {
            assert!(index < self.entries.len());
            &self.entries[index]
        }

        pub(super) fn entries(&self) -> &[BufferedFilter] {
            &self.entries
        }

        pub(super) fn reserve(&mut self, additional: usize) {
            self.entries.reserve(additional);
        }

        pub(super) fn push(&mut self, entry: BufferedFilter) {
            let len = entry.raw_filter.len();
            assert!(len >= FILTER_RAW_SIZE_MIN as usize);
            assert!(len <= FILTER_RAW_SIZE_MAX);
            self.raw_bytes = self
                .raw_bytes
                .checked_add(len)
                .expect("buffered filter byte count fits in usize");
            self.entries.push(entry);
        }

        pub(super) fn truncate_to(&mut self, keep_len: usize) {
            self.assert_invariants();
            assert!(keep_len <= self.entries.len());
            if keep_len == self.entries.len() {
                return;
            }
            if keep_len == 0 {
                self.clear();
                return;
            }
            let dropped_bytes: usize = self.entries[keep_len..]
                .iter()
                .map(|entry| entry.raw_filter.len())
                .sum();
            self.entries.truncate(keep_len);
            self.raw_bytes = self
                .raw_bytes
                .checked_sub(dropped_bytes)
                .expect("buffered filter byte count stays non-negative");
            self.assert_invariants();
        }

        pub(super) fn clear(&mut self) {
            self.entries = Vec::new();
            self.raw_bytes = 0;
            assert!(self.is_empty());
        }
    }
}

mod txpos_buffer {
    use super::{TXPOS_WRITE_BUFFER_ENTRIES_DEFAULT, TxIndexHeightMeta};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct TxposWriteBufferBudget(std::num::NonZeroUsize);

    impl TxposWriteBufferBudget {
        pub(super) const DEFAULT: TxposWriteBufferBudget = TxposWriteBufferBudget(
            std::num::NonZeroUsize::new(TXPOS_WRITE_BUFFER_ENTRIES_DEFAULT)
                .expect("default txpos write buffer budget is nonzero"),
        );

        #[cfg(test)]
        pub(super) fn new(entries: usize) -> TxposWriteBufferBudget {
            assert!(entries >= 1);
            assert!(entries <= crate::txindex::TXID_TABLE_KEYS_TARGET_DEFAULT);
            let budget = std::num::NonZeroUsize::new(entries)
                .expect("validated txpos write buffer budget is nonzero");
            TxposWriteBufferBudget(budget)
        }

        pub(super) fn get(self) -> usize {
            let value = self.0.get();
            assert!(value <= crate::txindex::TXID_TABLE_KEYS_TARGET_DEFAULT);
            value
        }
    }

    #[derive(Clone, Debug)]
    pub(super) struct TxposWriteBuffer {
        metas: Vec<TxIndexHeightMeta>,
        positions: Vec<crate::txindex::TxPos>,
        entries_budget: TxposWriteBufferBudget,
    }

    impl Default for TxposWriteBuffer {
        fn default() -> TxposWriteBuffer {
            TxposWriteBuffer {
                metas: Vec::new(),
                positions: Vec::new(),
                entries_budget: TxposWriteBufferBudget::DEFAULT,
            }
        }
    }

    impl TxposWriteBuffer {
        #[cfg_attr(false, mutants::skip)]
        pub(super) fn assert_invariants(&self, persisted_tx_count: u64) {
            assert_eq!(self.metas.is_empty(), self.positions.is_empty());
            assert!(self.metas.len() <= self.positions.len());
            let _ = self.entries_budget.get();
            if let Some(last) = self.metas.last() {
                assert!(last.end_tx_num > persisted_tx_count);
                assert!(last.end_tx_num <= crate::txindex::TX_NUM_COUNT_MAX);
                assert_eq!(
                    last.end_tx_num - persisted_tx_count,
                    u64::try_from(self.positions.len())
                        .expect("buffered txpos entry count fits in u64")
                );
            }
        }

        pub(super) fn is_empty(&self) -> bool {
            assert_eq!(self.metas.is_empty(), self.positions.is_empty());
            self.metas.is_empty()
        }

        pub(super) fn metas_len(&self) -> usize {
            self.metas.len()
        }

        pub(super) fn positions_len(&self) -> usize {
            self.positions.len()
        }

        pub(super) fn entries_budget(&self) -> usize {
            self.entries_budget.get()
        }

        pub(super) fn is_at_or_over_budget(&self) -> bool {
            self.positions.len() >= self.entries_budget.get()
        }

        #[cfg(test)]
        pub(super) fn set_entries_budget(&mut self, budget: TxposWriteBufferBudget) {
            self.entries_budget = budget;
        }

        pub(super) fn last_meta(&self) -> Option<TxIndexHeightMeta> {
            assert_eq!(self.metas.is_empty(), self.positions.is_empty());
            self.metas.last().copied()
        }

        pub(super) fn meta(&self, index: usize) -> TxIndexHeightMeta {
            assert!(index < self.metas.len());
            self.metas[index]
        }

        pub(super) fn metas(&self) -> &[TxIndexHeightMeta] {
            &self.metas
        }

        pub(super) fn position(&self, index: usize) -> crate::txindex::TxPos {
            assert!(index < self.positions.len());
            self.positions[index]
        }

        pub(super) fn positions(&self) -> &[crate::txindex::TxPos] {
            &self.positions
        }

        pub(super) fn reserve_metas(&mut self, additional: usize) {
            self.metas.reserve(additional);
        }

        pub(super) fn push_block(
            &mut self,
            block_hash: [u8; 32],
            positions: &[crate::txindex::TxPos],
            expected_height: u64,
            start_tx_num: u64,
        ) -> u64 {
            assert!(!positions.is_empty());
            self.positions.reserve(positions.len());
            let mut tx_count = start_tx_num;
            for &pos in positions {
                assert!(pos.is_valid());
                assert_eq!(u64::from(pos.block_height), expected_height);
                self.positions.push(pos);
                tx_count = tx_count.checked_add(1).expect("txpos tx count fits in u64");
                assert!(tx_count <= crate::txindex::TX_NUM_COUNT_MAX);
            }
            self.metas.push(TxIndexHeightMeta {
                block_hash,
                end_tx_num: tx_count,
            });
            tx_count
        }

        pub(super) fn truncate_to(&mut self, keep_metas: usize, persisted_tx_count: u64) {
            self.assert_invariants(persisted_tx_count);
            assert!(keep_metas <= self.metas.len());
            if keep_metas == self.metas.len() {
                return;
            }
            if keep_metas == 0 {
                self.clear();
                return;
            }
            let old_positions_len = self.positions.len();
            self.metas.truncate(keep_metas);
            let keep_end_tx_num = self.metas[keep_metas - 1].end_tx_num;
            assert!(keep_end_tx_num > persisted_tx_count);
            let keep_positions = usize::try_from(keep_end_tx_num - persisted_tx_count)
                .expect("kept buffered txpos entry count fits in usize");
            assert!(keep_positions < old_positions_len);
            self.positions.truncate(keep_positions);
            assert_eq!(self.positions.len(), keep_positions);
            self.assert_invariants(persisted_tx_count);
        }

        pub(super) fn clear(&mut self) {
            self.metas = Vec::new();
            self.positions = Vec::new();
            assert!(self.is_empty());
        }
    }
}

mod txid_buffer {
    use super::{ReadBlockError, TXID_WRITE_BUFFER_KEYS_DEFAULT, TxIndexHeightMeta};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct TxidWriteBufferBudget(std::num::NonZeroUsize);

    impl TxidWriteBufferBudget {
        pub(super) const DEFAULT: TxidWriteBufferBudget = TxidWriteBufferBudget(
            std::num::NonZeroUsize::new(TXID_WRITE_BUFFER_KEYS_DEFAULT)
                .expect("default txid write buffer budget is nonzero"),
        );

        #[cfg(test)]
        pub(super) fn new(keys: usize) -> TxidWriteBufferBudget {
            assert!(keys >= 1);
            assert!(keys <= crate::txindex::TXID_TABLE_KEYS_TARGET_DEFAULT);
            let budget = std::num::NonZeroUsize::new(keys)
                .expect("validated txid write buffer budget is nonzero");
            TxidWriteBufferBudget(budget)
        }

        pub(super) fn get(self) -> usize {
            let value = self.0.get();
            assert!(value <= crate::txindex::TXID_TABLE_KEYS_TARGET_DEFAULT);
            value
        }
    }

    #[derive(Clone, Debug)]
    pub(super) struct TxidWriteBuffer {
        metas: Vec<TxIndexHeightMeta>,
        keys: std::collections::BTreeSet<crate::txindex::TxidKey>,
        keys_budget: TxidWriteBufferBudget,
    }

    impl Default for TxidWriteBuffer {
        fn default() -> TxidWriteBuffer {
            TxidWriteBuffer {
                metas: Vec::new(),
                keys: std::collections::BTreeSet::new(),
                keys_budget: TxidWriteBufferBudget::DEFAULT,
            }
        }
    }

    impl TxidWriteBuffer {
        #[cfg_attr(false, mutants::skip)]
        pub(super) fn assert_invariants(&self, persisted_tx_count: u64) {
            assert_eq!(self.metas.is_empty(), self.keys.is_empty());
            assert!(self.metas.len() <= self.keys.len());
            let _ = self.keys_budget.get();
            if let Some(last) = self.metas.last() {
                assert!(last.end_tx_num > persisted_tx_count);
                assert!(last.end_tx_num <= crate::txindex::TX_NUM_COUNT_MAX);
                assert_eq!(
                    last.end_tx_num - persisted_tx_count,
                    u64::try_from(self.keys.len()).expect("buffered txid key count fits in u64")
                );
            }
        }

        pub(super) fn is_empty(&self) -> bool {
            assert_eq!(self.metas.is_empty(), self.keys.is_empty());
            self.metas.is_empty()
        }

        pub(super) fn metas_len(&self) -> usize {
            self.metas.len()
        }

        pub(super) fn keys_len(&self) -> usize {
            self.keys.len()
        }

        pub(super) fn keys_budget(&self) -> usize {
            self.keys_budget.get()
        }

        pub(super) fn is_at_or_over_budget(&self) -> bool {
            self.keys.len() >= self.keys_budget.get()
        }

        #[cfg(test)]
        pub(super) fn set_keys_budget(&mut self, budget: TxidWriteBufferBudget) {
            self.keys_budget = budget;
        }

        pub(super) fn last_meta(&self) -> Option<TxIndexHeightMeta> {
            assert_eq!(self.metas.is_empty(), self.keys.is_empty());
            self.metas.last().copied()
        }

        pub(super) fn meta(&self, index: usize) -> TxIndexHeightMeta {
            assert!(index < self.metas.len());
            self.metas[index]
        }

        pub(super) fn metas(&self) -> &[TxIndexHeightMeta] {
            &self.metas
        }

        pub(super) fn sorted_keys(&self) -> Vec<crate::txindex::TxidKey> {
            assert!(!self.keys.is_empty());
            let mut out = Vec::with_capacity(self.keys.len());
            out.extend(self.keys.iter().copied());
            assert_eq!(out.len(), self.keys.len());
            out
        }

        pub(super) fn reserve_metas(&mut self, additional: usize) {
            self.metas.reserve(additional);
        }

        pub(super) fn push_block(
            &mut self,
            block_hash: [u8; 32],
            keys: &[crate::txindex::TxidKey],
            start_tx_num: u64,
        ) -> u64 {
            assert!(!keys.is_empty());
            let mut tx_count = start_tx_num;
            for &key in keys {
                assert_eq!(key.tx_num().get(), tx_count);
                let inserted = self.keys.insert(key);
                assert!(inserted);
                tx_count = tx_count.checked_add(1).expect("txid tx count fits in u64");
                assert!(tx_count <= crate::txindex::TX_NUM_COUNT_MAX);
            }
            self.metas.push(TxIndexHeightMeta {
                block_hash,
                end_tx_num: tx_count,
            });
            tx_count
        }

        pub(super) fn find_prefix(
            &self,
            prefix: [u8; crate::txindex::TXID_PREFIX_BYTES],
            candidates: &mut Vec<crate::txindex::TxNum>,
        ) -> Result<(), ReadBlockError> {
            let low = crate::txindex::TxidKey::prefix_min(prefix);
            let high = crate::txindex::TxidKey::prefix_max(prefix);
            for &key in self.keys.range(low..=high) {
                assert_eq!(key.prefix(), prefix);
                if candidates.len() >= crate::txindex::TXID_PREFIX_CANDIDATES_MAX {
                    return Err(ReadBlockError::Corrupt);
                }
                candidates.push(key.tx_num());
            }
            Ok(())
        }

        pub(super) fn truncate_to(&mut self, keep_metas: usize, persisted_tx_count: u64) {
            self.assert_invariants(persisted_tx_count);
            assert!(keep_metas <= self.metas.len());
            if keep_metas == self.metas.len() {
                return;
            }
            if keep_metas == 0 {
                self.clear();
                return;
            }
            let old_keys_len = self.keys.len();
            self.metas.truncate(keep_metas);
            let keep_end_tx_num = self.metas[keep_metas - 1].end_tx_num;
            assert!(keep_end_tx_num > persisted_tx_count);
            let keep_keys = usize::try_from(keep_end_tx_num - persisted_tx_count)
                .expect("kept buffered txid key count fits in usize");
            assert!(keep_keys < old_keys_len);
            self.keys.retain(|key| key.tx_num().get() < keep_end_tx_num);
            assert_eq!(self.keys.len(), keep_keys);
            self.assert_invariants(persisted_tx_count);
        }

        pub(super) fn clear(&mut self) {
            self.metas = Vec::new();
            self.keys = std::collections::BTreeSet::new();
            assert!(self.is_empty());
        }
    }
}

use filter_buffer::{BufferedFilter, FilterWriteBuffer};
use txid_buffer::TxidWriteBuffer;
use txpos_buffer::TxposWriteBuffer;

#[derive(Debug)]
pub(crate) struct HeaderStore {
    storage: Box<dyn Storage>,
    network: crate::chainparams::Network,
    sequence: SuperblockSequence,
    header_count: u64,
    tip_hash: [u8; 32],
    tip_work: crate::pow::Work,
    sector_digests: Vec<[u8; DIGEST_SIZE]>,
    header_tail: Vec<crate::block::BlockHeader>,
    blocks: BlockCursor,
    block_meta_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    block_meta_tail: Vec<BlockMeta>,
    filters: FilterCursor,
    filter_meta_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    filter_meta_tail: Vec<FilterMeta>,
    filter_buffer: FilterWriteBuffer,
    utxo: UtxoCheckpoint,
    txpos: TxposCursor,
    txpos_meta_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    txpos_meta_tail: Vec<TxIndexHeightMeta>,
    txpos_dir_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    txpos_dir_tail: Vec<TxposDirEntry>,
    txpos_data_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    txpos_data_tail: TxposDataTail,
    txpos_buffer: TxposWriteBuffer,
    txid: TxidCursor,
    txid_meta_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    txid_meta_tail: Vec<TxIndexHeightMeta>,
    txid_lsm: Option<crate::txindex::TxidLsm>,
    txid_buffer: TxidWriteBuffer,
    staged: StagedBlocks,
    segment_sectors_max: u32,
    needs_recovery: bool,
    commit_in_flight: bool,
    reorg_epoch: u64,
}

pub(crate) enum V3MigrationOutcome {
    KeepBlocks {
        coins_count: u64,
        grid: crate::grid::GridCheckpoint,
    },
    ResetBlocks,
}

trait MetaSectorRow: SectorRow {
    const FILE: FileId;

    fn digests(store: &HeaderStore) -> &[[u8; DIGEST_SIZE]];
}

impl MetaSectorRow for BlockMeta {
    const FILE: FileId = FileId::BlockMeta;

    fn digests(store: &HeaderStore) -> &[[u8; DIGEST_SIZE]] {
        let digests = &store.block_meta_sector_digests;
        assert_eq!(digests.len() as u64, store.blocks.meta_full_sectors);
        digests
    }
}

impl MetaSectorRow for FilterMeta {
    const FILE: FileId = FileId::FilterMeta;

    fn digests(store: &HeaderStore) -> &[[u8; DIGEST_SIZE]] {
        let digests = &store.filter_meta_sector_digests;
        assert_eq!(digests.len() as u64, store.filters.meta_full_sectors());
        digests
    }
}

#[derive(Clone, Copy, Debug)]
struct MetaSectorRead {
    index: u64,
    prev_digest: [u8; DIGEST_SIZE],
    expected_digest: [u8; DIGEST_SIZE],
}

impl MetaSectorRead {
    fn new(digests: &[[u8; DIGEST_SIZE]], index: usize) -> Self {
        assert!(index < digests.len());
        let prev_digest = if index == 0 {
            [0; DIGEST_SIZE]
        } else {
            digests[index - 1]
        };
        Self {
            index: u64::try_from(index).expect("sector index fits in u64"),
            prev_digest,
            expected_digest: digests[index],
        }
    }

    fn read<T: MetaSectorRow>(
        self,
        format_version: FormatVersion,
        network: crate::chainparams::Network,
        read: impl FnOnce(u64, &mut Sector) -> Result<(), StorageError>,
    ) -> Result<Vec<T>, ReadBlockError> {
        let mut sector = Sector::ZERO;
        match read(self.index, &mut sector) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(ReadBlockError::Corrupt);
            }
            Err(error) => return Err(ReadBlockError::Io(error)),
        }
        let mut rows = Vec::with_capacity(T::PER_SECTOR);
        let Some(digest) = decode_chained_rows_versioned(
            format_version,
            network,
            self.index,
            self.prev_digest,
            &sector,
            &mut rows,
        ) else {
            return Err(ReadBlockError::Corrupt);
        };
        if digest != self.expected_digest {
            return Err(ReadBlockError::Corrupt);
        }
        Ok(rows)
    }
}

fn read_verified_sector_versioned<T: MetaSectorRow>(
    format_version: FormatVersion,
    storage: &dyn Storage,
    network: crate::chainparams::Network,
    digests: &[[u8; DIGEST_SIZE]],
    sector_index: usize,
) -> Result<Vec<T>, ReadBlockError> {
    MetaSectorRead::new(digests, sector_index).read(format_version, network, |index, sector| {
        storage.read_sectors(T::FILE, index, std::slice::from_mut(sector))
    })
}

#[derive(Clone, Copy, Debug)]
enum StoredBlockMetaSource {
    Inline(BlockMeta),
    MetaSector {
        network: crate::chainparams::Network,
        sector: MetaSectorRead,
        slot: usize,
    },
}

#[derive(Debug)]
pub(crate) struct StoredBlockReadPlan {
    reader: BlockSectorReader,
    meta: StoredBlockMetaSource,
}

impl StoredBlockReadPlan {
    pub(crate) fn read(&self) -> Result<Vec<u8>, ReadBlockError> {
        let meta = match self.meta {
            StoredBlockMetaSource::Inline(meta) => meta,
            StoredBlockMetaSource::MetaSector {
                network,
                sector,
                slot,
            } => {
                let metas =
                    sector.read::<BlockMeta>(FormatVersion::V5, network, |index, out| {
                        self.reader.read_meta_sector(index, out)
                    })?;
                metas[slot]
            }
        };
        let payload = self.reader.read_block_payload(&meta)?;
        verify_payload(payload, meta.blk_digest)
    }
}

#[derive(Debug)]
pub(crate) struct LegacyV3Store {
    storage: Box<dyn Storage>,
    network: crate::chainparams::Network,
    active: Superblock,
    block_meta_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    segment_sectors_max: u32,
}

impl LegacyV3Store {
    pub(crate) fn blocks_height(&self) -> usize {
        self.active.blocks.height as usize
    }

    pub(crate) fn storage(&self) -> &dyn Storage {
        self.storage.as_ref()
    }

    pub(crate) fn storage_mut(&mut self) -> &mut dyn Storage {
        self.storage.as_mut()
    }

    fn read_meta_sector(&self, sector_index: usize) -> Result<Vec<BlockMeta>, ReadBlockError> {
        assert_eq!(
            self.block_meta_sector_digests.len() as u64,
            self.active.blocks.meta_full_sectors
        );
        read_verified_sector_versioned(
            FormatVersion::V3,
            self.storage.as_ref(),
            self.network,
            &self.block_meta_sector_digests,
            sector_index,
        )
    }

    fn block_meta(&self, height: std::num::NonZeroUsize) -> Result<BlockMeta, ReadBlockError> {
        let index = height.get() - 1;
        assert!(height.get() <= self.blocks_height());
        let full_count = (self.active.blocks.meta_full_sectors as usize) * BLOCK_METAS_PER_SECTOR;
        if index >= full_count {
            return Ok(self.active.block_meta_tail[index - full_count]);
        }
        let sector_index = index / BLOCK_METAS_PER_SECTOR;
        let slot = index % BLOCK_METAS_PER_SECTOR;
        let metas = self.read_meta_sector(sector_index)?;
        Ok(metas[slot])
    }

    pub(crate) fn read_block_and_undo(
        &self,
        height: std::num::NonZeroUsize,
    ) -> Result<(BlockMeta, Vec<u8>, Vec<u8>), ReadBlockError> {
        assert!(height.get() <= self.blocks_height());
        let meta = self.block_meta(height)?;
        let raw_block = read_payload_verified(
            self.storage.as_ref(),
            FileId::BlockSegment(meta.blk_segment),
            meta.blk_sector,
            meta.blk_len,
            meta.blk_digest,
        )?;
        let raw_undo = read_payload_verified(
            self.storage.as_ref(),
            FileId::UndoSegment(meta.undo_segment),
            meta.undo_sector,
            meta.undo_len,
            meta.undo_digest,
        )?;
        assert_eq!(u32::try_from(raw_block.len()).ok(), Some(meta.blk_len));
        assert_eq!(u32::try_from(raw_undo.len()).ok(), Some(meta.undo_len));
        Ok((meta, raw_block, raw_undo))
    }

    pub(crate) fn finish_migration(
        mut self,
        outcome: V3MigrationOutcome,
    ) -> Result<HeaderStore, OpenError> {
        assert!(matches!(self.active.state, SuperblockState::Clean { .. }));
        let blocks_plan = match outcome {
            V3MigrationOutcome::KeepBlocks { coins_count, grid } => {
                assert!(self.active.blocks.height > 0);
                assert!(coins_count <= self.active.blocks.next_out_num);
                MigrationBlocks::KeepWithUtxo(UtxoCheckpoint {
                    coins_count,
                    grid: Some(grid),
                })
            }
            V3MigrationOutcome::ResetBlocks => {
                if self.storage.file_bytes(FileId::UtxoGrid)? != 0 {
                    self.storage.truncate_sectors(FileId::UtxoGrid, 0)?;
                    self.storage.sync(FileId::UtxoGrid)?;
                }
                MigrationBlocks::Reset
            }
        };
        finish_migration_to_v5(
            LegacyFormatVersion::V3,
            self.storage,
            self.network,
            self.active,
            blocks_plan,
            self.segment_sectors_max,
        )
    }
}

#[derive(Debug)]
pub(crate) struct LegacyV4Store {
    storage: Box<dyn Storage>,
    network: crate::chainparams::Network,
    active: Superblock,
    segment_sectors_max: u32,
}

impl LegacyV4Store {
    pub(crate) fn blocks_height(&self) -> usize {
        assert!(self.active.blocks.height < self.active.header_count);
        usize::try_from(self.active.blocks.height).expect("blocks height fits in usize")
    }

    pub(crate) fn storage(&self) -> &dyn Storage {
        self.storage.as_ref()
    }

    pub(crate) fn utxo_checkpoint(&self) -> &UtxoCheckpoint {
        &self.active.utxo
    }

    pub(crate) fn finish_migration(self) -> Result<HeaderStore, OpenError> {
        assert!(matches!(self.active.state, SuperblockState::Clean { .. }));
        finish_migration_to_v5(
            LegacyFormatVersion::V4,
            self.storage,
            self.network,
            self.active,
            MigrationBlocks::Preserve,
            self.segment_sectors_max,
        )
    }
}

enum MigrationBlocks {
    Preserve,
    KeepWithUtxo(UtxoCheckpoint),
    Reset,
}

fn finish_migration_to_v5(
    source_version: LegacyFormatVersion,
    mut storage: Box<dyn Storage>,
    network: crate::chainparams::Network,
    active: Superblock,
    blocks_plan: MigrationBlocks,
    segment_sectors_max: u32,
) -> Result<HeaderStore, OpenError> {
    assert!(matches!(active.state, SuperblockState::Clean { .. }));
    assert!(segment_sectors_max >= 1);
    assert_eq!(active.txpos, TxposCursor::Empty);
    assert_eq!(active.txid, TxidCursor::Empty);
    let active_sequence = active.sequence();
    let (mut new_blocks, new_block_meta_tail, new_utxo, reset_blocks) = match blocks_plan {
        MigrationBlocks::Preserve => {
            assert_eq!(source_version, LegacyFormatVersion::V4);
            (active.blocks, active.block_meta_tail, active.utxo, false)
        }
        MigrationBlocks::KeepWithUtxo(utxo) => {
            assert_eq!(source_version, LegacyFormatVersion::V3);
            (active.blocks, active.block_meta_tail, utxo, false)
        }
        MigrationBlocks::Reset => {
            assert_eq!(source_version, LegacyFormatVersion::V3);
            (BlockCursor::EMPTY, Vec::new(), UtxoCheckpoint::EMPTY, true)
        }
    };
    let headers_sectors = active.full_sectors;
    let block_meta_sectors = new_blocks.meta_full_sectors;
    let filter_meta_sectors = active.filters.meta_full_sectors();
    let total_staged_sectors = headers_sectors
        .checked_add(block_meta_sectors)
        .and_then(|count| count.checked_add(filter_meta_sectors))
        .ok_or(OpenError::Corrupt(CorruptReason::ReorgStaging))?;

    let (final_superblock, sector_digests, block_meta_sector_digests, filter_meta_sector_digests) =
        if total_staged_sectors == 0 {
            let next_sequence = active_sequence.next()?;
            let v5 = Superblock {
                state: SuperblockState::Clean {
                    sequence: next_sequence,
                },
                header_count: active.header_count,
                full_sectors: 0,
                last_sector_digest: [0; DIGEST_SIZE],
                tip_hash: active.tip_hash,
                tip_work: active.tip_work,
                tail: active.tail,
                blocks: new_blocks,
                block_meta_tail: new_block_meta_tail,
                filters: active.filters,
                filter_meta_tail: active.filter_meta_tail,
                utxo: new_utxo,
                txpos: TxposCursor::Empty,
                txpos_meta_tail: Vec::new(),
                txpos_dir_tail: Vec::new(),
                txpos_data_tail: TxposDataTail::empty(),
                txid: TxidCursor::Empty,
                txid_meta_tail: Vec::new(),
            };
            write_superblock_slot(storage.as_mut(), network, &v5)?;
            (v5, Vec::new(), Vec::new(), Vec::new())
        } else {
            let pending_sequence = active_sequence.next_pending()?;
            let mut reorg_offset = 0u64;
            let (header_digests, new_header_last_digest) = stage_migrated_header_sectors(
                source_version,
                storage.as_mut(),
                network,
                headers_sectors,
                active.last_sector_digest,
                reorg_offset,
            )?;
            reorg_offset = reorg_offset
                .checked_add(headers_sectors)
                .expect("migration reorg offset fits in u64");

            let (block_meta_digests, new_block_meta_last_digest) =
                stage_migrated_block_meta_sectors(
                    source_version,
                    storage.as_mut(),
                    network,
                    block_meta_sectors,
                    new_blocks.meta_last_digest,
                    reorg_offset,
                )?;
            reorg_offset = reorg_offset
                .checked_add(block_meta_sectors)
                .expect("migration reorg offset fits in u64");
            new_blocks.meta_last_digest = new_block_meta_last_digest;

            let (filter_meta_digests, new_filter_meta_last_digest) =
                stage_migrated_filter_meta_sectors(
                    source_version,
                    storage.as_mut(),
                    network,
                    filter_meta_sectors,
                    active.filters.meta_last_digest(),
                    reorg_offset,
                )?;
            reorg_offset = reorg_offset
                .checked_add(filter_meta_sectors)
                .expect("migration reorg offset fits in u64");
            assert_eq!(reorg_offset, total_staged_sectors);

            storage.sync(FileId::Reorg)?;

            let new_filters = match active.filters {
                FilterCursor::Empty => {
                    assert_eq!(new_filter_meta_last_digest, [0; DIGEST_SIZE]);
                    FilterCursor::Empty
                }
                FilterCursor::Populated(mut cursor) => {
                    cursor.meta_last_digest = new_filter_meta_last_digest;
                    FilterCursor::Populated(cursor)
                }
            };

            let mut migrated = Superblock {
                state: SuperblockState::PendingMigration {
                    sequence: pending_sequence,
                    from: source_version,
                },
                header_count: active.header_count,
                full_sectors: headers_sectors,
                last_sector_digest: new_header_last_digest,
                tip_hash: active.tip_hash,
                tip_work: active.tip_work,
                tail: active.tail,
                blocks: new_blocks,
                block_meta_tail: new_block_meta_tail,
                filters: new_filters,
                filter_meta_tail: active.filter_meta_tail,
                utxo: new_utxo,
                txpos: TxposCursor::Empty,
                txpos_meta_tail: Vec::new(),
                txpos_dir_tail: Vec::new(),
                txpos_data_tail: TxposDataTail::empty(),
                txid: TxidCursor::Empty,
                txid_meta_tail: Vec::new(),
            };
            write_superblock_slot(storage.as_mut(), network, &migrated)?;
            replay_pending_migration_versioned(
                MigrationTarget::V5,
                storage.as_mut(),
                network,
                &mut migrated,
                pending_sequence,
                source_version,
            )?;
            (
                migrated,
                header_digests,
                block_meta_digests,
                filter_meta_digests,
            )
        };

    if reset_blocks {
        if storage.file_bytes(FileId::BlockMeta)? != 0 {
            storage.truncate_sectors(FileId::BlockMeta, 0)?;
            storage.sync(FileId::BlockMeta)?;
        }
        truncate_segment_tail_if_ahead(storage.as_mut(), SegmentKind::Block, 0, 0)?;
        truncate_segment_tail_if_ahead(storage.as_mut(), SegmentKind::Undo, 0, 0)?;
        storage.remove_segments_above(SegmentKind::Block, 0)?;
        storage.remove_segments_above(SegmentKind::Undo, 0)?;
    }

    let tx_indexes =
        HeaderStore::load_verified_tx_index_files(storage.as_mut(), network, &final_superblock)?;

    assert!(matches!(
        final_superblock.state,
        SuperblockState::Clean { .. }
    ));
    let staged = StagedBlocks::from_storage(storage.as_ref(), final_superblock.blocks)?;
    Ok(HeaderStore {
        storage,
        network,
        sequence: final_superblock.sequence(),
        header_count: final_superblock.header_count,
        tip_hash: final_superblock.tip_hash,
        tip_work: final_superblock.tip_work,
        sector_digests,
        header_tail: final_superblock.tail,
        blocks: final_superblock.blocks,
        block_meta_sector_digests,
        block_meta_tail: final_superblock.block_meta_tail,
        filters: final_superblock.filters,
        filter_meta_sector_digests,
        filter_meta_tail: final_superblock.filter_meta_tail,
        filter_buffer: FilterWriteBuffer::default(),
        utxo: final_superblock.utxo,
        txpos: final_superblock.txpos,
        txpos_meta_sector_digests: tx_indexes.txpos_meta_sector_digests,
        txpos_meta_tail: final_superblock.txpos_meta_tail,
        txpos_dir_sector_digests: tx_indexes.txpos_dir_sector_digests,
        txpos_dir_tail: final_superblock.txpos_dir_tail,
        txpos_data_sector_digests: tx_indexes.txpos_data_sector_digests,
        txpos_data_tail: final_superblock.txpos_data_tail,
        txpos_buffer: TxposWriteBuffer::default(),
        txid: final_superblock.txid,
        txid_meta_sector_digests: tx_indexes.txid_meta_sector_digests,
        txid_meta_tail: final_superblock.txid_meta_tail,
        txid_lsm: tx_indexes.txid_lsm,
        txid_buffer: TxidWriteBuffer::default(),
        staged,
        segment_sectors_max,
        needs_recovery: false,
        commit_in_flight: false,
        reorg_epoch: 0,
    })
}

#[derive(Debug)]
pub(crate) enum OpenedStore {
    Ready {
        store: Box<HeaderStore>,
        loaded: LoadedHeaders,
        recovered_migration: Option<LegacyFormatVersion>,
    },
    LegacyV3 {
        store: Box<LegacyV3Store>,
        loaded: LoadedHeaders,
    },
    LegacyV4 {
        store: Box<LegacyV4Store>,
        loaded: LoadedHeaders,
    },
}

struct VerifiedStoreFiles {
    loaded: LoadedHeaders,
    sector_digests: Vec<[u8; DIGEST_SIZE]>,
    block_meta_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    filter_meta_sector_digests: Vec<[u8; DIGEST_SIZE]>,
}

struct VerifiedTxIndexFiles {
    txpos_meta_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    txpos_dir_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    txpos_data_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    txid_meta_sector_digests: Vec<[u8; DIGEST_SIZE]>,
    txid_lsm: Option<crate::txindex::TxidLsm>,
}

fn select_active_superblock(
    format_version: FormatVersion,
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    copies: &[Option<Superblock>; SUPERBLOCK_COPIES_COUNT],
) -> Result<Option<Superblock>, OpenError> {
    let Some(superblock) = copies
        .iter()
        .filter_map(Option::as_ref)
        .max_by_key(|superblock| superblock.sequence())
        .cloned()
    else {
        return Ok(None);
    };
    let slot = superblock.sequence().slot();
    let first_copy = slot * SUPERBLOCK_MIRRORS_COUNT;
    assert!(first_copy + SUPERBLOCK_MIRRORS_COUNT <= SUPERBLOCK_COPIES_COUNT);
    for other in copies[first_copy..][..SUPERBLOCK_MIRRORS_COUNT]
        .iter()
        .flatten()
    {
        if other.sequence() == superblock.sequence() && other != &superblock {
            return Err(OpenError::Corrupt(CorruptReason::Superblock));
        }
    }
    for mirror in 0..SUPERBLOCK_MIRRORS_COUNT {
        let copy_index = first_copy + mirror;
        let needs_heal = copies[copy_index].as_ref() != Some(&superblock);
        if needs_heal {
            write_superblock_copy_versioned(
                format_version,
                storage,
                network,
                copy_index as u32,
                &superblock,
            )?;
        }
    }
    Ok(Some(superblock))
}

fn load_verified_store_files(
    format_version: FormatVersion,
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    active: &Superblock,
) -> Result<VerifiedStoreFiles, OpenError> {
    assert!(matches!(active.state, SuperblockState::Clean { .. }));
    assert!(active.header_count >= 1);
    assert!(active.header_count <= HEADER_COUNT_MAX);

    let required_headers_bytes = sector_byte_offset(active.full_sectors);
    let actual_headers_bytes = storage.file_bytes(FileId::Headers)?;
    if actual_headers_bytes < required_headers_bytes {
        return Err(OpenError::Corrupt(CorruptReason::HeadersTruncated));
    }
    if actual_headers_bytes > required_headers_bytes {
        storage.truncate_sectors(FileId::Headers, active.full_sectors)?;
        storage.sync(FileId::Headers)?;
    }
    if storage.file_bytes(FileId::Reorg)? != 0 {
        storage.truncate_sectors(FileId::Reorg, 0)?;
        storage.sync(FileId::Reorg)?;
    }

    let header_count = active.header_count as usize;
    let full_sectors = active.full_sectors as usize;
    let mut headers = Vec::with_capacity(header_count.min(OPEN_INITIAL_HEADERS_MAX));
    let mut sector_digests = Vec::with_capacity(full_sectors.min(OPEN_INITIAL_SECTORS_MAX));
    let mut prev_digest = [0; DIGEST_SIZE];

    for_each_sector_chunk(
        storage,
        FileId::Headers,
        active.full_sectors,
        |sector_index, sector| {
            let Some(digest) = decode_chained_rows_versioned(
                format_version,
                network,
                sector_index,
                prev_digest,
                sector,
                &mut headers,
            ) else {
                return Err(OpenError::Corrupt(CorruptReason::HeaderSector));
            };
            sector_digests.push(digest);
            prev_digest = digest;
            Ok(())
        },
    )?;
    if prev_digest != active.last_sector_digest {
        return Err(OpenError::Corrupt(CorruptReason::HeaderSector));
    }
    headers.extend_from_slice(&active.tail);
    assert_eq!(sector_digests.len(), full_sectors);
    assert_eq!(headers.len(), header_count);
    let Some(last) = headers.last() else {
        return Err(OpenError::Corrupt(CorruptReason::Superblock));
    };
    if *last.hash().as_byte_array() != active.tip_hash {
        return Err(OpenError::Corrupt(CorruptReason::TipMismatch));
    }

    let required_meta_bytes = sector_byte_offset(active.blocks.meta_full_sectors);
    let actual_meta_bytes = storage.file_bytes(FileId::BlockMeta)?;
    if actual_meta_bytes < required_meta_bytes {
        return Err(OpenError::Corrupt(CorruptReason::BlockMetaTruncated));
    }
    if actual_meta_bytes > required_meta_bytes {
        storage.truncate_sectors(FileId::BlockMeta, active.blocks.meta_full_sectors)?;
        storage.sync(FileId::BlockMeta)?;
    }

    let meta_full_sectors = active.blocks.meta_full_sectors as usize;
    let mut block_meta_sector_digests =
        Vec::with_capacity(meta_full_sectors.min(OPEN_INITIAL_SECTORS_MAX));
    let mut block_tx_counts =
        Vec::with_capacity((active.blocks.height as usize).min(OPEN_INITIAL_HEADERS_MAX));
    let mut meta_prev_digest = [0; DIGEST_SIZE];
    let mut scratch_metas = Vec::with_capacity(BLOCK_METAS_PER_SECTOR);
    let mut cursor_check = BlockMetaCursorCheck::new();
    for_each_sector_chunk(
        storage,
        FileId::BlockMeta,
        active.blocks.meta_full_sectors,
        |sector_index, sector| {
            scratch_metas.clear();
            let Some(digest) = decode_chained_rows_versioned(
                format_version,
                network,
                sector_index,
                meta_prev_digest,
                sector,
                &mut scratch_metas,
            ) else {
                return Err(OpenError::Corrupt(CorruptReason::BlockMetaSector));
            };
            for meta in &scratch_metas {
                if !cursor_check.advance(meta) {
                    return Err(OpenError::Corrupt(CorruptReason::BlockMetaSector));
                }
                let Some(tx_count) = std::num::NonZeroU32::new(meta.tx_count) else {
                    return Err(OpenError::Corrupt(CorruptReason::BlockMetaSector));
                };
                block_tx_counts.push(tx_count);
            }
            block_meta_sector_digests.push(digest);
            meta_prev_digest = digest;
            Ok(())
        },
    )?;
    if meta_prev_digest != active.blocks.meta_last_digest {
        return Err(OpenError::Corrupt(CorruptReason::BlockMetaSector));
    }
    assert_eq!(block_meta_sector_digests.len(), meta_full_sectors);
    for meta in &active.block_meta_tail {
        if !cursor_check.advance(meta) {
            return Err(OpenError::Corrupt(CorruptReason::BlockMetaSector));
        }
        let Some(tx_count) = std::num::NonZeroU32::new(meta.tx_count) else {
            return Err(OpenError::Corrupt(CorruptReason::BlockMetaSector));
        };
        block_tx_counts.push(tx_count);
    }
    if !cursor_check.matches(active.blocks) {
        return Err(OpenError::Corrupt(CorruptReason::BlockMetaSector));
    }
    assert_eq!(block_tx_counts.len(), active.blocks.height as usize);

    truncate_segment_tail_if_ahead(
        storage,
        SegmentKind::Block,
        active.blocks.blk_active_segment,
        u64::from(active.blocks.blk_active_sectors),
    )?;
    truncate_segment_tail_if_ahead(
        storage,
        SegmentKind::Undo,
        active.blocks.undo_active_segment,
        u64::from(active.blocks.undo_active_sectors),
    )?;
    storage.remove_segments_above(SegmentKind::Block, active.blocks.blk_active_segment)?;
    storage.remove_segments_above(SegmentKind::Undo, active.blocks.undo_active_segment)?;
    if active.utxo.grid.is_none() && storage.file_bytes(FileId::UtxoGrid)? != 0 {
        storage.truncate_sectors(FileId::UtxoGrid, 0)?;
        storage.sync(FileId::UtxoGrid)?;
    }

    let active_filter_meta_full_sectors = active.filters.meta_full_sectors();
    let required_filter_meta_bytes = sector_byte_offset(active_filter_meta_full_sectors);
    let actual_filter_meta_bytes = storage.file_bytes(FileId::FilterMeta)?;
    if actual_filter_meta_bytes < required_filter_meta_bytes {
        return Err(OpenError::Corrupt(CorruptReason::FilterMetaTruncated));
    }
    if actual_filter_meta_bytes > required_filter_meta_bytes {
        storage.truncate_sectors(FileId::FilterMeta, active_filter_meta_full_sectors)?;
        storage.sync(FileId::FilterMeta)?;
    }

    let filter_meta_full_sectors = usize::try_from(active_filter_meta_full_sectors)
        .map_err(|_| OpenError::Corrupt(CorruptReason::FilterMetaSector))?;
    let mut filter_meta_sector_digests =
        Vec::with_capacity(filter_meta_full_sectors.min(OPEN_INITIAL_SECTORS_MAX));
    let mut filter_meta_prev_digest = [0; DIGEST_SIZE];
    let mut scratch_filter_metas = Vec::with_capacity(FILTER_METAS_PER_SECTOR);
    let mut filter_cursor_check =
        FilterMetaCursorCheck::new(*network.genesis().hash().as_byte_array());
    for_each_sector_chunk(
        storage,
        FileId::FilterMeta,
        active_filter_meta_full_sectors,
        |sector_index, sector| {
            scratch_filter_metas.clear();
            let Some(digest) = decode_chained_rows_versioned(
                format_version,
                network,
                sector_index,
                filter_meta_prev_digest,
                sector,
                &mut scratch_filter_metas,
            ) else {
                return Err(OpenError::Corrupt(CorruptReason::FilterMetaSector));
            };
            for meta in &scratch_filter_metas {
                if !filter_cursor_check.advance(meta) {
                    return Err(OpenError::Corrupt(CorruptReason::FilterMetaSector));
                }
            }
            filter_meta_sector_digests.push(digest);
            filter_meta_prev_digest = digest;
            Ok(())
        },
    )?;
    if filter_meta_prev_digest != active.filters.meta_last_digest() {
        return Err(OpenError::Corrupt(CorruptReason::FilterMetaSector));
    }
    assert_eq!(filter_meta_sector_digests.len(), filter_meta_full_sectors);
    for meta in &active.filter_meta_tail {
        if !filter_cursor_check.advance(meta) {
            return Err(OpenError::Corrupt(CorruptReason::FilterMetaSector));
        }
    }
    if !filter_cursor_check.matches(active.filters) {
        return Err(OpenError::Corrupt(CorruptReason::FilterMetaSector));
    }

    truncate_segment_tail_if_ahead(
        storage,
        SegmentKind::Filter,
        active.filters.active_segment(),
        u64::from(active.filters.active_sectors()),
    )?;
    storage.remove_segments_above(SegmentKind::Filter, active.filters.active_segment())?;

    Ok(VerifiedStoreFiles {
        loaded: LoadedHeaders {
            headers,
            tip_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(active.tip_hash),
            tip_work: active.tip_work,
            block_tx_counts,
        },
        sector_digests,
        block_meta_sector_digests,
        filter_meta_sector_digests,
    })
}

impl HeaderStore {
    pub(crate) fn open_or_migrate(
        storage: Box<dyn Storage>,
        network: crate::chainparams::Network,
    ) -> Result<OpenedStore, OpenError> {
        HeaderStore::open_with_segment_limit_or_migrate(
            storage,
            network,
            DEFAULT_SEGMENT_SECTORS_MAX,
        )
    }

    #[cfg(test)]
    pub(crate) fn open(
        storage: Box<dyn Storage>,
        network: crate::chainparams::Network,
    ) -> Result<(HeaderStore, LoadedHeaders), OpenError> {
        HeaderStore::open_with_segment_limit(storage, network, DEFAULT_SEGMENT_SECTORS_MAX)
    }

    #[cfg(test)]
    fn open_with_segment_limit(
        storage: Box<dyn Storage>,
        network: crate::chainparams::Network,
        segment_sectors_max: u32,
    ) -> Result<(HeaderStore, LoadedHeaders), OpenError> {
        match HeaderStore::open_with_segment_limit_or_migrate(
            storage,
            network,
            segment_sectors_max,
        )? {
            OpenedStore::Ready { store, loaded, .. } => Ok((*store, loaded)),
            OpenedStore::LegacyV3 { store, loaded } => {
                if store.blocks_height() != 0 {
                    return Err(OpenError::UnsupportedFormatVersion {
                        expected: FORMAT_VERSION,
                        found: LEGACY_V3_FORMAT_VERSION,
                    });
                }
                let migrated = store.finish_migration(V3MigrationOutcome::ResetBlocks)?;
                Ok((migrated, loaded))
            }
            OpenedStore::LegacyV4 { store, loaded } => {
                let migrated = store.finish_migration()?;
                Ok((migrated, loaded))
            }
        }
    }

    fn load_verified_tx_index_files(
        storage: &mut dyn Storage,
        network: crate::chainparams::Network,
        active: &Superblock,
    ) -> Result<VerifiedTxIndexFiles, OpenError> {
        let genesis_hash_bytes = *network.genesis().hash().as_byte_array();

        let txpos_meta_sector_digests = verify_and_truncate_tx_index_meta_file(
            storage,
            FileId::TxposMeta,
            TXPOS_META_SECTOR_LAYOUT,
            network,
            genesis_hash_bytes,
            active.txpos.height_count(),
            active.txpos.tx_count(),
            active.txpos.meta_full_sectors(),
            active.txpos.meta_last_digest(),
            active.txpos.tip_block_hash(),
            &active.txpos_meta_tail,
            CorruptReason::TxposMetaTruncated,
            CorruptReason::TxposMetaSector,
        )?;

        let active_txpos_data_sectors = active.txpos.data_full_sectors();
        let required_txpos_data_bytes = sector_byte_offset(active_txpos_data_sectors);
        let actual_txpos_data_bytes = storage.file_bytes(FileId::TxposData)?;
        if actual_txpos_data_bytes < required_txpos_data_bytes {
            return Err(OpenError::Corrupt(CorruptReason::TxposDataTruncated));
        }
        if actual_txpos_data_bytes > required_txpos_data_bytes {
            storage.truncate_sectors(FileId::TxposData, active_txpos_data_sectors)?;
            storage.sync(FileId::TxposData)?;
        }
        let txpos_data_full_usize = usize::try_from(active_txpos_data_sectors)
            .map_err(|_| OpenError::Corrupt(CorruptReason::TxposDataSector))?;
        let mut txpos_data_sector_digests =
            Vec::with_capacity(txpos_data_full_usize.min(OPEN_INITIAL_SECTORS_MAX));
        let mut txpos_data_prev_digest = [0; DIGEST_SIZE];
        let mut expected_chunk_index = 0u64;
        for_each_sector_chunk(
            storage,
            FileId::TxposData,
            active_txpos_data_sectors,
            |sector_index, sector| {
                let Some((first_chunk_index, chunks, digest)) = decode_txpos_data_sector_chunks(
                    network,
                    sector_index,
                    txpos_data_prev_digest,
                    sector,
                ) else {
                    return Err(OpenError::Corrupt(CorruptReason::TxposDataSector));
                };
                if first_chunk_index != expected_chunk_index {
                    return Err(OpenError::Corrupt(CorruptReason::TxposDataSector));
                }
                expected_chunk_index = expected_chunk_index
                    .checked_add(chunks.len() as u64)
                    .ok_or(OpenError::Corrupt(CorruptReason::TxposDataSector))?;
                txpos_data_sector_digests.push(digest);
                txpos_data_prev_digest = digest;
                Ok(())
            },
        )?;
        if txpos_data_prev_digest != active.txpos.data_last_digest()
            || expected_chunk_index != active.txpos.flushed_chunk_count()
        {
            return Err(OpenError::Corrupt(CorruptReason::TxposDataSector));
        }

        let active_txpos_dir_sectors = active.txpos.dir_full_sectors();
        let required_txpos_dir_bytes = sector_byte_offset(active_txpos_dir_sectors);
        let actual_txpos_dir_bytes = storage.file_bytes(FileId::TxposDir)?;
        if actual_txpos_dir_bytes < required_txpos_dir_bytes {
            return Err(OpenError::Corrupt(CorruptReason::TxposDirTruncated));
        }
        if actual_txpos_dir_bytes > required_txpos_dir_bytes {
            storage.truncate_sectors(FileId::TxposDir, active_txpos_dir_sectors)?;
            storage.sync(FileId::TxposDir)?;
        }
        let txpos_dir_full_usize = usize::try_from(active_txpos_dir_sectors)
            .map_err(|_| OpenError::Corrupt(CorruptReason::TxposDirSector))?;
        let mut txpos_dir_sector_digests =
            Vec::with_capacity(txpos_dir_full_usize.min(OPEN_INITIAL_SECTORS_MAX));
        let mut txpos_dir_prev_digest = [0; DIGEST_SIZE];
        let mut scratch_dir_entries = Vec::with_capacity(TXPOS_DIR_PER_SECTOR);
        for_each_sector_chunk(
            storage,
            FileId::TxposDir,
            active_txpos_dir_sectors,
            |sector_index, sector| {
                scratch_dir_entries.clear();
                let Some(digest) = decode_txpos_dir_sector(
                    network,
                    sector_index,
                    txpos_dir_prev_digest,
                    sector,
                    &mut scratch_dir_entries,
                ) else {
                    return Err(OpenError::Corrupt(CorruptReason::TxposDirSector));
                };
                for entry in &scratch_dir_entries {
                    if u64::from(entry.data_sector) >= active_txpos_data_sectors {
                        return Err(OpenError::Corrupt(CorruptReason::TxposDirSector));
                    }
                }
                txpos_dir_sector_digests.push(digest);
                txpos_dir_prev_digest = digest;
                Ok(())
            },
        )?;
        if txpos_dir_prev_digest != active.txpos.dir_last_digest() {
            return Err(OpenError::Corrupt(CorruptReason::TxposDirSector));
        }
        for entry in &active.txpos_dir_tail {
            if u64::from(entry.data_sector) >= active_txpos_data_sectors {
                return Err(OpenError::Corrupt(CorruptReason::TxposDirSector));
            }
        }

        let txid_meta_sector_digests = verify_and_truncate_tx_index_meta_file(
            storage,
            FileId::TxidMeta,
            TXID_META_SECTOR_LAYOUT,
            network,
            genesis_hash_bytes,
            active.txid.height_count(),
            active.txid.tx_count(),
            active.txid.meta_full_sectors(),
            active.txid.meta_last_digest(),
            active.txid.tip_block_hash(),
            &active.txid_meta_tail,
            CorruptReason::TxidMetaTruncated,
            CorruptReason::TxidMetaSector,
        )?;
        let txid_lsm = match active.txid.grid() {
            None => {
                if storage.file_bytes(FileId::TxidGrid)? != 0 {
                    storage.truncate_sectors(FileId::TxidGrid, 0)?;
                    storage.sync(FileId::TxidGrid)?;
                }
                None
            }
            Some(checkpoint) => {
                let lsm = crate::txindex::TxidLsm::open(
                    storage,
                    FileId::TxidGrid,
                    checkpoint,
                    crate::txindex::TxidLsmConfig::DEFAULT,
                )
                .map_err(|error| match error {
                    crate::txindex::TxidError::Grid(crate::grid::GridError::Io(io)) => {
                        OpenError::Io(io)
                    }
                    _ => OpenError::Corrupt(CorruptReason::TxidGrid),
                })?;
                let expected_max_tx_num = active
                    .txid
                    .tx_count()
                    .checked_sub(1)
                    .expect("populated txid cursor has nonzero tx_count");
                if lsm.tx_num_bounds() != Some((0, expected_max_tx_num)) {
                    return Err(OpenError::Corrupt(CorruptReason::TxidGrid));
                }
                Some(lsm)
            }
        };

        Ok(VerifiedTxIndexFiles {
            txpos_meta_sector_digests,
            txpos_dir_sector_digests,
            txpos_data_sector_digests,
            txid_meta_sector_digests,
            txid_lsm,
        })
    }

    fn open_with_segment_limit_or_migrate(
        mut storage: Box<dyn Storage>,
        network: crate::chainparams::Network,
        segment_sectors_max: u32,
    ) -> Result<OpenedStore, OpenError> {
        assert!(segment_sectors_max >= 1);
        let mut v5_copies: [Option<Superblock>; SUPERBLOCK_COPIES_COUNT] = [None, None, None, None];
        let mut v4_copies: [Option<Superblock>; SUPERBLOCK_COPIES_COUNT] = [None, None, None, None];
        let mut v3_copies: [Option<Superblock>; SUPERBLOCK_COPIES_COUNT] = [None, None, None, None];
        let mut unsupported_version = None;
        let mut wrong_network = None;
        for copy_index in 0..SUPERBLOCK_COPIES_COUNT {
            match read_superblock_copy(storage.as_ref(), network, copy_index as u32)? {
                DecodedSuperblock::Valid(superblock) => v5_copies[copy_index] = Some(*superblock),
                DecodedSuperblock::LegacyV4(_)
                | DecodedSuperblock::LegacyV3(_)
                | DecodedSuperblock::Corrupt => {}
                DecodedSuperblock::UnsupportedVersion(found) => {
                    unsupported_version.get_or_insert(found);
                }
                DecodedSuperblock::WrongNetwork(found) => {
                    if wrong_network.is_none() {
                        wrong_network = Some(found);
                    }
                }
            }
            match read_legacy_superblock_copy(storage.as_ref(), network, copy_index as u32)? {
                DecodedSuperblock::LegacyV4(superblock) => {
                    v4_copies[copy_index] = Some(*superblock)
                }
                DecodedSuperblock::LegacyV3(superblock) => {
                    v3_copies[copy_index] = Some(*superblock)
                }
                DecodedSuperblock::Valid(_) | DecodedSuperblock::Corrupt => {}
                DecodedSuperblock::UnsupportedVersion(found) => {
                    unsupported_version.get_or_insert(found);
                }
                DecodedSuperblock::WrongNetwork(found) => {
                    if wrong_network.is_none() {
                        wrong_network = Some(found);
                    }
                }
            }
        }

        if let Some(best_v5_sequence) = v5_copies.iter().flatten().map(Superblock::sequence).max()
            && (v4_copies
                .iter()
                .flatten()
                .any(|v4| v4.sequence() >= best_v5_sequence)
                || v3_copies
                    .iter()
                    .flatten()
                    .any(|v3| v3.sequence() >= best_v5_sequence))
        {
            return Err(OpenError::Corrupt(CorruptReason::Superblock));
        }
        if let Some(best_v4_sequence) = v4_copies.iter().flatten().map(Superblock::sequence).max()
            && v3_copies
                .iter()
                .flatten()
                .any(|v3| v3.sequence() >= best_v4_sequence)
        {
            return Err(OpenError::Corrupt(CorruptReason::Superblock));
        }

        if let Some(mut active) =
            select_active_superblock(FormatVersion::V5, storage.as_mut(), network, &v5_copies)?
        {
            let recovered_migration = match active.state {
                SuperblockState::Clean { .. } => None,
                SuperblockState::Pending(pending) => {
                    replay_pending_reorg_versioned(
                        FormatVersion::V5,
                        storage.as_mut(),
                        network,
                        &mut active,
                        pending,
                    )?;
                    None
                }
                SuperblockState::PendingMigration { sequence, from } => {
                    replay_pending_migration_versioned(
                        MigrationTarget::V5,
                        storage.as_mut(),
                        network,
                        &mut active,
                        sequence,
                        from,
                    )?;
                    Some(from)
                }
            };
            let verified =
                load_verified_store_files(FormatVersion::V5, storage.as_mut(), network, &active)?;
            let tx_indexes =
                HeaderStore::load_verified_tx_index_files(storage.as_mut(), network, &active)?;
            let staged = StagedBlocks::from_storage(storage.as_ref(), active.blocks)?;
            let store = HeaderStore {
                storage,
                network,
                sequence: active.sequence(),
                header_count: active.header_count,
                tip_hash: active.tip_hash,
                tip_work: active.tip_work,
                sector_digests: verified.sector_digests,
                header_tail: active.tail,
                blocks: active.blocks,
                block_meta_sector_digests: verified.block_meta_sector_digests,
                block_meta_tail: active.block_meta_tail,
                filters: active.filters,
                filter_meta_sector_digests: verified.filter_meta_sector_digests,
                filter_meta_tail: active.filter_meta_tail,
                filter_buffer: FilterWriteBuffer::default(),
                utxo: active.utxo,
                txpos: active.txpos,
                txpos_meta_sector_digests: tx_indexes.txpos_meta_sector_digests,
                txpos_meta_tail: active.txpos_meta_tail,
                txpos_dir_sector_digests: tx_indexes.txpos_dir_sector_digests,
                txpos_dir_tail: active.txpos_dir_tail,
                txpos_data_sector_digests: tx_indexes.txpos_data_sector_digests,
                txpos_data_tail: active.txpos_data_tail,
                txpos_buffer: TxposWriteBuffer::default(),
                txid: active.txid,
                txid_meta_sector_digests: tx_indexes.txid_meta_sector_digests,
                txid_meta_tail: active.txid_meta_tail,
                txid_lsm: tx_indexes.txid_lsm,
                txid_buffer: TxidWriteBuffer::default(),
                staged,
                segment_sectors_max,
                needs_recovery: false,
                commit_in_flight: false,
                reorg_epoch: 0,
            };
            return Ok(OpenedStore::Ready {
                store: Box::new(store),
                loaded: verified.loaded,
                recovered_migration,
            });
        }

        if let Some(mut active_v4) =
            select_active_superblock(FormatVersion::V4, storage.as_mut(), network, &v4_copies)?
        {
            match active_v4.state {
                SuperblockState::Clean { .. } => {}
                SuperblockState::Pending(pending) => {
                    replay_pending_reorg_versioned(
                        FormatVersion::V4,
                        storage.as_mut(),
                        network,
                        &mut active_v4,
                        pending,
                    )?;
                }
                SuperblockState::PendingMigration { sequence, from } => {
                    replay_pending_migration_versioned(
                        MigrationTarget::V4,
                        storage.as_mut(),
                        network,
                        &mut active_v4,
                        sequence,
                        from,
                    )?;
                }
            }
            let verified = load_verified_store_files(
                FormatVersion::V4,
                storage.as_mut(),
                network,
                &active_v4,
            )?;
            return Ok(OpenedStore::LegacyV4 {
                store: Box::new(LegacyV4Store {
                    storage,
                    network,
                    active: active_v4,
                    segment_sectors_max,
                }),
                loaded: verified.loaded,
            });
        }

        if let Some(mut active_v3) =
            select_active_superblock(FormatVersion::V3, storage.as_mut(), network, &v3_copies)?
        {
            match active_v3.state {
                SuperblockState::Clean { .. } => {}
                SuperblockState::Pending(pending) => {
                    replay_pending_reorg_versioned(
                        FormatVersion::V3,
                        storage.as_mut(),
                        network,
                        &mut active_v3,
                        pending,
                    )?;
                }
                SuperblockState::PendingMigration { .. } => {
                    unreachable!("v3 superblock cannot decode PendingMigration")
                }
            }
            let verified = load_verified_store_files(
                FormatVersion::V3,
                storage.as_mut(),
                network,
                &active_v3,
            )?;
            return Ok(OpenedStore::LegacyV3 {
                store: Box::new(LegacyV3Store {
                    storage,
                    network,
                    active: active_v3,
                    block_meta_sector_digests: verified.block_meta_sector_digests,
                    segment_sectors_max,
                }),
                loaded: verified.loaded,
            });
        }

        if let Some(found) = unsupported_version {
            assert_ne!(found, FORMAT_VERSION);
            assert_ne!(found, LEGACY_V4_FORMAT_VERSION);
            assert_ne!(found, LEGACY_V3_FORMAT_VERSION);
            return Err(OpenError::UnsupportedFormatVersion {
                expected: FORMAT_VERSION,
                found,
            });
        }
        if let Some(found) = wrong_network {
            return Err(OpenError::WrongNetwork {
                expected: network,
                found,
            });
        }
        let superblock_bytes = storage.file_bytes(FileId::Superblock)?;
        let headers_bytes = storage.file_bytes(FileId::Headers)?;
        let reorg_bytes = storage.file_bytes(FileId::Reorg)?;
        let block_meta_bytes = storage.file_bytes(FileId::BlockMeta)?;
        let filter_meta_bytes = storage.file_bytes(FileId::FilterMeta)?;
        let txpos_meta_bytes = storage.file_bytes(FileId::TxposMeta)?;
        let txpos_dir_bytes = storage.file_bytes(FileId::TxposDir)?;
        let txpos_data_bytes = storage.file_bytes(FileId::TxposData)?;
        let txid_meta_bytes = storage.file_bytes(FileId::TxidMeta)?;
        let txid_grid_bytes = storage.file_bytes(FileId::TxidGrid)?;
        let utxo_grid_bytes = storage.file_bytes(FileId::UtxoGrid)?;
        let blk0_bytes = storage.file_bytes(FileId::BlockSegment(0))?;
        let undo0_bytes = storage.file_bytes(FileId::UndoSegment(0))?;
        let fltr0_bytes = storage.file_bytes(FileId::FilterSegment(0))?;
        if superblock_bytes != 0
            || headers_bytes != 0
            || reorg_bytes != 0
            || block_meta_bytes != 0
            || filter_meta_bytes != 0
            || txpos_meta_bytes != 0
            || txpos_dir_bytes != 0
            || txpos_data_bytes != 0
            || txid_meta_bytes != 0
            || txid_grid_bytes != 0
            || utxo_grid_bytes != 0
            || blk0_bytes != 0
            || undo0_bytes != 0
            || fltr0_bytes != 0
        {
            return Err(OpenError::Corrupt(CorruptReason::Superblock));
        }
        let genesis = network.genesis();
        let Some((genesis_hash, genesis_work)) = crate::pow::proven(&genesis, network) else {
            panic!("the genesis of {network:?} has no proof of work");
        };
        let initial = Superblock {
            state: SuperblockState::Clean {
                sequence: SuperblockSequence::INITIAL,
            },
            header_count: 1,
            full_sectors: 0,
            last_sector_digest: [0; DIGEST_SIZE],
            tip_hash: *genesis_hash.as_byte_array(),
            tip_work: genesis_work,
            tail: vec![genesis],
            blocks: BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: UtxoCheckpoint::EMPTY,
            txpos: TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: TxposDataTail::empty(),
            txid: TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        write_superblock_slot(storage.as_mut(), network, &initial)?;
        let verified =
            load_verified_store_files(FormatVersion::V5, storage.as_mut(), network, &initial)?;
        let tx_indexes =
            HeaderStore::load_verified_tx_index_files(storage.as_mut(), network, &initial)?;
        let staged = StagedBlocks::empty();
        let store = HeaderStore {
            storage,
            network,
            sequence: initial.sequence(),
            header_count: initial.header_count,
            tip_hash: initial.tip_hash,
            tip_work: initial.tip_work,
            sector_digests: verified.sector_digests,
            header_tail: initial.tail,
            blocks: initial.blocks,
            block_meta_sector_digests: verified.block_meta_sector_digests,
            block_meta_tail: initial.block_meta_tail,
            filters: initial.filters,
            filter_meta_sector_digests: verified.filter_meta_sector_digests,
            filter_meta_tail: initial.filter_meta_tail,
            filter_buffer: FilterWriteBuffer::default(),
            utxo: initial.utxo,
            txpos: initial.txpos,
            txpos_meta_sector_digests: tx_indexes.txpos_meta_sector_digests,
            txpos_meta_tail: initial.txpos_meta_tail,
            txpos_dir_sector_digests: tx_indexes.txpos_dir_sector_digests,
            txpos_dir_tail: initial.txpos_dir_tail,
            txpos_data_sector_digests: tx_indexes.txpos_data_sector_digests,
            txpos_data_tail: initial.txpos_data_tail,
            txpos_buffer: TxposWriteBuffer::default(),
            txid: initial.txid,
            txid_meta_sector_digests: tx_indexes.txid_meta_sector_digests,
            txid_meta_tail: initial.txid_meta_tail,
            txid_lsm: tx_indexes.txid_lsm,
            txid_buffer: TxidWriteBuffer::default(),
            staged,
            segment_sectors_max,
            needs_recovery: false,
            commit_in_flight: false,
            reorg_epoch: 0,
        };
        Ok(OpenedStore::Ready {
            store: Box::new(store),
            loaded: verified.loaded,
            recovered_migration: None,
        })
    }

    fn ensure_healthy(&self) -> Result<(), StorageError> {
        if self.needs_recovery {
            return Err(StorageError::needs_recovery());
        }
        Ok(())
    }

    pub(crate) fn needs_recovery(&self) -> bool {
        self.needs_recovery
    }

    pub(crate) fn storage(&self) -> &dyn Storage {
        self.storage.as_ref()
    }

    pub(crate) fn storage_mut(&mut self) -> &mut dyn Storage {
        self.storage.as_mut()
    }

    pub(crate) fn utxo_checkpoint(&self) -> &UtxoCheckpoint {
        &self.utxo
    }

    pub(crate) fn blocks_height(&self) -> usize {
        self.blocks.height as usize
    }

    pub(crate) fn staged_blocks_height(&self) -> usize {
        (self.blocks.height as usize) + self.staged.metas.len()
    }

    pub(crate) fn size_on_disk(&self) -> u64 {
        self.staged.assert_invariants();
        if self.staged_blocks_height() == 0 {
            assert_eq!(self.staged.blk_active_segment, 0);
            assert_eq!(self.staged.undo_active_segment, 0);
            assert_eq!(self.staged.blk_sealed_bytes.total(), 0);
            assert_eq!(self.staged.undo_sealed_bytes.total(), 0);
            return 0;
        }
        let blk_active = self
            .storage
            .file_bytes(FileId::BlockSegment(self.staged.blk_active_segment))
            .unwrap_or(0);
        let undo_active = self
            .storage
            .file_bytes(FileId::UndoSegment(self.staged.undo_active_segment))
            .unwrap_or(0);
        self.staged
            .blk_sealed_bytes
            .total()
            .saturating_add(blk_active)
            .saturating_add(self.staged.undo_sealed_bytes.total())
            .saturating_add(undo_active)
    }

    pub(crate) fn staged_next_out_num(&self) -> u64 {
        assert!(self.staged.next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        self.staged.next_out_num
    }

    pub(crate) fn next_out_num(&self) -> u64 {
        assert!(self.blocks.next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        if self.blocks.height == 0 {
            assert_eq!(self.blocks.next_out_num, 0);
        } else {
            assert!(self.blocks.next_out_num >= self.blocks.height);
        }
        self.blocks.next_out_num
    }

    #[cfg(test)]
    pub(crate) fn commit(
        &mut self,
        fork_height: usize,
        kept_below_tip: &[crate::block::BlockHeader],
        kept_tip: &crate::block::BlockHeader,
        appended: &[crate::block::BlockHeader],
        new_tip_hash: bitcoin_hashes::sha256d::Hash,
        new_tip_work: crate::pow::Work,
    ) -> Result<(), StorageError> {
        let plan = self.prepare_commit(
            fork_height,
            kept_below_tip,
            kept_tip,
            appended,
            new_tip_hash,
            new_tip_work,
        )?;
        self.execute_commit(plan)
    }

    pub(crate) fn prepare_commit(
        &self,
        fork_height: usize,
        kept_below_tip: &[crate::block::BlockHeader],
        kept_tip: &crate::block::BlockHeader,
        appended: &[crate::block::BlockHeader],
        new_tip_hash: bitcoin_hashes::sha256d::Hash,
        new_tip_work: crate::pow::Work,
    ) -> Result<HeaderCommitPlan, StorageError> {
        self.prepare_commit_with_utxo(
            fork_height,
            kept_below_tip,
            kept_tip,
            appended,
            new_tip_hash,
            new_tip_work,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_commit_with_utxo(
        &self,
        fork_height: usize,
        kept_below_tip: &[crate::block::BlockHeader],
        kept_tip: &crate::block::BlockHeader,
        appended: &[crate::block::BlockHeader],
        new_tip_hash: bitcoin_hashes::sha256d::Hash,
        new_tip_work: crate::pow::Work,
        new_utxo: Option<UtxoCheckpoint>,
    ) -> Result<HeaderCommitPlan, StorageError> {
        self.ensure_healthy()?;
        let old_full_sectors = self.sector_digests.len() as u64;
        let new_header_count = (fork_height + 1 + appended.len()) as u64;
        assert!(new_header_count >= 1);
        assert!(new_header_count <= HEADER_COUNT_MAX);
        let new_full_sectors = new_header_count / HEADERS_PER_SECTOR as u64;
        let first_dirty_sector = ((fork_height + 1) / HEADERS_PER_SECTOR) as u64;
        let kept_sectors = first_dirty_sector.min(old_full_sectors);
        assert!(new_full_sectors >= kept_sectors);

        let commit_plan = if kept_sectors == old_full_sectors {
            CommitPlan::Append {
                next_sequence: self.sequence.next()?,
            }
        } else if new_full_sectors == kept_sectors {
            CommitPlan::Truncate {
                next_sequence: self.sequence.next()?,
            }
        } else {
            let pending_sequence = self.sequence.next_pending()?;
            CommitPlan::StagedReorg {
                pending_sequence,
                next_sequence: pending_sequence.next_clean(),
            }
        };

        let header_at = |height: usize| -> crate::block::BlockHeader {
            if height <= fork_height {
                match kept_below_tip.get(height) {
                    Some(header) => *header,
                    None => {
                        assert_eq!(height, kept_below_tip.len());
                        *kept_tip
                    }
                }
            } else {
                appended[height - fork_height - 1]
            }
        };

        let mut prev_digest = if kept_sectors == 0 {
            [0; DIGEST_SIZE]
        } else {
            self.sector_digests[(kept_sectors - 1) as usize]
        };

        let mut new_sectors = Vec::new();
        let mut new_digests = Vec::new();
        for sector_index in kept_sectors..new_full_sectors {
            let base_height = (sector_index as usize) * HEADERS_PER_SECTOR;
            let mut batch = [*kept_tip; HEADERS_PER_SECTOR];
            for (slot, header) in batch.iter_mut().enumerate() {
                *header = header_at(base_height + slot);
            }
            let (sector, digest) =
                encode_chained_rows(self.network, sector_index, prev_digest, &batch);
            new_sectors.push(sector);
            new_digests.push(digest);
            prev_digest = digest;
        }

        let tail_start = (new_full_sectors as usize) * HEADERS_PER_SECTOR;
        let tail_len = (new_header_count as usize) - tail_start;
        assert!(tail_len < HEADERS_PER_SECTOR);
        let mut new_tail = Vec::with_capacity(tail_len);
        for offset in 0..tail_len {
            new_tail.push(header_at(tail_start + offset));
        }

        let last_sector_digest = if new_full_sectors == 0 {
            [0; DIGEST_SIZE]
        } else if let Some(&digest) = new_digests.last() {
            digest
        } else {
            self.sector_digests[(new_full_sectors - 1) as usize]
        };

        Ok(HeaderCommitPlan {
            network: self.network,
            expected_sequence: self.sequence,
            expected_header_count: self.header_count,
            commit_plan,
            fork_height,
            old_full_sectors,
            kept_sectors,
            new_header_count,
            new_full_sectors,
            new_sectors,
            new_digests,
            new_tail,
            last_sector_digest,
            new_tip_hash: *new_tip_hash.as_byte_array(),
            new_tip_work,
            new_utxo,
        })
    }

    pub(crate) fn execute_commit(&mut self, plan: HeaderCommitPlan) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        let HeaderCommitPlan {
            network,
            expected_sequence,
            expected_header_count,
            commit_plan,
            fork_height,
            old_full_sectors,
            kept_sectors,
            new_header_count,
            new_full_sectors,
            new_sectors,
            new_digests,
            new_tail,
            last_sector_digest,
            new_tip_hash,
            new_tip_work,
            new_utxo,
        } = plan;
        assert_eq!(network, self.network);
        assert_eq!(expected_sequence, self.sequence);
        assert_eq!(expected_header_count, self.header_count);
        assert_eq!(old_full_sectors, self.sector_digests.len() as u64);
        assert!((fork_height as u64) < self.header_count);
        assert!(kept_sectors <= old_full_sectors);
        assert_eq!(new_sectors.len(), new_digests.len());
        assert_eq!(kept_sectors + new_sectors.len() as u64, new_full_sectors);
        assert!(new_tail.len() < HEADERS_PER_SECTOR);
        assert_eq!(
            new_full_sectors * HEADERS_PER_SECTOR as u64 + new_tail.len() as u64,
            new_header_count
        );

        let blocks_unwind = (fork_height as u64) < self.blocks.height;
        if blocks_unwind && self.utxo.grid.is_some() {
            assert!(new_utxo.is_some());
        }
        let (new_blocks, new_block_meta_tail) = if blocks_unwind {
            self.compute_truncated_blocks(fork_height)?
        } else {
            (self.blocks, self.block_meta_tail.clone())
        };
        let committed_utxo = new_utxo.unwrap_or_else(|| self.utxo.clone());

        let make_superblock = |state: SuperblockState,
                               tail: Vec<crate::block::BlockHeader>,
                               block_meta_tail: Vec<BlockMeta>| {
            Superblock {
                state,
                header_count: new_header_count,
                full_sectors: new_full_sectors,
                last_sector_digest,
                tip_hash: new_tip_hash,
                tip_work: new_tip_work,
                tail,
                blocks: new_blocks,
                block_meta_tail,
                filters: self.filters,
                filter_meta_tail: self.filter_meta_tail.clone(),
                utxo: committed_utxo.clone(),
                txpos: self.txpos,
                txpos_meta_tail: self.txpos_meta_tail.clone(),
                txpos_dir_tail: self.txpos_dir_tail.clone(),
                txpos_data_tail: self.txpos_data_tail.clone(),
                txid: self.txid.clone(),
                txid_meta_tail: self.txid_meta_tail.clone(),
            }
        };

        let next_sequence = match commit_plan {
            CommitPlan::Append { next_sequence } => {
                if !new_sectors.is_empty() {
                    self.storage
                        .write_sectors(FileId::Headers, old_full_sectors, &new_sectors)?;
                    self.storage.sync(FileId::Headers)?;
                }
                let superblock = make_superblock(
                    SuperblockState::Clean {
                        sequence: next_sequence,
                    },
                    new_tail.clone(),
                    new_block_meta_tail.clone(),
                );
                if let Err(error) =
                    write_superblock_slot(self.storage.as_mut(), self.network, &superblock)
                {
                    self.needs_recovery = true;
                    return Err(error);
                }
                next_sequence
            }
            CommitPlan::Truncate { next_sequence } => {
                assert!(new_sectors.is_empty());
                let superblock = make_superblock(
                    SuperblockState::Clean {
                        sequence: next_sequence,
                    },
                    new_tail.clone(),
                    new_block_meta_tail.clone(),
                );
                if let Err(error) =
                    write_superblock_slot(self.storage.as_mut(), self.network, &superblock)
                {
                    self.needs_recovery = true;
                    return Err(error);
                }
                if let Err(error) = self
                    .storage
                    .truncate_sectors(FileId::Headers, new_full_sectors)
                    .and_then(|()| self.storage.sync(FileId::Headers))
                {
                    self.needs_recovery = true;
                    return Err(error);
                }
                next_sequence
            }
            CommitPlan::StagedReorg {
                pending_sequence,
                next_sequence,
            } => {
                assert!(!new_sectors.is_empty());
                self.storage.write_sectors(FileId::Reorg, 0, &new_sectors)?;
                self.storage.sync(FileId::Reorg)?;

                let pending = make_superblock(
                    SuperblockState::Pending(PendingReorg {
                        sequence: pending_sequence,
                        start_sector: kept_sectors,
                        sector_count: new_sectors.len() as u64,
                        staging_digest: last_sector_digest,
                    }),
                    new_tail.clone(),
                    new_block_meta_tail.clone(),
                );
                if let Err(error) =
                    write_superblock_slot(self.storage.as_mut(), self.network, &pending)
                {
                    self.needs_recovery = true;
                    return Err(error);
                }

                let finish_reorg = (|| -> Result<(), StorageError> {
                    self.storage
                        .write_sectors(FileId::Headers, kept_sectors, &new_sectors)?;
                    if new_full_sectors < old_full_sectors {
                        self.storage
                            .truncate_sectors(FileId::Headers, new_full_sectors)?;
                    }
                    self.storage.sync(FileId::Headers)?;

                    let clean = make_superblock(
                        SuperblockState::Clean {
                            sequence: next_sequence,
                        },
                        new_tail.clone(),
                        new_block_meta_tail.clone(),
                    );
                    write_superblock_slot(self.storage.as_mut(), self.network, &clean)?;
                    self.storage.truncate_sectors(FileId::Reorg, 0)?;
                    self.storage.sync(FileId::Reorg)?;
                    Ok(())
                })();
                if let Err(error) = finish_reorg {
                    self.needs_recovery = true;
                    return Err(error);
                }
                next_sequence
            }
        };

        if blocks_unwind {
            if let Err(error) = self.apply_blocks_truncation_files(new_blocks) {
                self.needs_recovery = true;
                return Err(error);
            }
            self.blocks = new_blocks;
            self.block_meta_sector_digests
                .truncate(new_blocks.meta_full_sectors as usize);
            self.block_meta_tail = new_block_meta_tail;
            self.staged.reset_to_cursor_truncating(new_blocks);
            self.reorg_epoch = self.reorg_epoch.wrapping_add(1);
        } else {
            self.discard_staged_blocks_to(fork_height.min(self.staged_blocks_height()));
        }

        self.sequence = next_sequence;
        self.header_count = new_header_count;
        self.tip_hash = new_tip_hash;
        self.tip_work = new_tip_work;
        self.sector_digests.truncate(kept_sectors as usize);
        self.sector_digests.extend_from_slice(&new_digests);
        self.header_tail = new_tail;
        self.utxo = committed_utxo;
        assert_eq!(self.sector_digests.len() as u64, new_full_sectors);
        assert!(self.blocks.height < self.header_count);
        assert!((self.staged_blocks_height() as u64) < self.header_count);
        Ok(())
    }

    pub(crate) fn stage_blocks(&mut self, records: &[BlockRecord<'_>]) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        assert!(!records.is_empty());
        const { assert!(usize::BITS <= u64::BITS) };
        let added = records.len() as u64;
        let current_staged_height = self.staged_blocks_height() as u64;
        let Some(new_staged_height) = current_staged_height.checked_add(added) else {
            let io = std::io::Error::from(std::io::ErrorKind::InvalidInput);
            return Err(StorageError::from_io(
                FileId::BlockMeta,
                Operation::Write,
                &io,
            ));
        };
        assert!(new_staged_height < self.header_count);
        assert!(
            records
                .iter()
                .try_fold(self.staged.next_out_num, |acc, record| {
                    acc.checked_add(u64::from(record.out_count))
                })
                .is_some_and(|end| end <= crate::utxo_forest::OUT_NUM_COUNT_MAX)
        );

        let mut blk_segment = self.staged.blk_active_segment;
        let mut blk_sectors_used = self.staged.blk_active_sectors;
        let mut undo_segment = self.staged.undo_active_segment;
        let mut undo_sectors_used = self.staged.undo_active_sectors;
        let mut next_tx_num = self.staged.next_tx_num;
        let mut next_out_num = self.staged.next_out_num;

        let mut touched_blk_segments = Vec::new();
        let mut touched_undo_segments = Vec::new();
        let mut sealed_blk_bytes = Vec::new();
        let mut sealed_undo_bytes = Vec::new();
        let mut appended_metas = Vec::with_capacity(records.len());

        for record in records {
            let Ok(blk_len) = u32::try_from(record.raw_block.len()) else {
                let io = std::io::Error::from(std::io::ErrorKind::InvalidInput);
                return Err(StorageError::from_io(
                    FileId::BlockSegment(blk_segment),
                    Operation::Write,
                    &io,
                ));
            };
            let Ok(undo_len) = u32::try_from(record.raw_undo.len()) else {
                let io = std::io::Error::from(std::io::ErrorKind::InvalidInput);
                return Err(StorageError::from_io(
                    FileId::UndoSegment(undo_segment),
                    Operation::Write,
                    &io,
                ));
            };
            assert!(blk_len >= BLOCK_RAW_SIZE_MIN);
            assert!(blk_len as usize <= crate::transaction::BLOCK_WEIGHT_MAX);
            assert!(undo_len >= UNDO_RAW_SIZE_MIN);
            assert!(undo_len as usize <= UNDO_RAW_SIZE_MAX);
            assert!(record.tx_count >= 1);
            assert!(record.tx_count as usize <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
            assert!(record.out_count >= 1);
            assert!(record.out_count as usize <= crate::transaction::TX_OUTPUTS_COUNT_MAX);

            let blk_sector_count = sectors_for_bytes(blk_len);
            let sealed_blk_len;
            (blk_segment, blk_sectors_used, sealed_blk_len) = next_segment_slot_with_sealed_bytes(
                self.storage.as_ref(),
                SegmentKind::Block,
                blk_segment,
                blk_sectors_used,
                blk_sector_count,
                self.segment_sectors_max,
            )?;
            if let Some(sealed_len) = sealed_blk_len {
                sealed_blk_bytes.push(sealed_len);
            }
            let blk_start = blk_sectors_used;
            self.storage.write_padded_bytes(
                FileId::BlockSegment(blk_segment),
                u64::from(blk_start),
                record.raw_block,
            )?;
            if touched_blk_segments.last() != Some(&blk_segment) {
                touched_blk_segments.push(blk_segment);
            }
            blk_sectors_used = blk_sectors_used
                .checked_add(blk_sector_count)
                .expect("block segment sectors fit in u32");

            let undo_sector_count = sectors_for_bytes(undo_len);
            let sealed_undo_len;
            (undo_segment, undo_sectors_used, sealed_undo_len) =
                next_segment_slot_with_sealed_bytes(
                    self.storage.as_ref(),
                    SegmentKind::Undo,
                    undo_segment,
                    undo_sectors_used,
                    undo_sector_count,
                    self.segment_sectors_max,
                )?;
            if let Some(sealed_len) = sealed_undo_len {
                sealed_undo_bytes.push(sealed_len);
            }
            let undo_start = undo_sectors_used;
            self.storage.write_padded_bytes(
                FileId::UndoSegment(undo_segment),
                u64::from(undo_start),
                record.raw_undo,
            )?;
            if touched_undo_segments.last() != Some(&undo_segment) {
                touched_undo_segments.push(undo_segment);
            }
            undo_sectors_used = undo_sectors_used
                .checked_add(undo_sector_count)
                .expect("undo segment sectors fit in u32");

            appended_metas.push(BlockMeta {
                blk_segment,
                blk_sector: blk_start,
                blk_len,
                undo_segment,
                undo_sector: undo_start,
                undo_len,
                first_tx_num: next_tx_num,
                tx_count: record.tx_count,
                out_count: record.out_count,
                first_out_num: next_out_num,
                blk_digest: sha256_bytes(record.raw_block),
                undo_digest: sha256_bytes(record.raw_undo),
            });
            next_tx_num = next_tx_num
                .checked_add(u64::from(record.tx_count))
                .expect("transaction count fits in u64");
            next_out_num = next_out_num
                .checked_add(u64::from(record.out_count))
                .expect("output count fits in u64");
            assert!(next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        }

        self.staged.blk_active_segment = blk_segment;
        self.staged.blk_active_sectors = blk_sectors_used;
        self.staged.undo_active_segment = undo_segment;
        self.staged.undo_active_sectors = undo_sectors_used;
        self.staged.next_tx_num = next_tx_num;
        self.staged.next_out_num = next_out_num;
        self.staged.metas.extend_from_slice(&appended_metas);
        self.staged.blk_sealed_bytes.extend(&sealed_blk_bytes);
        self.staged.undo_sealed_bytes.extend(&sealed_undo_bytes);
        self.staged.assert_invariants();
        for segment in touched_blk_segments {
            if self.staged.touched_blk_segments.last() != Some(&segment) {
                self.staged.touched_blk_segments.push(segment);
            }
        }
        for segment in touched_undo_segments {
            if self.staged.touched_undo_segments.last() != Some(&segment) {
                self.staged.touched_undo_segments.push(segment);
            }
        }
        Ok(())
    }

    pub(crate) fn is_commit_in_flight(&self) -> bool {
        self.commit_in_flight
    }

    pub(crate) fn set_commit_in_flight(&mut self, in_flight: bool) {
        assert_ne!(self.commit_in_flight, in_flight);
        self.commit_in_flight = in_flight;
    }

    pub(crate) fn reorg_epoch(&self) -> u64 {
        self.reorg_epoch
    }

    pub(crate) fn discard_staged_blocks_to(&mut self, target_height: usize) {
        let committed = self.blocks_height();
        assert!(target_height >= committed);
        assert!(target_height <= self.staged_blocks_height());
        if target_height < self.staged_blocks_height() {
            self.reorg_epoch = self.reorg_epoch.wrapping_add(1);
        }
        let keep = target_height - committed;
        self.staged.metas.truncate(keep);
        if let Some(last) = self.staged.metas.last() {
            self.staged.blk_active_segment = last.blk_segment;
            self.staged.blk_active_sectors = last.blk_end_sector();
            self.staged.undo_active_segment = last.undo_segment;
            self.staged.undo_active_sectors = last.undo_end_sector();
            self.staged.next_tx_num = last
                .first_tx_num
                .checked_add(u64::from(last.tx_count))
                .expect("transaction count fits in u64");
            self.staged.next_out_num = last
                .first_out_num
                .checked_add(u64::from(last.out_count))
                .expect("output count fits in u64");
            self.staged
                .touched_blk_segments
                .retain(|&segment| segment <= last.blk_segment);
            self.staged
                .touched_undo_segments
                .retain(|&segment| segment <= last.undo_segment);
            self.staged
                .blk_sealed_bytes
                .truncate(self.staged.blk_active_segment);
            self.staged
                .undo_sealed_bytes
                .truncate(self.staged.undo_active_segment);
            self.staged.assert_invariants();
        } else {
            self.staged.reset_to_cursor_truncating(self.blocks);
        }
    }

    pub(crate) fn prepare_staged_blocks_for_commit(
        &mut self,
    ) -> Result<PreparedBlocksCommit, StorageError> {
        self.ensure_healthy()?;
        let staged_blk_segments = self.staged.touched_blk_segments.clone();
        let staged_undo_segments = self.staged.touched_undo_segments.clone();
        for segment in staged_blk_segments {
            self.storage.sync(FileId::BlockSegment(segment))?;
        }
        for segment in staged_undo_segments {
            self.storage.sync(FileId::UndoSegment(segment))?;
        }

        let mut combined = Vec::with_capacity(self.block_meta_tail.len() + self.staged.metas.len());
        combined.extend_from_slice(&self.block_meta_tail);
        combined.extend_from_slice(&self.staged.metas);

        let old_meta_full_sectors = self.blocks.meta_full_sectors;
        let new_full_count = combined.len() / BLOCK_METAS_PER_SECTOR;
        const { assert!(usize::BITS <= u64::BITS) };
        let new_meta_full_sectors = old_meta_full_sectors + new_full_count as u64;
        let mut prev_digest = self.blocks.meta_last_digest;
        let mut new_meta_sectors = Vec::with_capacity(new_full_count);
        let mut new_meta_digests = Vec::with_capacity(new_full_count);

        for chunk_index in 0..new_full_count {
            let start = chunk_index * BLOCK_METAS_PER_SECTOR;
            let sector_index = old_meta_full_sectors + chunk_index as u64;
            let (sector, digest) = encode_chained_rows(
                self.network,
                sector_index,
                prev_digest,
                &combined[start..start + BLOCK_METAS_PER_SECTOR],
            );
            new_meta_sectors.push(sector);
            new_meta_digests.push(digest);
            prev_digest = digest;
        }
        if !new_meta_sectors.is_empty() {
            self.storage.write_sectors(
                FileId::BlockMeta,
                old_meta_full_sectors,
                &new_meta_sectors,
            )?;
            self.storage.sync(FileId::BlockMeta)?;
        }

        let new_blocks_height = self.staged_blocks_height() as u64;
        assert!(new_blocks_height < self.header_count);
        let new_meta_tail = combined[new_full_count * BLOCK_METAS_PER_SECTOR..].to_vec();
        let new_blocks = BlockCursor {
            height: new_blocks_height,
            blk_active_segment: self.staged.blk_active_segment,
            blk_active_sectors: self.staged.blk_active_sectors,
            undo_active_segment: self.staged.undo_active_segment,
            undo_active_sectors: self.staged.undo_active_sectors,
            meta_full_sectors: new_meta_full_sectors,
            meta_last_digest: prev_digest,
            next_tx_num: self.staged.next_tx_num,
            next_out_num: self.staged.next_out_num,
        };
        Ok(PreparedBlocksCommit {
            base_sequence: self.sequence,
            staged_height: new_blocks_height,
            new_blocks,
            new_meta_digests,
            new_meta_tail,
        })
    }

    pub(crate) fn commit_prepared_blocks_and_utxo(
        &mut self,
        prepared: PreparedBlocksCommit,
        utxo: UtxoCheckpoint,
    ) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        let PreparedBlocksCommit {
            base_sequence,
            staged_height,
            new_blocks,
            new_meta_digests,
            new_meta_tail,
        } = prepared;
        const { assert!(usize::BITS <= u64::BITS) };
        assert_eq!(base_sequence, self.sequence);
        assert_eq!(staged_height, self.staged_blocks_height() as u64);
        assert_eq!(
            (self.block_meta_sector_digests.len() as u64) + (new_meta_digests.len() as u64),
            new_blocks.meta_full_sectors
        );
        let next_sequence = self.sequence.next()?;
        let last_header_digest = self
            .sector_digests
            .last()
            .copied()
            .unwrap_or([0; DIGEST_SIZE]);
        let superblock = Superblock {
            state: SuperblockState::Clean {
                sequence: next_sequence,
            },
            header_count: self.header_count,
            full_sectors: self.sector_digests.len() as u64,
            last_sector_digest: last_header_digest,
            tip_hash: self.tip_hash,
            tip_work: self.tip_work,
            tail: self.header_tail.clone(),
            blocks: new_blocks,
            block_meta_tail: new_meta_tail.clone(),
            filters: self.filters,
            filter_meta_tail: self.filter_meta_tail.clone(),
            utxo: utxo.clone(),
            txpos: self.txpos,
            txpos_meta_tail: self.txpos_meta_tail.clone(),
            txpos_dir_tail: self.txpos_dir_tail.clone(),
            txpos_data_tail: self.txpos_data_tail.clone(),
            txid: self.txid.clone(),
            txid_meta_tail: self.txid_meta_tail.clone(),
        };
        if let Err(error) = write_superblock_slot(self.storage.as_mut(), self.network, &superblock)
        {
            self.needs_recovery = true;
            return Err(error);
        }

        self.sequence = next_sequence;
        self.blocks = new_blocks;
        self.block_meta_sector_digests
            .extend_from_slice(&new_meta_digests);
        self.block_meta_tail = new_meta_tail;
        self.utxo = utxo;
        self.staged.commit_to_cursor(new_blocks);
        if let Err(error) = self
            .storage
            .remove_segments_above(SegmentKind::Block, new_blocks.blk_active_segment)
            .and_then(|()| {
                self.storage
                    .remove_segments_above(SegmentKind::Undo, new_blocks.undo_active_segment)
            })
        {
            self.needs_recovery = true;
            return Err(error);
        }
        assert_eq!(
            self.block_meta_sector_digests.len() as u64,
            self.blocks.meta_full_sectors
        );
        Ok(())
    }

    pub(crate) fn commit_utxo_only(&mut self, utxo: UtxoCheckpoint) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        assert!(utxo.coins_count <= self.blocks.next_out_num);
        if self.blocks.height == 0 {
            assert_eq!(utxo.coins_count, 0);
        }
        if utxo.grid.is_none() {
            assert_eq!(utxo.coins_count, 0);
        }
        let next_sequence = self.sequence.next()?;
        let last_header_digest = self
            .sector_digests
            .last()
            .copied()
            .unwrap_or([0; DIGEST_SIZE]);
        let superblock = Superblock {
            state: SuperblockState::Clean {
                sequence: next_sequence,
            },
            header_count: self.header_count,
            full_sectors: self.sector_digests.len() as u64,
            last_sector_digest: last_header_digest,
            tip_hash: self.tip_hash,
            tip_work: self.tip_work,
            tail: self.header_tail.clone(),
            blocks: self.blocks,
            block_meta_tail: self.block_meta_tail.clone(),
            filters: self.filters,
            filter_meta_tail: self.filter_meta_tail.clone(),
            utxo: utxo.clone(),
            txpos: self.txpos,
            txpos_meta_tail: self.txpos_meta_tail.clone(),
            txpos_dir_tail: self.txpos_dir_tail.clone(),
            txpos_data_tail: self.txpos_data_tail.clone(),
            txid: self.txid.clone(),
            txid_meta_tail: self.txid_meta_tail.clone(),
        };
        if let Err(error) = write_superblock_slot(self.storage.as_mut(), self.network, &superblock)
        {
            self.needs_recovery = true;
            return Err(error);
        }
        self.sequence = next_sequence;
        self.utxo = utxo;
        Ok(())
    }

    pub(crate) fn reset_blocks_and_utxo(
        &mut self,
        utxo: UtxoCheckpoint,
    ) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        assert_eq!(utxo.coins_count, 0);
        if let Some(grid) = &utxo.grid {
            assert!(grid.user_root.is_none());
        }
        let next_sequence = self.sequence.next()?;
        let last_header_digest = self
            .sector_digests
            .last()
            .copied()
            .unwrap_or([0; DIGEST_SIZE]);
        let superblock = Superblock {
            state: SuperblockState::Clean {
                sequence: next_sequence,
            },
            header_count: self.header_count,
            full_sectors: self.sector_digests.len() as u64,
            last_sector_digest: last_header_digest,
            tip_hash: self.tip_hash,
            tip_work: self.tip_work,
            tail: self.header_tail.clone(),
            blocks: BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: self.filters,
            filter_meta_tail: self.filter_meta_tail.clone(),
            utxo: utxo.clone(),
            txpos: self.txpos,
            txpos_meta_tail: self.txpos_meta_tail.clone(),
            txpos_dir_tail: self.txpos_dir_tail.clone(),
            txpos_data_tail: self.txpos_data_tail.clone(),
            txid: self.txid.clone(),
            txid_meta_tail: self.txid_meta_tail.clone(),
        };
        if let Err(error) = write_superblock_slot(self.storage.as_mut(), self.network, &superblock)
        {
            self.needs_recovery = true;
            return Err(error);
        }
        if (self.blocks.height > 0 || !self.staged.metas.is_empty())
            && let Err(error) = self.apply_blocks_truncation_files(BlockCursor::EMPTY)
        {
            self.needs_recovery = true;
            return Err(error);
        }
        if utxo.grid.is_none() {
            let truncate_grid = self.storage.file_bytes(FileId::UtxoGrid).and_then(|bytes| {
                if bytes != 0 {
                    self.storage.truncate_sectors(FileId::UtxoGrid, 0)?;
                    self.storage.sync(FileId::UtxoGrid)?;
                }
                Ok(())
            });
            if let Err(error) = truncate_grid {
                self.needs_recovery = true;
                return Err(error);
            }
        }
        self.sequence = next_sequence;
        self.blocks = BlockCursor::EMPTY;
        self.block_meta_sector_digests.clear();
        self.block_meta_tail.clear();
        self.utxo = utxo;
        self.staged.reset_to_cursor_truncating(BlockCursor::EMPTY);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn append_blocks(
        &mut self,
        records: &[BlockRecord<'_>],
    ) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        assert!(!records.is_empty());
        assert!(self.staged.metas.is_empty());
        self.staged.assert_invariants();
        let added = u64::try_from(records.len()).expect("block batch count fits in u64");
        let new_blocks_height = self
            .blocks
            .height
            .checked_add(added)
            .expect("blocks height fits in u64");
        assert!(new_blocks_height < self.header_count);
        assert!(
            records
                .iter()
                .try_fold(self.blocks.next_out_num, |acc, record| {
                    acc.checked_add(u64::from(record.out_count))
                })
                .is_some_and(|end| end <= crate::utxo_forest::OUT_NUM_COUNT_MAX)
        );
        let next_sequence = self.sequence.next()?;

        let mut blk_segment = self.blocks.blk_active_segment;
        let mut blk_sectors_used = self.blocks.blk_active_sectors;
        let mut undo_segment = self.blocks.undo_active_segment;
        let mut undo_sectors_used = self.blocks.undo_active_sectors;
        let mut next_tx_num = self.blocks.next_tx_num;
        let mut next_out_num = self.blocks.next_out_num;

        let mut touched_blk_segments = Vec::new();
        let mut touched_undo_segments = Vec::new();
        let mut sealed_blk_bytes = Vec::new();
        let mut sealed_undo_bytes = Vec::new();
        let mut appended_metas = Vec::with_capacity(records.len());

        for record in records {
            let blk_len =
                u32::try_from(record.raw_block.len()).expect("raw block length fits in u32");
            let undo_len =
                u32::try_from(record.raw_undo.len()).expect("raw undo length fits in u32");
            assert!(blk_len >= BLOCK_RAW_SIZE_MIN);
            assert!(blk_len as usize <= crate::transaction::BLOCK_WEIGHT_MAX);
            assert!(undo_len >= UNDO_RAW_SIZE_MIN);
            assert!(undo_len as usize <= UNDO_RAW_SIZE_MAX);
            assert!(record.tx_count >= 1);
            assert!(record.tx_count as usize <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
            assert!(record.out_count >= 1);
            assert!(record.out_count as usize <= crate::transaction::TX_OUTPUTS_COUNT_MAX);

            let blk_sector_count = sectors_for_bytes(blk_len);
            let sealed_blk_len;
            (blk_segment, blk_sectors_used, sealed_blk_len) = next_segment_slot_with_sealed_bytes(
                self.storage.as_ref(),
                SegmentKind::Block,
                blk_segment,
                blk_sectors_used,
                blk_sector_count,
                self.segment_sectors_max,
            )?;
            if let Some(sealed_len) = sealed_blk_len {
                sealed_blk_bytes.push(sealed_len);
            }
            let blk_start = blk_sectors_used;
            self.storage.write_padded_bytes(
                FileId::BlockSegment(blk_segment),
                u64::from(blk_start),
                record.raw_block,
            )?;
            if touched_blk_segments.last() != Some(&blk_segment) {
                touched_blk_segments.push(blk_segment);
            }
            blk_sectors_used = blk_sectors_used
                .checked_add(blk_sector_count)
                .expect("block segment sectors fit in u32");

            let undo_sector_count = sectors_for_bytes(undo_len);
            let sealed_undo_len;
            (undo_segment, undo_sectors_used, sealed_undo_len) =
                next_segment_slot_with_sealed_bytes(
                    self.storage.as_ref(),
                    SegmentKind::Undo,
                    undo_segment,
                    undo_sectors_used,
                    undo_sector_count,
                    self.segment_sectors_max,
                )?;
            if let Some(sealed_len) = sealed_undo_len {
                sealed_undo_bytes.push(sealed_len);
            }
            let undo_start = undo_sectors_used;
            self.storage.write_padded_bytes(
                FileId::UndoSegment(undo_segment),
                u64::from(undo_start),
                record.raw_undo,
            )?;
            if touched_undo_segments.last() != Some(&undo_segment) {
                touched_undo_segments.push(undo_segment);
            }
            undo_sectors_used = undo_sectors_used
                .checked_add(undo_sector_count)
                .expect("undo segment sectors fit in u32");

            appended_metas.push(BlockMeta {
                blk_segment,
                blk_sector: blk_start,
                blk_len,
                undo_segment,
                undo_sector: undo_start,
                undo_len,
                first_tx_num: next_tx_num,
                tx_count: record.tx_count,
                out_count: record.out_count,
                first_out_num: next_out_num,
                blk_digest: sha256_bytes(record.raw_block),
                undo_digest: sha256_bytes(record.raw_undo),
            });
            next_tx_num = next_tx_num
                .checked_add(u64::from(record.tx_count))
                .expect("transaction count fits in u64");
            next_out_num = next_out_num
                .checked_add(u64::from(record.out_count))
                .expect("output count fits in u64");
            assert!(next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        }

        for segment in touched_blk_segments {
            self.storage.sync(FileId::BlockSegment(segment))?;
        }
        for segment in touched_undo_segments {
            self.storage.sync(FileId::UndoSegment(segment))?;
        }

        let mut combined = Vec::with_capacity(self.block_meta_tail.len() + appended_metas.len());
        combined.extend_from_slice(&self.block_meta_tail);
        combined.extend_from_slice(&appended_metas);

        let old_meta_full_sectors = self.blocks.meta_full_sectors;
        let new_full_count = combined.len() / BLOCK_METAS_PER_SECTOR;
        let new_meta_full_sectors = old_meta_full_sectors + new_full_count as u64;
        let mut prev_digest = self.blocks.meta_last_digest;
        let mut new_meta_sectors = Vec::with_capacity(new_full_count);
        let mut new_meta_digests = Vec::with_capacity(new_full_count);

        for chunk_index in 0..new_full_count {
            let start = chunk_index * BLOCK_METAS_PER_SECTOR;
            let sector_index = old_meta_full_sectors + chunk_index as u64;
            let (sector, digest) = encode_chained_rows(
                self.network,
                sector_index,
                prev_digest,
                &combined[start..start + BLOCK_METAS_PER_SECTOR],
            );
            new_meta_sectors.push(sector);
            new_meta_digests.push(digest);
            prev_digest = digest;
        }
        if !new_meta_sectors.is_empty() {
            self.storage.write_sectors(
                FileId::BlockMeta,
                old_meta_full_sectors,
                &new_meta_sectors,
            )?;
            self.storage.sync(FileId::BlockMeta)?;
        }

        let new_meta_tail = combined[new_full_count * BLOCK_METAS_PER_SECTOR..].to_vec();
        let new_blocks = BlockCursor {
            height: new_blocks_height,
            blk_active_segment: blk_segment,
            blk_active_sectors: blk_sectors_used,
            undo_active_segment: undo_segment,
            undo_active_sectors: undo_sectors_used,
            meta_full_sectors: new_meta_full_sectors,
            meta_last_digest: prev_digest,
            next_tx_num,
            next_out_num,
        };

        let last_header_digest = self
            .sector_digests
            .last()
            .copied()
            .unwrap_or([0; DIGEST_SIZE]);
        let superblock = Superblock {
            state: SuperblockState::Clean {
                sequence: next_sequence,
            },
            header_count: self.header_count,
            full_sectors: self.sector_digests.len() as u64,
            last_sector_digest: last_header_digest,
            tip_hash: self.tip_hash,
            tip_work: self.tip_work,
            tail: self.header_tail.clone(),
            blocks: new_blocks,
            block_meta_tail: new_meta_tail.clone(),
            filters: self.filters,
            filter_meta_tail: self.filter_meta_tail.clone(),
            utxo: self.utxo.clone(),
            txpos: self.txpos,
            txpos_meta_tail: self.txpos_meta_tail.clone(),
            txpos_dir_tail: self.txpos_dir_tail.clone(),
            txpos_data_tail: self.txpos_data_tail.clone(),
            txid: self.txid.clone(),
            txid_meta_tail: self.txid_meta_tail.clone(),
        };
        write_superblock_slot(self.storage.as_mut(), self.network, &superblock)?;

        let prev_blocks = self.blocks;
        self.sequence = next_sequence;
        self.blocks = new_blocks;
        self.block_meta_sector_digests
            .extend_from_slice(&new_meta_digests);
        self.block_meta_tail = new_meta_tail;
        self.staged.replace_with_appended_cursor(
            prev_blocks,
            new_blocks,
            &sealed_blk_bytes,
            &sealed_undo_bytes,
        );
        assert_eq!(
            self.block_meta_sector_digests.len() as u64,
            self.blocks.meta_full_sectors
        );
        Ok(())
    }

    fn block_meta_including_staged(
        &self,
        height: std::num::NonZeroUsize,
    ) -> Result<BlockMeta, ReadBlockError> {
        let committed = self.blocks_height();
        if height.get() <= committed {
            self.block_meta(height)
        } else {
            let offset = height.get() - committed - 1;
            assert!(offset < self.staged.metas.len());
            Ok(self.staged.metas[offset])
        }
    }

    pub(crate) fn block_meta(
        &self,
        height: std::num::NonZeroUsize,
    ) -> Result<BlockMeta, ReadBlockError> {
        let index = height.get() - 1;
        assert!(height.get() <= self.blocks_height());
        let full_count = (self.blocks.meta_full_sectors as usize) * BLOCK_METAS_PER_SECTOR;
        if index >= full_count {
            return Ok(self.block_meta_tail[index - full_count]);
        }
        let sector_index = index / BLOCK_METAS_PER_SECTOR;
        let slot = index % BLOCK_METAS_PER_SECTOR;
        let metas = self.read_verified_sector::<BlockMeta>(sector_index)?;
        Ok(metas[slot])
    }

    pub(crate) fn block_out_ranges(
        &self,
        stop_height: usize,
    ) -> Result<Vec<crate::swiftsync::BlockOutRange>, ReadBlockError> {
        assert!(stop_height <= self.staged_blocks_height());
        let mut ranges = Vec::with_capacity(stop_height);
        let committed_wanted = stop_height.min(self.blocks_height());
        let full_sectors = usize::try_from(self.blocks.meta_full_sectors)
            .expect("meta full sectors fits in usize");
        let full_count = full_sectors
            .checked_mul(BLOCK_METAS_PER_SECTOR)
            .expect("full meta count fits in usize");
        let from_full_sectors = committed_wanted.min(full_count);
        let sectors_needed = from_full_sectors.div_ceil(BLOCK_METAS_PER_SECTOR);
        for sector_index in 0..sectors_needed {
            let metas = self.read_verified_sector::<BlockMeta>(sector_index)?;
            let remaining = from_full_sectors - ranges.len();
            let take = remaining.min(metas.len());
            for meta in &metas[..take] {
                ranges.push(meta.out_range());
            }
        }
        assert_eq!(ranges.len(), from_full_sectors);
        let from_tail = committed_wanted - from_full_sectors;
        for meta in &self.block_meta_tail[..from_tail] {
            ranges.push(meta.out_range());
        }
        assert_eq!(ranges.len(), committed_wanted);
        let from_staged = stop_height - committed_wanted;
        for meta in &self.staged.metas[..from_staged] {
            ranges.push(meta.out_range());
        }
        assert_eq!(ranges.len(), stop_height);
        assert!(ranges.last().map_or(0, |range| range.end_out_num()) <= self.staged_next_out_num());
        Ok(ranges)
    }

    pub(crate) fn block_metas_in_range(
        &self,
        start_height: std::num::NonZeroUsize,
        end_height: std::num::NonZeroUsize,
    ) -> Result<Vec<BlockMeta>, ReadBlockError> {
        assert!(start_height <= end_height);
        assert!(end_height.get() <= self.staged_blocks_height());
        let start_idx = start_height.get() - 1;
        let end_excl = end_height.get();
        let total = end_excl - start_idx;
        let mut out = Vec::with_capacity(total);

        let committed = self.blocks_height();
        let full_count = (self.blocks.meta_full_sectors as usize) * BLOCK_METAS_PER_SECTOR;

        let full_start = start_idx.min(full_count);
        let full_end = end_excl.min(full_count);
        if full_start < full_end {
            let first_sector = full_start / BLOCK_METAS_PER_SECTOR;
            let last_sector = (full_end - 1) / BLOCK_METAS_PER_SECTOR;
            let sector_count = last_sector - first_sector + 1;
            let mut buf = vec![Sector::ZERO; sector_count];
            match self
                .storage
                .read_sectors(FileId::BlockMeta, first_sector as u64, &mut buf)
            {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(ReadBlockError::Corrupt);
                }
                Err(error) => return Err(ReadBlockError::Io(error)),
            }
            let mut sector_metas = Vec::with_capacity(BLOCK_METAS_PER_SECTOR);
            for (offset, sector) in buf.iter().enumerate() {
                let sector_index = (first_sector + offset) as u64;
                let prev_digest = if sector_index == 0 {
                    [0; DIGEST_SIZE]
                } else {
                    self.block_meta_sector_digests[(sector_index - 1) as usize]
                };
                sector_metas.clear();
                let Some(digest) = decode_chained_rows_versioned(
                    FormatVersion::V5,
                    self.network,
                    sector_index,
                    prev_digest,
                    sector,
                    &mut sector_metas,
                ) else {
                    return Err(ReadBlockError::Corrupt);
                };
                if digest != self.block_meta_sector_digests[sector_index as usize] {
                    return Err(ReadBlockError::Corrupt);
                }
                let sector_base = (first_sector + offset) * BLOCK_METAS_PER_SECTOR;
                let slice_start = full_start.saturating_sub(sector_base);
                let slice_end = (full_end - sector_base).min(BLOCK_METAS_PER_SECTOR);
                out.extend_from_slice(&sector_metas[slice_start..slice_end]);
            }
        }

        let tail_start = start_idx.max(full_count).min(committed);
        let tail_end = end_excl.max(full_count).min(committed);
        out.extend_from_slice(
            &self.block_meta_tail[tail_start - full_count..tail_end - full_count],
        );

        let staged_start = start_idx.max(committed);
        let staged_end = end_excl.max(committed);
        out.extend_from_slice(&self.staged.metas[staged_start - committed..staged_end - committed]);

        assert_eq!(out.len(), total);
        Ok(out)
    }

    fn read_verified_sector<T: MetaSectorRow>(
        &self,
        sector_index: usize,
    ) -> Result<Vec<T>, ReadBlockError> {
        read_verified_sector_versioned(
            FormatVersion::V5,
            self.storage.as_ref(),
            self.network,
            T::digests(self),
            sector_index,
        )
    }

    pub(crate) fn block_read_plan(&self, height: std::num::NonZeroUsize) -> StoredBlockReadPlan {
        assert!(height.get() <= self.staged_blocks_height());
        let index = height.get() - 1;
        let digests = BlockMeta::digests(self);
        let sector_index = index / BLOCK_METAS_PER_SECTOR;
        let meta = if sector_index < digests.len() {
            StoredBlockMetaSource::MetaSector {
                network: self.network,
                sector: MetaSectorRead::new(digests, sector_index),
                slot: index % BLOCK_METAS_PER_SECTOR,
            }
        } else if height.get() <= self.blocks_height() {
            StoredBlockMetaSource::Inline(self.block_meta_tail[index % BLOCK_METAS_PER_SECTOR])
        } else {
            StoredBlockMetaSource::Inline(self.staged.metas[index - self.blocks_height()])
        };
        StoredBlockReadPlan {
            reader: self.storage.block_sector_reader(),
            meta,
        }
    }

    #[cfg(test)]
    pub(crate) fn read_block(
        &self,
        height: std::num::NonZeroUsize,
    ) -> Result<Vec<u8>, ReadBlockError> {
        let meta = self.block_meta_including_staged(height)?;
        read_payload_verified(
            self.storage.as_ref(),
            FileId::BlockSegment(meta.blk_segment),
            meta.blk_sector,
            meta.blk_len,
            meta.blk_digest,
        )
    }

    pub(crate) fn read_block_and_undo(
        &self,
        height: std::num::NonZeroUsize,
    ) -> Result<(BlockMeta, Vec<u8>, Vec<u8>), ReadBlockError> {
        let meta = self.block_meta_including_staged(height)?;
        let (raw_block, raw_undo) = self.read_block_and_undo_with_meta(&meta)?;
        Ok((meta, raw_block, raw_undo))
    }

    pub(crate) fn read_block_with_meta(&self, meta: &BlockMeta) -> Result<Vec<u8>, ReadBlockError> {
        read_payload_verified(
            self.storage.as_ref(),
            FileId::BlockSegment(meta.blk_segment),
            meta.blk_sector,
            meta.blk_len,
            meta.blk_digest,
        )
    }

    pub(crate) fn read_block_and_undo_with_meta(
        &self,
        meta: &BlockMeta,
    ) -> Result<(Vec<u8>, Vec<u8>), ReadBlockError> {
        let raw_block = self.read_block_with_meta(meta)?;
        let raw_undo = read_payload_verified(
            self.storage.as_ref(),
            FileId::UndoSegment(meta.undo_segment),
            meta.undo_sector,
            meta.undo_len,
            meta.undo_digest,
        )?;
        Ok((raw_block, raw_undo))
    }

    pub(crate) fn read_block_part(
        &self,
        height: std::num::NonZeroUsize,
        offset: u32,
        len: u32,
    ) -> Result<Vec<u8>, ReadBlockError> {
        let meta = self.block_meta_including_staged(height)?;
        let Some(end) = offset.checked_add(len) else {
            return Err(ReadBlockError::Corrupt);
        };
        if end > meta.blk_len {
            return Err(ReadBlockError::Corrupt);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let first_rel_sector = offset / SECTOR_SIZE as u32;
        let last_rel_sector = (end - 1) / SECTOR_SIZE as u32;
        let sector_count = (last_rel_sector - first_rel_sector + 1) as usize;
        let mut sectors = vec![Sector::ZERO; sector_count];
        match self.storage.read_sectors(
            FileId::BlockSegment(meta.blk_segment),
            u64::from(meta.blk_sector) + u64::from(first_rel_sector),
            &mut sectors,
        ) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(ReadBlockError::Corrupt);
            }
            Err(error) => return Err(ReadBlockError::Io(error)),
        }
        let start_in_first = (offset as usize) % SECTOR_SIZE;
        let mut out = Vec::with_capacity(len as usize);
        let mut remaining = len as usize;
        for (index, sector) in sectors.iter().enumerate() {
            let start = if index == 0 { start_in_first } else { 0 };
            let take = remaining.min(SECTOR_SIZE - start);
            out.extend_from_slice(&sector.0[start..start + take]);
            remaining -= take;
        }
        assert_eq!(remaining, 0);
        assert_eq!(out.len(), len as usize);
        Ok(out)
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "until undo readers call it"))]
    pub(crate) fn read_undo(
        &self,
        height: std::num::NonZeroUsize,
    ) -> Result<Vec<u8>, ReadBlockError> {
        let meta = self.block_meta_including_staged(height)?;
        read_payload_verified(
            self.storage.as_ref(),
            FileId::UndoSegment(meta.undo_segment),
            meta.undo_sector,
            meta.undo_len,
            meta.undo_digest,
        )
    }

    #[cfg(test)]
    pub(crate) fn truncate_blocks_to(&mut self, target_height: usize) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        assert!(target_height <= self.blocks_height());
        if target_height == self.blocks_height() {
            return Ok(());
        }
        let next_sequence = self.sequence.next()?;
        let (new_blocks, new_meta_tail) = self.compute_truncated_blocks(target_height)?;
        let last_header_digest = self
            .sector_digests
            .last()
            .copied()
            .unwrap_or([0; DIGEST_SIZE]);
        let superblock = Superblock {
            state: SuperblockState::Clean {
                sequence: next_sequence,
            },
            header_count: self.header_count,
            full_sectors: self.sector_digests.len() as u64,
            last_sector_digest: last_header_digest,
            tip_hash: self.tip_hash,
            tip_work: self.tip_work,
            tail: self.header_tail.clone(),
            blocks: new_blocks,
            block_meta_tail: new_meta_tail.clone(),
            filters: self.filters,
            filter_meta_tail: self.filter_meta_tail.clone(),
            utxo: self.utxo.clone(),
            txpos: self.txpos,
            txpos_meta_tail: self.txpos_meta_tail.clone(),
            txpos_dir_tail: self.txpos_dir_tail.clone(),
            txpos_data_tail: self.txpos_data_tail.clone(),
            txid: self.txid.clone(),
            txid_meta_tail: self.txid_meta_tail.clone(),
        };
        if let Err(error) = write_superblock_slot(self.storage.as_mut(), self.network, &superblock)
        {
            self.needs_recovery = true;
            return Err(error);
        }
        if let Err(error) = self.apply_blocks_truncation_files(new_blocks) {
            self.needs_recovery = true;
            return Err(error);
        }

        self.sequence = next_sequence;
        self.blocks = new_blocks;
        self.block_meta_sector_digests
            .truncate(new_blocks.meta_full_sectors as usize);
        self.block_meta_tail = new_meta_tail;
        self.staged.reset_to_cursor_truncating(new_blocks);
        assert_eq!(self.blocks_height(), target_height);
        Ok(())
    }

    fn compute_truncated_blocks(
        &self,
        target_height: usize,
    ) -> Result<(BlockCursor, Vec<BlockMeta>), StorageError> {
        assert!(target_height < self.blocks_height());
        if target_height == 0 {
            return Ok((BlockCursor::EMPTY, Vec::new()));
        }
        let target_nz =
            std::num::NonZeroUsize::new(target_height).expect("target height is nonzero");
        let last_meta = match self.block_meta(target_nz) {
            Ok(meta) => meta,
            Err(ReadBlockError::Io(error)) => return Err(error),
            Err(ReadBlockError::Corrupt) => {
                let io = std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt block_meta");
                return Err(StorageError::from_io(
                    FileId::BlockMeta,
                    Operation::Read,
                    &io,
                ));
            }
        };
        let new_meta_full_sectors_usize = target_height / BLOCK_METAS_PER_SECTOR;
        let new_meta_full_sectors = new_meta_full_sectors_usize as u64;
        let new_meta_tail_count = target_height % BLOCK_METAS_PER_SECTOR;
        let new_meta_tail = if new_meta_tail_count == 0 {
            Vec::new()
        } else if new_meta_full_sectors == self.blocks.meta_full_sectors {
            self.block_meta_tail[..new_meta_tail_count].to_vec()
        } else {
            let metas = match self.read_verified_sector::<BlockMeta>(new_meta_full_sectors_usize) {
                Ok(metas) => metas,
                Err(ReadBlockError::Io(error)) => return Err(error),
                Err(ReadBlockError::Corrupt) => {
                    let io =
                        std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt block_meta");
                    return Err(StorageError::from_io(
                        FileId::BlockMeta,
                        Operation::Read,
                        &io,
                    ));
                }
            };
            metas[..new_meta_tail_count].to_vec()
        };
        let meta_last_digest = if new_meta_full_sectors == 0 {
            [0; DIGEST_SIZE]
        } else {
            self.block_meta_sector_digests[(new_meta_full_sectors - 1) as usize]
        };
        let cursor = BlockCursor {
            height: target_height as u64,
            blk_active_segment: last_meta.blk_segment,
            blk_active_sectors: last_meta.blk_end_sector(),
            undo_active_segment: last_meta.undo_segment,
            undo_active_sectors: last_meta.undo_end_sector(),
            meta_full_sectors: new_meta_full_sectors,
            meta_last_digest,
            next_tx_num: last_meta
                .first_tx_num
                .checked_add(u64::from(last_meta.tx_count))
                .expect("truncated transaction count fits in u64"),
            next_out_num: last_meta
                .first_out_num
                .checked_add(u64::from(last_meta.out_count))
                .expect("truncated output count fits in u64"),
        };
        assert_eq!(cursor.height, target_height as u64);
        assert!(cursor.next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        assert_eq!(new_meta_tail.len(), new_meta_tail_count);
        Ok((cursor, new_meta_tail))
    }

    fn apply_blocks_truncation_files(&mut self, target: BlockCursor) -> Result<(), StorageError> {
        assert!(target.height < self.staged_blocks_height() as u64);
        assert!(target.meta_full_sectors <= self.blocks.meta_full_sectors);
        if target.meta_full_sectors < self.blocks.meta_full_sectors {
            self.storage
                .truncate_sectors(FileId::BlockMeta, target.meta_full_sectors)?;
            self.storage.sync(FileId::BlockMeta)?;
        }
        truncate_segment_tail_if_ahead(
            self.storage.as_mut(),
            SegmentKind::Block,
            target.blk_active_segment,
            u64::from(target.blk_active_sectors),
        )?;
        truncate_segment_tail_if_ahead(
            self.storage.as_mut(),
            SegmentKind::Undo,
            target.undo_active_segment,
            u64::from(target.undo_active_sectors),
        )?;
        self.storage
            .remove_segments_above(SegmentKind::Block, target.blk_active_segment)?;
        self.storage
            .remove_segments_above(SegmentKind::Undo, target.undo_active_segment)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_filter_buffer_budget(&mut self, bytes: usize, blocks: usize) {
        self.filter_buffer
            .set_budget(filter_buffer::FilterWriteBufferBudget::new(bytes, blocks));
    }

    pub(crate) fn filter_buffer_is_empty(&self) -> bool {
        self.filter_buffer.is_empty()
    }

    fn persisted_filter_count(&self) -> usize {
        assert!(self.filters.count() <= HEADER_COUNT_MAX);
        usize::try_from(self.filters.count()).expect("filter count fits in usize")
    }

    fn filter_tip_header(&self) -> [u8; 32] {
        match self.filter_buffer.last() {
            Some(last) => last.filter_header,
            None => self.filters.tip_filter_header(),
        }
    }

    pub(crate) fn filter_count(&self) -> usize {
        let persisted = self.persisted_filter_count();
        let total = persisted
            .checked_add(self.filter_buffer.len())
            .expect("filter total count fits in usize");
        assert!((total as u64) <= HEADER_COUNT_MAX);
        total
    }

    pub(crate) fn filter_tip(&self) -> Option<FilterTip> {
        self.filter_buffer.assert_invariants();
        if let Some(last) = self.filter_buffer.last() {
            let count = self.filter_count();
            assert!(count >= 1);
            return Some(FilterTip {
                height: count - 1,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(last.block_hash),
                filter_header: bitcoin_hashes::sha256d::Hash::from_byte_array(last.filter_header),
            });
        }
        match self.filters {
            FilterCursor::Empty => None,
            FilterCursor::Populated(cursor) => {
                assert!(cursor.count.get() <= HEADER_COUNT_MAX);
                Some(FilterTip {
                    height: usize::try_from(cursor.count.get() - 1)
                        .expect("filter height fits in usize"),
                    block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(
                        cursor.tip_block_hash,
                    ),
                    filter_header: bitcoin_hashes::sha256d::Hash::from_byte_array(
                        cursor.tip_filter_header,
                    ),
                })
            }
        }
    }

    pub(crate) fn filter_meta(&self, height: usize) -> Result<FilterMeta, ReadBlockError> {
        assert!(height < self.filter_count());
        let persisted_count = self.persisted_filter_count();
        if height >= persisted_count {
            return Ok(self.filter_buffer.entry(height - persisted_count).as_meta());
        }
        let full_count = self.filter_meta_sector_digests.len() * FILTER_METAS_PER_SECTOR;
        if height >= full_count {
            return Ok(self.filter_meta_tail[height - full_count]);
        }
        let sector_index = height / FILTER_METAS_PER_SECTOR;
        let slot = height % FILTER_METAS_PER_SECTOR;
        let metas = self.read_verified_sector::<FilterMeta>(sector_index)?;
        Ok(metas[slot])
    }

    pub(crate) fn read_filter_payload_at(
        &self,
        height: usize,
        meta: &FilterMeta,
    ) -> Result<Vec<u8>, ReadBlockError> {
        assert!(height < self.filter_count());
        let persisted_count = self.persisted_filter_count();
        if height >= persisted_count {
            let entry = self.filter_buffer.entry(height - persisted_count);
            assert_eq!(entry.block_hash, meta.block_hash);
            assert_eq!(entry.filter_hash, meta.filter_hash);
            assert_eq!(entry.filter_header, meta.filter_header);
            return Ok(entry.raw_filter.clone());
        }
        read_filter_payload_verified(
            self.storage.as_ref(),
            FileId::FilterSegment(meta.filter_segment),
            meta.filter_sector,
            meta.filter_len,
            meta.filter_hash,
        )
    }

    #[cfg(test)]
    pub(crate) fn read_filter(
        &self,
        height: usize,
    ) -> Result<(FilterMeta, Vec<u8>), ReadBlockError> {
        let meta = self.filter_meta(height)?;
        let raw_filter = self.read_filter_payload_at(height, &meta)?;
        Ok((meta, raw_filter))
    }

    pub(crate) fn flush_filters(&mut self) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        self.filter_buffer.assert_invariants();
        if self.filter_buffer.is_empty() {
            return Ok(());
        }
        let next_sequence = self.sequence.next()?;
        let added = u64::try_from(self.filter_buffer.len())
            .expect("buffered filter batch count fits in u64");
        let new_filter_count = self
            .filters
            .count()
            .checked_add(added)
            .expect("filter count fits in u64");
        assert!(new_filter_count <= HEADER_COUNT_MAX);

        let mut filter_segment = self.filters.active_segment();
        let mut filter_sectors_used = self.filters.active_sectors();
        let mut prev_filter_header = self.filters.tip_filter_header();
        let mut tip_block_hash = self.filters.tip_block_hash();

        let mut touched_segments = Vec::new();
        let mut appended_metas = Vec::with_capacity(self.filter_buffer.len());
        let mut pending_write: Option<(u32, u32, Vec<u8>)> = None;

        for entry in self.filter_buffer.entries() {
            let filter_len = u32::try_from(entry.raw_filter.len())
                .expect("buffered raw filter length fits in u32");
            assert!(filter_len >= FILTER_RAW_SIZE_MIN);
            assert!((filter_len as usize) <= FILTER_RAW_SIZE_MAX);

            let filter_sector_count = sectors_for_bytes(filter_len);
            let padded_len = (filter_sector_count as usize) * SECTOR_SIZE;
            (filter_segment, filter_sectors_used) = next_segment_slot(
                filter_segment,
                filter_sectors_used,
                filter_sector_count,
                self.segment_sectors_max,
            );
            let filter_start = filter_sectors_used;
            let next_used = filter_sectors_used
                .checked_add(filter_sector_count)
                .expect("filter segment sectors fit in u32");
            let (pending_segment, pending_start, pending_bytes) =
                pending_write.get_or_insert_with(|| {
                    (filter_segment, filter_start, Vec::with_capacity(padded_len))
                });
            if *pending_segment != filter_segment {
                self.storage.write_padded_bytes(
                    FileId::FilterSegment(*pending_segment),
                    u64::from(*pending_start),
                    pending_bytes,
                )?;
                *pending_segment = filter_segment;
                *pending_start = filter_start;
                pending_bytes.clear();
            }
            let pending_sectors = filter_start
                .checked_sub(*pending_start)
                .expect("filters are appended in sector order");
            assert_eq!(pending_bytes.len(), pending_sectors as usize * SECTOR_SIZE);
            let new_len = pending_bytes
                .len()
                .checked_add(padded_len)
                .expect("padded filters fit in one segment");
            pending_bytes.extend_from_slice(&entry.raw_filter);
            pending_bytes.resize(new_len, 0);
            if touched_segments.last() != Some(&filter_segment) {
                touched_segments.push(filter_segment);
            }
            filter_sectors_used = next_used;

            appended_metas.push(FilterMeta {
                filter_segment,
                filter_sector: filter_start,
                filter_len,
                block_hash: entry.block_hash,
                filter_hash: entry.filter_hash,
                filter_header: entry.filter_header,
            });
            prev_filter_header = entry.filter_header;
            tip_block_hash = entry.block_hash;
        }

        if let Some((pending_segment, pending_start, pending_bytes)) = pending_write {
            self.storage.write_padded_bytes(
                FileId::FilterSegment(pending_segment),
                u64::from(pending_start),
                &pending_bytes,
            )?;
        }

        for segment in touched_segments {
            self.storage.sync(FileId::FilterSegment(segment))?;
        }

        let mut combined = Vec::with_capacity(self.filter_meta_tail.len() + appended_metas.len());
        combined.extend_from_slice(&self.filter_meta_tail);
        combined.extend_from_slice(&appended_metas);

        let old_meta_full_sectors = self.filters.meta_full_sectors();
        let new_full_count = combined.len() / FILTER_METAS_PER_SECTOR;
        let new_meta_full_sectors = old_meta_full_sectors + new_full_count as u64;
        let mut prev_digest = self.filters.meta_last_digest();
        let mut new_meta_sectors = Vec::with_capacity(new_full_count);
        let mut new_meta_digests = Vec::with_capacity(new_full_count);

        for chunk_index in 0..new_full_count {
            let start = chunk_index * FILTER_METAS_PER_SECTOR;
            let sector_index = old_meta_full_sectors + chunk_index as u64;
            let (sector, digest) = encode_chained_rows(
                self.network,
                sector_index,
                prev_digest,
                &combined[start..start + FILTER_METAS_PER_SECTOR],
            );
            new_meta_sectors.push(sector);
            new_meta_digests.push(digest);
            prev_digest = digest;
        }
        if !new_meta_sectors.is_empty() {
            self.storage.write_sectors(
                FileId::FilterMeta,
                old_meta_full_sectors,
                &new_meta_sectors,
            )?;
            self.storage.sync(FileId::FilterMeta)?;
        }

        let new_meta_tail = combined[new_full_count * FILTER_METAS_PER_SECTOR..].to_vec();
        let new_filters = FilterCursor::Populated(NonEmptyFilterCursor {
            count: std::num::NonZeroU64::new(new_filter_count)
                .expect("flushed filter count is nonzero"),
            active_segment: filter_segment,
            active_sectors: std::num::NonZeroU32::new(filter_sectors_used)
                .expect("flushed filter sectors are nonzero"),
            meta_full_sectors: new_meta_full_sectors,
            meta_last_digest: prev_digest,
            tip_filter_header: prev_filter_header,
            tip_block_hash,
        });

        let last_header_digest = self
            .sector_digests
            .last()
            .copied()
            .unwrap_or([0; DIGEST_SIZE]);
        let superblock = Superblock {
            state: SuperblockState::Clean {
                sequence: next_sequence,
            },
            header_count: self.header_count,
            full_sectors: self.sector_digests.len() as u64,
            last_sector_digest: last_header_digest,
            tip_hash: self.tip_hash,
            tip_work: self.tip_work,
            tail: self.header_tail.clone(),
            blocks: self.blocks,
            block_meta_tail: self.block_meta_tail.clone(),
            filters: new_filters,
            filter_meta_tail: new_meta_tail.clone(),
            utxo: self.utxo.clone(),
            txpos: self.txpos,
            txpos_meta_tail: self.txpos_meta_tail.clone(),
            txpos_dir_tail: self.txpos_dir_tail.clone(),
            txpos_data_tail: self.txpos_data_tail.clone(),
            txid: self.txid.clone(),
            txid_meta_tail: self.txid_meta_tail.clone(),
        };
        if let Err(error) = write_superblock_slot(self.storage.as_mut(), self.network, &superblock)
        {
            self.needs_recovery = true;
            return Err(error);
        }

        self.sequence = next_sequence;
        self.filters = new_filters;
        self.filter_meta_sector_digests
            .extend_from_slice(&new_meta_digests);
        self.filter_meta_tail = new_meta_tail;
        self.filter_buffer.clear();
        let expected_count =
            usize::try_from(new_filter_count).expect("flushed filter count fits in usize");
        assert!(self.filter_buffer.is_empty());
        assert_eq!(self.persisted_filter_count(), expected_count);
        assert_eq!(self.filter_count(), expected_count);
        assert_eq!(
            self.filter_meta_sector_digests.len() as u64,
            self.filters.meta_full_sectors()
        );
        Ok(())
    }

    pub(crate) fn append_filters(
        &mut self,
        records: &[FilterRecord<'_>],
    ) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        self.filter_buffer.assert_invariants();
        assert!(!records.is_empty());
        let current_count = self.filter_count() as u64;
        let added = u64::try_from(records.len()).expect("filter batch count fits in u64");
        let new_filter_count = current_count
            .checked_add(added)
            .expect("filter count fits in u64");
        assert!(new_filter_count <= HEADER_COUNT_MAX);
        assert!(new_filter_count <= (self.staged_blocks_height() as u64) + 1);
        if current_count == 0 {
            assert_eq!(
                records[0].block_hash,
                *self.network.genesis().hash().as_byte_array()
            );
        }

        let old_len = self.filter_buffer.len();
        let mut prev_filter_header = self.filter_tip_header();
        self.filter_buffer.reserve(records.len());

        for record in records {
            let filter_len =
                u32::try_from(record.raw_filter.len()).expect("raw filter length fits in u32");
            assert!(filter_len >= FILTER_RAW_SIZE_MIN);
            assert!((filter_len as usize) <= FILTER_RAW_SIZE_MAX);
            debug_assert_eq!(
                *bitcoin_hashes::sha256d::Hash::hash(record.raw_filter).as_byte_array(),
                record.filter_hash
            );
            debug_assert_eq!(
                *crate::blockfilter::filter_header(
                    bitcoin_hashes::sha256d::Hash::from_byte_array(record.filter_hash),
                    bitcoin_hashes::sha256d::Hash::from_byte_array(prev_filter_header),
                )
                .as_byte_array(),
                record.filter_header
            );
            self.filter_buffer.push(BufferedFilter {
                block_hash: record.block_hash,
                filter_hash: record.filter_hash,
                filter_header: record.filter_header,
                raw_filter: record.raw_filter.to_vec(),
            });
            prev_filter_header = record.filter_header;
        }
        self.filter_buffer.assert_invariants();

        if self.filter_buffer.is_at_or_over_budget()
            && let Err(error) = self.flush_filters()
        {
            self.filter_buffer.truncate_to(old_len);
            return Err(error);
        }

        assert!(self.filter_buffer.raw_bytes() < self.filter_buffer.bytes_budget());
        assert!(self.filter_buffer.len() < self.filter_buffer.blocks_budget());
        let expected_count = usize::try_from(new_filter_count).expect("filter count fits in usize");
        assert_eq!(self.filter_count(), expected_count);
        Ok(())
    }

    pub(crate) fn truncate_filters_to(&mut self, target_count: usize) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        self.filter_buffer.assert_invariants();
        assert!(target_count <= self.filter_count());
        if target_count == self.filter_count() {
            return Ok(());
        }
        let persisted_count = self.persisted_filter_count();
        if target_count >= persisted_count {
            let keep_buffered = target_count - persisted_count;
            self.filter_buffer.truncate_to(keep_buffered);
            assert_eq!(self.filter_count(), target_count);
            return Ok(());
        }
        let next_sequence = self.sequence.next()?;
        let old_filters = self.filters;
        let (new_filters, new_meta_tail) = self.compute_truncated_filters(target_count)?;
        let last_header_digest = self
            .sector_digests
            .last()
            .copied()
            .unwrap_or([0; DIGEST_SIZE]);
        let superblock = Superblock {
            state: SuperblockState::Clean {
                sequence: next_sequence,
            },
            header_count: self.header_count,
            full_sectors: self.sector_digests.len() as u64,
            last_sector_digest: last_header_digest,
            tip_hash: self.tip_hash,
            tip_work: self.tip_work,
            tail: self.header_tail.clone(),
            blocks: self.blocks,
            block_meta_tail: self.block_meta_tail.clone(),
            filters: new_filters,
            filter_meta_tail: new_meta_tail.clone(),
            utxo: self.utxo.clone(),
            txpos: self.txpos,
            txpos_meta_tail: self.txpos_meta_tail.clone(),
            txpos_dir_tail: self.txpos_dir_tail.clone(),
            txpos_data_tail: self.txpos_data_tail.clone(),
            txid: self.txid.clone(),
            txid_meta_tail: self.txid_meta_tail.clone(),
        };
        write_superblock_slot(self.storage.as_mut(), self.network, &superblock)?;

        self.sequence = next_sequence;
        self.filters = new_filters;
        self.filter_meta_sector_digests
            .truncate(target_count / FILTER_METAS_PER_SECTOR);
        self.filter_meta_tail = new_meta_tail;
        self.filter_buffer.clear();
        assert!(self.filter_buffer.is_empty());
        assert_eq!(self.filter_count(), target_count);

        self.apply_filters_truncation_files(old_filters, new_filters)?;
        Ok(())
    }

    fn compute_truncated_filters(
        &self,
        target_count: usize,
    ) -> Result<(FilterCursor, Vec<FilterMeta>), StorageError> {
        assert!(target_count < self.persisted_filter_count());
        let Some(target_count_nz) = std::num::NonZeroU64::new(target_count as u64) else {
            return Ok((FilterCursor::Empty, Vec::new()));
        };
        let last_meta = match self.filter_meta(target_count - 1) {
            Ok(meta) => meta,
            Err(ReadBlockError::Io(error)) => return Err(error),
            Err(ReadBlockError::Corrupt) => {
                let io =
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt filter_meta");
                return Err(StorageError::from_io(
                    FileId::FilterMeta,
                    Operation::Read,
                    &io,
                ));
            }
        };
        let new_meta_full_sectors_usize = target_count / FILTER_METAS_PER_SECTOR;
        let new_meta_full_sectors = new_meta_full_sectors_usize as u64;
        let new_meta_tail_count = target_count % FILTER_METAS_PER_SECTOR;
        let new_meta_tail = if new_meta_tail_count == 0 {
            Vec::new()
        } else if new_meta_full_sectors == self.filters.meta_full_sectors() {
            self.filter_meta_tail[..new_meta_tail_count].to_vec()
        } else {
            let metas = match self.read_verified_sector::<FilterMeta>(new_meta_full_sectors_usize) {
                Ok(metas) => metas,
                Err(ReadBlockError::Io(error)) => return Err(error),
                Err(ReadBlockError::Corrupt) => {
                    let io =
                        std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt filter_meta");
                    return Err(StorageError::from_io(
                        FileId::FilterMeta,
                        Operation::Read,
                        &io,
                    ));
                }
            };
            metas[..new_meta_tail_count].to_vec()
        };
        let meta_last_digest = if new_meta_full_sectors_usize == 0 {
            [0; DIGEST_SIZE]
        } else {
            self.filter_meta_sector_digests[new_meta_full_sectors_usize - 1]
        };
        let active_sectors = std::num::NonZeroU32::new(last_meta.filter_end_sector())
            .expect("truncated filter active sectors are nonzero");
        let cursor = FilterCursor::Populated(NonEmptyFilterCursor {
            count: target_count_nz,
            active_segment: last_meta.filter_segment,
            active_sectors,
            meta_full_sectors: new_meta_full_sectors,
            meta_last_digest,
            tip_filter_header: last_meta.filter_header,
            tip_block_hash: last_meta.block_hash,
        });
        assert_eq!(cursor.count(), target_count as u64);
        assert_eq!(new_meta_tail.len(), new_meta_tail_count);
        Ok((cursor, new_meta_tail))
    }

    fn apply_filters_truncation_files(
        &mut self,
        previous: FilterCursor,
        target: FilterCursor,
    ) -> Result<(), StorageError> {
        assert!(target.count() < previous.count());
        assert!(target.meta_full_sectors() <= previous.meta_full_sectors());
        if target.meta_full_sectors() < previous.meta_full_sectors() {
            self.storage
                .truncate_sectors(FileId::FilterMeta, target.meta_full_sectors())?;
            self.storage.sync(FileId::FilterMeta)?;
        }
        truncate_segment_tail_if_ahead(
            self.storage.as_mut(),
            SegmentKind::Filter,
            target.active_segment(),
            u64::from(target.active_sectors()),
        )?;
        self.storage
            .remove_segments_above(SegmentKind::Filter, target.active_segment())?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_txpos_buffer_entries_budget(&mut self, budget: usize) {
        self.txpos_buffer
            .set_entries_budget(txpos_buffer::TxposWriteBufferBudget::new(budget));
    }

    pub(crate) fn txpos_buffer_is_empty(&self) -> bool {
        self.txpos_buffer.is_empty()
    }

    fn persisted_txpos_count(&self) -> usize {
        assert!(self.txpos.height_count() <= HEADER_COUNT_MAX);
        usize::try_from(self.txpos.height_count()).expect("txpos count fits in usize")
    }

    fn txpos_tx_count(&self) -> u64 {
        self.txpos_buffer.assert_invariants(self.txpos.tx_count());
        let count = match self.txpos_buffer.last_meta() {
            Some(last) => last.end_tx_num,
            None => self.txpos.tx_count(),
        };
        assert!(count >= self.txpos.tx_count());
        assert!(count <= crate::txindex::TX_NUM_COUNT_MAX);
        count
    }

    pub(crate) fn txpos_count(&self) -> usize {
        let persisted = self.persisted_txpos_count();
        let total = persisted
            .checked_add(self.txpos_buffer.metas_len())
            .expect("txpos total count fits in usize");
        assert!((total as u64) <= HEADER_COUNT_MAX);
        total
    }

    pub(crate) fn txpos_tip(&self) -> Option<TxIndexTip> {
        self.txpos_buffer.assert_invariants(self.txpos.tx_count());
        if let Some(last) = self.txpos_buffer.last_meta() {
            let count = self.txpos_count();
            assert!(count >= 1);
            return Some(TxIndexTip {
                height: count - 1,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(last.block_hash),
                tx_count: last.end_tx_num,
            });
        }
        match self.txpos {
            TxposCursor::Empty => None,
            TxposCursor::Populated(cursor) => {
                assert!(cursor.height_count.get() <= HEADER_COUNT_MAX);
                Some(TxIndexTip {
                    height: usize::try_from(cursor.height_count.get() - 1)
                        .expect("txpos height fits in usize"),
                    block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(
                        cursor.tip_block_hash,
                    ),
                    tx_count: cursor.tx_count.get(),
                })
            }
        }
    }

    pub(crate) fn txpos_meta(&self, height: usize) -> Result<TxIndexHeightMeta, ReadBlockError> {
        assert!(height < self.txpos_count());
        let persisted_count = self.persisted_txpos_count();
        if height >= persisted_count {
            return Ok(self.txpos_buffer.meta(height - persisted_count));
        }
        let full_count = self.txpos_meta_sector_digests.len() * TX_INDEX_HEIGHT_METAS_PER_SECTOR;
        if height >= full_count {
            return Ok(self.txpos_meta_tail[height - full_count]);
        }
        let sector_index = height / TX_INDEX_HEIGHT_METAS_PER_SECTOR;
        let slot = height % TX_INDEX_HEIGHT_METAS_PER_SECTOR;
        let metas = self.read_tx_index_meta_sector(
            FileId::TxposMeta,
            TXPOS_META_SECTOR_LAYOUT,
            &self.txpos_meta_sector_digests,
            sector_index,
        )?;
        Ok(metas[slot])
    }

    fn read_single_verified_sector(
        &self,
        file: FileId,
        sector_index: u64,
    ) -> Result<Sector, ReadBlockError> {
        let mut buf = [Sector::ZERO; 1];
        match self.storage.read_sectors(file, sector_index, &mut buf) {
            Ok(()) => Ok(buf[0]),
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                Err(ReadBlockError::Corrupt)
            }
            Err(error) => Err(ReadBlockError::Io(error)),
        }
    }

    fn read_tx_index_meta_sector(
        &self,
        file: FileId,
        layout: ChainedSectorLayout,
        digests: &[[u8; DIGEST_SIZE]],
        sector_index: usize,
    ) -> Result<Vec<TxIndexHeightMeta>, ReadBlockError> {
        assert!(sector_index < digests.len());
        let prev_digest = if sector_index == 0 {
            [0; DIGEST_SIZE]
        } else {
            digests[sector_index - 1]
        };
        let sector_index_u64 = sector_index as u64;
        let sector = self.read_single_verified_sector(file, sector_index_u64)?;
        let mut metas = Vec::with_capacity(TX_INDEX_HEIGHT_METAS_PER_SECTOR);
        let Some(digest) = decode_tx_index_height_meta_sector(
            layout,
            self.network,
            sector_index_u64,
            prev_digest,
            &sector,
            &mut metas,
        ) else {
            return Err(ReadBlockError::Corrupt);
        };
        if digest != digests[sector_index] {
            return Err(ReadBlockError::Corrupt);
        }
        Ok(metas)
    }

    fn txpos_dir_entry(&self, chunk_index: u64) -> Result<TxposDirEntry, ReadBlockError> {
        assert!(chunk_index < self.txpos.flushed_chunk_count());
        let chunk_usize = usize::try_from(chunk_index).expect("chunk index fits in usize");
        let full_count = self.txpos_dir_sector_digests.len() * TXPOS_DIR_PER_SECTOR;
        if chunk_usize >= full_count {
            return Ok(self.txpos_dir_tail[chunk_usize - full_count]);
        }
        let sector_index = chunk_usize / TXPOS_DIR_PER_SECTOR;
        let slot = chunk_usize % TXPOS_DIR_PER_SECTOR;
        let entries = self.read_txpos_dir_sector(sector_index)?;
        Ok(entries[slot])
    }

    fn read_txpos_dir_sector(
        &self,
        sector_index: usize,
    ) -> Result<Vec<TxposDirEntry>, ReadBlockError> {
        assert!(sector_index < self.txpos_dir_sector_digests.len());
        let prev_digest = if sector_index == 0 {
            [0; DIGEST_SIZE]
        } else {
            self.txpos_dir_sector_digests[sector_index - 1]
        };
        let sector_index_u64 = sector_index as u64;
        let sector = self.read_single_verified_sector(FileId::TxposDir, sector_index_u64)?;
        let mut entries = Vec::with_capacity(TXPOS_DIR_PER_SECTOR);
        let Some(digest) = decode_txpos_dir_sector(
            self.network,
            sector_index_u64,
            prev_digest,
            &sector,
            &mut entries,
        ) else {
            return Err(ReadBlockError::Corrupt);
        };
        if digest != self.txpos_dir_sector_digests[sector_index] {
            return Err(ReadBlockError::Corrupt);
        }
        Ok(entries)
    }

    fn read_txpos_data_sector_verified(
        &self,
        sector_index: usize,
    ) -> Result<(u64, Vec<Vec<u8>>, Sector), ReadBlockError> {
        assert!(sector_index < self.txpos_data_sector_digests.len());
        let prev_digest = if sector_index == 0 {
            [0; DIGEST_SIZE]
        } else {
            self.txpos_data_sector_digests[sector_index - 1]
        };
        let sector_index_u64 = sector_index as u64;
        let sector = self.read_single_verified_sector(FileId::TxposData, sector_index_u64)?;
        let Some((first_chunk_index, chunks, digest)) =
            decode_txpos_data_sector_chunks(self.network, sector_index_u64, prev_digest, &sector)
        else {
            return Err(ReadBlockError::Corrupt);
        };
        if digest != self.txpos_data_sector_digests[sector_index] {
            return Err(ReadBlockError::Corrupt);
        }
        Ok((first_chunk_index, chunks, sector))
    }

    pub(crate) fn read_tx_pos(&self, tx_num: u64) -> Result<crate::txindex::TxPos, ReadBlockError> {
        assert!(tx_num < self.txpos_tx_count());
        let persisted_tx_count = self.txpos.tx_count();
        if tx_num >= persisted_tx_count {
            let offset = usize::try_from(tx_num - persisted_tx_count)
                .expect("buffered txpos offset fits in usize");
            let pos = self.txpos_buffer.position(offset);
            if u64::from(pos.block_height) >= (self.txpos_count() as u64) {
                return Err(ReadBlockError::Corrupt);
            }
            return Ok(pos);
        }
        let chunk_txs = crate::txindex::TXPOS_CHUNK_TXS as u64;
        let chunk_index = tx_num / chunk_txs;
        let slot = (tx_num % chunk_txs) as usize;
        let total_full_chunks = persisted_tx_count / chunk_txs;
        let pos = if chunk_index == total_full_chunks {
            self.txpos_data_tail.partial_txs[slot]
        } else {
            let flushed = self.txpos.flushed_chunk_count();
            if chunk_index >= flushed {
                let tail_index =
                    usize::try_from(chunk_index - flushed).expect("tail chunk index fits in usize");
                let entries = crate::txindex::decode_txpos_chunk(
                    &self.txpos_data_tail.packed_chunks[tail_index],
                )
                .map_err(|_| ReadBlockError::Corrupt)?;
                if entries.len() != crate::txindex::TXPOS_CHUNK_TXS {
                    return Err(ReadBlockError::Corrupt);
                }
                entries[slot]
            } else {
                let dir = self.txpos_dir_entry(chunk_index)?;
                let sector_index =
                    usize::try_from(dir.data_sector).expect("data sector fits in usize");
                if sector_index >= self.txpos_data_sector_digests.len() {
                    return Err(ReadBlockError::Corrupt);
                }
                let (_, _, sector) = self.read_txpos_data_sector_verified(sector_index)?;
                let start = TXPOS_DATA_HEADER_SIZE + usize::from(dir.offset);
                let end = start + usize::from(dir.len);
                assert!(end <= SECTOR_SIZE - DIGEST_SIZE);
                let entries = crate::txindex::decode_txpos_chunk(&sector.0[start..end])
                    .map_err(|_| ReadBlockError::Corrupt)?;
                if entries.len() != crate::txindex::TXPOS_CHUNK_TXS {
                    return Err(ReadBlockError::Corrupt);
                }
                entries[slot]
            }
        };
        if u64::from(pos.block_height) >= self.txpos.height_count() {
            return Err(ReadBlockError::Corrupt);
        }
        Ok(pos)
    }

    pub(crate) fn flush_txpos(&mut self) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        self.txpos_buffer.assert_invariants(self.txpos.tx_count());
        if self.txpos_buffer.is_empty() {
            return Ok(());
        }
        let next_sequence = self.sequence.next()?;
        let added_heights = u64::try_from(self.txpos_buffer.metas_len())
            .expect("buffered txpos height count fits in u64");
        let new_height_count = self
            .txpos
            .height_count()
            .checked_add(added_heights)
            .expect("txpos height count fits in u64");
        assert!(new_height_count <= HEADER_COUNT_MAX);
        let last_meta = self
            .txpos_buffer
            .last_meta()
            .expect("non-empty txpos write buffer has last meta");
        let expected_tx_count = last_meta.end_tx_num;
        let tip_block_hash = last_meta.block_hash;
        assert!(expected_tx_count > self.txpos.tx_count());
        assert!(expected_tx_count <= crate::txindex::TX_NUM_COUNT_MAX);

        let mut tx_count = self.txpos.tx_count();
        let mut flushed_chunk_count = self.txpos.flushed_chunk_count();
        let mut data_sector_index = self.txpos.data_full_sectors();
        let mut data_prev_digest = self.txpos.data_last_digest();
        let mut tail_packed_chunks = self.txpos_data_tail.packed_chunks.clone();
        let mut tail_packed_bytes = self.txpos_data_tail.packed_bytes_len();
        let mut partial_txs = self.txpos_data_tail.partial_txs.clone();

        let mut new_data_sectors = Vec::new();
        let mut new_data_digests = Vec::new();
        let mut appended_dir_entries = Vec::new();

        for &pos in self.txpos_buffer.positions() {
            assert!(pos.is_valid());
            partial_txs.push(pos);
            tx_count = tx_count.checked_add(1).expect("txpos tx count fits in u64");
            assert!(tx_count <= crate::txindex::TX_NUM_COUNT_MAX);
            if partial_txs.len() == crate::txindex::TXPOS_CHUNK_TXS {
                let encoded_chunk = crate::txindex::encode_txpos_chunk(&partial_txs);
                partial_txs.clear();
                let chunk_packed_size = 2 + encoded_chunk.len();
                if tail_packed_bytes + chunk_packed_size > TXPOS_DATA_PACK_MAX {
                    assert!(!tail_packed_chunks.is_empty());
                    let (sector, digest, dir_entries) = encode_txpos_data_sector(
                        self.network,
                        data_sector_index,
                        data_prev_digest,
                        flushed_chunk_count,
                        &tail_packed_chunks,
                    );
                    flushed_chunk_count = flushed_chunk_count
                        .checked_add(tail_packed_chunks.len() as u64)
                        .expect("flushed chunk count fits in u64");
                    data_sector_index = data_sector_index
                        .checked_add(1)
                        .expect("data sector index fits in u64");
                    data_prev_digest = digest;
                    new_data_sectors.push(sector);
                    new_data_digests.push(digest);
                    appended_dir_entries.extend_from_slice(&dir_entries);
                    tail_packed_chunks.clear();
                    tail_packed_bytes = 0;
                }
                tail_packed_chunks.push(encoded_chunk);
                tail_packed_bytes += chunk_packed_size;
            }
        }
        assert_eq!(tx_count, expected_tx_count);

        if !new_data_sectors.is_empty() {
            self.storage.write_sectors(
                FileId::TxposData,
                self.txpos.data_full_sectors(),
                &new_data_sectors,
            )?;
            self.storage.sync(FileId::TxposData)?;
        }

        let mut combined_dir =
            Vec::with_capacity(self.txpos_dir_tail.len() + appended_dir_entries.len());
        combined_dir.extend_from_slice(&self.txpos_dir_tail);
        combined_dir.extend_from_slice(&appended_dir_entries);
        let old_dir_full_sectors = self.txpos.dir_full_sectors();
        let new_dir_full_count = combined_dir.len() / TXPOS_DIR_PER_SECTOR;
        let new_dir_full_sectors = old_dir_full_sectors + new_dir_full_count as u64;
        let mut dir_prev_digest = self.txpos.dir_last_digest();
        let mut new_dir_sectors = Vec::with_capacity(new_dir_full_count);
        let mut new_dir_digests = Vec::with_capacity(new_dir_full_count);
        for chunk_index in 0..new_dir_full_count {
            let start = chunk_index * TXPOS_DIR_PER_SECTOR;
            let sector_index = old_dir_full_sectors + chunk_index as u64;
            let (sector, digest) = encode_txpos_dir_sector(
                self.network,
                sector_index,
                dir_prev_digest,
                &combined_dir[start..start + TXPOS_DIR_PER_SECTOR],
            );
            new_dir_sectors.push(sector);
            new_dir_digests.push(digest);
            dir_prev_digest = digest;
        }
        if !new_dir_sectors.is_empty() {
            self.storage
                .write_sectors(FileId::TxposDir, old_dir_full_sectors, &new_dir_sectors)?;
            self.storage.sync(FileId::TxposDir)?;
        }
        let new_dir_tail = combined_dir[new_dir_full_count * TXPOS_DIR_PER_SECTOR..].to_vec();

        let mut combined_meta =
            Vec::with_capacity(self.txpos_meta_tail.len() + self.txpos_buffer.metas_len());
        combined_meta.extend_from_slice(&self.txpos_meta_tail);
        combined_meta.extend_from_slice(self.txpos_buffer.metas());
        let old_meta_full_sectors = self.txpos.meta_full_sectors();
        let new_meta_full_count = combined_meta.len() / TX_INDEX_HEIGHT_METAS_PER_SECTOR;
        let new_meta_full_sectors = old_meta_full_sectors + new_meta_full_count as u64;
        let mut meta_prev_digest = self.txpos.meta_last_digest();
        let mut new_meta_sectors = Vec::with_capacity(new_meta_full_count);
        let mut new_meta_digests = Vec::with_capacity(new_meta_full_count);
        for chunk_index in 0..new_meta_full_count {
            let start = chunk_index * TX_INDEX_HEIGHT_METAS_PER_SECTOR;
            let sector_index = old_meta_full_sectors + chunk_index as u64;
            let (sector, digest) = encode_tx_index_height_meta_sector(
                TXPOS_META_SECTOR_LAYOUT,
                self.network,
                sector_index,
                meta_prev_digest,
                &combined_meta[start..start + TX_INDEX_HEIGHT_METAS_PER_SECTOR],
            );
            new_meta_sectors.push(sector);
            new_meta_digests.push(digest);
            meta_prev_digest = digest;
        }
        if !new_meta_sectors.is_empty() {
            self.storage.write_sectors(
                FileId::TxposMeta,
                old_meta_full_sectors,
                &new_meta_sectors,
            )?;
            self.storage.sync(FileId::TxposMeta)?;
        }
        let new_meta_tail =
            combined_meta[new_meta_full_count * TX_INDEX_HEIGHT_METAS_PER_SECTOR..].to_vec();

        let new_data_tail = TxposDataTail {
            packed_chunks: tail_packed_chunks,
            partial_txs,
        };
        let new_txpos = TxposCursor::Populated(NonEmptyTxposCursor {
            height_count: std::num::NonZeroU64::new(new_height_count)
                .expect("flushed txpos height count is nonzero"),
            tx_count: std::num::NonZeroU64::new(tx_count)
                .expect("flushed txpos tx count is nonzero"),
            flushed_chunk_count,
            data_full_sectors: data_sector_index,
            dir_full_sectors: new_dir_full_sectors,
            meta_full_sectors: new_meta_full_sectors,
            data_last_digest: data_prev_digest,
            dir_last_digest: dir_prev_digest,
            meta_last_digest: meta_prev_digest,
            tip_block_hash,
        });

        let last_header_digest = self
            .sector_digests
            .last()
            .copied()
            .unwrap_or([0; DIGEST_SIZE]);
        let superblock = Superblock {
            state: SuperblockState::Clean {
                sequence: next_sequence,
            },
            header_count: self.header_count,
            full_sectors: self.sector_digests.len() as u64,
            last_sector_digest: last_header_digest,
            tip_hash: self.tip_hash,
            tip_work: self.tip_work,
            tail: self.header_tail.clone(),
            blocks: self.blocks,
            block_meta_tail: self.block_meta_tail.clone(),
            filters: self.filters,
            filter_meta_tail: self.filter_meta_tail.clone(),
            utxo: self.utxo.clone(),
            txpos: new_txpos,
            txpos_meta_tail: new_meta_tail.clone(),
            txpos_dir_tail: new_dir_tail.clone(),
            txpos_data_tail: new_data_tail.clone(),
            txid: self.txid.clone(),
            txid_meta_tail: self.txid_meta_tail.clone(),
        };
        if let Err(error) = write_superblock_slot(self.storage.as_mut(), self.network, &superblock)
        {
            self.needs_recovery = true;
            return Err(error);
        }

        self.sequence = next_sequence;
        self.txpos = new_txpos;
        self.txpos_data_sector_digests
            .extend_from_slice(&new_data_digests);
        self.txpos_dir_sector_digests
            .extend_from_slice(&new_dir_digests);
        self.txpos_meta_sector_digests
            .extend_from_slice(&new_meta_digests);
        self.txpos_data_tail = new_data_tail;
        self.txpos_dir_tail = new_dir_tail;
        self.txpos_meta_tail = new_meta_tail;
        self.txpos_buffer.clear();
        let expected_count =
            usize::try_from(new_height_count).expect("flushed txpos height count fits in usize");
        assert!(self.txpos_buffer.is_empty());
        assert_eq!(self.persisted_txpos_count(), expected_count);
        assert_eq!(self.txpos_count(), expected_count);
        Ok(())
    }

    pub(crate) fn append_txpos(
        &mut self,
        records: &[TxposBlockRecord<'_>],
    ) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        self.txpos_buffer.assert_invariants(self.txpos.tx_count());
        assert!(!records.is_empty());
        let current_height_count = self.txpos_count() as u64;
        let added_heights = u64::try_from(records.len()).expect("txpos batch fits in u64");
        let new_height_count = current_height_count
            .checked_add(added_heights)
            .expect("txpos height count fits in u64");
        assert!(new_height_count <= HEADER_COUNT_MAX);
        assert!(new_height_count <= (self.staged_blocks_height() as u64) + 1);
        if current_height_count == 0 {
            assert_eq!(
                records[0].block_hash,
                *self.network.genesis().hash().as_byte_array()
            );
            assert_eq!(records[0].positions.len(), 1);
        }

        let old_metas_len = self.txpos_buffer.metas_len();
        let mut tx_count = self.txpos_tx_count();
        self.txpos_buffer.reserve_metas(records.len());
        for (record_index, record) in records.iter().enumerate() {
            let expected_height = current_height_count
                .checked_add(u64::try_from(record_index).expect("record index fits in u64"))
                .expect("txpos block height fits in u64");
            tx_count = self.txpos_buffer.push_block(
                record.block_hash,
                record.positions,
                expected_height,
                tx_count,
            );
        }
        self.txpos_buffer.assert_invariants(self.txpos.tx_count());

        if self.txpos_buffer.is_at_or_over_budget()
            && let Err(error) = self.flush_txpos()
        {
            self.txpos_buffer
                .truncate_to(old_metas_len, self.txpos.tx_count());
            return Err(error);
        }

        assert!(self.txpos_buffer.positions_len() < self.txpos_buffer.entries_budget());
        let expected_count =
            usize::try_from(new_height_count).expect("txpos height count fits in usize");
        assert_eq!(self.txpos_count(), expected_count);
        Ok(())
    }

    pub(crate) fn truncate_txpos_to(&mut self, target_count: usize) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        self.txpos_buffer.assert_invariants(self.txpos.tx_count());
        assert!(target_count <= self.txpos_count());
        if target_count == self.txpos_count() {
            return Ok(());
        }
        let persisted_count = self.persisted_txpos_count();
        if target_count >= persisted_count {
            let keep_buffered = target_count - persisted_count;
            self.txpos_buffer
                .truncate_to(keep_buffered, self.txpos.tx_count());
            assert_eq!(self.txpos_count(), target_count);
            return Ok(());
        }
        let next_sequence = self.sequence.next()?;
        let old_txpos = self.txpos;
        let (new_txpos, new_meta_tail, new_dir_tail, new_data_tail) =
            self.compute_truncated_txpos(target_count)?;

        let last_header_digest = self
            .sector_digests
            .last()
            .copied()
            .unwrap_or([0; DIGEST_SIZE]);
        let superblock = Superblock {
            state: SuperblockState::Clean {
                sequence: next_sequence,
            },
            header_count: self.header_count,
            full_sectors: self.sector_digests.len() as u64,
            last_sector_digest: last_header_digest,
            tip_hash: self.tip_hash,
            tip_work: self.tip_work,
            tail: self.header_tail.clone(),
            blocks: self.blocks,
            block_meta_tail: self.block_meta_tail.clone(),
            filters: self.filters,
            filter_meta_tail: self.filter_meta_tail.clone(),
            utxo: self.utxo.clone(),
            txpos: new_txpos,
            txpos_meta_tail: new_meta_tail.clone(),
            txpos_dir_tail: new_dir_tail.clone(),
            txpos_data_tail: new_data_tail.clone(),
            txid: self.txid.clone(),
            txid_meta_tail: self.txid_meta_tail.clone(),
        };
        if let Err(error) = write_superblock_slot(self.storage.as_mut(), self.network, &superblock)
        {
            self.needs_recovery = true;
            return Err(error);
        }

        self.sequence = next_sequence;
        self.txpos = new_txpos;
        self.txpos_meta_sector_digests.truncate(
            usize::try_from(new_txpos.meta_full_sectors()).expect("txpos meta sectors fit usize"),
        );
        self.txpos_dir_sector_digests.truncate(
            usize::try_from(new_txpos.dir_full_sectors()).expect("txpos dir sectors fit usize"),
        );
        self.txpos_data_sector_digests.truncate(
            usize::try_from(new_txpos.data_full_sectors()).expect("txpos data sectors fit usize"),
        );
        self.txpos_meta_tail = new_meta_tail;
        self.txpos_dir_tail = new_dir_tail;
        self.txpos_data_tail = new_data_tail;
        self.txpos_buffer.clear();
        assert!(self.txpos_buffer.is_empty());
        assert_eq!(self.txpos_count(), target_count);

        let cleanup = (|| -> Result<(), StorageError> {
            if new_txpos.meta_full_sectors() < old_txpos.meta_full_sectors() {
                self.storage
                    .truncate_sectors(FileId::TxposMeta, new_txpos.meta_full_sectors())?;
                self.storage.sync(FileId::TxposMeta)?;
            }
            if new_txpos.dir_full_sectors() < old_txpos.dir_full_sectors() {
                self.storage
                    .truncate_sectors(FileId::TxposDir, new_txpos.dir_full_sectors())?;
                self.storage.sync(FileId::TxposDir)?;
            }
            if new_txpos.data_full_sectors() < old_txpos.data_full_sectors() {
                self.storage
                    .truncate_sectors(FileId::TxposData, new_txpos.data_full_sectors())?;
                self.storage.sync(FileId::TxposData)?;
            }
            Ok(())
        })();
        if let Err(error) = cleanup {
            self.needs_recovery = true;
            return Err(error);
        }
        Ok(())
    }

    fn compute_truncated_txpos(
        &self,
        target_count: usize,
    ) -> Result<
        (
            TxposCursor,
            Vec<TxIndexHeightMeta>,
            Vec<TxposDirEntry>,
            TxposDataTail,
        ),
        StorageError,
    > {
        assert!(target_count < self.persisted_txpos_count());
        let Some(target_count_nz) = std::num::NonZeroU64::new(target_count as u64) else {
            return Ok((
                TxposCursor::Empty,
                Vec::new(),
                Vec::new(),
                TxposDataTail::empty(),
            ));
        };
        let last_meta = match self.txpos_meta(target_count - 1) {
            Ok(meta) => meta,
            Err(ReadBlockError::Io(error)) => return Err(error),
            Err(ReadBlockError::Corrupt) => {
                let io = std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt txpos_meta");
                return Err(StorageError::from_io(
                    FileId::TxposMeta,
                    Operation::Read,
                    &io,
                ));
            }
        };
        let target_tx_num = last_meta.end_tx_num;
        let target_tx_count_nz =
            std::num::NonZeroU64::new(target_tx_num).expect("txpos end_tx_num is nonzero");
        let chunk_txs = crate::txindex::TXPOS_CHUNK_TXS as u64;
        let target_full_chunks = target_tx_num / chunk_txs;
        let target_partial_count = (target_tx_num % chunk_txs) as usize;

        let new_meta_full_sectors_usize = target_count / TX_INDEX_HEIGHT_METAS_PER_SECTOR;
        let new_meta_full_sectors = new_meta_full_sectors_usize as u64;
        let new_meta_tail_count = target_count % TX_INDEX_HEIGHT_METAS_PER_SECTOR;
        let new_meta_tail = if new_meta_tail_count == 0 {
            Vec::new()
        } else if new_meta_full_sectors == self.txpos.meta_full_sectors() {
            self.txpos_meta_tail[..new_meta_tail_count].to_vec()
        } else {
            let metas = match self.read_tx_index_meta_sector(
                FileId::TxposMeta,
                TXPOS_META_SECTOR_LAYOUT,
                &self.txpos_meta_sector_digests,
                new_meta_full_sectors_usize,
            ) {
                Ok(metas) => metas,
                Err(ReadBlockError::Io(error)) => return Err(error),
                Err(ReadBlockError::Corrupt) => {
                    let io =
                        std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt txpos_meta");
                    return Err(StorageError::from_io(
                        FileId::TxposMeta,
                        Operation::Read,
                        &io,
                    ));
                }
            };
            metas[..new_meta_tail_count].to_vec()
        };
        let meta_last_digest = if new_meta_full_sectors_usize == 0 {
            [0; DIGEST_SIZE]
        } else {
            self.txpos_meta_sector_digests[new_meta_full_sectors_usize - 1]
        };

        let (
            new_flushed_chunks,
            new_data_full_sectors,
            new_data_last_digest,
            new_dir_full_sectors,
            new_dir_last_digest,
            new_dir_tail,
            new_data_tail,
        ) = if target_full_chunks < self.txpos.flushed_chunk_count() {
            let dir = match self.txpos_dir_entry(target_full_chunks) {
                Ok(dir) => dir,
                Err(ReadBlockError::Io(error)) => return Err(error),
                Err(ReadBlockError::Corrupt) => {
                    let io =
                        std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt txpos_dir");
                    return Err(StorageError::from_io(
                        FileId::TxposDir,
                        Operation::Read,
                        &io,
                    ));
                }
            };
            let cut_sector =
                usize::try_from(dir.data_sector).expect("txpos data sector fits in usize");
            if cut_sector >= self.txpos_data_sector_digests.len() {
                let io = std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "corrupt txpos_dir data sector",
                );
                return Err(StorageError::from_io(
                    FileId::TxposDir,
                    Operation::Read,
                    &io,
                ));
            }
            let (first_chunk_index, sector_chunks, _) = match self
                .read_txpos_data_sector_verified(cut_sector)
            {
                Ok(decoded) => decoded,
                Err(ReadBlockError::Io(error)) => return Err(error),
                Err(ReadBlockError::Corrupt) => {
                    let io =
                        std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt txpos_data");
                    return Err(StorageError::from_io(
                        FileId::TxposData,
                        Operation::Read,
                        &io,
                    ));
                }
            };
            let Some(keep_in_cut) = target_full_chunks
                .checked_sub(first_chunk_index)
                .and_then(|value| usize::try_from(value).ok())
            else {
                let io = std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "corrupt txpos_dir sector index",
                );
                return Err(StorageError::from_io(
                    FileId::TxposDir,
                    Operation::Read,
                    &io,
                ));
            };
            if keep_in_cut >= sector_chunks.len() {
                let io = std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "corrupt txpos_dir chunk index",
                );
                return Err(StorageError::from_io(
                    FileId::TxposDir,
                    Operation::Read,
                    &io,
                ));
            }
            let partial_txs = if target_partial_count == 0 {
                Vec::new()
            } else {
                let decoded = crate::txindex::decode_txpos_chunk(&sector_chunks[keep_in_cut])
                    .map_err(|_| {
                        let io = std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "corrupt txpos_data chunk",
                        );
                        StorageError::from_io(FileId::TxposData, Operation::Read, &io)
                    })?;
                if decoded.len() != crate::txindex::TXPOS_CHUNK_TXS {
                    let io = std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "corrupt txpos_data chunk",
                    );
                    return Err(StorageError::from_io(
                        FileId::TxposData,
                        Operation::Read,
                        &io,
                    ));
                }
                decoded[..target_partial_count].to_vec()
            };
            let new_data_tail = TxposDataTail {
                packed_chunks: sector_chunks[..keep_in_cut].to_vec(),
                partial_txs,
            };
            let new_data_full_sectors = cut_sector as u64;
            let new_data_last_digest = if cut_sector == 0 {
                [0; DIGEST_SIZE]
            } else {
                self.txpos_data_sector_digests[cut_sector - 1]
            };
            let new_flushed_chunks = first_chunk_index;
            let new_dir_full_sectors_usize =
                usize::try_from(new_flushed_chunks / TXPOS_DIR_PER_SECTOR as u64)
                    .expect("txpos dir full sectors fit usize");
            let new_dir_full_sectors = new_dir_full_sectors_usize as u64;
            let new_dir_tail_count =
                usize::try_from(new_flushed_chunks % TXPOS_DIR_PER_SECTOR as u64)
                    .expect("txpos dir tail count fits usize");
            let new_dir_tail = if new_dir_tail_count == 0 {
                Vec::new()
            } else if new_dir_full_sectors == self.txpos.dir_full_sectors() {
                self.txpos_dir_tail[..new_dir_tail_count].to_vec()
            } else {
                let entries = match self.read_txpos_dir_sector(new_dir_full_sectors_usize) {
                    Ok(entries) => entries,
                    Err(ReadBlockError::Io(error)) => return Err(error),
                    Err(ReadBlockError::Corrupt) => {
                        let io = std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "corrupt txpos_dir",
                        );
                        return Err(StorageError::from_io(
                            FileId::TxposDir,
                            Operation::Read,
                            &io,
                        ));
                    }
                };
                entries[..new_dir_tail_count].to_vec()
            };
            let new_dir_last_digest = if new_dir_full_sectors_usize == 0 {
                [0; DIGEST_SIZE]
            } else {
                self.txpos_dir_sector_digests[new_dir_full_sectors_usize - 1]
            };
            (
                new_flushed_chunks,
                new_data_full_sectors,
                new_data_last_digest,
                new_dir_full_sectors,
                new_dir_last_digest,
                new_dir_tail,
                new_data_tail,
            )
        } else {
            let keep_tail_chunks =
                usize::try_from(target_full_chunks - self.txpos.flushed_chunk_count())
                    .expect("txpos tail chunk count fits usize");
            assert!(keep_tail_chunks <= self.txpos_data_tail.packed_chunks.len());
            let partial_txs = if target_partial_count == 0 {
                Vec::new()
            } else if keep_tail_chunks < self.txpos_data_tail.packed_chunks.len() {
                let decoded = crate::txindex::decode_txpos_chunk(
                    &self.txpos_data_tail.packed_chunks[keep_tail_chunks],
                )
                .map_err(|_| {
                    let io = std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "corrupt txpos_data tail chunk",
                    );
                    StorageError::from_io(FileId::TxposData, Operation::Read, &io)
                })?;
                assert_eq!(decoded.len(), crate::txindex::TXPOS_CHUNK_TXS);
                decoded[..target_partial_count].to_vec()
            } else {
                assert!(target_partial_count <= self.txpos_data_tail.partial_txs.len());
                self.txpos_data_tail.partial_txs[..target_partial_count].to_vec()
            };
            let new_data_tail = TxposDataTail {
                packed_chunks: self.txpos_data_tail.packed_chunks[..keep_tail_chunks].to_vec(),
                partial_txs,
            };
            (
                self.txpos.flushed_chunk_count(),
                self.txpos.data_full_sectors(),
                self.txpos.data_last_digest(),
                self.txpos.dir_full_sectors(),
                self.txpos.dir_last_digest(),
                self.txpos_dir_tail.clone(),
                new_data_tail,
            )
        };

        let cursor = TxposCursor::Populated(NonEmptyTxposCursor {
            height_count: target_count_nz,
            tx_count: target_tx_count_nz,
            flushed_chunk_count: new_flushed_chunks,
            data_full_sectors: new_data_full_sectors,
            dir_full_sectors: new_dir_full_sectors,
            meta_full_sectors: new_meta_full_sectors,
            data_last_digest: new_data_last_digest,
            dir_last_digest: new_dir_last_digest,
            meta_last_digest,
            tip_block_hash: last_meta.block_hash,
        });
        Ok((cursor, new_meta_tail, new_dir_tail, new_data_tail))
    }

    #[cfg(test)]
    pub(crate) fn set_txid_buffer_keys_budget(&mut self, budget: usize) {
        self.txid_buffer
            .set_keys_budget(txid_buffer::TxidWriteBufferBudget::new(budget));
    }

    pub(crate) fn txid_buffer_is_empty(&self) -> bool {
        self.txid_buffer.is_empty()
    }

    fn persisted_txid_count(&self) -> usize {
        assert!(self.txid.height_count() <= HEADER_COUNT_MAX);
        usize::try_from(self.txid.height_count()).expect("txid height count fits in usize")
    }

    fn txid_tx_count(&self) -> u64 {
        self.txid_buffer.assert_invariants(self.txid.tx_count());
        let count = match self.txid_buffer.last_meta() {
            Some(last) => last.end_tx_num,
            None => self.txid.tx_count(),
        };
        assert!(count >= self.txid.tx_count());
        assert!(count <= crate::txindex::TX_NUM_COUNT_MAX);
        count
    }

    pub(crate) fn txid_count(&self) -> usize {
        let persisted = self.persisted_txid_count();
        let total = persisted
            .checked_add(self.txid_buffer.metas_len())
            .expect("txid total count fits in usize");
        assert!((total as u64) <= HEADER_COUNT_MAX);
        total
    }

    pub(crate) fn txid_tip(&self) -> Option<TxIndexTip> {
        self.txid_buffer.assert_invariants(self.txid.tx_count());
        if let Some(last) = self.txid_buffer.last_meta() {
            let count = self.txid_count();
            assert!(count >= 1);
            return Some(TxIndexTip {
                height: count - 1,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(last.block_hash),
                tx_count: last.end_tx_num,
            });
        }
        match &self.txid {
            TxidCursor::Empty => None,
            TxidCursor::Populated(cursor) => {
                assert!(cursor.height_count.get() <= HEADER_COUNT_MAX);
                let height = usize::try_from(cursor.height_count.get() - 1)
                    .expect("txid height fits in usize");
                Some(TxIndexTip {
                    height,
                    block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(
                        cursor.tip_block_hash,
                    ),
                    tx_count: cursor.tx_count.get(),
                })
            }
        }
    }

    pub(crate) fn txid_meta(&self, height: usize) -> Result<TxIndexHeightMeta, ReadBlockError> {
        assert!(height < self.txid_count());
        let persisted_count = self.persisted_txid_count();
        if height >= persisted_count {
            return Ok(self.txid_buffer.meta(height - persisted_count));
        }
        let full_count = self.txid_meta_sector_digests.len() * TX_INDEX_HEIGHT_METAS_PER_SECTOR;
        if height >= full_count {
            return Ok(self.txid_meta_tail[height - full_count]);
        }
        let sector_index = height / TX_INDEX_HEIGHT_METAS_PER_SECTOR;
        let slot = height % TX_INDEX_HEIGHT_METAS_PER_SECTOR;
        let metas = self.read_tx_index_meta_sector(
            FileId::TxidMeta,
            TXID_META_SECTOR_LAYOUT,
            &self.txid_meta_sector_digests,
            sector_index,
        )?;
        Ok(metas[slot])
    }

    pub(crate) fn find_txid_candidates(
        &self,
        prefix: [u8; crate::txindex::TXID_PREFIX_BYTES],
    ) -> Result<Vec<crate::txindex::TxNum>, ReadBlockError> {
        if self.needs_recovery {
            return Err(ReadBlockError::Io(StorageError::needs_recovery()));
        }
        self.txid_buffer.assert_invariants(self.txid.tx_count());
        let mut candidates = match &self.txid_lsm {
            Some(lsm) => {
                assert!(!lsm.needs_recovery());
                lsm.find_candidates(self.storage.as_ref(), prefix)
                    .map_err(|error| match error {
                        crate::txindex::TxidError::Grid(crate::grid::GridError::Io(io)) => {
                            ReadBlockError::Io(io)
                        }
                        _ => ReadBlockError::Corrupt,
                    })?
            }
            None => Vec::new(),
        };
        self.txid_buffer.find_prefix(prefix, &mut candidates)?;
        candidates.sort_unstable();
        candidates.dedup();
        assert!(candidates.len() <= crate::txindex::TXID_PREFIX_CANDIDATES_MAX);
        Ok(candidates)
    }

    pub(crate) fn flush_txid(&mut self) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        self.txid_buffer.assert_invariants(self.txid.tx_count());
        assert_eq!(
            self.txid_lsm.is_some(),
            matches!(self.txid, TxidCursor::Populated(_))
        );
        if self.txid_buffer.is_empty() {
            return Ok(());
        }
        let next_sequence = self.sequence.next()?;
        let added_heights = u64::try_from(self.txid_buffer.metas_len())
            .expect("buffered txid height count fits in u64");
        let new_height_count = self
            .txid
            .height_count()
            .checked_add(added_heights)
            .expect("txid height count fits in u64");
        assert!(new_height_count <= HEADER_COUNT_MAX);
        let last_meta = self
            .txid_buffer
            .last_meta()
            .expect("non-empty txid write buffer has last meta");
        let tx_count = last_meta.end_tx_num;
        let tip_block_hash = last_meta.block_hash;
        assert!(tx_count > self.txid.tx_count());
        assert!(tx_count <= crate::txindex::TX_NUM_COUNT_MAX);
        assert_eq!(
            tx_count - self.txid.tx_count(),
            u64::try_from(self.txid_buffer.keys_len())
                .expect("buffered txid key count fits in u64")
        );

        let all_keys = self.txid_buffer.sorted_keys();
        let mut lsm = match self.txid_lsm.take() {
            Some(existing) => existing,
            None => crate::txindex::TxidLsm::new_empty(
                FileId::TxidGrid,
                crate::txindex::TXID_GRID_BLOCKS_MAX,
                crate::txindex::TxidLsmConfig::DEFAULT,
            ),
        };
        let prepared = match lsm.prepare_append(self.storage.as_mut(), all_keys) {
            Ok(prepared) => prepared,
            Err(error) => {
                if !matches!(self.txid, TxidCursor::Empty) {
                    self.txid_lsm = Some(lsm);
                }
                return Err(txid_error_to_storage(error));
            }
        };

        let mut combined_meta =
            Vec::with_capacity(self.txid_meta_tail.len() + self.txid_buffer.metas_len());
        combined_meta.extend_from_slice(&self.txid_meta_tail);
        combined_meta.extend_from_slice(self.txid_buffer.metas());
        let old_meta_full_sectors = self.txid.meta_full_sectors();
        let new_meta_full_count = combined_meta.len() / TX_INDEX_HEIGHT_METAS_PER_SECTOR;
        let new_meta_full_sectors = old_meta_full_sectors + new_meta_full_count as u64;
        let mut meta_prev_digest = self.txid.meta_last_digest();
        let mut new_meta_sectors = Vec::with_capacity(new_meta_full_count);
        let mut new_meta_digests = Vec::with_capacity(new_meta_full_count);
        for chunk_index in 0..new_meta_full_count {
            let start = chunk_index * TX_INDEX_HEIGHT_METAS_PER_SECTOR;
            let sector_index = old_meta_full_sectors + chunk_index as u64;
            let (sector, digest) = encode_tx_index_height_meta_sector(
                TXID_META_SECTOR_LAYOUT,
                self.network,
                sector_index,
                meta_prev_digest,
                &combined_meta[start..start + TX_INDEX_HEIGHT_METAS_PER_SECTOR],
            );
            new_meta_sectors.push(sector);
            new_meta_digests.push(digest);
            meta_prev_digest = digest;
        }
        if !new_meta_sectors.is_empty()
            && let Err(error) = self
                .storage
                .write_sectors(FileId::TxidMeta, old_meta_full_sectors, &new_meta_sectors)
                .and_then(|()| self.storage.sync(FileId::TxidMeta))
        {
            lsm.rollback_prepared();
            if !matches!(self.txid, TxidCursor::Empty) {
                self.txid_lsm = Some(lsm);
            }
            return Err(error);
        }

        let new_meta_tail =
            combined_meta[new_meta_full_count * TX_INDEX_HEIGHT_METAS_PER_SECTOR..].to_vec();
        let height_count_nz = std::num::NonZeroU64::new(new_height_count)
            .expect("flushed txid height count is nonzero");
        let tx_count_nz =
            std::num::NonZeroU64::new(tx_count).expect("flushed txid tx count is nonzero");
        let new_txid = TxidCursor::Populated(NonEmptyTxidCursor {
            height_count: height_count_nz,
            tx_count: tx_count_nz,
            meta_full_sectors: new_meta_full_sectors,
            meta_last_digest: meta_prev_digest,
            tip_block_hash,
            grid: prepared.grid_checkpoint().clone(),
        });

        let last_header_digest = self
            .sector_digests
            .last()
            .copied()
            .unwrap_or([0; DIGEST_SIZE]);
        let superblock = Superblock {
            state: SuperblockState::Clean {
                sequence: next_sequence,
            },
            header_count: self.header_count,
            full_sectors: self.sector_digests.len() as u64,
            last_sector_digest: last_header_digest,
            tip_hash: self.tip_hash,
            tip_work: self.tip_work,
            tail: self.header_tail.clone(),
            blocks: self.blocks,
            block_meta_tail: self.block_meta_tail.clone(),
            filters: self.filters,
            filter_meta_tail: self.filter_meta_tail.clone(),
            utxo: self.utxo.clone(),
            txpos: self.txpos,
            txpos_meta_tail: self.txpos_meta_tail.clone(),
            txpos_dir_tail: self.txpos_dir_tail.clone(),
            txpos_data_tail: self.txpos_data_tail.clone(),
            txid: new_txid.clone(),
            txid_meta_tail: new_meta_tail.clone(),
        };
        if let Err(error) = write_superblock_slot(self.storage.as_mut(), self.network, &superblock)
        {
            self.needs_recovery = true;
            lsm.mark_needs_recovery();
            self.txid_lsm = Some(lsm);
            return Err(error);
        }

        lsm.finish_update(prepared);
        assert!(!lsm.needs_recovery());
        self.txid_lsm = Some(lsm);
        self.sequence = next_sequence;
        self.txid = new_txid;
        self.txid_meta_sector_digests
            .extend_from_slice(&new_meta_digests);
        self.txid_meta_tail = new_meta_tail;
        self.txid_buffer.clear();
        let expected_count =
            usize::try_from(new_height_count).expect("flushed txid height count fits in usize");
        assert!(self.txid_buffer.is_empty());
        assert_eq!(self.persisted_txid_count(), expected_count);
        assert_eq!(self.txid_count(), expected_count);
        Ok(())
    }

    pub(crate) fn append_txid(
        &mut self,
        records: &[TxidBlockRecord<'_>],
    ) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        self.txid_buffer.assert_invariants(self.txid.tx_count());
        assert!(!records.is_empty());
        let current_height_count = self.txid_count() as u64;
        let added_heights = u64::try_from(records.len()).expect("txid batch fits in u64");
        let new_height_count = current_height_count
            .checked_add(added_heights)
            .expect("txid height count fits in u64");
        assert!(new_height_count <= HEADER_COUNT_MAX);
        assert!(new_height_count <= (self.staged_blocks_height() as u64) + 1);
        if current_height_count == 0 {
            assert_eq!(
                records[0].block_hash,
                *self.network.genesis().hash().as_byte_array()
            );
            assert_eq!(records[0].keys.len(), 1);
        }

        let old_metas_len = self.txid_buffer.metas_len();
        let mut tx_count = self.txid_tx_count();
        self.txid_buffer.reserve_metas(records.len());
        for record in records {
            tx_count = self
                .txid_buffer
                .push_block(record.block_hash, record.keys, tx_count);
        }
        self.txid_buffer.assert_invariants(self.txid.tx_count());

        if self.txid_buffer.is_at_or_over_budget()
            && let Err(error) = self.flush_txid()
        {
            self.txid_buffer
                .truncate_to(old_metas_len, self.txid.tx_count());
            return Err(error);
        }

        assert!(self.txid_buffer.keys_len() < self.txid_buffer.keys_budget());
        let expected_count =
            usize::try_from(new_height_count).expect("txid height count fits in usize");
        assert_eq!(self.txid_count(), expected_count);
        Ok(())
    }

    pub(crate) fn truncate_txid_to(&mut self, target_count: usize) -> Result<(), StorageError> {
        self.ensure_healthy()?;
        self.txid_buffer.assert_invariants(self.txid.tx_count());
        assert!(target_count <= self.txid_count());
        if target_count == self.txid_count() {
            return Ok(());
        }
        let persisted_count = self.persisted_txid_count();
        if target_count >= persisted_count {
            let keep_buffered = target_count - persisted_count;
            self.txid_buffer
                .truncate_to(keep_buffered, self.txid.tx_count());
            assert_eq!(self.txid_count(), target_count);
            return Ok(());
        }

        let next_sequence = self.sequence.next()?;
        let old_meta_full_sectors = self.txid.meta_full_sectors();

        let (new_txid, new_meta_tail, prepared_lsm) = if target_count == 0 {
            (TxidCursor::Empty, Vec::new(), None)
        } else {
            let target_count_nz =
                std::num::NonZeroU64::new(target_count as u64).expect("target_count is nonzero");
            let last_meta = match self.txid_meta(target_count - 1) {
                Ok(meta) => meta,
                Err(ReadBlockError::Io(error)) => return Err(error),
                Err(ReadBlockError::Corrupt) => {
                    let io =
                        std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt txid_meta");
                    return Err(StorageError::from_io(
                        FileId::TxidMeta,
                        Operation::Read,
                        &io,
                    ));
                }
            };
            let target_tx_num = last_meta.end_tx_num;
            let target_tx_count_nz =
                std::num::NonZeroU64::new(target_tx_num).expect("txid end_tx_num is nonzero");
            let new_meta_full_sectors_usize = target_count / TX_INDEX_HEIGHT_METAS_PER_SECTOR;
            let new_meta_full_sectors = new_meta_full_sectors_usize as u64;
            let new_meta_tail_count = target_count % TX_INDEX_HEIGHT_METAS_PER_SECTOR;
            let new_meta_tail = if new_meta_tail_count == 0 {
                Vec::new()
            } else if new_meta_full_sectors == old_meta_full_sectors {
                self.txid_meta_tail[..new_meta_tail_count].to_vec()
            } else {
                let metas = match self.read_tx_index_meta_sector(
                    FileId::TxidMeta,
                    TXID_META_SECTOR_LAYOUT,
                    &self.txid_meta_sector_digests,
                    new_meta_full_sectors_usize,
                ) {
                    Ok(metas) => metas,
                    Err(ReadBlockError::Io(error)) => return Err(error),
                    Err(ReadBlockError::Corrupt) => {
                        let io = std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "corrupt txid_meta",
                        );
                        return Err(StorageError::from_io(
                            FileId::TxidMeta,
                            Operation::Read,
                            &io,
                        ));
                    }
                };
                metas[..new_meta_tail_count].to_vec()
            };
            let meta_last_digest = if new_meta_full_sectors_usize == 0 {
                [0; DIGEST_SIZE]
            } else {
                self.txid_meta_sector_digests[new_meta_full_sectors_usize - 1]
            };
            let mut lsm = self
                .txid_lsm
                .take()
                .expect("populated txid cursor has open lsm");
            let prepared = match lsm.prepare_rewind(self.storage.as_mut(), target_tx_num) {
                Ok(prepared) => prepared,
                Err(error) => {
                    self.txid_lsm = Some(lsm);
                    return Err(txid_error_to_storage(error));
                }
            };
            if prepared.grid_checkpoint().user_root.is_none() {
                lsm.rollback_prepared();
                self.txid_lsm = Some(lsm);
                let io = std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "corrupt txid grid missing retained keys",
                );
                return Err(StorageError::from_io(
                    FileId::TxidGrid,
                    Operation::Read,
                    &io,
                ));
            }
            let cursor = TxidCursor::Populated(NonEmptyTxidCursor {
                height_count: target_count_nz,
                tx_count: target_tx_count_nz,
                meta_full_sectors: new_meta_full_sectors,
                meta_last_digest,
                tip_block_hash: last_meta.block_hash,
                grid: prepared.grid_checkpoint().clone(),
            });
            (cursor, new_meta_tail, Some((lsm, prepared)))
        };

        let last_header_digest = self
            .sector_digests
            .last()
            .copied()
            .unwrap_or([0; DIGEST_SIZE]);
        let superblock = Superblock {
            state: SuperblockState::Clean {
                sequence: next_sequence,
            },
            header_count: self.header_count,
            full_sectors: self.sector_digests.len() as u64,
            last_sector_digest: last_header_digest,
            tip_hash: self.tip_hash,
            tip_work: self.tip_work,
            tail: self.header_tail.clone(),
            blocks: self.blocks,
            block_meta_tail: self.block_meta_tail.clone(),
            filters: self.filters,
            filter_meta_tail: self.filter_meta_tail.clone(),
            utxo: self.utxo.clone(),
            txpos: self.txpos,
            txpos_meta_tail: self.txpos_meta_tail.clone(),
            txpos_dir_tail: self.txpos_dir_tail.clone(),
            txpos_data_tail: self.txpos_data_tail.clone(),
            txid: new_txid.clone(),
            txid_meta_tail: new_meta_tail.clone(),
        };
        if let Err(error) = write_superblock_slot(self.storage.as_mut(), self.network, &superblock)
        {
            self.needs_recovery = true;
            if let Some((mut lsm, _)) = prepared_lsm {
                lsm.mark_needs_recovery();
                self.txid_lsm = Some(lsm);
            }
            return Err(error);
        }

        if let Some((mut lsm, prepared)) = prepared_lsm {
            lsm.finish_update(prepared);
            self.txid_lsm = Some(lsm);
        } else {
            self.txid_lsm = None;
        }
        self.sequence = next_sequence;
        let new_meta_full_sectors = new_txid.meta_full_sectors();
        self.txid = new_txid;
        let new_meta_full_sectors_usize =
            usize::try_from(new_meta_full_sectors).expect("txid meta full sectors fit usize");
        self.txid_meta_sector_digests
            .truncate(new_meta_full_sectors_usize);
        self.txid_meta_tail = new_meta_tail;
        self.txid_buffer.clear();
        assert!(self.txid_buffer.is_empty());
        assert_eq!(self.txid_count(), target_count);

        let cleanup = (|| -> Result<(), StorageError> {
            if new_meta_full_sectors < old_meta_full_sectors {
                self.storage
                    .truncate_sectors(FileId::TxidMeta, new_meta_full_sectors)?;
                self.storage.sync(FileId::TxidMeta)?;
            }
            if target_count == 0 && self.storage.file_bytes(FileId::TxidGrid)? != 0 {
                self.storage.truncate_sectors(FileId::TxidGrid, 0)?;
                self.storage.sync(FileId::TxidGrid)?;
            }
            Ok(())
        })();
        if let Err(error) = cleanup {
            self.needs_recovery = true;
            return Err(error);
        }
        Ok(())
    }
}

fn txid_error_to_storage(error: crate::txindex::TxidError) -> StorageError {
    match error {
        crate::txindex::TxidError::Grid(crate::grid::GridError::Io(io))
        | crate::txindex::TxidError::GridWrite(crate::grid::GridWriteError::Io(io))
        | crate::txindex::TxidError::Checkpoint(crate::grid::GridCheckpointError::Io(io)) => io,
        crate::txindex::TxidError::GridWrite(crate::grid::GridWriteError::NoSpace) => {
            let io = std::io::Error::from(std::io::ErrorKind::StorageFull);
            StorageError::from_io(FileId::TxidGrid, Operation::Write, &io)
        }
        crate::txindex::TxidError::GridWrite(crate::grid::GridWriteError::NeedsRecovery)
        | crate::txindex::TxidError::Checkpoint(crate::grid::GridCheckpointError::NeedsRecovery) => {
            StorageError::needs_recovery()
        }
        _ => {
            let io = std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt txid grid");
            StorageError::from_io(FileId::TxidGrid, Operation::Write, &io)
        }
    }
}

struct TxIndexHeightMetaCursorCheck {
    expected_genesis_hash: [u8; 32],
    count: u64,
    tx_count: u64,
    tip_block_hash: [u8; 32],
}

impl TxIndexHeightMetaCursorCheck {
    fn new(expected_genesis_hash: [u8; 32]) -> TxIndexHeightMetaCursorCheck {
        TxIndexHeightMetaCursorCheck {
            expected_genesis_hash,
            count: 0,
            tx_count: 0,
            tip_block_hash: [0; 32],
        }
    }

    fn advance(&mut self, meta: &TxIndexHeightMeta) -> bool {
        if self.count == 0 && meta.block_hash != self.expected_genesis_hash {
            return false;
        }
        if meta.end_tx_num <= self.tx_count {
            return false;
        }
        self.count += 1;
        self.tx_count = meta.end_tx_num;
        self.tip_block_hash = meta.block_hash;
        true
    }

    fn matches(&self, height_count: u64, tx_count: u64, tip_block_hash: [u8; 32]) -> bool {
        assert_eq!(self.count, height_count);
        self.tx_count == tx_count && self.tip_block_hash == tip_block_hash
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_and_truncate_tx_index_meta_file(
    storage: &mut dyn Storage,
    file: FileId,
    layout: ChainedSectorLayout,
    network: crate::chainparams::Network,
    genesis_hash_bytes: [u8; 32],
    height_count: u64,
    tx_count: u64,
    meta_full_sectors: u64,
    meta_last_digest: [u8; DIGEST_SIZE],
    tip_block_hash: [u8; 32],
    meta_tail: &[TxIndexHeightMeta],
    truncated_reason: CorruptReason,
    sector_reason: CorruptReason,
) -> Result<Vec<[u8; DIGEST_SIZE]>, OpenError> {
    let required_bytes = sector_byte_offset(meta_full_sectors);
    let actual_bytes = storage.file_bytes(file)?;
    if actual_bytes < required_bytes {
        return Err(OpenError::Corrupt(truncated_reason));
    }
    if actual_bytes > required_bytes {
        storage.truncate_sectors(file, meta_full_sectors)?;
        storage.sync(file)?;
    }
    let full_usize =
        usize::try_from(meta_full_sectors).map_err(|_| OpenError::Corrupt(sector_reason))?;
    let mut digests = Vec::with_capacity(full_usize.min(OPEN_INITIAL_SECTORS_MAX));
    let mut prev_digest = [0; DIGEST_SIZE];
    let mut scratch = Vec::with_capacity(TX_INDEX_HEIGHT_METAS_PER_SECTOR);
    let mut cursor_check = TxIndexHeightMetaCursorCheck::new(genesis_hash_bytes);
    for_each_sector_chunk(storage, file, meta_full_sectors, |sector_index, sector| {
        scratch.clear();
        let Some(digest) = decode_tx_index_height_meta_sector(
            layout,
            network,
            sector_index,
            prev_digest,
            sector,
            &mut scratch,
        ) else {
            return Err(OpenError::Corrupt(sector_reason));
        };
        for meta in &scratch {
            if !cursor_check.advance(meta) {
                return Err(OpenError::Corrupt(sector_reason));
            }
        }
        digests.push(digest);
        prev_digest = digest;
        Ok(())
    })?;
    if prev_digest != meta_last_digest {
        return Err(OpenError::Corrupt(sector_reason));
    }
    assert_eq!(digests.len(), full_usize);
    for meta in meta_tail {
        if !cursor_check.advance(meta) {
            return Err(OpenError::Corrupt(sector_reason));
        }
    }
    if !cursor_check.matches(height_count, tx_count, tip_block_hash) {
        return Err(OpenError::Corrupt(sector_reason));
    }
    Ok(digests)
}

struct FilterMetaCursorCheck {
    expected_genesis_hash: [u8; 32],
    count: u64,
    segment: u32,
    sectors: u32,
    tip_filter_header: [u8; 32],
    tip_block_hash: [u8; 32],
}

impl FilterMetaCursorCheck {
    fn new(expected_genesis_hash: [u8; 32]) -> FilterMetaCursorCheck {
        FilterMetaCursorCheck {
            expected_genesis_hash,
            count: 0,
            segment: 0,
            sectors: 0,
            tip_filter_header: [0; 32],
            tip_block_hash: [0; 32],
        }
    }

    fn advance(&mut self, meta: &FilterMeta) -> bool {
        if self.count == 0 && meta.block_hash != self.expected_genesis_hash {
            return false;
        }
        if !segment_follows(
            self.segment,
            self.sectors,
            meta.filter_segment,
            meta.filter_sector,
        ) {
            return false;
        }
        let expected_header = crate::blockfilter::filter_header(
            bitcoin_hashes::sha256d::Hash::from_byte_array(meta.filter_hash),
            bitcoin_hashes::sha256d::Hash::from_byte_array(self.tip_filter_header),
        );
        if meta.filter_header != *expected_header.as_byte_array() {
            return false;
        }
        self.count += 1;
        self.segment = meta.filter_segment;
        self.sectors = meta.filter_end_sector();
        self.tip_filter_header = meta.filter_header;
        self.tip_block_hash = meta.block_hash;
        true
    }

    fn matches(&self, cursor: FilterCursor) -> bool {
        assert_eq!(self.count, cursor.count());
        match cursor {
            FilterCursor::Empty => {
                assert_eq!(self.segment, 0);
                assert_eq!(self.sectors, 0);
                true
            }
            FilterCursor::Populated(populated) => {
                self.segment == populated.active_segment
                    && self.sectors == populated.active_sectors.get()
                    && self.tip_filter_header == populated.tip_filter_header
                    && self.tip_block_hash == populated.tip_block_hash
            }
        }
    }
}

struct BlockMetaCursorCheck {
    count: u64,
    blk_segment: u32,
    blk_sectors: u32,
    undo_segment: u32,
    undo_sectors: u32,
    next_tx_num: u64,
    next_out_num: u64,
}

impl BlockMetaCursorCheck {
    fn new() -> BlockMetaCursorCheck {
        BlockMetaCursorCheck {
            count: 0,
            blk_segment: 0,
            blk_sectors: 0,
            undo_segment: 0,
            undo_sectors: 0,
            next_tx_num: 0,
            next_out_num: 0,
        }
    }

    fn advance(&mut self, meta: &BlockMeta) -> bool {
        if !segment_follows(
            self.blk_segment,
            self.blk_sectors,
            meta.blk_segment,
            meta.blk_sector,
        ) || !segment_follows(
            self.undo_segment,
            self.undo_sectors,
            meta.undo_segment,
            meta.undo_sector,
        ) || meta.first_tx_num != self.next_tx_num
            || meta.first_out_num != self.next_out_num
        {
            return false;
        }
        self.count += 1;
        self.blk_segment = meta.blk_segment;
        self.blk_sectors = meta.blk_end_sector();
        self.undo_segment = meta.undo_segment;
        self.undo_sectors = meta.undo_end_sector();
        self.next_tx_num = meta
            .first_tx_num
            .checked_add(u64::from(meta.tx_count))
            .expect("decoded block meta tx range fits in u64");
        self.next_out_num = meta
            .first_out_num
            .checked_add(u64::from(meta.out_count))
            .expect("decoded block meta output range fits in u64");
        assert!(self.next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        true
    }

    fn matches(&self, cursor: BlockCursor) -> bool {
        self.count == cursor.height
            && self.blk_segment == cursor.blk_active_segment
            && self.blk_sectors == cursor.blk_active_sectors
            && self.undo_segment == cursor.undo_active_segment
            && self.undo_sectors == cursor.undo_active_sectors
            && self.next_tx_num == cursor.next_tx_num
            && self.next_out_num == cursor.next_out_num
    }
}

fn segment_follows(
    prev_segment: u32,
    prev_sectors: u32,
    next_segment: u32,
    next_sector: u32,
) -> bool {
    (next_segment == prev_segment && next_sector == prev_sectors)
        || (prev_sectors > 0
            && prev_segment.checked_add(1) == Some(next_segment)
            && next_sector == 0)
}

fn read_payload_sectors(
    storage: &dyn Storage,
    file: FileId,
    start_sector: u32,
    byte_len: u32,
) -> Result<Vec<u8>, ReadBlockError> {
    read_payload_chunks(
        storage.io_scratch(),
        start_sector,
        byte_len,
        |start, out| storage.read_aligned_bytes(file, start, out),
    )
}

fn read_payload_chunks(
    scratch: Option<&IoScratch>,
    start_sector: u32,
    byte_len: u32,
    mut read: impl FnMut(u64, AlignedReadBuffer<'_>) -> Result<(), StorageError>,
) -> Result<Vec<u8>, ReadBlockError> {
    assert!(byte_len >= 1);
    let total_sectors = sectors_for_bytes(byte_len) as usize;
    with_io_scratch(scratch, total_sectors, |chunk_buf| {
        let mut payload = Vec::with_capacity(byte_len as usize);
        for sector_offset in (0..total_sectors).step_by(IO_CHUNK_SECTORS_MAX) {
            let chunk_sectors = (total_sectors - sector_offset).min(IO_CHUNK_SECTORS_MAX);
            let mut buf = chunk_buf.read_buffer(chunk_sectors);
            let chunk_start = u64::from(start_sector) + (sector_offset as u64);
            match read(chunk_start, buf.reborrow()) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(ReadBlockError::Corrupt);
                }
                Err(error) => return Err(ReadBlockError::Io(error)),
            }
            let buf = buf.0.as_flattened();
            let take = (byte_len as usize - payload.len()).min(buf.len());
            payload.extend_from_slice(&buf[..take]);
            if !buf[take..].iter().all(|&byte| byte == 0) {
                return Err(ReadBlockError::Corrupt);
            }
        }
        assert_eq!(payload.len(), byte_len as usize);
        Ok(payload)
    })
}

fn read_payload_verified(
    storage: &dyn Storage,
    file: FileId,
    start_sector: u32,
    byte_len: u32,
    expected_digest: [u8; DIGEST_SIZE],
) -> Result<Vec<u8>, ReadBlockError> {
    let payload = read_payload_sectors(storage, file, start_sector, byte_len)?;
    verify_payload(payload, expected_digest)
}

fn verify_payload(
    payload: Vec<u8>,
    expected_digest: [u8; DIGEST_SIZE],
) -> Result<Vec<u8>, ReadBlockError> {
    if sha256_bytes(&payload) != expected_digest {
        return Err(ReadBlockError::Corrupt);
    }
    Ok(payload)
}

fn read_filter_payload_verified(
    storage: &dyn Storage,
    file: FileId,
    start_sector: u32,
    byte_len: u32,
    expected_filter_hash: [u8; DIGEST_SIZE],
) -> Result<Vec<u8>, ReadBlockError> {
    let payload = read_payload_sectors(storage, file, start_sector, byte_len)?;
    if *bitcoin_hashes::sha256d::Hash::hash(&payload).as_byte_array() != expected_filter_hash {
        return Err(ReadBlockError::Corrupt);
    }
    Ok(payload)
}

fn next_segment_slot(segment: u32, sectors_used: u32, needed: u32, max_sectors: u32) -> (u32, u32) {
    assert!(needed >= 1);
    assert!(max_sectors >= 1);
    if sectors_used > 0
        && sectors_used
            .checked_add(needed)
            .is_none_or(|end| end > max_sectors)
    {
        (
            segment.checked_add(1).expect("segment number fits in u32"),
            0,
        )
    } else {
        (segment, sectors_used)
    }
}

fn next_segment_slot_with_sealed_bytes(
    storage: &dyn Storage,
    kind: SegmentKind,
    segment: u32,
    sectors_used: u32,
    needed: u32,
    max_sectors: u32,
) -> Result<(u32, u32, Option<u64>), StorageError> {
    assert!(matches!(kind, SegmentKind::Block | SegmentKind::Undo));
    let (next_segment, next_sectors_used) =
        next_segment_slot(segment, sectors_used, needed, max_sectors);
    if next_segment != segment {
        assert_eq!(next_segment, segment + 1);
        assert_eq!(next_sectors_used, 0);
        let sealed_len = storage.file_bytes(kind.file_id(segment))?;
        Ok((next_segment, next_sectors_used, Some(sealed_len)))
    } else {
        assert_eq!(next_sectors_used, sectors_used);
        Ok((next_segment, next_sectors_used, None))
    }
}

fn truncate_segment_tail_if_ahead(
    storage: &mut dyn Storage,
    kind: SegmentKind,
    segment: u32,
    committed_sectors: u64,
) -> Result<(), StorageError> {
    let file = kind.file_id(segment);
    let committed_bytes = sector_byte_offset(committed_sectors);
    let actual_bytes = storage.file_bytes(file)?;
    if actual_bytes > committed_bytes {
        storage.truncate_sectors(file, committed_sectors)?;
        storage.sync(file)?;
    }
    Ok(())
}

fn reorg_replay_chunk_sectors(remaining_sectors: u64) -> usize {
    assert!(remaining_sectors >= 1);
    let bounded = remaining_sectors.min(REORG_REPLAY_CHUNK_SECTORS_MAX as u64);
    let sectors = usize::try_from(bounded).expect("bounded reorg chunk fits in usize");
    assert!(sectors >= 1);
    assert!(sectors <= REORG_REPLAY_CHUNK_SECTORS_MAX);
    sectors
}

fn verify_reorg_chunk_versioned(
    format_version: FormatVersion,
    network: crate::chainparams::Network,
    chunk_start_sector: u64,
    mut prev_digest: [u8; DIGEST_SIZE],
    chunk: &[Sector],
    scratch_headers: &mut Vec<crate::block::BlockHeader>,
) -> Option<[u8; DIGEST_SIZE]> {
    assert!(!chunk.is_empty());
    assert!(chunk.len() <= REORG_REPLAY_CHUNK_SECTORS_MAX);
    for (index, sector) in chunk.iter().enumerate() {
        scratch_headers.clear();
        let digest = decode_chained_rows_versioned(
            format_version,
            network,
            chunk_start_sector + index as u64,
            prev_digest,
            sector,
            scratch_headers,
        )?;
        prev_digest = digest;
    }
    Some(prev_digest)
}

fn replay_pending_reorg_versioned(
    format_version: FormatVersion,
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    active: &mut Superblock,
    pending: PendingReorg,
) -> Result<(), OpenError> {
    assert_eq!(active.state, SuperblockState::Pending(pending));
    assert!(pending.sector_count >= 1);
    assert_eq!(
        pending.start_sector + pending.sector_count,
        active.full_sectors
    );
    let next_sequence = pending.sequence.next_clean();
    let required_reorg_bytes = sector_byte_offset(pending.sector_count);
    if storage.file_bytes(FileId::Reorg)? < required_reorg_bytes {
        return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
    }

    let initial_prev_digest = if pending.start_sector == 0 {
        [0; DIGEST_SIZE]
    } else {
        let mut prior = [Sector::ZERO; 1];
        match storage.read_sectors(FileId::Headers, pending.start_sector - 1, &mut prior) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(OpenError::Corrupt(CorruptReason::HeadersTruncated));
            }
            Err(error) => return Err(OpenError::Io(error)),
        }
        let body_end = SECTOR_SIZE - DIGEST_SIZE;
        let stored_digest = read_array::<DIGEST_SIZE>(&prior[0].0[body_end..]);
        if sha256_bytes(&prior[0].0[..body_end]) != stored_digest {
            return Err(OpenError::Corrupt(CorruptReason::HeaderSector));
        }
        stored_digest
    };

    assert!(pending.sector_count <= HEADER_COUNT_MAX / HEADERS_PER_SECTOR as u64);
    let buffer_sectors = reorg_replay_chunk_sectors(pending.sector_count);
    let mut chunk = vec![Sector::ZERO; buffer_sectors];
    let mut scratch_headers = Vec::with_capacity(HEADERS_PER_SECTOR);
    let mut prev_digest = initial_prev_digest;
    for sector_offset in (0..pending.sector_count).step_by(REORG_REPLAY_CHUNK_SECTORS_MAX) {
        let chunk_sectors = reorg_replay_chunk_sectors(pending.sector_count - sector_offset);
        let slice = &mut chunk[..chunk_sectors];
        storage.read_sectors(FileId::Reorg, sector_offset, slice)?;
        let Some(digest) = verify_reorg_chunk_versioned(
            format_version,
            network,
            pending.start_sector + sector_offset,
            prev_digest,
            slice,
            &mut scratch_headers,
        ) else {
            return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
        };
        prev_digest = digest;
    }
    if prev_digest != pending.staging_digest {
        return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
    }

    let mut copy_prev_digest = initial_prev_digest;
    for sector_offset in (0..pending.sector_count).step_by(REORG_REPLAY_CHUNK_SECTORS_MAX) {
        let chunk_sectors = reorg_replay_chunk_sectors(pending.sector_count - sector_offset);
        let slice = &mut chunk[..chunk_sectors];
        storage.read_sectors(FileId::Reorg, sector_offset, slice)?;
        let Some(digest) = verify_reorg_chunk_versioned(
            format_version,
            network,
            pending.start_sector + sector_offset,
            copy_prev_digest,
            slice,
            &mut scratch_headers,
        ) else {
            return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
        };
        copy_prev_digest = digest;
        storage.write_sectors(FileId::Headers, pending.start_sector + sector_offset, slice)?;
    }
    if copy_prev_digest != pending.staging_digest {
        return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
    }
    storage.truncate_sectors(FileId::Headers, active.full_sectors)?;
    storage.sync(FileId::Headers)?;

    active.state = SuperblockState::Clean {
        sequence: next_sequence,
    };
    write_superblock_slot_versioned(format_version, storage, network, active)?;
    storage.truncate_sectors(FileId::Reorg, 0)?;
    storage.sync(FileId::Reorg)?;
    Ok(())
}

fn stage_migrated_chained_sectors(
    storage: &mut dyn Storage,
    source: FileId,
    sector_count: u64,
    expected_source_last_digest: [u8; DIGEST_SIZE],
    reorg_start_sector: u64,
    corrupt_reason: CorruptReason,
    mut reencode_sector: impl FnMut(
        u64,
        [u8; DIGEST_SIZE],
        [u8; DIGEST_SIZE],
        &Sector,
    ) -> Option<([u8; DIGEST_SIZE], Sector, [u8; DIGEST_SIZE])>,
) -> Result<(Vec<[u8; DIGEST_SIZE]>, [u8; DIGEST_SIZE]), OpenError> {
    assert_ne!(source, FileId::Reorg);
    assert!(reorg_start_sector.checked_add(sector_count).is_some());
    if sector_count == 0 {
        assert_eq!(expected_source_last_digest, [0; DIGEST_SIZE]);
        return Ok((Vec::new(), [0; DIGEST_SIZE]));
    }
    let count_usize =
        usize::try_from(sector_count).map_err(|_| OpenError::Corrupt(corrupt_reason))?;
    let mut new_digests = Vec::with_capacity(count_usize.min(OPEN_INITIAL_SECTORS_MAX));
    let buffer_sectors = reorg_replay_chunk_sectors(sector_count);
    let mut read_buf = vec![Sector::ZERO; buffer_sectors];
    let mut write_buf = vec![Sector::ZERO; buffer_sectors];
    let mut source_prev_digest = [0; DIGEST_SIZE];
    let mut v5_prev_digest = [0; DIGEST_SIZE];
    for sector_offset in (0..sector_count).step_by(REORG_REPLAY_CHUNK_SECTORS_MAX) {
        let chunk_sectors = reorg_replay_chunk_sectors(sector_count - sector_offset);
        let read_slice = &mut read_buf[..chunk_sectors];
        let write_slice = &mut write_buf[..chunk_sectors];
        storage.read_sectors(source, sector_offset, read_slice)?;
        for (index, (src, dst)) in read_slice.iter().zip(write_slice.iter_mut()).enumerate() {
            let index_u64 = u64::try_from(index).expect("chunk index fits in u64");
            let sector_index = sector_offset + index_u64;
            let Some((source_digest, encoded, v5_digest)) =
                reencode_sector(sector_index, source_prev_digest, v5_prev_digest, src)
            else {
                return Err(OpenError::Corrupt(corrupt_reason));
            };
            *dst = encoded;
            new_digests.push(v5_digest);
            source_prev_digest = source_digest;
            v5_prev_digest = v5_digest;
        }
        storage.write_sectors(
            FileId::Reorg,
            reorg_start_sector + sector_offset,
            write_slice,
        )?;
    }
    if source_prev_digest != expected_source_last_digest {
        return Err(OpenError::Corrupt(corrupt_reason));
    }
    assert_eq!(new_digests.len(), count_usize);
    Ok((new_digests, v5_prev_digest))
}

fn stage_migrated_header_sectors(
    source_version: LegacyFormatVersion,
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    sector_count: u64,
    expected_source_last_digest: [u8; DIGEST_SIZE],
    reorg_start_sector: u64,
) -> Result<(Vec<[u8; DIGEST_SIZE]>, [u8; DIGEST_SIZE]), OpenError> {
    let mut scratch: Vec<crate::block::BlockHeader> = Vec::with_capacity(HEADERS_PER_SECTOR);
    stage_migrated_chained_sectors(
        storage,
        FileId::Headers,
        sector_count,
        expected_source_last_digest,
        reorg_start_sector,
        CorruptReason::HeaderSector,
        |sector_index, source_prev, v5_prev, sector| {
            scratch.clear();
            let source_digest = decode_chained_rows_versioned(
                source_version.as_format_version(),
                network,
                sector_index,
                source_prev,
                sector,
                &mut scratch,
            )?;
            let (encoded, v5_digest) =
                encode_chained_rows(network, sector_index, v5_prev, &scratch);
            Some((source_digest, encoded, v5_digest))
        },
    )
}

fn stage_migrated_block_meta_sectors(
    source_version: LegacyFormatVersion,
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    sector_count: u64,
    expected_source_last_digest: [u8; DIGEST_SIZE],
    reorg_start_sector: u64,
) -> Result<(Vec<[u8; DIGEST_SIZE]>, [u8; DIGEST_SIZE]), OpenError> {
    let mut scratch: Vec<BlockMeta> = Vec::with_capacity(BLOCK_METAS_PER_SECTOR);
    stage_migrated_chained_sectors(
        storage,
        FileId::BlockMeta,
        sector_count,
        expected_source_last_digest,
        reorg_start_sector,
        CorruptReason::BlockMetaSector,
        |sector_index, source_prev, v5_prev, sector| {
            scratch.clear();
            let source_digest = decode_chained_rows_versioned(
                source_version.as_format_version(),
                network,
                sector_index,
                source_prev,
                sector,
                &mut scratch,
            )?;
            let (encoded, v5_digest) =
                encode_chained_rows(network, sector_index, v5_prev, &scratch);
            Some((source_digest, encoded, v5_digest))
        },
    )
}

fn stage_migrated_filter_meta_sectors(
    source_version: LegacyFormatVersion,
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    sector_count: u64,
    expected_source_last_digest: [u8; DIGEST_SIZE],
    reorg_start_sector: u64,
) -> Result<(Vec<[u8; DIGEST_SIZE]>, [u8; DIGEST_SIZE]), OpenError> {
    let mut scratch: Vec<FilterMeta> = Vec::with_capacity(FILTER_METAS_PER_SECTOR);
    stage_migrated_chained_sectors(
        storage,
        FileId::FilterMeta,
        sector_count,
        expected_source_last_digest,
        reorg_start_sector,
        CorruptReason::FilterMetaSector,
        |sector_index, source_prev, v5_prev, sector| {
            scratch.clear();
            let source_digest = decode_chained_rows_versioned(
                source_version.as_format_version(),
                network,
                sector_index,
                source_prev,
                sector,
                &mut scratch,
            )?;
            let (encoded, v5_digest) =
                encode_chained_rows(network, sector_index, v5_prev, &scratch);
            Some((source_digest, encoded, v5_digest))
        },
    )
}

fn verify_migration_stream(
    storage: &dyn Storage,
    reorg_start_sector: u64,
    sector_count: u64,
    expected_last_digest: [u8; DIGEST_SIZE],
    chunk: &mut [Sector],
    mut verify_sector: impl FnMut(u64, [u8; DIGEST_SIZE], &Sector) -> Option<[u8; DIGEST_SIZE]>,
) -> Result<(), OpenError> {
    assert!(reorg_start_sector.checked_add(sector_count).is_some());
    if sector_count == 0 {
        if expected_last_digest != [0; DIGEST_SIZE] {
            return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
        }
        return Ok(());
    }
    assert!(chunk.len() >= reorg_replay_chunk_sectors(sector_count));
    let mut prev_digest = [0; DIGEST_SIZE];
    for sector_offset in (0..sector_count).step_by(REORG_REPLAY_CHUNK_SECTORS_MAX) {
        let chunk_sectors = reorg_replay_chunk_sectors(sector_count - sector_offset);
        let slice = &mut chunk[..chunk_sectors];
        storage.read_sectors(FileId::Reorg, reorg_start_sector + sector_offset, slice)?;
        for (index, sector) in slice.iter().enumerate() {
            let index_u64 = u64::try_from(index).expect("chunk index fits in u64");
            let Some(digest) = verify_sector(sector_offset + index_u64, prev_digest, sector) else {
                return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
            };
            prev_digest = digest;
        }
    }
    if prev_digest != expected_last_digest {
        return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
    }
    Ok(())
}

fn copy_migration_stream(
    storage: &mut dyn Storage,
    target: FileId,
    reorg_start_sector: u64,
    sector_count: u64,
    expected_last_digest: [u8; DIGEST_SIZE],
    chunk: &mut [Sector],
    mut verify_sector: impl FnMut(u64, [u8; DIGEST_SIZE], &Sector) -> Option<[u8; DIGEST_SIZE]>,
) -> Result<(), OpenError> {
    assert_ne!(target, FileId::Reorg);
    assert!(reorg_start_sector.checked_add(sector_count).is_some());
    if sector_count == 0 {
        assert_eq!(expected_last_digest, [0; DIGEST_SIZE]);
        return Ok(());
    }
    assert!(chunk.len() >= reorg_replay_chunk_sectors(sector_count));
    let mut prev_digest = [0; DIGEST_SIZE];
    for sector_offset in (0..sector_count).step_by(REORG_REPLAY_CHUNK_SECTORS_MAX) {
        let chunk_sectors = reorg_replay_chunk_sectors(sector_count - sector_offset);
        let slice = &mut chunk[..chunk_sectors];
        storage.read_sectors(FileId::Reorg, reorg_start_sector + sector_offset, slice)?;
        for (index, sector) in slice.iter().enumerate() {
            let index_u64 = u64::try_from(index).expect("chunk index fits in u64");
            let Some(digest) = verify_sector(sector_offset + index_u64, prev_digest, sector) else {
                return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
            };
            prev_digest = digest;
        }
        storage.write_sectors(target, sector_offset, slice)?;
    }
    if prev_digest != expected_last_digest {
        return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
    }
    storage.truncate_sectors(target, sector_count)?;
    storage.sync(target)?;
    Ok(())
}

fn replay_pending_migration_versioned(
    target: MigrationTarget,
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    active: &mut Superblock,
    pending_sequence: PendingSuperblockSequence,
    from: LegacyFormatVersion,
) -> Result<(), OpenError> {
    let target_version = target.as_format_version();
    assert!(from.as_u32() < target_version.as_u32());
    assert_eq!(
        active.state,
        SuperblockState::PendingMigration {
            sequence: pending_sequence,
            from,
        }
    );
    let headers_sectors = active.full_sectors;
    let block_meta_sectors = active.blocks.meta_full_sectors;
    let filter_meta_sectors = active.filters.meta_full_sectors();
    let total_staged_sectors = headers_sectors
        .checked_add(block_meta_sectors)
        .and_then(|count| count.checked_add(filter_meta_sectors))
        .ok_or(OpenError::Corrupt(CorruptReason::ReorgStaging))?;
    assert!(total_staged_sectors >= 1);

    let required_reorg_bytes = sector_byte_offset(total_staged_sectors);
    if storage.file_bytes(FileId::Reorg)? < required_reorg_bytes {
        return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
    }

    let block_meta_reorg_offset = headers_sectors;
    let filter_meta_reorg_offset = headers_sectors
        .checked_add(block_meta_sectors)
        .expect("migration reorg offset fits in u64");

    let buffer_sectors = reorg_replay_chunk_sectors(total_staged_sectors);
    let mut chunk = vec![Sector::ZERO; buffer_sectors];
    let mut scratch_headers: Vec<crate::block::BlockHeader> =
        Vec::with_capacity(HEADERS_PER_SECTOR);
    let mut scratch_block_metas: Vec<BlockMeta> = Vec::with_capacity(BLOCK_METAS_PER_SECTOR);
    let mut scratch_filter_metas: Vec<FilterMeta> = Vec::with_capacity(FILTER_METAS_PER_SECTOR);

    verify_migration_stream(
        storage,
        0,
        headers_sectors,
        active.last_sector_digest,
        &mut chunk,
        |sector_index, prev_digest, sector| {
            scratch_headers.clear();
            decode_chained_rows_versioned(
                target_version,
                network,
                sector_index,
                prev_digest,
                sector,
                &mut scratch_headers,
            )
        },
    )?;
    verify_migration_stream(
        storage,
        block_meta_reorg_offset,
        block_meta_sectors,
        active.blocks.meta_last_digest,
        &mut chunk,
        |sector_index, prev_digest, sector| {
            scratch_block_metas.clear();
            decode_chained_rows_versioned(
                target_version,
                network,
                sector_index,
                prev_digest,
                sector,
                &mut scratch_block_metas,
            )
        },
    )?;
    verify_migration_stream(
        storage,
        filter_meta_reorg_offset,
        filter_meta_sectors,
        active.filters.meta_last_digest(),
        &mut chunk,
        |sector_index, prev_digest, sector| {
            scratch_filter_metas.clear();
            decode_chained_rows_versioned(
                target_version,
                network,
                sector_index,
                prev_digest,
                sector,
                &mut scratch_filter_metas,
            )
        },
    )?;

    copy_migration_stream(
        storage,
        FileId::Headers,
        0,
        headers_sectors,
        active.last_sector_digest,
        &mut chunk,
        |sector_index, prev_digest, sector| {
            scratch_headers.clear();
            decode_chained_rows_versioned(
                target_version,
                network,
                sector_index,
                prev_digest,
                sector,
                &mut scratch_headers,
            )
        },
    )?;
    copy_migration_stream(
        storage,
        FileId::BlockMeta,
        block_meta_reorg_offset,
        block_meta_sectors,
        active.blocks.meta_last_digest,
        &mut chunk,
        |sector_index, prev_digest, sector| {
            scratch_block_metas.clear();
            decode_chained_rows_versioned(
                target_version,
                network,
                sector_index,
                prev_digest,
                sector,
                &mut scratch_block_metas,
            )
        },
    )?;
    copy_migration_stream(
        storage,
        FileId::FilterMeta,
        filter_meta_reorg_offset,
        filter_meta_sectors,
        active.filters.meta_last_digest(),
        &mut chunk,
        |sector_index, prev_digest, sector| {
            scratch_filter_metas.clear();
            decode_chained_rows_versioned(
                target_version,
                network,
                sector_index,
                prev_digest,
                sector,
                &mut scratch_filter_metas,
            )
        },
    )?;

    active.state = SuperblockState::Clean {
        sequence: pending_sequence.next_clean(),
    };
    write_superblock_slot_versioned(target_version, storage, network, active)?;
    storage.truncate_sectors(FileId::Reorg, 0)?;
    storage.sync(FileId::Reorg)?;
    assert!(matches!(active.state, SuperblockState::Clean { .. }));
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::Storage;

    #[derive(Clone, Debug)]
    pub(crate) enum RecordedOp {
        Write {
            file: super::FileId,
            start_sector: u64,
            data: Vec<super::Sector>,
        },
        Truncate {
            file: super::FileId,
            sector_count: u64,
        },
        Sync {
            file: super::FileId,
        },
        RemoveAbove {
            kind: super::SegmentKind,
            max_segment: u32,
        },
    }

    #[derive(Clone, Debug, Default)]
    struct SimFile {
        durable: Vec<u8>,
        pending: Vec<PendingWrite>,
    }

    #[derive(Clone, Debug)]
    enum PendingWrite {
        Write { offset: usize, bytes: Vec<u8> },
        Truncate { byte_len: usize },
    }

    impl SimFile {
        fn materialized(&self) -> Vec<u8> {
            let mut bytes = self.durable.clone();
            for op in &self.pending {
                apply_op(&mut bytes, op);
            }
            bytes
        }

        fn sync(&mut self) {
            for op in self.pending.drain(..) {
                apply_op(&mut self.durable, &op);
            }
        }
    }

    fn apply_op(target: &mut Vec<u8>, op: &PendingWrite) {
        match op {
            PendingWrite::Write { offset, bytes } => {
                let end = offset + bytes.len();
                if target.len() < end {
                    target.resize(end, 0);
                }
                target[*offset..end].copy_from_slice(bytes);
            }
            PendingWrite::Truncate { byte_len } => {
                target.resize(*byte_len, 0);
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum FailSchedule {
        From(usize, std::io::ErrorKind),
        Once(usize, std::io::ErrorKind),
    }

    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct ReadCounts {
        pub(crate) block_calls: usize,
        pub(crate) undo_calls: usize,
        pub(crate) sectors: usize,
    }

    #[derive(Clone, Debug)]
    pub(crate) struct SimDisk {
        pub(crate) reads: ReadCounts,
        files: std::collections::BTreeMap<FileKey, SimFile>,
        ops: Vec<RecordedOp>,
        fail_at: Option<FailSchedule>,
        op_count: usize,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum FileKey {
        Superblock,
        Headers,
        Reorg,
        BlockMeta,
        FilterMeta,
        TxposMeta,
        TxposDir,
        TxposData,
        TxidMeta,
        TxidGrid,
        UtxoGrid,
        BlockSegment(u32),
        UndoSegment(u32),
        FilterSegment(u32),
    }

    impl FileKey {
        fn from_id(file: super::FileId) -> FileKey {
            match file {
                super::FileId::Superblock => FileKey::Superblock,
                super::FileId::Headers => FileKey::Headers,
                super::FileId::Reorg => FileKey::Reorg,
                super::FileId::BlockMeta => FileKey::BlockMeta,
                super::FileId::FilterMeta => FileKey::FilterMeta,
                super::FileId::TxposMeta => FileKey::TxposMeta,
                super::FileId::TxposDir => FileKey::TxposDir,
                super::FileId::TxposData => FileKey::TxposData,
                super::FileId::TxidMeta => FileKey::TxidMeta,
                super::FileId::TxidGrid => FileKey::TxidGrid,
                super::FileId::UtxoGrid => FileKey::UtxoGrid,
                super::FileId::BlockSegment(segment) => FileKey::BlockSegment(segment),
                super::FileId::UndoSegment(segment) => FileKey::UndoSegment(segment),
                super::FileId::FilterSegment(segment) => FileKey::FilterSegment(segment),
                super::FileId::Directory | super::FileId::Lock => panic!("not a data file"),
            }
        }
    }

    impl SimDisk {
        pub(crate) fn new() -> SimDisk {
            SimDisk {
                files: std::collections::BTreeMap::new(),
                ops: Vec::new(),
                fail_at: None,
                op_count: 0,
                reads: ReadCounts::default(),
            }
        }

        fn file_opt(&self, file: super::FileId) -> Option<&SimFile> {
            self.files.get(&FileKey::from_id(file))
        }

        fn file_mut(&mut self, file: super::FileId) -> &mut SimFile {
            self.files.entry(FileKey::from_id(file)).or_default()
        }

        fn maybe_fail(
            &mut self,
            file: super::FileId,
            operation: super::Operation,
        ) -> Result<(), super::StorageError> {
            let current = self.op_count;
            self.op_count += 1;
            let failed_kind = match self.fail_at {
                Some(FailSchedule::From(target, kind)) if current >= target => Some(kind),
                Some(FailSchedule::Once(target, kind)) if current == target => Some(kind),
                _ => None,
            };
            if let Some(kind) = failed_kind {
                let io = std::io::Error::new(kind, "injected fault");
                return Err(super::StorageError::from_io(file, operation, &io));
            }
            Ok(())
        }

        pub(crate) fn reboot(&self) -> SimDisk {
            let mut files = std::collections::BTreeMap::new();
            for (&key, sim) in &self.files {
                if !sim.durable.is_empty() {
                    files.insert(
                        key,
                        SimFile {
                            durable: sim.durable.clone(),
                            pending: Vec::new(),
                        },
                    );
                }
            }
            SimDisk {
                files,
                ops: Vec::new(),
                fail_at: None,
                op_count: 0,
                reads: ReadCounts::default(),
            }
        }

        pub(crate) fn clear_trace(&mut self) {
            self.ops.clear();
        }

        pub(crate) fn ops(&self) -> &[RecordedOp] {
            &self.ops
        }

        pub(crate) fn set_fail_at(&mut self, op_index: usize, kind: std::io::ErrorKind) {
            self.fail_at = Some(FailSchedule::From(op_index, kind));
            self.op_count = 0;
        }

        pub(crate) fn set_fail_once_at(&mut self, op_index: usize, kind: std::io::ErrorKind) {
            self.fail_at = Some(FailSchedule::Once(op_index, kind));
            self.op_count = 0;
        }

        pub(crate) fn clear_fail(&mut self) {
            self.fail_at = None;
        }

        pub(crate) fn durable_bytes(&self, file: super::FileId) -> &[u8] {
            self.file_opt(file)
                .map_or(&[], |sim| sim.durable.as_slice())
        }

        pub(crate) fn durable_bytes_mut(&mut self, file: super::FileId) -> &mut Vec<u8> {
            &mut self.file_mut(file).durable
        }

        pub(crate) fn corrupt_bit(&mut self, file: super::FileId, byte_offset: usize, bit: u8) {
            let bytes = &mut self.file_mut(file).durable;
            bytes[byte_offset] ^= 1 << bit;
        }

        pub(super) fn copy_sector(&mut self, file: super::FileId, src: u64, dst: u64) {
            let bytes = &mut self.file_mut(file).durable;
            let src_start = (src as usize) * super::SECTOR_SIZE;
            let dst_start = (dst as usize) * super::SECTOR_SIZE;
            let copy = bytes[src_start..src_start + super::SECTOR_SIZE].to_vec();
            bytes[dst_start..dst_start + super::SECTOR_SIZE].copy_from_slice(&copy);
        }

        pub(super) fn segment_ids(&self, kind: super::SegmentKind) -> Vec<u32> {
            self.files
                .iter()
                .filter_map(|(&key, sim)| {
                    if sim.durable.is_empty() && sim.pending.is_empty() {
                        return None;
                    }
                    match (kind, key) {
                        (super::SegmentKind::Block, FileKey::BlockSegment(id)) => Some(id),
                        (super::SegmentKind::Undo, FileKey::UndoSegment(id)) => Some(id),
                        (super::SegmentKind::Filter, FileKey::FilterSegment(id)) => Some(id),
                        _ => None,
                    }
                })
                .collect()
        }

        pub(crate) fn apply_recorded_prefix(
            base: &SimDisk,
            ops: &[RecordedOp],
            stop_op: usize,
            torn_bytes: Option<usize>,
        ) -> SimDisk {
            let mut disk = base.reboot();
            for (index, op) in ops.iter().enumerate() {
                if index > stop_op {
                    break;
                }
                if index == stop_op
                    && let Some(limit) = torn_bytes
                {
                    if let RecordedOp::Write {
                        file,
                        start_sector,
                        data,
                    } = op
                    {
                        let mut raw = Vec::with_capacity(data.len() * super::SECTOR_SIZE);
                        for sector in data {
                            raw.extend_from_slice(sector.as_bytes());
                        }
                        let offset = (*start_sector as usize) * super::SECTOR_SIZE;
                        let written = limit.min(raw.len());
                        let target = &mut disk.file_mut(*file).durable;
                        let end = offset + written;
                        if target.len() < end {
                            target.resize(end, 0);
                        }
                        target[offset..end].copy_from_slice(&raw[..written]);
                    }
                    break;
                }
                match op {
                    RecordedOp::Write {
                        file,
                        start_sector,
                        data,
                    } => {
                        let offset = (*start_sector as usize) * super::SECTOR_SIZE;
                        let mut raw = Vec::with_capacity(data.len() * super::SECTOR_SIZE);
                        for sector in data {
                            raw.extend_from_slice(sector.as_bytes());
                        }
                        apply_op(
                            &mut disk.file_mut(*file).durable,
                            &PendingWrite::Write { offset, bytes: raw },
                        );
                    }
                    RecordedOp::Truncate { file, sector_count } => {
                        let byte_len = (*sector_count as usize) * super::SECTOR_SIZE;
                        apply_op(
                            &mut disk.file_mut(*file).durable,
                            &PendingWrite::Truncate { byte_len },
                        );
                    }
                    RecordedOp::Sync { file } => {
                        disk.file_mut(*file).sync();
                    }
                    RecordedOp::RemoveAbove { kind, max_segment } => {
                        disk.remove_above_durable(*kind, *max_segment);
                    }
                }
            }
            disk
        }

        pub(super) fn apply_recorded_barriers(
            base: &SimDisk,
            ops: &[RecordedOp],
            stop_op: usize,
        ) -> SimDisk {
            assert!(stop_op < ops.len());
            let mut disk = base.reboot();
            for op in ops.iter().take(stop_op + 1) {
                match op {
                    RecordedOp::Write {
                        file,
                        start_sector,
                        data,
                    } => {
                        let sim_file = disk.file_mut(*file);
                        for (index, sector) in data.iter().enumerate() {
                            let offset = ((*start_sector as usize) + index) * super::SECTOR_SIZE;
                            sim_file.pending.push(PendingWrite::Write {
                                offset,
                                bytes: sector.as_bytes().to_vec(),
                            });
                        }
                    }
                    RecordedOp::Truncate { file, sector_count } => {
                        let byte_len = (*sector_count as usize) * super::SECTOR_SIZE;
                        disk.file_mut(*file)
                            .pending
                            .push(PendingWrite::Truncate { byte_len });
                    }
                    RecordedOp::Sync { file } => {
                        disk.file_mut(*file).sync();
                    }
                    RecordedOp::RemoveAbove { kind, max_segment } => {
                        disk.remove_above_durable(*kind, *max_segment);
                    }
                }
            }
            disk
        }

        pub(super) fn crash_variants(&self, torn_offsets: &[usize]) -> Vec<SimDisk> {
            let pending_keys: Vec<(FileKey, usize)> = self
                .files
                .iter()
                .flat_map(|(&key, sim)| (0..sim.pending.len()).map(move |idx| (key, idx)))
                .collect();

            let build = |predicate: &dyn Fn(FileKey, usize, usize) -> bool,
                         torn: Option<(FileKey, usize, usize)>|
             -> SimDisk {
                let mut files = std::collections::BTreeMap::new();
                for (&key, sim) in &self.files {
                    let mut durable = sim.durable.clone();
                    let len = sim.pending.len();
                    for (idx, op) in sim.pending.iter().enumerate() {
                        if let Some((t_key, t_idx, limit)) = torn
                            && key == t_key
                            && idx == t_idx
                        {
                            if let PendingWrite::Write { offset, bytes } = op {
                                let written = limit.min(bytes.len());
                                let end = offset + written;
                                if durable.len() < end {
                                    durable.resize(end, 0);
                                }
                                durable[*offset..end].copy_from_slice(&bytes[..written]);
                            }
                            continue;
                        }
                        if predicate(key, idx, len) {
                            apply_op(&mut durable, op);
                        }
                    }
                    if !durable.is_empty() {
                        files.insert(
                            key,
                            SimFile {
                                durable,
                                pending: Vec::new(),
                            },
                        );
                    }
                }
                SimDisk {
                    files,
                    ops: Vec::new(),
                    fail_at: None,
                    op_count: 0,
                    reads: ReadCounts::default(),
                }
            };

            let mut states = Vec::new();
            states.push(build(&|_, _, _| false, None));
            if pending_keys.is_empty() {
                return states;
            }
            states.push(build(&|_, _, _| true, None));
            states.push(build(&|_, idx, len| idx + 1 == len, None));
            states.push(build(&|_, idx, _| idx == 0, None));
            states.push(build(&|_, idx, _| idx % 2 == 0, None));
            states.push(build(&|_, idx, _| idx % 2 == 1, None));
            if pending_keys.len() <= 16 {
                for &(only_key, only_idx) in &pending_keys {
                    states.push(build(
                        &|key, idx, _| key == only_key && idx == only_idx,
                        None,
                    ));
                }
            }
            if let Some(&(last_key, last_idx)) = pending_keys.last() {
                for &limit in torn_offsets {
                    states.push(build(&|_, _, _| false, Some((last_key, last_idx, limit))));
                    states.push(build(
                        &|key, idx, _| !(key == last_key && idx == last_idx),
                        Some((last_key, last_idx, limit)),
                    ));
                }
            }
            states
        }

        fn remove_above_durable(&mut self, kind: super::SegmentKind, max_segment: u32) {
            self.files.retain(|key, _| {
                !matches!(
                    (kind, *key),
                    (super::SegmentKind::Block, FileKey::BlockSegment(id))
                    | (super::SegmentKind::Undo, FileKey::UndoSegment(id))
                    | (super::SegmentKind::Filter, FileKey::FilterSegment(id))
                        if id > max_segment
                )
            });
        }
    }

    #[derive(Clone, Debug)]
    pub(crate) struct SharedSimStorage {
        disk: std::sync::Arc<std::sync::Mutex<SimDisk>>,
    }

    impl SharedSimStorage {
        pub(crate) fn new(disk: SimDisk) -> SharedSimStorage {
            SharedSimStorage {
                disk: std::sync::Arc::new(std::sync::Mutex::new(disk)),
            }
        }

        pub(crate) fn disk(&self) -> std::sync::MutexGuard<'_, SimDisk> {
            self.disk.lock().unwrap()
        }
    }

    #[derive(Debug)]
    struct SharedSimFileReader {
        storage: SharedSimStorage,
        file: super::FileId,
    }

    impl super::SectorReader for SharedSimFileReader {
        fn read_sectors(
            &self,
            start_sector: u64,
            out: &mut [super::Sector],
        ) -> Result<(), super::StorageError> {
            <SharedSimStorage as Storage>::read_sectors(&self.storage, self.file, start_sector, out)
        }
    }

    impl Storage for SharedSimStorage {
        fn sector_reader(
            &self,
            file: super::FileId,
        ) -> Option<std::sync::Arc<dyn super::SectorReader>> {
            Some(std::sync::Arc::new(SharedSimFileReader {
                storage: self.clone(),
                file,
            }))
        }

        fn read_sectors(
            &self,
            file: super::FileId,
            start_sector: u64,
            out: &mut [super::Sector],
        ) -> Result<(), super::StorageError> {
            let mut disk = self.disk.lock().unwrap();
            disk.reads.sectors += out.len();
            match file {
                super::FileId::BlockSegment(_) => disk.reads.block_calls += 1,
                super::FileId::UndoSegment(_) => disk.reads.undo_calls += 1,
                _ => {}
            }
            disk.maybe_fail(file, super::Operation::Read)?;
            let owned;
            let bytes: &[u8] = match disk.file_opt(file) {
                None => &[],
                Some(sim) if sim.pending.is_empty() => sim.durable.as_slice(),
                Some(sim) => {
                    owned = sim.materialized();
                    owned.as_slice()
                }
            };
            for (index, sector) in out.iter_mut().enumerate() {
                let offset = ((start_sector as usize) + index) * super::SECTOR_SIZE;
                let end = offset + super::SECTOR_SIZE;
                if end > bytes.len() {
                    let io = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
                    return Err(super::StorageError::from_io(
                        file,
                        super::Operation::Read,
                        &io,
                    ));
                }
                sector.0.copy_from_slice(&bytes[offset..end]);
            }
            Ok(())
        }

        fn write_sectors(
            &mut self,
            file: super::FileId,
            start_sector: u64,
            data: &[super::Sector],
        ) -> Result<(), super::StorageError> {
            let mut disk = self.disk.lock().unwrap();
            disk.maybe_fail(file, super::Operation::Write)?;
            disk.ops.push(RecordedOp::Write {
                file,
                start_sector,
                data: data.to_vec(),
            });
            let offset = (start_sector as usize) * super::SECTOR_SIZE;
            let mut raw = Vec::with_capacity(data.len() * super::SECTOR_SIZE);
            for sector in data {
                raw.extend_from_slice(sector.as_bytes());
            }
            disk.file_mut(file)
                .pending
                .push(PendingWrite::Write { offset, bytes: raw });
            Ok(())
        }

        fn sync(&mut self, file: super::FileId) -> Result<(), super::StorageError> {
            let mut disk = self.disk.lock().unwrap();
            disk.maybe_fail(file, super::Operation::Sync)?;
            disk.ops.push(RecordedOp::Sync { file });
            disk.file_mut(file).sync();
            Ok(())
        }

        fn truncate_sectors(
            &mut self,
            file: super::FileId,
            sector_count: u64,
        ) -> Result<(), super::StorageError> {
            let mut disk = self.disk.lock().unwrap();
            disk.maybe_fail(file, super::Operation::Truncate)?;
            disk.ops.push(RecordedOp::Truncate { file, sector_count });
            let byte_len = (sector_count as usize) * super::SECTOR_SIZE;
            disk.file_mut(file)
                .pending
                .push(PendingWrite::Truncate { byte_len });
            Ok(())
        }

        fn file_bytes(&self, file: super::FileId) -> Result<u64, super::StorageError> {
            let mut disk = self.disk.lock().unwrap();
            disk.maybe_fail(file, super::Operation::Metadata)?;
            let len = disk
                .file_opt(file)
                .map_or(0, |sim| sim.materialized().len());
            Ok(len as u64)
        }

        fn remove_segments_above(
            &mut self,
            kind: super::SegmentKind,
            max_segment: u32,
        ) -> Result<(), super::StorageError> {
            let mut disk = self.disk.lock().unwrap();
            disk.maybe_fail(super::FileId::Directory, super::Operation::Remove)?;
            disk.ops.push(RecordedOp::RemoveAbove { kind, max_segment });
            disk.remove_above_durable(kind, max_segment);
            Ok(())
        }

        fn block_sector_reader(&self) -> super::BlockSectorReader {
            std::sync::Arc::new(self.clone())
        }
    }

    fn rewrite_chained_file_v5_to_legacy(
        target: super::LegacyFormatVersion,
        disk: &mut SimDisk,
        file: super::FileId,
        layout: super::ChainedSectorLayout,
        network: crate::chainparams::Network,
    ) -> Vec<[u8; super::DIGEST_SIZE]> {
        let bytes = disk.durable_bytes_mut(file);
        assert_eq!(bytes.len() % super::SECTOR_SIZE, 0);
        let sector_count = bytes.len() / super::SECTOR_SIZE;
        let mut digests = Vec::with_capacity(sector_count);
        let mut prev_v5 = [0u8; super::DIGEST_SIZE];
        let mut prev_legacy = [0u8; super::DIGEST_SIZE];
        for sector_index in 0..sector_count {
            let start = sector_index * super::SECTOR_SIZE;
            let mut sector = super::Sector::ZERO;
            sector
                .0
                .copy_from_slice(&bytes[start..start + super::SECTOR_SIZE]);
            let (payload, v5_digest) = super::decode_chained_sector_versioned(
                super::FormatVersion::V5,
                layout,
                network,
                sector_index as u64,
                prev_v5,
                &sector,
            )
            .expect("valid v5 chained sector");
            let payload_copy = payload.to_vec();
            let (legacy_sector, legacy_digest) = super::encode_chained_sector_versioned(
                target.as_format_version(),
                layout,
                network,
                sector_index as u64,
                prev_legacy,
                |out| out.copy_from_slice(&payload_copy),
            );
            bytes[start..start + super::SECTOR_SIZE].copy_from_slice(legacy_sector.as_bytes());
            digests.push(legacy_digest);
            prev_v5 = v5_digest;
            prev_legacy = legacy_digest;
        }
        digests
    }

    fn downgrade_sim_disk_to_legacy(
        target: super::LegacyFormatVersion,
        disk: &mut SimDisk,
        network: crate::chainparams::Network,
    ) {
        if target == super::LegacyFormatVersion::V3 {
            disk.durable_bytes_mut(super::FileId::UtxoGrid).clear();
        }
        disk.durable_bytes_mut(super::FileId::TxposMeta).clear();
        disk.durable_bytes_mut(super::FileId::TxposDir).clear();
        disk.durable_bytes_mut(super::FileId::TxposData).clear();
        disk.durable_bytes_mut(super::FileId::TxidMeta).clear();
        disk.durable_bytes_mut(super::FileId::TxidGrid).clear();
        let header_digests = rewrite_chained_file_v5_to_legacy(
            target,
            disk,
            super::FileId::Headers,
            super::HEADER_SECTOR_LAYOUT,
            network,
        );
        let block_meta_digests = rewrite_chained_file_v5_to_legacy(
            target,
            disk,
            super::FileId::BlockMeta,
            super::BLOCK_META_SECTOR_LAYOUT,
            network,
        );
        let filter_meta_digests = rewrite_chained_file_v5_to_legacy(
            target,
            disk,
            super::FileId::FilterMeta,
            super::FILTER_META_SECTOR_LAYOUT,
            network,
        );
        let sb_bytes = disk.durable_bytes_mut(super::FileId::Superblock);
        let v5_copy_bytes = (super::SUPERBLOCK_COPY_SECTORS as usize) * super::SECTOR_SIZE;
        let legacy_copy_bytes =
            (super::LEGACY_SUPERBLOCK_COPY_SECTORS as usize) * super::SECTOR_SIZE;
        let mut legacy_sb_bytes = vec![0u8; super::SUPERBLOCK_COPIES_COUNT * legacy_copy_bytes];
        let mut downgraded_copies = 0usize;
        for copy_index in 0..super::SUPERBLOCK_COPIES_COUNT {
            let start = copy_index * v5_copy_bytes;
            if sb_bytes.len() < start + v5_copy_bytes {
                continue;
            }
            let mut oct = [super::Sector::ZERO; 8];
            for (slot, sector) in oct.iter_mut().enumerate() {
                let off = start + slot * super::SECTOR_SIZE;
                sector
                    .0
                    .copy_from_slice(&sb_bytes[off..off + super::SECTOR_SIZE]);
            }
            let super::DecodedSuperblock::Valid(mut sb) =
                super::decode_superblock(network, copy_index as u32, &oct)
            else {
                continue;
            };
            assert!(matches!(sb.state, super::SuperblockState::Clean { .. }));
            if target == super::LegacyFormatVersion::V3 {
                sb.utxo = super::UtxoCheckpoint::EMPTY;
            }
            sb.txpos = super::TxposCursor::Empty;
            sb.txpos_meta_tail.clear();
            sb.txpos_dir_tail.clear();
            sb.txpos_data_tail = super::TxposDataTail::empty();
            sb.txid = super::TxidCursor::Empty;
            sb.txid_meta_tail.clear();
            sb.last_sector_digest = if sb.full_sectors == 0 {
                [0; super::DIGEST_SIZE]
            } else {
                header_digests[(sb.full_sectors - 1) as usize]
            };
            sb.blocks.meta_last_digest = if sb.blocks.meta_full_sectors == 0 {
                [0; super::DIGEST_SIZE]
            } else {
                block_meta_digests[(sb.blocks.meta_full_sectors - 1) as usize]
            };
            sb.filters = match sb.filters {
                super::FilterCursor::Empty => super::FilterCursor::Empty,
                super::FilterCursor::Populated(mut cursor) => {
                    cursor.meta_last_digest = if cursor.meta_full_sectors == 0 {
                        [0; super::DIGEST_SIZE]
                    } else {
                        filter_meta_digests[(cursor.meta_full_sectors - 1) as usize]
                    };
                    super::FilterCursor::Populated(cursor)
                }
            };
            let encoded = match target {
                super::LegacyFormatVersion::V3 => {
                    super::encode_legacy_v3_superblock(network, copy_index as u32, &sb)
                }
                super::LegacyFormatVersion::V4 => {
                    super::encode_legacy_v4_superblock(network, copy_index as u32, &sb)
                }
            };
            let legacy_start = copy_index * legacy_copy_bytes;
            for (slot, sector) in encoded.iter().enumerate() {
                let off = legacy_start + slot * super::SECTOR_SIZE;
                legacy_sb_bytes[off..off + super::SECTOR_SIZE].copy_from_slice(sector.as_bytes());
            }
            downgraded_copies += 1;
        }
        assert!(downgraded_copies >= 1);
        *sb_bytes = legacy_sb_bytes;
    }

    pub(crate) fn downgrade_sim_disk_to_v3(
        disk: &mut SimDisk,
        network: crate::chainparams::Network,
    ) {
        downgrade_sim_disk_to_legacy(super::LegacyFormatVersion::V3, disk, network);
    }

    pub(crate) fn downgrade_sim_disk_to_v4(
        disk: &mut SimDisk,
        network: crate::chainparams::Network,
    ) {
        downgrade_sim_disk_to_legacy(super::LegacyFormatVersion::V4, disk, network);
    }

    pub(crate) fn tamper_v3_block_meta_tail_counts(
        disk: &mut SimDisk,
        network: crate::chainparams::Network,
        tx_count_delta: u32,
        out_count_delta: u32,
    ) {
        let sb_bytes = disk.durable_bytes_mut(super::FileId::Superblock);
        let copy_bytes = (super::LEGACY_SUPERBLOCK_COPY_SECTORS as usize) * super::SECTOR_SIZE;
        let mut updated_copies = 0usize;
        for copy_index in 0..super::SUPERBLOCK_COPIES_COUNT {
            let start = copy_index * copy_bytes;
            if sb_bytes.len() < start + copy_bytes {
                continue;
            }
            let mut quad = [super::Sector::ZERO; 4];
            for (slot, sector) in quad.iter_mut().enumerate() {
                let off = start + slot * super::SECTOR_SIZE;
                sector
                    .0
                    .copy_from_slice(&sb_bytes[off..off + super::SECTOR_SIZE]);
            }
            let super::DecodedSuperblock::LegacyV3(mut sb) =
                super::decode_legacy_superblock(network, copy_index as u32, &quad)
            else {
                continue;
            };
            if sb.block_meta_tail.is_empty() {
                continue;
            }
            assert_eq!(sb.blocks.meta_full_sectors, 0);
            assert_eq!(sb.block_meta_tail.len(), 1);
            sb.block_meta_tail[0].tx_count += tx_count_delta;
            sb.block_meta_tail[0].out_count += out_count_delta;
            sb.blocks.next_tx_num += u64::from(tx_count_delta);
            sb.blocks.next_out_num += u64::from(out_count_delta);
            let encoded = super::encode_legacy_v3_superblock(network, copy_index as u32, &sb);
            for (slot, sector) in encoded.iter().enumerate() {
                let off = start + slot * super::SECTOR_SIZE;
                sb_bytes[off..off + super::SECTOR_SIZE].copy_from_slice(sector.as_bytes());
            }
            updated_copies += 1;
        }
        assert!(updated_copies >= 1);
    }
}

#[cfg(fuzzing)]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    use crate::serialize::Decode;

    const _: () = assert!(usize::BITS >= u32::BITS);
    const _: () = assert!(usize::BITS <= u64::BITS);
    const _: () = assert!(super::SUPERBLOCK_COPIES_COUNT == 4);

    const NETWORKS: [crate::chainparams::Network; 4] = [
        crate::chainparams::Network::Mainnet,
        crate::chainparams::Network::Testnet4,
        crate::chainparams::Network::Signet,
        crate::chainparams::Network::Regtest,
    ];

    const _: () = match NETWORKS[0] {
        crate::chainparams::Network::Mainnet
        | crate::chainparams::Network::Testnet4
        | crate::chainparams::Network::Signet
        | crate::chainparams::Network::Regtest => {}
    };

    fn u32_to_usize(value: u32) -> usize {
        usize::try_from(value).expect("u32 fits in usize")
    }

    fn usize_to_u64(value: usize) -> u64 {
        u64::try_from(value).expect("usize fits in u64")
    }

    fn network_from_magic(
        magic: [u8; crate::chainparams::MAGIC_SIZE],
    ) -> crate::chainparams::Network {
        for network in NETWORKS {
            if network.magic() == magic {
                return network;
            }
        }
        crate::chainparams::Network::Regtest
    }

    fn sector_from_bytes(bytes: &[u8]) -> super::Sector {
        let mut sector = super::Sector::ZERO;
        let take = bytes.len().min(super::SECTOR_SIZE);
        sector.0[..take].copy_from_slice(&bytes[..take]);
        sector
    }

    fn verify_block_meta(meta: &super::BlockMeta, raw: &[u8; super::BLOCK_META_ROW_SIZE]) {
        assert!(meta.blk_len >= super::BLOCK_RAW_SIZE_MIN);
        assert!(u32_to_usize(meta.blk_len) <= crate::transaction::BLOCK_WEIGHT_MAX);
        assert!(meta.undo_len >= super::UNDO_RAW_SIZE_MIN);
        assert!(u32_to_usize(meta.undo_len) <= super::UNDO_RAW_SIZE_MAX);
        assert!(meta.tx_count >= 1);
        assert!(u32_to_usize(meta.tx_count) <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
        assert!(meta.out_count >= 1);
        assert!(u32_to_usize(meta.out_count) <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
        assert!(meta.blk_end_sector() >= meta.blk_sector);
        assert!(meta.undo_end_sector() >= meta.undo_sector);
        assert!(
            meta.first_tx_num
                .checked_add(u64::from(meta.tx_count))
                .is_some()
        );
        assert!(
            meta.first_out_num
                .checked_add(u64::from(meta.out_count))
                .is_some_and(|end| end <= crate::utxo_forest::OUT_NUM_COUNT_MAX)
        );
        let mut encoded = [0u8; super::BLOCK_META_ROW_SIZE];
        meta.encode_into(&mut encoded);
        assert_eq!(&encoded, raw);
    }

    fn check_block_meta(data: &[u8]) {
        let mut row = [0u8; super::BLOCK_META_ROW_SIZE];
        let take = data.len().min(super::BLOCK_META_ROW_SIZE);
        row[..take].copy_from_slice(&data[..take]);
        if let Some(meta) = super::BlockMeta::decode(&row) {
            verify_block_meta(&meta, &row);
        }
    }

    fn verify_filter_meta(meta: &super::FilterMeta, raw: &[u8; super::FILTER_META_ROW_SIZE]) {
        assert!(meta.filter_len >= super::FILTER_RAW_SIZE_MIN);
        assert!(u32_to_usize(meta.filter_len) <= super::FILTER_RAW_SIZE_MAX);
        assert!(meta.filter_end_sector() >= meta.filter_sector);
        let mut encoded = [0u8; super::FILTER_META_ROW_SIZE];
        meta.encode_into(&mut encoded);
        assert_eq!(&encoded, raw);
    }

    fn check_filter_meta(data: &[u8]) {
        let mut row = [0u8; super::FILTER_META_ROW_SIZE];
        let take = data.len().min(super::FILTER_META_ROW_SIZE);
        row[..take].copy_from_slice(&data[..take]);
        if let Some(meta) = super::FilterMeta::decode(&row) {
            verify_filter_meta(&meta, &row);
        }
    }

    fn check_tail_sectors(data: &[u8]) {
        let sector = sector_from_bytes(data);
        let first = usize::from(data.first().copied().unwrap_or(0));
        let header_counts = [
            first % super::HEADERS_PER_SECTOR,
            (data.len() / crate::block::BLOCK_HEADER_SIZE).min(super::HEADERS_PER_SECTOR - 1),
        ];
        for tail_count in header_counts {
            if let Some(headers) =
                super::decode_tail_sector::<crate::block::BlockHeader>(&sector, tail_count)
            {
                assert_eq!(headers.len(), tail_count);
                assert_eq!(super::encode_tail_sector(&headers), sector);
            }
        }
        let meta_counts = [
            first % super::BLOCK_METAS_PER_SECTOR,
            (data.len() / super::BLOCK_META_ROW_SIZE).min(super::BLOCK_METAS_PER_SECTOR - 1),
        ];
        for meta_tail_count in meta_counts {
            if let Some(metas) =
                super::decode_tail_sector::<super::BlockMeta>(&sector, meta_tail_count)
            {
                assert_eq!(metas.len(), meta_tail_count);
                assert_eq!(super::encode_tail_sector(&metas), sector);
            }
        }
        let filter_counts = [
            first % super::FILTER_METAS_PER_SECTOR,
            (data.len() / super::FILTER_META_ROW_SIZE).min(super::FILTER_METAS_PER_SECTOR - 1),
        ];
        for filter_tail_count in filter_counts {
            if let Some(metas) =
                super::decode_tail_sector::<super::FilterMeta>(&sector, filter_tail_count)
            {
                assert_eq!(metas.len(), filter_tail_count);
                assert_eq!(super::encode_tail_sector(&metas), sector);
            }
        }
        let tx_meta_counts = [
            first % super::TX_INDEX_HEIGHT_METAS_PER_SECTOR,
            (data.len() / super::TX_INDEX_HEIGHT_META_ROW_SIZE)
                .min(super::TX_INDEX_HEIGHT_METAS_PER_SECTOR - 1),
        ];
        for tx_meta_tail_count in tx_meta_counts {
            if let Some(metas) =
                super::decode_tx_index_height_meta_tail_sector(&sector, tx_meta_tail_count)
            {
                assert_eq!(metas.len(), tx_meta_tail_count);
                assert_eq!(
                    super::encode_tx_index_height_meta_tail_sector(&metas),
                    sector
                );
            }
        }
        let txpos_dir_counts = [
            first % super::TXPOS_DIR_PER_SECTOR,
            (data.len() / super::TXPOS_DIR_ROW_SIZE).min(super::TXPOS_DIR_PER_SECTOR - 1),
        ];
        for dir_tail_count in txpos_dir_counts {
            if let Some(entries) = super::decode_txpos_dir_tail_sector(&sector, dir_tail_count) {
                assert_eq!(entries.len(), dir_tail_count);
                assert_eq!(super::encode_txpos_dir_tail_sector(&entries), sector);
            }
        }
        if let Some(data_tail) = super::decode_txpos_data_tail_sector(&sector) {
            assert_eq!(super::encode_txpos_data_tail_sector(&data_tail), sector);
        }
    }

    fn check_full_sector_instance(sector: &super::Sector) {
        let magic = super::read_array::<{ crate::chainparams::MAGIC_SIZE }>(&sector.0[8..12]);
        let network = network_from_magic(magic);
        let sector_index = u64::from_le_bytes(super::read_array(&sector.0[16..24]));
        let prev_digest = if sector_index == 0 {
            [0u8; super::DIGEST_SIZE]
        } else {
            super::read_array::<{ super::DIGEST_SIZE }>(&sector.0[24..56])
        };

        let mut headers =
            Vec::<crate::block::BlockHeader>::with_capacity(super::HEADERS_PER_SECTOR);
        if let Some(digest) =
            super::decode_chained_rows(network, sector_index, prev_digest, sector, &mut headers)
        {
            assert_eq!(headers.len(), super::HEADERS_PER_SECTOR);
            let (reencoded, reencoded_digest) =
                super::encode_chained_rows(network, sector_index, prev_digest, &headers);
            assert_eq!(reencoded, *sector);
            assert_eq!(reencoded_digest, digest);
        }

        let mut metas = Vec::<super::BlockMeta>::with_capacity(super::BLOCK_METAS_PER_SECTOR);
        if let Some(digest) =
            super::decode_chained_rows(network, sector_index, prev_digest, sector, &mut metas)
        {
            assert_eq!(metas.len(), super::BLOCK_METAS_PER_SECTOR);
            let (reencoded, reencoded_digest) =
                super::encode_chained_rows(network, sector_index, prev_digest, &metas);
            assert_eq!(reencoded, *sector);
            assert_eq!(reencoded_digest, digest);
        }

        let mut filter_metas =
            Vec::<super::FilterMeta>::with_capacity(super::FILTER_METAS_PER_SECTOR);
        if let Some(digest) = super::decode_chained_rows(
            network,
            sector_index,
            prev_digest,
            sector,
            &mut filter_metas,
        ) {
            assert_eq!(filter_metas.len(), super::FILTER_METAS_PER_SECTOR);
            let (reencoded, reencoded_digest) =
                super::encode_chained_rows(network, sector_index, prev_digest, &filter_metas);
            assert_eq!(reencoded, *sector);
            assert_eq!(reencoded_digest, digest);
        }

        for layout in [
            super::TXPOS_META_SECTOR_LAYOUT,
            super::TXID_META_SECTOR_LAYOUT,
        ] {
            let mut tx_metas = Vec::with_capacity(super::TX_INDEX_HEIGHT_METAS_PER_SECTOR);
            if let Some(digest) = super::decode_tx_index_height_meta_sector(
                layout,
                network,
                sector_index,
                prev_digest,
                sector,
                &mut tx_metas,
            ) {
                assert_eq!(tx_metas.len(), super::TX_INDEX_HEIGHT_METAS_PER_SECTOR);
                let (reencoded, reencoded_digest) = super::encode_tx_index_height_meta_sector(
                    layout,
                    network,
                    sector_index,
                    prev_digest,
                    &tx_metas,
                );
                assert_eq!(reencoded, *sector);
                assert_eq!(reencoded_digest, digest);
            }
        }

        let mut dir_entries = Vec::with_capacity(super::TXPOS_DIR_PER_SECTOR);
        if let Some(digest) = super::decode_txpos_dir_sector(
            network,
            sector_index,
            prev_digest,
            sector,
            &mut dir_entries,
        ) {
            assert_eq!(dir_entries.len(), super::TXPOS_DIR_PER_SECTOR);
            let (reencoded, reencoded_digest) =
                super::encode_txpos_dir_sector(network, sector_index, prev_digest, &dir_entries);
            assert_eq!(reencoded, *sector);
            assert_eq!(reencoded_digest, digest);
        }

        if let Some((first_chunk_index, chunks, digest)) =
            super::decode_txpos_data_sector_chunks(network, sector_index, prev_digest, sector)
        {
            let (reencoded, reencoded_digest, dir_rows) = super::encode_txpos_data_sector(
                network,
                sector_index,
                prev_digest,
                first_chunk_index,
                &chunks,
            );
            assert_eq!(reencoded, *sector);
            assert_eq!(reencoded_digest, digest);
            assert_eq!(dir_rows.len(), chunks.len());
        }
    }

    fn check_full_sectors(data: &[u8]) {
        let mut sector = sector_from_bytes(data);
        check_full_sector_instance(&sector);
        let body_end = super::SECTOR_SIZE - super::DIGEST_SIZE;
        let digest = super::sha256_bytes(&sector.0[..body_end]);
        sector.0[body_end..].copy_from_slice(&digest);
        check_full_sector_instance(&sector);
    }

    fn verify_decoded_superblock(
        network: crate::chainparams::Network,
        copy_index: u32,
        sectors: &[super::Sector; 8],
    ) -> bool {
        let (format_version, sb) = match super::decode_superblock(network, copy_index, sectors) {
            super::DecodedSuperblock::Valid(sb) => (super::FormatVersion::V5, sb),
            super::DecodedSuperblock::LegacyV4(sb) => (super::FormatVersion::V4, sb),
            super::DecodedSuperblock::LegacyV3(sb) => (super::FormatVersion::V3, sb),
            super::DecodedSuperblock::UnsupportedVersion(_)
            | super::DecodedSuperblock::WrongNetwork(_)
            | super::DecodedSuperblock::Corrupt => return false,
        };
        assert!(sb.sequence().get() >= 1);
        assert!(sb.header_count >= 1);
        assert!(sb.header_count <= super::HEADER_COUNT_MAX);
        assert!(sb.blocks.height < sb.header_count);
        assert!(sb.filters.count() <= super::HEADER_COUNT_MAX);
        assert_eq!(
            sb.full_sectors,
            sb.header_count / usize_to_u64(super::HEADERS_PER_SECTOR)
        );
        assert_eq!(
            usize_to_u64(sb.tail.len()),
            sb.header_count % usize_to_u64(super::HEADERS_PER_SECTOR)
        );
        if let Some(last) = sb.tail.last() {
            assert_eq!(*last.hash().as_byte_array(), sb.tip_hash);
        }
        assert_eq!(
            sb.blocks.meta_full_sectors,
            sb.blocks.height / usize_to_u64(super::BLOCK_METAS_PER_SECTOR)
        );
        assert_eq!(
            usize_to_u64(sb.block_meta_tail.len()),
            sb.blocks.height % usize_to_u64(super::BLOCK_METAS_PER_SECTOR)
        );
        if sb.blocks.height > 0 {
            assert!(sb.blocks.blk_active_sectors >= 1);
            assert!(sb.blocks.undo_active_sectors >= 1);
            assert!(sb.blocks.next_tx_num >= sb.blocks.height);
            assert!(sb.blocks.next_out_num >= sb.blocks.height);
            assert!(sb.blocks.next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        }
        assert_eq!(
            sb.filters.meta_full_sectors(),
            sb.filters.count() / usize_to_u64(super::FILTER_METAS_PER_SECTOR)
        );
        assert_eq!(
            usize_to_u64(sb.filter_meta_tail.len()),
            sb.filters.count() % usize_to_u64(super::FILTER_METAS_PER_SECTOR)
        );
        match sb.filters {
            super::FilterCursor::Empty => {
                assert!(sb.filter_meta_tail.is_empty());
            }
            super::FilterCursor::Populated(cursor) => {
                if let Some(last) = sb.filter_meta_tail.last() {
                    assert_eq!(last.filter_header, cursor.tip_filter_header);
                    assert_eq!(last.block_hash, cursor.tip_block_hash);
                    assert_eq!(last.filter_segment, cursor.active_segment);
                    assert_eq!(last.filter_end_sector(), cursor.active_sectors.get());
                }
            }
        }
        match format_version {
            super::FormatVersion::V3 => {
                let reencoded = super::encode_legacy_v3_superblock(network, copy_index, &sb);
                assert_eq!(reencoded, sectors[..4]);
            }
            super::FormatVersion::V4 => {
                let reencoded = super::encode_legacy_v4_superblock(network, copy_index, &sb);
                assert_eq!(reencoded, sectors[..4]);
            }
            super::FormatVersion::V5 => {
                let reencoded = super::encode_superblock(network, copy_index, &sb);
                assert_eq!(reencoded, *sectors);
            }
        }
        true
    }

    fn check_superblock(data: &[u8]) {
        let superblock_copies =
            u32::try_from(super::SUPERBLOCK_COPIES_COUNT).expect("superblock copies fit in u32");
        let raw_meta = sector_from_bytes(data);
        let raw_magic = super::read_array::<{ crate::chainparams::MAGIC_SIZE }>(&raw_meta.0[8..12]);
        let raw_network = network_from_magic(raw_magic);
        let raw_copy =
            u32::from_le_bytes(super::read_array(&raw_meta.0[12..16])) % superblock_copies;
        let raw_sectors = [
            raw_meta,
            super::Sector::ZERO,
            super::Sector::ZERO,
            super::Sector::ZERO,
            super::Sector::ZERO,
            super::Sector::ZERO,
            super::Sector::ZERO,
            super::Sector::ZERO,
        ];
        let _ = verify_decoded_superblock(raw_network, raw_copy, &raw_sectors);

        let Some((&[flags, tail_lo, tail_hi], mut rest)) = data.split_first_chunk::<3>() else {
            return;
        };
        let tail_len = usize::from(u16::from_le_bytes([tail_lo, tail_hi])).min(super::SECTOR_SIZE);

        let mut meta = super::Sector::ZERO;
        let meta_take = rest.len().min(super::SUPERBLOCK_USED_SIZE);
        meta.0[..meta_take].copy_from_slice(&rest[..meta_take]);
        rest = &rest[meta_take..];

        let mut tail_sector = super::Sector::ZERO;
        let tail_take = rest.len().min(tail_len);
        tail_sector.0[..tail_take].copy_from_slice(&rest[..tail_take]);
        rest = &rest[tail_take..];

        let mut meta_tail_sector = super::Sector::ZERO;
        let meta_tail_take = rest.len().min(super::SECTOR_SIZE);
        meta_tail_sector.0[..meta_tail_take].copy_from_slice(&rest[..meta_tail_take]);
        rest = &rest[meta_tail_take..];

        let mut filter_meta_tail_sector = super::Sector::ZERO;
        let filter_meta_tail_take = rest.len().min(super::SECTOR_SIZE);
        filter_meta_tail_sector.0[..filter_meta_tail_take]
            .copy_from_slice(&rest[..filter_meta_tail_take]);
        rest = &rest[filter_meta_tail_take..];

        let mut txpos_meta_tail_sector = super::Sector::ZERO;
        let txpos_meta_tail_take = rest.len().min(super::SECTOR_SIZE);
        txpos_meta_tail_sector.0[..txpos_meta_tail_take]
            .copy_from_slice(&rest[..txpos_meta_tail_take]);
        rest = &rest[txpos_meta_tail_take..];

        let mut txpos_dir_tail_sector = super::Sector::ZERO;
        let txpos_dir_tail_take = rest.len().min(super::SECTOR_SIZE);
        txpos_dir_tail_sector.0[..txpos_dir_tail_take]
            .copy_from_slice(&rest[..txpos_dir_tail_take]);
        rest = &rest[txpos_dir_tail_take..];

        let mut txpos_data_tail_sector = super::Sector::ZERO;
        let txpos_data_tail_take = rest.len().min(super::SECTOR_SIZE);
        txpos_data_tail_sector.0[..txpos_data_tail_take]
            .copy_from_slice(&rest[..txpos_data_tail_take]);
        rest = &rest[txpos_data_tail_take..];

        let mut txid_meta_tail_sector = super::Sector::ZERO;
        let txid_meta_tail_take = rest.len().min(super::SECTOR_SIZE);
        txid_meta_tail_sector.0[..txid_meta_tail_take]
            .copy_from_slice(&rest[..txid_meta_tail_take]);

        let copy_index = u32::from((flags >> 5) & 3);
        let magic = super::read_array::<{ crate::chainparams::MAGIC_SIZE }>(&meta.0[8..12]);
        let network = if (flags & 0x80) != 0 {
            network_from_magic(magic)
        } else {
            crate::chainparams::Network::Regtest
        };

        if (flags & 0x08) != 0 {
            let tail_count = u32_to_usize(u32::from_le_bytes(super::read_array(&meta.0[40..44])));
            if (1..super::HEADERS_PER_SECTOR).contains(&tail_count) {
                let start = (tail_count - 1) * crate::block::BLOCK_HEADER_SIZE;
                let mut slice = &tail_sector.0[start..start + crate::block::BLOCK_HEADER_SIZE];
                if let Ok(last_header) = crate::block::BlockHeader::decode(&mut slice) {
                    meta.0[80..112].copy_from_slice(last_header.hash().as_byte_array());
                }
            }
        }
        if (flags & 0x02) != 0 {
            let tail_digest = super::sha256_bytes(tail_sector.as_bytes());
            meta.0[144..176].copy_from_slice(&tail_digest);
        }
        if (flags & 0x04) != 0 {
            let meta_tail_digest = super::sha256_bytes(meta_tail_sector.as_bytes());
            meta.0[312..344].copy_from_slice(&meta_tail_digest);
            let filter_meta_tail_digest = super::sha256_bytes(filter_meta_tail_sector.as_bytes());
            meta.0[408..440].copy_from_slice(&filter_meta_tail_digest);
            let txpos_meta_tail_digest = super::sha256_bytes(txpos_meta_tail_sector.as_bytes());
            meta.0[super::SUPERBLOCK_TXPOS_OFFSET + 152..super::SUPERBLOCK_TXPOS_OFFSET + 184]
                .copy_from_slice(&txpos_meta_tail_digest);
            let txpos_dir_tail_digest = super::sha256_bytes(txpos_dir_tail_sector.as_bytes());
            meta.0[super::SUPERBLOCK_TXPOS_OFFSET + 184..super::SUPERBLOCK_TXPOS_OFFSET + 216]
                .copy_from_slice(&txpos_dir_tail_digest);
            let txpos_data_tail_digest = super::sha256_bytes(txpos_data_tail_sector.as_bytes());
            meta.0[super::SUPERBLOCK_TXPOS_OFFSET + 216..super::SUPERBLOCK_TXPOS_OFFSET + 248]
                .copy_from_slice(&txpos_data_tail_digest);
            let txid_meta_tail_digest = super::sha256_bytes(txid_meta_tail_sector.as_bytes());
            meta.0[super::SUPERBLOCK_TXID_OFFSET + 64..super::SUPERBLOCK_TXID_OFFSET + 96]
                .copy_from_slice(&txid_meta_tail_digest);
        }
        let corrupt_padding = (flags & 0x10) != 0;
        if corrupt_padding {
            meta.0[super::SUPERBLOCK_USED_SIZE] ^= 1;
        }
        if (flags & 0x01) != 0 {
            let digest = super::sha256_bytes(&meta.0[..super::SUPERBLOCK_BODY_SIZE]);
            meta.0[super::SUPERBLOCK_BODY_SIZE..].copy_from_slice(&digest);
        }

        let sectors = [
            meta,
            tail_sector,
            meta_tail_sector,
            filter_meta_tail_sector,
            txpos_meta_tail_sector,
            txpos_dir_tail_sector,
            txpos_data_tail_sector,
            txid_meta_tail_sector,
        ];
        let valid = verify_decoded_superblock(network, copy_index, &sectors);
        if corrupt_padding {
            assert!(!valid);
        }
    }

    fn check_txpos_chunk(data: &[u8]) {
        if let Ok(entries) = crate::txindex::decode_txpos_chunk(data) {
            assert_eq!(crate::txindex::encode_txpos_chunk(&entries), data);
        }
    }

    pub fn storage(data: &[u8]) {
        check_block_meta(data);
        check_filter_meta(data);
        check_txpos_chunk(data);
        crate::txindex::fuzz_codecs(data);
        check_tail_sectors(data);
        check_full_sectors(data);
        check_superblock(data);
    }
}

#[cfg(test)]
mod tests {
    fn regtest_chain_headers(count: usize) -> Vec<crate::block::BlockHeader> {
        let mut headers = Vec::with_capacity(count + 1);
        headers.push(crate::chainparams::Network::Regtest.genesis());
        headers.extend(crate::fixtures::headers_on_genesis(count));
        headers
    }

    fn work_of_chain(
        network: crate::chainparams::Network,
        headers: &[crate::block::BlockHeader],
    ) -> crate::pow::Work {
        headers.iter().fold(crate::pow::Work::ZERO, |sum, header| {
            let (_, header_work) = crate::pow::proven(header, network).unwrap();
            sum.saturating_add(header_work)
        })
    }

    fn open_sim(
        disk: super::test_support::SimDisk,
        network: crate::chainparams::Network,
    ) -> Result<
        (
            super::HeaderStore,
            super::LoadedHeaders,
            super::test_support::SharedSimStorage,
        ),
        super::OpenError,
    > {
        open_sim_limit(disk, network, super::DEFAULT_SEGMENT_SECTORS_MAX)
    }

    fn open_sim_limit(
        disk: super::test_support::SimDisk,
        network: crate::chainparams::Network,
        segment_sectors_max: u32,
    ) -> Result<
        (
            super::HeaderStore,
            super::LoadedHeaders,
            super::test_support::SharedSimStorage,
        ),
        super::OpenError,
    > {
        let shared = super::test_support::SharedSimStorage::new(disk);
        let (store, loaded) = super::HeaderStore::open_with_segment_limit(
            Box::new(shared.clone()),
            network,
            segment_sectors_max,
        )?;
        Ok((store, loaded, shared))
    }

    fn resign_superblock_meta(meta: &mut [u8]) {
        let digest = super::sha256_bytes(&meta[..super::SUPERBLOCK_BODY_SIZE]);
        meta[super::SUPERBLOCK_BODY_SIZE..].copy_from_slice(&digest);
    }

    fn resign_sector(sector: &mut [u8]) -> [u8; super::DIGEST_SIZE] {
        let body_end = super::SECTOR_SIZE - super::DIGEST_SIZE;
        let digest = super::sha256_bytes(&sector[..body_end]);
        sector[body_end..].copy_from_slice(&digest);
        digest
    }

    fn synthetic_payload(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| seed.wrapping_add((index % 251) as u8))
            .collect()
    }

    fn sb_copy_byte_offset(copy_index: usize) -> usize {
        copy_index * (super::SUPERBLOCK_COPY_SECTORS as usize) * super::SECTOR_SIZE
    }

    #[test]
    fn fresh_store_and_multi_sector_appends_roundtrip_including_exact_boundary() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(120);
        let (mut store, loaded, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        assert_eq!(loaded.headers, vec![headers[0]]);
        assert_eq!(loaded.tip_hash, headers[0].hash());
        assert_eq!(loaded.tip_work, work_of_chain(network, &headers[..1]));

        for &(from, to) in &[(0, 20), (20, 49), (49, 99), (99, 120)] {
            let tip = headers[to];
            let work = work_of_chain(network, &headers[..=to]);
            store
                .commit(
                    from,
                    &headers[..from],
                    &headers[from],
                    &headers[from + 1..=to],
                    tip.hash(),
                    work,
                )
                .unwrap();

            let rebooted = shared.disk().reboot();
            let (_, reloaded, _) = open_sim(rebooted, network).unwrap();
            assert_eq!(reloaded.headers, headers[..=to]);
            assert_eq!(reloaded.tip_hash, tip.hash());
            assert_eq!(reloaded.tip_work, work);
        }
    }

    #[test]
    fn crash_at_every_step_and_torn_byte_during_append_recovers_cleanly() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(120);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();

        let first_work = work_of_chain(network, &headers[..=30]);
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..=30],
                headers[30].hash(),
                first_work,
            )
            .unwrap();

        let before_disk = shared.disk().reboot();
        shared.disk().clear_trace();

        let second_work = work_of_chain(network, &headers[..=120]);
        store
            .commit(
                30,
                &headers[..30],
                &headers[30],
                &headers[31..=120],
                headers[120].hash(),
                second_work,
            )
            .unwrap();

        let ops = shared.disk().ops().to_vec();
        assert!(!ops.is_empty());

        let torn_offsets = [0, 1, 63, 64, 512, 2048, 4063, 4064, 4095, 4096, 5000];
        for (op_index, op) in ops.iter().enumerate() {
            let crashed = super::test_support::SimDisk::apply_recorded_prefix(
                &before_disk,
                &ops,
                op_index,
                None,
            );
            let (_, reloaded, reopened_shared) = open_sim(crashed, network).unwrap();
            assert!(reloaded.headers == headers[..=30] || reloaded.headers == headers[..=120]);
            assert_eq!(
                reopened_shared
                    .disk()
                    .durable_bytes(super::FileId::Headers)
                    .len(),
                (reloaded.headers.len() / super::HEADERS_PER_SECTOR) * super::SECTOR_SIZE
            );

            if matches!(op, super::test_support::RecordedOp::Write { .. }) {
                for &limit in &torn_offsets {
                    let torn = super::test_support::SimDisk::apply_recorded_prefix(
                        &before_disk,
                        &ops,
                        op_index,
                        Some(limit),
                    );
                    let (_, reloaded, reopened_shared) = open_sim(torn, network).unwrap();
                    assert!(
                        reloaded.headers == headers[..=30] || reloaded.headers == headers[..=120]
                    );
                    assert_eq!(
                        reopened_shared
                            .disk()
                            .durable_bytes(super::FileId::Headers)
                            .len(),
                        (reloaded.headers.len() / super::HEADERS_PER_SECTOR) * super::SECTOR_SIZE
                    );
                }
            }
        }
    }

    #[test]
    fn shallow_deep_and_shorter_reorgs_are_atomic_across_every_crash_point() {
        let network = crate::chainparams::Network::Regtest;
        let base_headers = regtest_chain_headers(120);

        let deep_fork_at_10 = {
            let mut branch = base_headers[..=10].to_vec();
            branch.extend(crate::fixtures::branch_on(&base_headers[10], 115));
            branch
        };
        let deep_fork_at_60 = {
            let mut branch = base_headers[..=60].to_vec();
            branch.extend(crate::fixtures::branch_on(&base_headers[60], 65));
            branch
        };
        let deep_shorter_sector_fork = {
            let mut branch = base_headers[..=60].to_vec();
            branch.extend(crate::fixtures::branch_on(&base_headers[60], 20));
            branch
        };
        let shallow_fork_at_105 = {
            let mut branch = base_headers[..=105].to_vec();
            branch.extend(crate::fixtures::branch_on(&base_headers[105], 20));
            branch
        };
        let reset_to_genesis = vec![base_headers[0]];

        for (fork_height, new_chain) in [
            (10, deep_fork_at_10),
            (60, deep_fork_at_60),
            (60, deep_shorter_sector_fork),
            (105, shallow_fork_at_105),
            (0, reset_to_genesis),
        ] {
            let (mut store, _, shared) =
                open_sim(super::test_support::SimDisk::new(), network).unwrap();
            let base_work = work_of_chain(network, &base_headers);
            store
                .commit(
                    0,
                    &[],
                    &base_headers[0],
                    &base_headers[1..],
                    base_headers.last().unwrap().hash(),
                    base_work,
                )
                .unwrap();

            let before_disk = shared.disk().reboot();
            shared.disk().clear_trace();

            let new_work = work_of_chain(network, &new_chain);
            store
                .commit(
                    fork_height,
                    &base_headers[..120],
                    &base_headers[120],
                    &new_chain[fork_height + 1..],
                    new_chain.last().unwrap().hash(),
                    new_work,
                )
                .unwrap();

            let ops = shared.disk().ops().to_vec();
            let torn_offsets = [0, 1, 512, 4064, 4095, 4096];
            for (op_index, op) in ops.iter().enumerate() {
                let crashed = super::test_support::SimDisk::apply_recorded_prefix(
                    &before_disk,
                    &ops,
                    op_index,
                    None,
                );
                let (_, reloaded, reopened_shared) = open_sim(crashed, network).unwrap();
                assert!(reloaded.headers == base_headers || reloaded.headers == new_chain);
                assert!(
                    reopened_shared
                        .disk()
                        .durable_bytes(super::FileId::Reorg)
                        .is_empty()
                );

                if matches!(op, super::test_support::RecordedOp::Write { .. }) {
                    for &limit in &torn_offsets {
                        let torn = super::test_support::SimDisk::apply_recorded_prefix(
                            &before_disk,
                            &ops,
                            op_index,
                            Some(limit),
                        );
                        let (_, reloaded, reopened_shared) = open_sim(torn, network).unwrap();
                        assert!(reloaded.headers == base_headers || reloaded.headers == new_chain);
                        assert!(
                            reopened_shared
                                .disk()
                                .durable_bytes(super::FileId::Reorg)
                                .is_empty()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn mirrored_superblock_survives_bitrot_and_heals_damaged_mirror_on_boot() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(60);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        let w1 = work_of_chain(network, &headers[..=20]);
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..=20],
                headers[20].hash(),
                w1,
            )
            .unwrap();
        let w2 = work_of_chain(network, &headers[..=60]);
        store
            .commit(
                20,
                &headers[..20],
                &headers[20],
                &headers[21..=60],
                headers[60].hash(),
                w2,
            )
            .unwrap();

        let mut damaged_slot1_m0 = shared.disk().reboot();
        damaged_slot1_m0.corrupt_bit(super::FileId::Superblock, sb_copy_byte_offset(2), 0);
        let (_, reloaded, healed_shared) = open_sim(damaged_slot1_m0, network).unwrap();
        assert_eq!(reloaded.headers, headers);

        let mut verify_slot0_untouched = healed_shared.disk().reboot();
        verify_slot0_untouched.corrupt_bit(super::FileId::Superblock, sb_copy_byte_offset(2), 0);
        verify_slot0_untouched.corrupt_bit(super::FileId::Superblock, sb_copy_byte_offset(3), 0);
        let (_, slot0_still_prev, _) = open_sim(verify_slot0_untouched, network).unwrap();
        assert_eq!(slot0_still_prev.headers, headers[..=20]);

        let mut destroy_slot1_m1 = healed_shared.disk().reboot();
        destroy_slot1_m1.corrupt_bit(super::FileId::Superblock, sb_copy_byte_offset(3), 0);
        let (_, reloaded_from_healed, healed_again) = open_sim(destroy_slot1_m1, network).unwrap();
        assert_eq!(reloaded_from_healed.headers, headers);

        let mut verify_slot0_still_untouched = healed_again.disk().reboot();
        verify_slot0_still_untouched.corrupt_bit(
            super::FileId::Superblock,
            sb_copy_byte_offset(2),
            0,
        );
        verify_slot0_still_untouched.corrupt_bit(
            super::FileId::Superblock,
            sb_copy_byte_offset(3),
            0,
        );
        let (_, slot0_prev_after_m1_heal, _) =
            open_sim(verify_slot0_still_untouched, network).unwrap();
        assert_eq!(slot0_prev_after_m1_heal.headers, headers[..=20]);

        let mut destroy_slot1_m0_again = healed_again.disk().reboot();
        destroy_slot1_m0_again.corrupt_bit(super::FileId::Superblock, sb_copy_byte_offset(2), 0);
        let (_, reloaded_from_m1, clean_after_heal) =
            open_sim(destroy_slot1_m0_again, network).unwrap();
        assert_eq!(reloaded_from_m1.headers, headers);

        let (_, clean_reopen, clean_shared) =
            open_sim(clean_after_heal.disk().reboot(), network).unwrap();
        assert_eq!(clean_reopen.headers, headers);
        assert!(!clean_shared.disk().ops().iter().any(|op| matches!(
            op,
            super::test_support::RecordedOp::Write { .. }
                | super::test_support::RecordedOp::Truncate { .. }
        )));

        let mut damaged_slot0_m0 = shared.disk().reboot();
        damaged_slot0_m0.corrupt_bit(super::FileId::Superblock, sb_copy_byte_offset(2), 0);
        damaged_slot0_m0.corrupt_bit(super::FileId::Superblock, sb_copy_byte_offset(3), 0);
        damaged_slot0_m0.corrupt_bit(super::FileId::Superblock, sb_copy_byte_offset(0), 0);
        let (_, fell_back_healed, slot0_healed) = open_sim(damaged_slot0_m0, network).unwrap();
        assert_eq!(fell_back_healed.headers, headers[..=20]);
        let mut destroy_slot0_m1 = slot0_healed.disk().reboot();
        destroy_slot0_m1.corrupt_bit(super::FileId::Superblock, sb_copy_byte_offset(1), 0);
        let (_, from_healed_slot0, _) = open_sim(destroy_slot0_m1, network).unwrap();
        assert_eq!(from_healed_slot0.headers, headers[..=20]);
    }

    #[test]
    fn misdirected_writes_wrong_network_and_corruption_are_rejected() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(110);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        let work = work_of_chain(network, &headers);
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work,
            )
            .unwrap();
        let clean = shared.disk().reboot();

        assert_eq!(
            open_sim(clean.clone(), crate::chainparams::Network::Testnet4).unwrap_err(),
            super::OpenError::WrongNetwork {
                expected: crate::chainparams::Network::Testnet4,
                found: network.magic(),
            }
        );

        let mut misdirected_sb = clean.clone();
        misdirected_sb.copy_sector(super::FileId::Superblock, 0, super::SUPERBLOCK_COPY_SECTORS);
        misdirected_sb.corrupt_bit(super::FileId::Superblock, 0, 0);
        let (_, fell_back, _) = open_sim(misdirected_sb, network).unwrap();
        assert_eq!(fell_back.headers.len(), 1);

        let mut io_fail_on_sb = clean.clone();
        io_fail_on_sb.set_fail_once_at(0, std::io::ErrorKind::PermissionDenied);
        let io_err = open_sim(io_fail_on_sb, network).unwrap_err();
        assert!(matches!(
            io_err,
            super::OpenError::Io(ref err)
                if err.file == super::FileId::Superblock
                    && err.operation == super::Operation::Read
                    && err.kind() == std::io::ErrorKind::PermissionDenied
        ));
        assert!(io_err.to_string().contains("superblock read:"), "{io_err}");

        let mut misdirected_hdr = clean.clone();
        misdirected_hdr.copy_sector(super::FileId::Headers, 0, 1);
        assert_eq!(
            open_sim(misdirected_hdr, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::HeaderSector)
        );

        let mut truncated_hdr = clean.clone();
        truncated_hdr
            .durable_bytes_mut(super::FileId::Headers)
            .truncate(super::SECTOR_SIZE);
        assert_eq!(
            open_sim(truncated_hdr, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::HeadersTruncated)
        );

        let mut non_empty_without_sb = super::test_support::SimDisk::new();
        non_empty_without_sb
            .durable_bytes_mut(super::FileId::BlockMeta)
            .extend_from_slice(&[0u8; 64]);
        assert_eq!(
            open_sim(non_empty_without_sb, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::Superblock)
        );

        let mut all_corrupt = clean.clone();
        for copy in 0..super::SUPERBLOCK_COPIES_COUNT {
            all_corrupt.corrupt_bit(super::FileId::Superblock, sb_copy_byte_offset(copy), 0);
        }
        assert_eq!(
            open_sim(all_corrupt, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::Superblock)
        );

        let mut old_format = clean.clone();
        for copy in 0..super::SUPERBLOCK_COPIES_COUNT {
            let offset = sb_copy_byte_offset(copy);
            let bytes = old_format.durable_bytes_mut(super::FileId::Superblock);
            if bytes.len() >= offset + super::SECTOR_SIZE {
                let sector = &mut bytes[offset..offset + super::SECTOR_SIZE];
                if sector[0..4] == super::SUPERBLOCK_MAGIC {
                    sector[4..8].copy_from_slice(&1u32.to_le_bytes());
                    resign_superblock_meta(sector);
                }
            }
        }
        let old_err = open_sim(old_format, network).unwrap_err();
        assert_eq!(
            old_err,
            super::OpenError::UnsupportedFormatVersion {
                expected: super::FORMAT_VERSION,
                found: 1,
            }
        );
        assert_eq!(
            old_err.to_string(),
            format!(
                "data directory has format version 1, expected {}",
                super::FORMAT_VERSION
            )
        );

        let mut future_format = clean.clone();
        for copy in 0..super::SUPERBLOCK_COPIES_COUNT {
            let offset = sb_copy_byte_offset(copy);
            let bytes = future_format.durable_bytes_mut(super::FileId::Superblock);
            if bytes.len() >= offset + super::SECTOR_SIZE {
                let sector = &mut bytes[offset..offset + super::SECTOR_SIZE];
                if sector[0..4] == super::SUPERBLOCK_MAGIC {
                    sector[4..8].copy_from_slice(&(super::FORMAT_VERSION + 1).to_le_bytes());
                    resign_superblock_meta(sector);
                }
            }
        }
        assert_eq!(
            open_sim(future_format, network).unwrap_err(),
            super::OpenError::UnsupportedFormatVersion {
                expected: super::FORMAT_VERSION,
                found: super::FORMAT_VERSION + 1,
            }
        );
    }

    #[test]
    fn decode_superblock_header_and_block_meta_reject_every_malformed_field() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(105);
        let work = work_of_chain(network, &headers);
        let (sector0, digest0) = super::encode_chained_rows(network, 0, [0; 32], &headers[..50]);
        let (sector1, digest1) = super::encode_chained_rows(network, 1, digest0, &headers[50..100]);

        let valid_meta_row = super::BlockMeta {
            blk_segment: 0,
            blk_sector: 0,
            blk_len: 200,
            undo_segment: 0,
            undo_sector: 0,
            undo_len: 64,
            first_tx_num: 0,
            tx_count: 1,
            out_count: 1,
            first_out_num: 0,
            blk_digest: [0x11; 32],
            undo_digest: [0x22; 32],
        };
        let meta_rows = vec![valid_meta_row; super::BLOCK_METAS_PER_SECTOR];
        let (msector0, mdigest0) = super::encode_chained_rows(network, 0, [0; 32], &meta_rows);
        let (msector1, mdigest1) = super::encode_chained_rows(network, 1, mdigest0, &meta_rows);

        let valid_sb = super::Superblock {
            state: super::SuperblockState::Clean {
                sequence: super::SuperblockSequence::new(2).unwrap(),
            },
            header_count: 106,
            full_sectors: 2,
            last_sector_digest: digest1,
            tip_hash: *headers[105].hash().as_byte_array(),
            tip_work: work,
            tail: headers[100..].to_vec(),
            blocks: super::BlockCursor {
                height: 63,
                blk_active_segment: 1,
                blk_active_sectors: 3,
                undo_active_segment: 1,
                undo_active_sectors: 2,
                meta_full_sectors: 2,
                meta_last_digest: mdigest1,
                next_tx_num: 63,
                next_out_num: 63,
            },
            block_meta_tail: vec![valid_meta_row],
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let valid_quad = super::encode_superblock(network, 2, &valid_sb);
        assert!(matches!(
            super::decode_superblock(network, 2, &valid_quad),
            super::DecodedSuperblock::Valid(_)
        ));
        let [
            valid_meta,
            valid_tail,
            valid_mtail,
            valid_ftail,
            valid_txpos_mtail,
            valid_txpos_dtail,
            valid_txpos_datatail,
            valid_txid_mtail,
        ] = valid_quad;

        let make_sectors = |meta: super::Sector, tail: super::Sector, mtail: super::Sector| {
            [
                meta,
                tail,
                mtail,
                valid_ftail,
                valid_txpos_mtail,
                valid_txpos_dtail,
                valid_txpos_datatail,
                valid_txid_mtail,
            ]
        };

        let check_corrupt = |meta: super::Sector, tail: super::Sector, mtail: super::Sector| {
            assert!(matches!(
                super::decode_superblock(network, 2, &make_sectors(meta, tail, mtail)),
                super::DecodedSuperblock::Corrupt
            ));
        };

        let mut bad = valid_meta;
        bad.0[0] ^= 1;
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad = valid_meta;
        bad.0[4..8].copy_from_slice(&1u32.to_le_bytes());
        check_corrupt(bad, valid_tail, valid_mtail);
        resign_superblock_meta(&mut bad.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &make_sectors(bad, valid_tail, valid_mtail)),
            super::DecodedSuperblock::UnsupportedVersion(1)
        ));

        let mut bad = valid_meta;
        bad.0[260] = 1;
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad = valid_meta;
        bad.0[super::SUPERBLOCK_USED_SIZE] = 1;
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad = valid_meta;
        bad.0[16..24].copy_from_slice(&0u64.to_le_bytes());
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut at_max_clean = valid_meta;
        at_max_clean.0[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        resign_superblock_meta(&mut at_max_clean.0);
        assert!(matches!(
            super::decode_superblock(
                network,
                2,
                &make_sectors(at_max_clean, valid_tail, valid_mtail),
            ),
            super::DecodedSuperblock::Valid(_)
        ));

        let pending_sb = super::Superblock {
            state: super::SuperblockState::Pending(super::PendingReorg {
                sequence: super::PendingSuperblockSequence::new(u64::MAX - 1).unwrap(),
                start_sector: 0,
                sector_count: 2,
                staging_digest: digest1,
            }),
            ..valid_sb.clone()
        };
        let pending_sectors = super::encode_superblock(network, 2, &pending_sb);
        assert!(matches!(
            super::decode_superblock(network, 2, &pending_sectors),
            super::DecodedSuperblock::Valid(_)
        ));
        let mut pending_at_max = pending_sectors[0];
        pending_at_max.0[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        resign_superblock_meta(&mut pending_at_max.0);
        check_corrupt(pending_at_max, pending_sectors[1], pending_sectors[2]);

        let mut bad = valid_meta;
        bad.0[24..32].copy_from_slice(&0u64.to_le_bytes());
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let zero_tail = super::Sector::ZERO;
        let zero_tail_digest = super::sha256_bytes(zero_tail.as_bytes());
        let make_count_meta = |count: u64| {
            let mut meta = valid_meta;
            meta.0[24..32].copy_from_slice(&count.to_le_bytes());
            meta.0[32..40]
                .copy_from_slice(&(count / super::HEADERS_PER_SECTOR as u64).to_le_bytes());
            meta.0[40..44].copy_from_slice(
                &((count % super::HEADERS_PER_SECTOR as u64) as u32).to_le_bytes(),
            );
            meta.0[144..176].copy_from_slice(&zero_tail_digest);
            resign_superblock_meta(&mut meta.0);
            meta
        };
        assert!(matches!(
            super::decode_superblock(
                network,
                2,
                &make_sectors(
                    make_count_meta(super::HEADER_COUNT_MAX),
                    zero_tail,
                    valid_mtail,
                ),
            ),
            super::DecodedSuperblock::Valid(_)
        ));
        check_corrupt(
            make_count_meta(super::HEADER_COUNT_MAX + 50),
            zero_tail,
            valid_mtail,
        );
        check_corrupt(
            make_count_meta(super::HEADER_COUNT_MAX + 100),
            zero_tail,
            valid_mtail,
        );

        let mut bad = valid_meta;
        bad.0[32..40].copy_from_slice(&1u64.to_le_bytes());
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad = valid_meta;
        bad.0[40..44].copy_from_slice(&5u32.to_le_bytes());
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad = valid_meta;
        bad.0[224..232].copy_from_slice(&106u64.to_le_bytes());
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad = valid_meta;
        bad.0[248..256].copy_from_slice(&1u64.to_le_bytes());
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad = valid_meta;
        bad.0[256..260].copy_from_slice(&2u32.to_le_bytes());
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        for &(offset, val) in &[(236usize, 0u32), (244, 0)] {
            let mut bad = valid_meta;
            bad.0[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
            resign_superblock_meta(&mut bad.0);
            check_corrupt(bad, valid_tail, valid_mtail);
        }
        for &(offset, val) in &[
            (264usize, 62u64),
            (272, 62),
            (272, crate::utxo_forest::OUT_NUM_COUNT_MAX + 1),
        ] {
            let mut bad = valid_meta;
            bad.0[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
            resign_superblock_meta(&mut bad.0);
            check_corrupt(bad, valid_tail, valid_mtail);
        }
        let mut at_max_out = valid_meta;
        at_max_out.0[272..280]
            .copy_from_slice(&crate::utxo_forest::OUT_NUM_COUNT_MAX.to_le_bytes());
        resign_superblock_meta(&mut at_max_out.0);
        assert!(matches!(
            super::decode_superblock(
                network,
                2,
                &make_sectors(at_max_out, valid_tail, valid_mtail)
            ),
            super::DecodedSuperblock::Valid(_)
        ));

        let genesis_sb = super::Superblock {
            state: super::SuperblockState::Clean {
                sequence: super::SuperblockSequence::INITIAL,
            },
            header_count: 1,
            full_sectors: 0,
            last_sector_digest: [0; 32],
            tip_hash: *headers[0].hash().as_byte_array(),
            tip_work: work_of_chain(network, &headers[..1]),
            tail: vec![headers[0]],
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let genesis_sectors = super::encode_superblock(network, 0, &genesis_sb);
        for &offset in &[48usize, 280, 232, 236, 240, 244, 264, 272] {
            let mut bad_g = genesis_sectors;
            bad_g[0].0[offset] = 1;
            resign_superblock_meta(&mut bad_g[0].0);
            assert!(matches!(
                super::decode_superblock(network, 0, &bad_g),
                super::DecodedSuperblock::Corrupt
            ));
        }

        for &(offset, val) in &[(176usize, 1u64), (184, 1)] {
            let mut bad = valid_meta;
            bad.0[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
            resign_superblock_meta(&mut bad.0);
            check_corrupt(bad, valid_tail, valid_mtail);
        }
        let mut bad = valid_meta;
        bad.0[192] = 1;
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad = valid_meta;
        bad.0[44..48].copy_from_slice(&99u32.to_le_bytes());
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad = valid_meta;
        bad.0[44..48].copy_from_slice(&super::SUPERBLOCK_FLAG_PENDING_REORG.to_le_bytes());
        bad.0[192..224].copy_from_slice(&digest1);
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad = valid_meta;
        bad.0[44..48].copy_from_slice(&super::SUPERBLOCK_FLAG_PENDING_REORG.to_le_bytes());
        bad.0[176..184].copy_from_slice(&1u64.to_le_bytes());
        bad.0[184..192].copy_from_slice(&2u64.to_le_bytes());
        bad.0[192..224].copy_from_slice(&digest1);
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad = valid_meta;
        bad.0[44..48].copy_from_slice(&super::SUPERBLOCK_FLAG_PENDING_REORG.to_le_bytes());
        bad.0[176..184].copy_from_slice(&0u64.to_le_bytes());
        bad.0[184..192].copy_from_slice(&2u64.to_le_bytes());
        bad.0[192..224].copy_from_slice(&digest0);
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, valid_tail, valid_mtail);

        let mut bad_tail_pad = valid_tail;
        bad_tail_pad.0[super::SECTOR_SIZE - 1] = 1;
        let mut meta_for_bad_pad = valid_meta;
        meta_for_bad_pad.0[144..176].copy_from_slice(&super::sha256_bytes(bad_tail_pad.as_bytes()));
        resign_superblock_meta(&mut meta_for_bad_pad.0);
        check_corrupt(meta_for_bad_pad, bad_tail_pad, valid_mtail);

        let mut bad_tail_digest = valid_tail;
        bad_tail_digest.0[0] ^= 1;
        check_corrupt(valid_meta, bad_tail_digest, valid_mtail);

        let mut bad_tip = valid_meta;
        bad_tip.0[80] ^= 1;
        resign_superblock_meta(&mut bad_tip.0);
        check_corrupt(bad_tip, valid_tail, valid_mtail);

        let mut bad_mtail_digest = valid_mtail;
        bad_mtail_digest.0[0] ^= 1;
        check_corrupt(valid_meta, valid_tail, bad_mtail_digest);

        let mut bad_mtail_pad = valid_mtail;
        bad_mtail_pad.0[super::SECTOR_SIZE - 1] = 1;
        let mut meta_for_bad_mpad = valid_meta;
        meta_for_bad_mpad.0[312..344]
            .copy_from_slice(&super::sha256_bytes(bad_mtail_pad.as_bytes()));
        resign_superblock_meta(&mut meta_for_bad_mpad.0);
        check_corrupt(meta_for_bad_mpad, valid_tail, bad_mtail_pad);

        let mut row_bytes = [0u8; super::BLOCK_META_ROW_SIZE];
        valid_meta_row.encode_into(&mut row_bytes);
        assert_eq!(super::BlockMeta::decode(&row_bytes), Some(valid_meta_row));
        for (offset, val) in [
            (8usize, 80u32),
            (8, (crate::transaction::BLOCK_WEIGHT_MAX as u32) + 1),
            (20, super::UNDO_RAW_SIZE_MIN - 1),
            (20, (super::UNDO_RAW_SIZE_MAX as u32) + 1),
            (32, 0),
            (32, (crate::block::BLOCK_TRANSACTIONS_COUNT_MAX as u32) + 1),
            (36, 0),
            (36, (crate::transaction::TX_OUTPUTS_COUNT_MAX as u32) + 1),
            (4, u32::MAX),
            (16, u32::MAX),
        ] {
            let mut bad_row = row_bytes;
            bad_row[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
            assert_eq!(super::BlockMeta::decode(&bad_row), None);
        }
        for (offset, val) in [
            (24usize, u64::MAX),
            (40, u64::MAX),
            (40, crate::utxo_forest::OUT_NUM_COUNT_MAX),
        ] {
            let mut bad_row = row_bytes;
            bad_row[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
            assert_eq!(super::BlockMeta::decode(&bad_row), None);
        }
        let mut max_out_row = row_bytes;
        max_out_row[40..48].copy_from_slice(&crate::utxo_forest::OUT_NUM_MAX.to_le_bytes());
        assert_eq!(
            super::BlockMeta::decode(&max_out_row),
            Some(super::BlockMeta {
                first_out_num: crate::utxo_forest::OUT_NUM_MAX,
                ..valid_meta_row
            })
        );
        let mut bad_row_pad = row_bytes;
        bad_row_pad[112] = 1;
        assert_eq!(super::BlockMeta::decode(&bad_row_pad), None);

        let mut out = Vec::<crate::block::BlockHeader>::new();
        assert_eq!(
            super::decode_chained_rows(network, 0, [0; 32], &sector0, &mut out),
            Some(digest0)
        );
        assert_eq!(
            super::decode_chained_rows(network, 1, digest0, &sector1, &mut out),
            Some(digest1)
        );
        for mutate in [
            |s: &mut [u8]| s[0] ^= 1,
            |s: &mut [u8]| {
                s[4..8].copy_from_slice(&1u32.to_le_bytes());
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[8..12].copy_from_slice(&crate::chainparams::Network::Mainnet.magic());
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[12..16].copy_from_slice(&49u32.to_le_bytes());
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[56] = 1;
                resign_sector(s);
            },
            |s: &mut [u8]| s[super::SECTOR_SIZE - 1] ^= 1,
        ] {
            let mut bad_hdr = sector1;
            mutate(&mut bad_hdr.0);
            assert_eq!(
                super::decode_chained_rows(network, 1, digest0, &bad_hdr, &mut out),
                None
            );
        }

        let mut mout = Vec::<super::BlockMeta>::new();
        assert_eq!(
            super::decode_chained_rows(network, 0, [0; 32], &msector0, &mut mout),
            Some(mdigest0)
        );
        assert_eq!(
            super::decode_chained_rows(network, 1, mdigest0, &msector1, &mut mout),
            Some(mdigest1)
        );
        for mutate in [
            |s: &mut [u8]| s[0] ^= 1,
            |s: &mut [u8]| {
                s[4..8].copy_from_slice(&1u32.to_le_bytes());
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[8..12].copy_from_slice(&crate::chainparams::Network::Mainnet.magic());
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[12..16].copy_from_slice(&30u32.to_le_bytes());
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[16..24].copy_from_slice(&9u64.to_le_bytes());
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[24] ^= 1;
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[56] = 1;
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[super::HEADER_SECTOR_HEADER_SIZE
                    + super::BLOCK_METAS_PER_SECTOR * super::BLOCK_META_ROW_SIZE] = 1;
                resign_sector(s);
            },
            |s: &mut [u8]| s[super::SECTOR_SIZE - 1] ^= 1,
        ] {
            let mut bad_m = msector1;
            mutate(&mut bad_m.0);
            assert_eq!(
                super::decode_chained_rows(network, 1, mdigest0, &bad_m, &mut mout),
                None
            );
        }

        assert_eq!(
            super::parse_segment_file_name(super::SegmentKind::Block, "blk00007.dat"),
            Some(7)
        );
        assert_eq!(
            super::parse_segment_file_name(super::SegmentKind::Block, "blk100000.dat"),
            Some(100_000)
        );
        assert_eq!(
            super::parse_segment_file_name(super::SegmentKind::Block, "blk4294967295.dat"),
            Some(u32::MAX)
        );
        assert_eq!(
            super::parse_segment_file_name(super::SegmentKind::Undo, "rev00042.dat"),
            Some(42)
        );
        for bad_name in [
            "rev00000.dat",
            "blk0000.dat",
            "blk000000.dat",
            "blk010000.dat",
            "blk4294967296.dat",
            "blk0000a.dat",
            "blk00000.tmp",
        ] {
            assert_eq!(
                super::parse_segment_file_name(super::SegmentKind::Block, bad_name),
                None
            );
        }

        assert!(super::segment_follows(0, 0, 0, 0));
        assert!(!super::segment_follows(0, 0, 1, 0));
        assert!(!super::segment_follows(0, 0, 0, 1));
        assert!(super::segment_follows(0, 2, 0, 2));
        assert!(super::segment_follows(0, 2, 1, 0));
        assert!(!super::segment_follows(0, 2, 1, 1));
        assert!(!super::segment_follows(0, 2, 2, 0));
        assert!(!super::segment_follows(u32::MAX, 1, 0, 0));

        let min_meta = super::BlockMeta {
            blk_segment: 0,
            blk_sector: 0,
            blk_len: super::BLOCK_RAW_SIZE_MIN,
            undo_segment: 0,
            undo_sector: 0,
            undo_len: super::UNDO_RAW_SIZE_MIN,
            first_tx_num: 0,
            tx_count: 1,
            out_count: 1,
            first_out_num: 0,
            blk_digest: [0x11; 32],
            undo_digest: [0x22; 32],
        };
        let mut row = [0u8; super::BLOCK_META_ROW_SIZE];
        min_meta.encode_into(&mut row);
        assert_eq!(super::BlockMeta::decode(&row), Some(min_meta));

        let max_meta = super::BlockMeta {
            blk_len: crate::transaction::BLOCK_WEIGHT_MAX as u32,
            undo_len: super::UNDO_RAW_SIZE_MAX as u32,
            tx_count: crate::block::BLOCK_TRANSACTIONS_COUNT_MAX as u32,
            out_count: crate::transaction::TX_OUTPUTS_COUNT_MAX as u32,
            ..min_meta
        };
        max_meta.encode_into(&mut row);
        assert_eq!(super::BlockMeta::decode(&row), Some(max_meta));

        assert_eq!(super::next_segment_slot(0, 0, 5, 4), (0, 0));
        assert_eq!(super::next_segment_slot(0, 2, 1, 4), (0, 2));
        assert_eq!(super::next_segment_slot(0, 2, 2, 4), (0, 2));
        assert_eq!(super::next_segment_slot(0, 3, 2, 4), (1, 0));
        assert_eq!(super::next_segment_slot(2, 3, 2, 4), (3, 0));

        for orphan in [
            super::FileId::Superblock,
            super::FileId::Headers,
            super::FileId::Reorg,
            super::FileId::BlockMeta,
            super::FileId::FilterMeta,
            super::FileId::BlockSegment(0),
            super::FileId::UndoSegment(0),
            super::FileId::FilterSegment(0),
        ] {
            let mut disk = super::test_support::SimDisk::new();
            disk.durable_bytes_mut(orphan)
                .resize(super::SECTOR_SIZE, 0xAA);
            assert_eq!(
                open_sim(disk, network).unwrap_err(),
                super::OpenError::Corrupt(super::CorruptReason::Superblock)
            );
        }
    }

    #[test]
    fn multi_segment_blocks_undo_block_meta_and_ranged_reads_roundtrip_and_survive_crashes() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(45);
        let (mut store, _, shared) =
            open_sim_limit(super::test_support::SimDisk::new(), network, 4).unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers[45].hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();

        let payloads: Vec<(Vec<u8>, Vec<u8>, u32, u32)> = (1..=40)
            .map(|height| {
                let blk_len = if height % 7 == 0 {
                    9_100
                } else if height % 3 == 0 {
                    4_500
                } else {
                    250 + height * 13
                };
                let undo_len = if height % 5 == 0 {
                    4_300
                } else {
                    80 + height * 3
                };
                (
                    synthetic_payload(height as u8, blk_len),
                    synthetic_payload((height as u8).wrapping_add(100), undo_len),
                    (height % 4 + 1) as u32,
                    (height % 6 + 1) as u32,
                )
            })
            .collect();

        let batch1: Vec<_> = payloads[..29]
            .iter()
            .map(|(b, u, t, o)| super::BlockRecord {
                raw_block: b,
                raw_undo: u,
                tx_count: *t,
                out_count: *o,
            })
            .collect();
        store.append_blocks(&batch1).unwrap();
        assert_eq!(store.blocks_height(), 29);

        let before_batch2 = shared.disk().reboot();
        shared.disk().clear_trace();

        let batch2: Vec<_> = payloads[29..36]
            .iter()
            .map(|(b, u, t, o)| super::BlockRecord {
                raw_block: b,
                raw_undo: u,
                tx_count: *t,
                out_count: *o,
            })
            .collect();
        store.append_blocks(&batch2).unwrap();
        assert_eq!(store.blocks_height(), 36);
        let ops = shared.disk().ops().to_vec();

        let (reopened, _, _) = open_sim_limit(shared.disk().reboot(), network, 4).unwrap();
        assert_eq!(reopened.blocks_height(), 36);
        let mut expected_tx = 0u64;
        let mut expected_out = 0u64;
        for (index, (raw_blk, raw_undo, tx_count, out_count)) in payloads[..36].iter().enumerate() {
            let h = std::num::NonZeroUsize::new(index + 1).unwrap();
            let meta = reopened.block_meta(h).unwrap();
            assert_eq!(meta.first_tx_num, expected_tx);
            assert_eq!(meta.tx_count, *tx_count);
            assert_eq!(meta.first_out_num, expected_out);
            assert_eq!(meta.out_count, *out_count);
            expected_tx += u64::from(*tx_count);
            expected_out += u64::from(*out_count);

            assert_eq!(reopened.read_block(h).unwrap(), *raw_blk);
            assert_eq!(reopened.read_undo(h).unwrap(), *raw_undo);

            assert_eq!(reopened.read_block_part(h, 0, 0).unwrap(), Vec::<u8>::new());
            assert_eq!(
                reopened.read_block_part(h, 0, 80).unwrap(),
                raw_blk[..80].to_vec()
            );
            if raw_blk.len() > 8_500 {
                assert_eq!(
                    reopened.read_block_part(h, 3_900, 4_500).unwrap(),
                    raw_blk[3_900..8_400].to_vec()
                );
            }
            assert_eq!(
                reopened.read_block_part(h, raw_blk.len() as u32, 1),
                Err(super::ReadBlockError::Corrupt)
            );
            assert_eq!(
                reopened.read_block_part(h, u32::MAX, 1),
                Err(super::ReadBlockError::Corrupt)
            );
        }

        let torn_offsets = [0, 512, 4095];
        for (op_index, op) in ops.iter().enumerate() {
            let crashed = super::test_support::SimDisk::apply_recorded_prefix(
                &before_batch2,
                &ops,
                op_index,
                None,
            );
            let (recovered, _, _) = open_sim_limit(crashed, network, 4).unwrap();
            assert!(recovered.blocks_height() == 29 || recovered.blocks_height() == 36);
            if matches!(op, super::test_support::RecordedOp::Write { .. }) {
                for &limit in &torn_offsets {
                    let torn = super::test_support::SimDisk::apply_recorded_prefix(
                        &before_batch2,
                        &ops,
                        op_index,
                        Some(limit),
                    );
                    let (recovered, _, _) = open_sim_limit(torn, network, 4).unwrap();
                    assert!(recovered.blocks_height() == 29 || recovered.blocks_height() == 36);
                }
            }
        }

        let mut corrupt_payload_disk = shared.disk().reboot();
        corrupt_payload_disk.corrupt_bit(super::FileId::BlockSegment(0), 10, 0);
        let (corrupt_store, _, _) = open_sim_limit(corrupt_payload_disk, network, 4).unwrap();
        assert_eq!(
            corrupt_store.read_block(std::num::NonZeroUsize::new(1).unwrap()),
            Err(super::ReadBlockError::Corrupt)
        );

        let mut corrupt_pad_disk = shared.disk().reboot();
        corrupt_pad_disk.corrupt_bit(super::FileId::BlockSegment(0), super::SECTOR_SIZE - 1, 0);
        let (corrupt_pad_store, _, _) = open_sim_limit(corrupt_pad_disk, network, 4).unwrap();
        assert_eq!(
            corrupt_pad_store.read_block(std::num::NonZeroUsize::new(1).unwrap()),
            Err(super::ReadBlockError::Corrupt)
        );

        let mut truncated_meta_disk = shared.disk().reboot();
        truncated_meta_disk
            .durable_bytes_mut(super::FileId::BlockMeta)
            .clear();
        assert_eq!(
            open_sim_limit(truncated_meta_disk, network, 4).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::BlockMetaTruncated)
        );

        let mut corrupt_meta_disk = shared.disk().reboot();
        corrupt_meta_disk.corrupt_bit(super::FileId::BlockMeta, 100, 0);
        assert_eq!(
            open_sim_limit(corrupt_meta_disk, network, 4).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::BlockMetaSector)
        );

        let mut truncated_blk_disk = shared.disk().reboot();
        truncated_blk_disk
            .durable_bytes_mut(super::FileId::BlockSegment(0))
            .clear();
        let (truncated_blk_store, _, _) = open_sim_limit(truncated_blk_disk, network, 4).unwrap();
        assert_eq!(
            truncated_blk_store.read_block(std::num::NonZeroUsize::new(1).unwrap()),
            Err(super::ReadBlockError::Corrupt)
        );
        assert_eq!(
            truncated_blk_store.read_block_part(std::num::NonZeroUsize::new(1).unwrap(), 0, 80),
            Err(super::ReadBlockError::Corrupt)
        );

        let (io_err_store, _, io_err_shared) =
            open_sim_limit(shared.disk().reboot(), network, 4).unwrap();
        io_err_shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            io_err_store.block_meta(std::num::NonZeroUsize::new(1).unwrap()),
            Err(super::ReadBlockError::Io(_))
        ));
        io_err_shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            io_err_store.read_block(std::num::NonZeroUsize::new(36).unwrap()),
            Err(super::ReadBlockError::Io(_))
        ));
        io_err_shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            io_err_store.read_block_part(std::num::NonZeroUsize::new(36).unwrap(), 0, 80),
            Err(super::ReadBlockError::Io(_))
        ));
        io_err_shared.disk().clear_fail();
        io_err_shared
            .disk()
            .durable_bytes_mut(super::FileId::BlockMeta)
            .clear();
        assert_eq!(
            io_err_store.block_meta(std::num::NonZeroUsize::new(1).unwrap()),
            Err(super::ReadBlockError::Corrupt)
        );

        let last_before_tail = store
            .block_meta(std::num::NonZeroUsize::new(36).unwrap())
            .unwrap();
        let mut torn_tail_disk = shared.disk().reboot();
        let meta_committed_len = torn_tail_disk.durable_bytes(super::FileId::BlockMeta).len();
        let blk_committed_len = torn_tail_disk
            .durable_bytes(super::FileId::BlockSegment(last_before_tail.blk_segment))
            .len();
        let undo_committed_len = torn_tail_disk
            .durable_bytes(super::FileId::UndoSegment(last_before_tail.undo_segment))
            .len();
        torn_tail_disk
            .durable_bytes_mut(super::FileId::BlockMeta)
            .extend_from_slice(&[0xEE; super::SECTOR_SIZE]);
        torn_tail_disk
            .durable_bytes_mut(super::FileId::BlockSegment(last_before_tail.blk_segment))
            .extend_from_slice(&[0xEE; super::SECTOR_SIZE]);
        torn_tail_disk
            .durable_bytes_mut(super::FileId::UndoSegment(last_before_tail.undo_segment))
            .extend_from_slice(&[0xEE; super::SECTOR_SIZE]);
        let (_, _, healed_tail_shared) = open_sim_limit(torn_tail_disk, network, 4).unwrap();
        assert_eq!(
            healed_tail_shared
                .disk()
                .durable_bytes(super::FileId::BlockMeta)
                .len(),
            meta_committed_len
        );
        assert_eq!(
            healed_tail_shared
                .disk()
                .durable_bytes(super::FileId::BlockSegment(last_before_tail.blk_segment))
                .len(),
            blk_committed_len
        );
        assert_eq!(
            healed_tail_shared
                .disk()
                .durable_bytes(super::FileId::UndoSegment(last_before_tail.undo_segment))
                .len(),
            undo_committed_len
        );

        let (mut part_store, _, _) = open_sim_limit(shared.disk().reboot(), network, 4).unwrap();
        let exact_sector_block = synthetic_payload(0x71, super::SECTOR_SIZE);
        let two_sector_block = synthetic_payload(0x72, super::SECTOR_SIZE + 1_200);
        let small_undo = synthetic_payload(0x73, 64);
        part_store
            .append_blocks(&[super::BlockRecord {
                raw_block: &exact_sector_block,
                raw_undo: &small_undo,
                tx_count: 1,
                out_count: 1,
            }])
            .unwrap();
        let exact_h = std::num::NonZeroUsize::new(37).unwrap();
        assert_eq!(
            part_store
                .read_block_part(exact_h, 0, super::SECTOR_SIZE as u32)
                .unwrap(),
            exact_sector_block
        );
        part_store
            .append_blocks(&[super::BlockRecord {
                raw_block: &two_sector_block,
                raw_undo: &small_undo,
                tx_count: 1,
                out_count: 1,
            }])
            .unwrap();
        let two_h = std::num::NonZeroUsize::new(38).unwrap();
        assert_eq!(
            part_store
                .read_block_part(two_h, (super::SECTOR_SIZE + 100) as u32, 300)
                .unwrap(),
            two_sector_block[super::SECTOR_SIZE + 100..super::SECTOR_SIZE + 400].to_vec()
        );

        store.truncate_blocks_to(36).unwrap();
        shared.disk().clear_trace();
        store.truncate_blocks_to(33).unwrap();
        assert_eq!(store.blocks_height(), 33);
        assert!(!shared.disk().ops().iter().any(|op| matches!(
            op,
            super::test_support::RecordedOp::Truncate {
                file: super::FileId::BlockMeta,
                ..
            }
        )));

        store.truncate_blocks_to(21).unwrap();
        assert_eq!(
            shared.disk().durable_bytes(super::FileId::BlockMeta).len(),
            0
        );
        let meta_21 = store
            .block_meta(std::num::NonZeroUsize::new(21).unwrap())
            .unwrap();
        assert!(meta_21.blk_end_sector() >= 3);
        assert_eq!(
            shared
                .disk()
                .durable_bytes(super::FileId::BlockSegment(meta_21.blk_segment))
                .len(),
            (meta_21.blk_end_sector() as usize) * super::SECTOR_SIZE
        );
        assert_eq!(
            store
                .read_block(std::num::NonZeroUsize::new(21).unwrap())
                .unwrap(),
            payloads[20].0
        );

        store.truncate_blocks_to(20).unwrap();
        assert_eq!(store.blocks_height(), 20);
        let (mut after_trunc, _, trunc_shared) =
            open_sim_limit(shared.disk().reboot(), network, 4).unwrap();
        assert_eq!(after_trunc.blocks_height(), 20);
        let last_kept_meta = after_trunc
            .block_meta(std::num::NonZeroUsize::new(20).unwrap())
            .unwrap();
        assert!(last_kept_meta.undo_end_sector() >= 2);
        assert_eq!(
            trunc_shared
                .disk()
                .durable_bytes(super::FileId::BlockSegment(last_kept_meta.blk_segment))
                .len(),
            (last_kept_meta.blk_end_sector() as usize) * super::SECTOR_SIZE
        );
        assert_eq!(
            trunc_shared
                .disk()
                .durable_bytes(super::FileId::UndoSegment(last_kept_meta.undo_segment))
                .len(),
            (last_kept_meta.undo_end_sector() as usize) * super::SECTOR_SIZE
        );
        assert_eq!(
            after_trunc
                .read_block(std::num::NonZeroUsize::new(20).unwrap())
                .unwrap(),
            payloads[19].0
        );
        assert_eq!(
            after_trunc
                .read_undo(std::num::NonZeroUsize::new(20).unwrap())
                .unwrap(),
            payloads[19].1
        );
        assert!(
            trunc_shared
                .disk()
                .segment_ids(super::SegmentKind::Block)
                .into_iter()
                .all(|id| id <= last_kept_meta.blk_segment)
        );
        after_trunc
            .append_blocks(&[super::BlockRecord {
                raw_block: &payloads[20].0,
                raw_undo: &payloads[20].1,
                tx_count: payloads[20].2,
                out_count: payloads[20].3,
            }])
            .unwrap();
        assert_eq!(
            after_trunc
                .read_block(std::num::NonZeroUsize::new(20).unwrap())
                .unwrap(),
            payloads[19].0
        );
        let meta_21_after = after_trunc
            .block_meta(std::num::NonZeroUsize::new(21).unwrap())
            .unwrap();
        assert_eq!(
            meta_21_after.first_tx_num,
            last_kept_meta.first_tx_num + u64::from(last_kept_meta.tx_count)
        );
        assert_eq!(
            meta_21_after.first_out_num,
            last_kept_meta.first_out_num + u64::from(last_kept_meta.out_count)
        );
        assert_eq!(
            after_trunc
                .read_block(std::num::NonZeroUsize::new(21).unwrap())
                .unwrap(),
            payloads[20].0
        );

        let mut branch = headers[..=10].to_vec();
        branch.extend(crate::fixtures::branch_on(&headers[10], 40));
        store
            .commit(
                10,
                &headers[..45],
                &headers[45],
                &branch[11..],
                branch.last().unwrap().hash(),
                work_of_chain(network, &branch),
            )
            .unwrap();
        assert_eq!(store.blocks_height(), 10);

        store.truncate_blocks_to(0).unwrap();
        assert_eq!(store.blocks_height(), 0);
        let (after_zero, _, _) = open_sim_limit(shared.disk().reboot(), network, 4).unwrap();
        assert_eq!(after_zero.blocks_height(), 0);

        let multi_headers = regtest_chain_headers(100);
        let (mut multi_store, _, multi_shared) =
            open_sim_limit(super::test_support::SimDisk::new(), network, 64).unwrap();
        multi_store
            .commit(
                0,
                &[],
                &multi_headers[0],
                &multi_headers[1..],
                multi_headers[100].hash(),
                work_of_chain(network, &multi_headers),
            )
            .unwrap();
        let multi_payloads: Vec<(Vec<u8>, Vec<u8>, u32, u32)> = (1..=93usize)
            .map(|height| {
                (
                    synthetic_payload(height as u8, 200 + height),
                    synthetic_payload((height as u8).wrapping_add(50), 50 + height),
                    (height % 5 + 1) as u32,
                    (height % 7 + 1) as u32,
                )
            })
            .collect();
        let first_31: Vec<_> = multi_payloads[..31]
            .iter()
            .map(|(b, u, t, o)| super::BlockRecord {
                raw_block: b,
                raw_undo: u,
                tx_count: *t,
                out_count: *o,
            })
            .collect();
        multi_store.append_blocks(&first_31).unwrap();
        let next_62: Vec<_> = multi_payloads[31..93]
            .iter()
            .map(|(b, u, t, o)| super::BlockRecord {
                raw_block: b,
                raw_undo: u,
                tx_count: *t,
                out_count: *o,
            })
            .collect();
        multi_store.append_blocks(&next_62).unwrap();
        let (reopened_multi, _, _) =
            open_sim_limit(multi_shared.disk().reboot(), network, 64).unwrap();
        assert_eq!(reopened_multi.blocks_height(), 93);
        for (index, (raw_blk, raw_undo, tx_count, out_count)) in multi_payloads.iter().enumerate() {
            let h = std::num::NonZeroUsize::new(index + 1).unwrap();
            let meta = reopened_multi.block_meta(h).unwrap();
            assert_eq!(meta.tx_count, *tx_count);
            assert_eq!(meta.out_count, *out_count);
            assert_eq!(meta.blk_len, raw_blk.len() as u32);
            assert_eq!(meta.undo_len, raw_undo.len() as u32);
        }
    }

    #[test]
    fn corrupt_pending_reorg_staging_is_rejected_on_open() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(120);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers[120].hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();

        let mut branch = headers[..=60].to_vec();
        branch.extend(crate::fixtures::branch_on(&headers[60], 65));
        let before = shared.disk().reboot();
        shared.disk().clear_trace();
        store
            .commit(
                60,
                &headers[..120],
                &headers[120],
                &branch[61..],
                branch.last().unwrap().hash(),
                work_of_chain(network, &branch),
            )
            .unwrap();
        let ops = shared.disk().ops().to_vec();

        let pending_op = ops
            .iter()
            .enumerate()
            .find_map(|(index, op)| {
                if matches!(
                    op,
                    super::test_support::RecordedOp::Write {
                        file: super::FileId::Headers,
                        ..
                    }
                ) {
                    Some(index.saturating_sub(1))
                } else {
                    None
                }
            })
            .unwrap();
        let pending_disk =
            super::test_support::SimDisk::apply_recorded_prefix(&before, &ops, pending_op, None);

        let mut missing_reorg = pending_disk.clone();
        missing_reorg
            .durable_bytes_mut(super::FileId::Reorg)
            .clear();
        assert_eq!(
            open_sim(missing_reorg, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
        );

        let mut corrupt_reorg = pending_disk.clone();
        corrupt_reorg.corrupt_bit(super::FileId::Reorg, 100, 0);
        assert_eq!(
            open_sim(corrupt_reorg, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
        );

        let mut corrupt_prior = pending_disk.clone();
        corrupt_prior.corrupt_bit(super::FileId::Headers, 100, 0);
        assert_eq!(
            open_sim(corrupt_prior, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::HeaderSector)
        );

        let mut truncated_prior = pending_disk.clone();
        truncated_prior
            .durable_bytes_mut(super::FileId::Headers)
            .clear();
        assert_eq!(
            open_sim(truncated_prior, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::HeadersTruncated)
        );

        let mut io_err_prior = pending_disk.clone();
        io_err_prior.set_fail_at(9, std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            open_sim(io_err_prior, network),
            Err(super::OpenError::Io(err))
                if err.file == super::FileId::Headers
                    && err.operation == super::Operation::Read
                    && err.kind() == std::io::ErrorKind::PermissionDenied
        ));

        let (replayed_store, replayed, after_replay) = open_sim(pending_disk, network).unwrap();
        assert_eq!(replayed.headers, branch);
        assert_eq!(replayed_store.sequence.get(), 4);
        let (_, after_second_reboot, second_shared) =
            open_sim(after_replay.disk().reboot(), network).unwrap();
        assert_eq!(after_second_reboot.headers, branch);
        assert!(!second_shared.disk().ops().iter().any(|op| matches!(
            op,
            super::test_support::RecordedOp::Write { .. }
                | super::test_support::RecordedOp::Truncate { .. }
        )));
    }

    #[test]
    fn reorg_edge_cases_preserve_slots_boundaries_and_shrink_headers() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(160);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers[160].hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();

        let seq_before_deep = store.sequence.get();
        let mut shrinking_deep = headers[..=10].to_vec();
        shrinking_deep.extend(crate::fixtures::branch_on(&headers[10], 100));
        shared.disk().clear_trace();
        store
            .commit(
                10,
                &headers[..160],
                &headers[160],
                &shrinking_deep[11..],
                shrinking_deep.last().unwrap().hash(),
                work_of_chain(network, &shrinking_deep),
            )
            .unwrap();
        assert_eq!(store.sequence.get(), seq_before_deep + 2);
        assert_eq!(
            shared.disk().durable_bytes(super::FileId::Headers).len(),
            2 * super::SECTOR_SIZE
        );
        let (_, after_shrink, shrink_reopen) = open_sim(shared.disk().reboot(), network).unwrap();
        assert_eq!(after_shrink.headers, shrinking_deep);
        assert!(!shrink_reopen.disk().ops().iter().any(|op| matches!(
            op,
            super::test_support::RecordedOp::Write { .. }
                | super::test_support::RecordedOp::Truncate { .. }
        )));

        let mut same_sectors_deep = shrinking_deep[..=10].to_vec();
        same_sectors_deep.extend(crate::fixtures::branch_on(&shrinking_deep[10], 105));
        shared.disk().clear_trace();
        store
            .commit(
                10,
                &shrinking_deep[..110],
                &shrinking_deep[110],
                &same_sectors_deep[11..],
                same_sectors_deep.last().unwrap().hash(),
                work_of_chain(network, &same_sectors_deep),
            )
            .unwrap();
        assert!(!shared.disk().ops().iter().any(|op| matches!(
            op,
            super::test_support::RecordedOp::Truncate {
                file: super::FileId::Headers,
                ..
            }
        )));

        let (mut boundary_store, _, boundary_shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        boundary_store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..=60],
                headers[60].hash(),
                work_of_chain(network, &headers[..=60]),
            )
            .unwrap();
        let mut fork_at_49 = headers[..=49].to_vec();
        fork_at_49.extend(crate::fixtures::branch_on(&headers[49], 15));
        boundary_shared.disk().clear_trace();
        boundary_store
            .commit(
                49,
                &headers[..60],
                &headers[60],
                &fork_at_49[50..],
                fork_at_49.last().unwrap().hash(),
                work_of_chain(network, &fork_at_49),
            )
            .unwrap();
        assert!(!boundary_shared.disk().ops().iter().any(|op| matches!(
            op,
            super::test_support::RecordedOp::Write {
                file: super::FileId::Reorg,
                ..
            }
        )));

        let active_slot = boundary_store.sequence.slot();
        boundary_store
            .commit(
                0,
                &fork_at_49[..64],
                &fork_at_49[64],
                &[],
                headers[0].hash(),
                work_of_chain(network, &headers[..1]),
            )
            .unwrap();
        let reset_slot = boundary_store.sequence.slot();
        assert_ne!(reset_slot, active_slot);
    }

    #[test]
    fn corrupt_reason_display_is_non_empty() {
        for reason in [
            super::CorruptReason::Superblock,
            super::CorruptReason::HeaderSector,
            super::CorruptReason::HeadersTruncated,
            super::CorruptReason::ReorgStaging,
            super::CorruptReason::GenesisMismatch,
            super::CorruptReason::TipMismatch,
            super::CorruptReason::BlockMetaSector,
            super::CorruptReason::BlockMetaTruncated,
            super::CorruptReason::FilterMetaSector,
            super::CorruptReason::FilterMetaTruncated,
        ] {
            assert!(!reason.to_string().is_empty());
        }
    }

    #[test]
    fn injected_io_errors_propagate_without_corrupting_durable_state() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(60);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        let w1 = work_of_chain(network, &headers[..=10]);
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..=10],
                headers[10].hash(),
                w1,
            )
            .unwrap();

        shared
            .disk()
            .set_fail_at(1, std::io::ErrorKind::StorageFull);
        let w2 = work_of_chain(network, &headers);
        let failed = store.commit(
            10,
            &headers[..10],
            &headers[10],
            &headers[11..],
            headers[60].hash(),
            w2,
        );
        assert!(failed.is_err());
        shared.disk().clear_fail();

        let (_, reloaded, _) = open_sim(shared.disk().reboot(), network).unwrap();
        assert_eq!(reloaded.headers, headers[..=10]);
    }

    #[test]
    fn posix_storage_roundtrips_segments_locks_and_heals_torn_files() {
        let network = crate::chainparams::Network::Regtest;
        let dir =
            std::env::temp_dir().join(format!("elo-storage-posix-segments-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let headers = regtest_chain_headers(110);
        let payloads: Vec<(Vec<u8>, Vec<u8>)> = (1..=10)
            .map(|h| {
                (
                    synthetic_payload(h as u8, 4_500),
                    synthetic_payload((h + 50) as u8, 200),
                )
            })
            .collect();

        {
            let storage = super::PosixStorage::open(&dir).unwrap();
            assert_eq!(
                super::PosixStorage::open(&dir).unwrap_err(),
                super::OpenError::Locked
            );
            let (mut store, loaded) =
                super::HeaderStore::open_with_segment_limit(Box::new(storage), network, 4).unwrap();
            assert_eq!(loaded.headers, vec![headers[0]]);
            store
                .commit(
                    0,
                    &[],
                    &headers[0],
                    &headers[1..],
                    headers[110].hash(),
                    work_of_chain(network, &headers),
                )
                .unwrap();

            let records: Vec<_> = payloads
                .iter()
                .map(|(b, u)| super::BlockRecord {
                    raw_block: b,
                    raw_undo: u,
                    tx_count: 1,
                    out_count: 1,
                })
                .collect();
            store.append_blocks(&records).unwrap();
            assert!(dir.join("blocks").join("blk00001.dat").exists());
            assert!(dir.join("blocks").join("blk00004.dat").exists());
            for (index, (raw_blk, raw_undo)) in payloads.iter().enumerate() {
                let h = std::num::NonZeroUsize::new(index + 1).unwrap();
                assert_eq!(store.read_block(h).unwrap(), *raw_blk);
                assert_eq!(store.read_undo(h).unwrap(), *raw_undo);
                assert_eq!(
                    store.read_block_part(h, 4_000, 200).unwrap(),
                    raw_blk[4_000..4_200].to_vec()
                );
            }
        }

        let headers_path = dir.join(super::FileId::Headers.name());
        let before_len = std::fs::metadata(&headers_path).unwrap().len();
        {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&headers_path)
                .unwrap();
            std::io::Write::write_all(&mut file, &[0xAB; 137]).unwrap();
            file.sync_all().unwrap();
        }

        {
            let storage = super::PosixStorage::open(&dir).unwrap();
            let (mut store, loaded) =
                super::HeaderStore::open_with_segment_limit(Box::new(storage), network, 4).unwrap();
            assert_eq!(loaded.headers, headers);
            assert_eq!(store.blocks_height(), 10);
            assert_eq!(std::fs::metadata(&headers_path).unwrap().len(), before_len);

            store.truncate_blocks_to(2).unwrap();
            assert!(dir.join("blocks").join("blk00000.dat").exists());
            assert!(!dir.join("blocks").join("blk00001.dat").exists());
            assert!(!dir.join("blocks").join("blk00004.dat").exists());

            let mut branch = headers[..=10].to_vec();
            branch.extend(crate::fixtures::branch_on(&headers[10], 105));
            store
                .commit(
                    10,
                    &headers[..110],
                    &headers[110],
                    &branch[11..],
                    branch.last().unwrap().hash(),
                    work_of_chain(network, &branch),
                )
                .unwrap();
        }

        {
            let superblock_path = dir.join(super::FileId::Superblock.name());
            let sb_file = std::fs::OpenOptions::new()
                .write(true)
                .open(&superblock_path)
                .unwrap();
            sb_file
                .set_len(super::SUPERBLOCK_COPY_SECTORS * super::SECTOR_SIZE as u64 + 137)
                .unwrap();
            sb_file.sync_all().unwrap();
        }

        {
            let storage = super::PosixStorage::open(&dir).unwrap();
            let (store, loaded) =
                super::HeaderStore::open_with_segment_limit(Box::new(storage), network, 4).unwrap();
            assert_eq!(loaded.headers.len(), 116);
            assert_eq!(store.blocks_height(), 2);
            assert_eq!(
                std::fs::metadata(dir.join(super::FileId::Superblock.name()))
                    .unwrap()
                    .len(),
                2 * super::SUPERBLOCK_COPY_SECTORS * super::SECTOR_SIZE as u64
            );
        }

        {
            use super::Storage;

            let mut storage = super::PosixStorage::open(&dir).unwrap();
            let mut one = [super::Sector::ZERO; 1];
            let three = [super::Sector::ZERO; 3];
            for kind in [super::SegmentKind::Block, super::SegmentKind::Undo] {
                let seg0 = kind.file_id(0);
                let seg1 = kind.file_id(1);
                let seg2 = kind.file_id(2);
                let missing = kind.file_id(98);
                let loop_seg = kind.file_id(99);

                storage.truncate_sectors(seg0, 0).unwrap();
                storage.write_sectors(seg0, 0, &three).unwrap();
                storage.write_sectors(seg1, 0, &one).unwrap();
                storage.write_sectors(seg2, 0, &one).unwrap();

                assert_eq!(
                    storage.file_bytes(seg0).unwrap(),
                    3 * super::SECTOR_SIZE as u64
                );
                assert_eq!(storage.file_bytes(seg1).unwrap(), super::SECTOR_SIZE as u64);
                assert_eq!(storage.file_bytes(missing).unwrap(), 0);

                let missing_err = storage.read_sectors(missing, 0, &mut one).unwrap_err();
                assert_eq!(missing_err.kind(), std::io::ErrorKind::UnexpectedEof);

                let loop_path = dir
                    .join(kind.dir_name())
                    .join(format!("{}00099.dat", kind.file_prefix()));
                std::os::unix::fs::symlink(loop_path.file_name().unwrap(), &loop_path).unwrap();
                let loop_read_err = storage.read_sectors(loop_seg, 0, &mut one).unwrap_err();
                assert_ne!(loop_read_err.kind(), std::io::ErrorKind::UnexpectedEof);
                let loop_meta_err = storage.file_bytes(loop_seg).unwrap_err();
                assert_ne!(loop_meta_err.kind(), std::io::ErrorKind::NotFound);
                std::fs::remove_file(&loop_path).unwrap();

                storage.remove_segments_above(kind, 0).unwrap();
                assert!(
                    dir.join(kind.dir_name())
                        .join(format!("{}00000.dat", kind.file_prefix()))
                        .exists()
                );
                assert!(
                    !dir.join(kind.dir_name())
                        .join(format!("{}00001.dat", kind.file_prefix()))
                        .exists()
                );
                assert!(
                    !dir.join(kind.dir_name())
                        .join(format!("{}00002.dat", kind.file_prefix()))
                        .exists()
                );
            }
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn open_rejects_inconsistent_block_meta_chain_and_cursor_without_truncating_segments() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(40);
        let (mut store, _, shared) =
            open_sim_limit(super::test_support::SimDisk::new(), network, 4).unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers[40].hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let payloads: Vec<(Vec<u8>, Vec<u8>)> = (1..=33)
            .map(|h| {
                (
                    synthetic_payload(h as u8, 250 + h),
                    synthetic_payload((h + 100) as u8, 80 + h),
                )
            })
            .collect();
        let records: Vec<_> = payloads
            .iter()
            .map(|(b, u)| super::BlockRecord {
                raw_block: b,
                raw_undo: u,
                tx_count: 2,
                out_count: 3,
            })
            .collect();
        store.append_blocks(&records).unwrap();
        let base_disk = shared.disk().reboot();
        let active_slot = store.sequence.slot();
        let first_copy = active_slot * super::SUPERBLOCK_MIRRORS_COUNT;

        let corrupt_active_superblock =
            |disk: &mut super::test_support::SimDisk, mutate: &dyn Fn(&mut [u8], &mut [u8])| {
                let sb = disk.durable_bytes_mut(super::FileId::Superblock);
                for mirror in 0..super::SUPERBLOCK_MIRRORS_COUNT {
                    let copy = first_copy + mirror;
                    let meta_off = sb_copy_byte_offset(copy);
                    let mtail_off = meta_off + 2 * super::SECTOR_SIZE;
                    let (before_mtail, from_mtail) = sb.split_at_mut(mtail_off);
                    let meta_slice = &mut before_mtail[meta_off..meta_off + super::SECTOR_SIZE];
                    let mtail_slice = &mut from_mtail[..super::SECTOR_SIZE];
                    mutate(meta_slice, mtail_slice);
                    let mtail_digest = super::sha256_bytes(mtail_slice);
                    meta_slice[312..344].copy_from_slice(&mtail_digest);
                    resign_superblock_meta(meta_slice);
                }
                let other_slot = 1 - active_slot;
                for mirror in 0..super::SUPERBLOCK_MIRRORS_COUNT {
                    let copy = other_slot * super::SUPERBLOCK_MIRRORS_COUNT + mirror;
                    sb[sb_copy_byte_offset(copy)] ^= 0xff;
                }
            };

        let last_meta = store
            .block_meta(std::num::NonZeroUsize::new(33).unwrap())
            .unwrap();
        let active_blk_len = base_disk
            .durable_bytes(super::FileId::BlockSegment(last_meta.blk_segment))
            .len();

        for (offset, bad_u32) in [
            (232usize, last_meta.blk_segment + 1),
            (236, last_meta.blk_end_sector() + 1),
            (240, last_meta.undo_segment + 1),
            (244, last_meta.undo_end_sector() + 1),
        ] {
            let mut disk = base_disk.clone();
            corrupt_active_superblock(&mut disk, &|meta, _| {
                meta[offset..offset + 4].copy_from_slice(&bad_u32.to_le_bytes());
            });
            let check_shared = super::test_support::SharedSimStorage::new(disk);
            assert_eq!(
                super::HeaderStore::open_with_segment_limit(
                    Box::new(check_shared.clone()),
                    network,
                    4
                )
                .unwrap_err(),
                super::OpenError::Corrupt(super::CorruptReason::BlockMetaSector)
            );
            assert_eq!(
                check_shared
                    .disk()
                    .durable_bytes(super::FileId::BlockSegment(last_meta.blk_segment))
                    .len(),
                active_blk_len
            );
        }

        for (offset, bad_u64) in [
            (
                264usize,
                last_meta.first_tx_num + u64::from(last_meta.tx_count) + 1,
            ),
            (
                272,
                last_meta.first_out_num + u64::from(last_meta.out_count) + 1,
            ),
        ] {
            let mut disk = base_disk.clone();
            corrupt_active_superblock(&mut disk, &|meta, _| {
                meta[offset..offset + 8].copy_from_slice(&bad_u64.to_le_bytes());
            });
            assert_eq!(
                open_sim_limit(disk, network, 4).unwrap_err(),
                super::OpenError::Corrupt(super::CorruptReason::BlockMetaSector)
            );
        }

        for mutate_tail in [
            |mtail: &mut [u8]| {
                mtail[4..8].copy_from_slice(&99u32.to_le_bytes());
            },
            |mtail: &mut [u8]| {
                mtail[16..20].copy_from_slice(&99u32.to_le_bytes());
            },
            |mtail: &mut [u8]| {
                mtail[24..32].copy_from_slice(&999u64.to_le_bytes());
            },
            |mtail: &mut [u8]| {
                mtail[40..48].copy_from_slice(&999u64.to_le_bytes());
            },
        ] {
            let mut disk = base_disk.clone();
            corrupt_active_superblock(&mut disk, &|_, mtail| mutate_tail(mtail));
            assert_eq!(
                open_sim_limit(disk, network, 4).unwrap_err(),
                super::OpenError::Corrupt(super::CorruptReason::BlockMetaSector)
            );
        }

        let mut bad_sector_disk = base_disk.clone();
        let meta_bytes = bad_sector_disk.durable_bytes_mut(super::FileId::BlockMeta);
        let row0 = super::HEADER_SECTOR_HEADER_SIZE;
        meta_bytes[row0 + 4..row0 + 8].copy_from_slice(&1u32.to_le_bytes());
        let new_digest = resign_sector(&mut meta_bytes[..super::SECTOR_SIZE]);
        corrupt_active_superblock(&mut bad_sector_disk, &|meta, _| {
            meta[280..312].copy_from_slice(&new_digest);
        });
        assert_eq!(
            open_sim_limit(bad_sector_disk, network, 4).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::BlockMetaSector)
        );
    }

    #[test]
    fn deep_reorg_unwinding_blocks_is_atomic_across_every_crash_point() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(120);
        let (mut store, _, shared) =
            open_sim_limit(super::test_support::SimDisk::new(), network, 4).unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers[120].hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let payloads: Vec<(Vec<u8>, Vec<u8>)> = (1..=40)
            .map(|h| {
                (
                    synthetic_payload(h as u8, 300 + h),
                    synthetic_payload((h + 60) as u8, 90 + h),
                )
            })
            .collect();
        let records: Vec<_> = payloads
            .iter()
            .map(|(b, u)| super::BlockRecord {
                raw_block: b,
                raw_undo: u,
                tx_count: 1,
                out_count: 1,
            })
            .collect();
        store.append_blocks(&records).unwrap();

        let mut branch = headers[..=20].to_vec();
        branch.extend(crate::fixtures::branch_on(&headers[20], 105));
        let before = shared.disk().reboot();
        shared.disk().clear_trace();
        store
            .commit(
                20,
                &headers[..120],
                &headers[120],
                &branch[21..],
                branch.last().unwrap().hash(),
                work_of_chain(network, &branch),
            )
            .unwrap();
        let ops = shared.disk().ops().to_vec();

        for (op_index, op) in ops.iter().enumerate() {
            let crashed =
                super::test_support::SimDisk::apply_recorded_prefix(&before, &ops, op_index, None);
            let (recovered, loaded, _) = open_sim_limit(crashed, network, 4).unwrap();
            if loaded.headers == headers {
                assert_eq!(recovered.blocks_height(), 40);
            } else {
                assert_eq!(loaded.headers, branch);
                assert_eq!(recovered.blocks_height(), 20);
            }
            if matches!(op, super::test_support::RecordedOp::Write { .. }) {
                for limit in [0, 512, 4095] {
                    let torn = super::test_support::SimDisk::apply_recorded_prefix(
                        &before,
                        &ops,
                        op_index,
                        Some(limit),
                    );
                    let (recovered, loaded, _) = open_sim_limit(torn, network, 4).unwrap();
                    if loaded.headers == headers {
                        assert_eq!(recovered.blocks_height(), 40);
                    } else {
                        assert_eq!(loaded.headers, branch);
                        assert_eq!(recovered.blocks_height(), 20);
                    }
                }
            }
        }
    }

    #[derive(Debug)]
    struct SparseZeroStorage {
        inner: super::test_support::SharedSimStorage,
        sparse_file: super::FileId,
        sparse_bytes: u64,
    }

    impl super::Storage for SparseZeroStorage {
        fn read_sectors(
            &self,
            file: super::FileId,
            start_sector: u64,
            out: &mut [super::Sector],
        ) -> Result<(), super::StorageError> {
            assert!(!out.is_empty());
            if file == self.sparse_file {
                assert!(out.len() <= super::REORG_REPLAY_CHUNK_SECTORS_MAX);
                let end_sector = start_sector
                    .checked_add(out.len() as u64)
                    .expect("sparse read end sector fits in u64");
                assert!(super::sector_byte_offset(end_sector) <= self.sparse_bytes);
                out.fill(super::Sector::ZERO);
                return Ok(());
            }
            self.inner.read_sectors(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: super::FileId,
            start_sector: u64,
            data: &[super::Sector],
        ) -> Result<(), super::StorageError> {
            self.inner.write_sectors(file, start_sector, data)
        }

        fn sync(&mut self, file: super::FileId) -> Result<(), super::StorageError> {
            self.inner.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: super::FileId,
            sector_count: u64,
        ) -> Result<(), super::StorageError> {
            self.inner.truncate_sectors(file, sector_count)
        }

        fn file_bytes(&self, file: super::FileId) -> Result<u64, super::StorageError> {
            if file == self.sparse_file {
                return Ok(self.sparse_bytes);
            }
            self.inner.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            kind: super::SegmentKind,
            max_segment: u32,
        ) -> Result<(), super::StorageError> {
            self.inner.remove_segments_above(kind, max_segment)
        }

        fn block_sector_reader(&self) -> super::BlockSectorReader {
            self.inner.block_sector_reader()
        }
    }

    #[derive(Debug)]
    struct SecondPassMutatingReorgStorage {
        inner: super::test_support::SharedSimStorage,
        reorg_reads: std::sync::atomic::AtomicUsize,
        mutate_on_read: usize,
        replacement_sector: super::Sector,
    }

    impl super::Storage for SecondPassMutatingReorgStorage {
        fn read_sectors(
            &self,
            file: super::FileId,
            start_sector: u64,
            out: &mut [super::Sector],
        ) -> Result<(), super::StorageError> {
            self.inner.read_sectors(file, start_sector, out)?;
            if file == super::FileId::Reorg {
                let read_index = self
                    .reorg_reads
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if read_index == self.mutate_on_read {
                    let last = out.last_mut().expect("reorg chunk is non-empty");
                    *last = self.replacement_sector;
                }
            }
            Ok(())
        }

        fn write_sectors(
            &mut self,
            file: super::FileId,
            start_sector: u64,
            data: &[super::Sector],
        ) -> Result<(), super::StorageError> {
            self.inner.write_sectors(file, start_sector, data)
        }

        fn sync(&mut self, file: super::FileId) -> Result<(), super::StorageError> {
            self.inner.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: super::FileId,
            sector_count: u64,
        ) -> Result<(), super::StorageError> {
            self.inner.truncate_sectors(file, sector_count)
        }

        fn file_bytes(&self, file: super::FileId) -> Result<u64, super::StorageError> {
            self.inner.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            kind: super::SegmentKind,
            max_segment: u32,
        ) -> Result<(), super::StorageError> {
            self.inner.remove_segments_above(kind, max_segment)
        }

        fn block_sector_reader(&self) -> super::BlockSectorReader {
            self.inner.block_sector_reader()
        }
    }

    #[test]
    fn sparse_max_header_count_superblock_rejects_without_oom() {
        let network = crate::chainparams::Network::Regtest;
        let full_sectors = super::HEADER_COUNT_MAX / super::HEADERS_PER_SECTOR as u64;
        let sparse_bytes = super::sector_byte_offset(full_sectors);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let mut writer: Box<dyn super::Storage> = Box::new(shared.clone());
        let superblock = super::Superblock {
            state: super::SuperblockState::Clean {
                sequence: super::SuperblockSequence::INITIAL,
            },
            header_count: super::HEADER_COUNT_MAX,
            full_sectors,
            last_sector_digest: [0x11; super::DIGEST_SIZE],
            tip_hash: [0x22; 32],
            tip_work: crate::pow::Work::ZERO,
            tail: Vec::new(),
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        super::write_superblock_slot(writer.as_mut(), network, &superblock).unwrap();
        let rebooted = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let storage = SparseZeroStorage {
            inner: rebooted,
            sparse_file: super::FileId::Headers,
            sparse_bytes,
        };

        let err = super::HeaderStore::open(Box::new(storage), network).unwrap_err();
        assert_eq!(
            err,
            super::OpenError::Corrupt(super::CorruptReason::HeaderSector)
        );
    }

    #[test]
    fn sparse_max_reorg_staging_superblock_rejects_without_oom() {
        let network = crate::chainparams::Network::Regtest;
        let full_sectors = super::HEADER_COUNT_MAX / super::HEADERS_PER_SECTOR as u64;
        let sparse_bytes = super::sector_byte_offset(full_sectors);
        let digest = [0x33; super::DIGEST_SIZE];
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let mut writer: Box<dyn super::Storage> = Box::new(shared.clone());
        let superblock = super::Superblock {
            state: super::SuperblockState::Pending(super::PendingReorg {
                sequence: super::PendingSuperblockSequence::new(1).unwrap(),
                start_sector: 0,
                sector_count: full_sectors,
                staging_digest: digest,
            }),
            header_count: super::HEADER_COUNT_MAX,
            full_sectors,
            last_sector_digest: digest,
            tip_hash: [0x44; 32],
            tip_work: crate::pow::Work::ZERO,
            tail: Vec::new(),
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        super::write_superblock_slot(writer.as_mut(), network, &superblock).unwrap();
        let rebooted = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let storage = SparseZeroStorage {
            inner: rebooted,
            sparse_file: super::FileId::Reorg,
            sparse_bytes,
        };

        let err = super::HeaderStore::open(Box::new(storage), network).unwrap_err();
        assert_eq!(
            err,
            super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
        );
    }

    #[test]
    fn replay_pending_reorg_streams_across_multiple_chunks_and_truncates_tail() {
        let network = crate::chainparams::Network::Regtest;
        let start_sector = 1usize;
        let staged_sectors = super::REORG_REPLAY_CHUNK_SECTORS_MAX + 2;
        let total_full_sectors = start_sector + staged_sectors;
        let total_headers = total_full_sectors * super::HEADERS_PER_SECTOR + 3;
        let genesis = network.genesis();
        let mut headers = Vec::with_capacity(total_headers);
        for index in 0..total_headers {
            let mut header = genesis;
            header.nonce = u32::try_from(index).unwrap();
            headers.push(header);
        }

        let mut disk = super::test_support::SimDisk::new();
        let shared = super::test_support::SharedSimStorage::new(disk.clone());
        let mut storage: Box<dyn super::Storage> = Box::new(shared.clone());

        let (sector0, sector0_digest) = super::encode_chained_rows(
            network,
            0,
            [0; super::DIGEST_SIZE],
            &headers[..super::HEADERS_PER_SECTOR],
        );
        let stale_count = total_full_sectors + 3;
        let mut initial_headers = vec![super::Sector::ZERO; stale_count];
        initial_headers[0] = sector0;
        storage
            .write_sectors(super::FileId::Headers, 0, &initial_headers)
            .unwrap();
        storage.sync(super::FileId::Headers).unwrap();

        let mut prev_digest = sector0_digest;
        let mut penultimate_digest = [0; super::DIGEST_SIZE];
        let mut staged = Vec::with_capacity(staged_sectors);
        for offset in 0..staged_sectors {
            let sector_index = start_sector + offset;
            let base = sector_index * super::HEADERS_PER_SECTOR;
            if offset + 1 == staged_sectors {
                penultimate_digest = prev_digest;
            }
            let (sector, digest) = super::encode_chained_rows(
                network,
                sector_index as u64,
                prev_digest,
                &headers[base..base + super::HEADERS_PER_SECTOR],
            );
            staged.push(sector);
            prev_digest = digest;
        }
        storage
            .write_sectors(super::FileId::Reorg, 0, &staged)
            .unwrap();
        storage.sync(super::FileId::Reorg).unwrap();

        let tail_start = total_full_sectors * super::HEADERS_PER_SECTOR;
        let tail = headers[tail_start..].to_vec();
        let tip_hash = *headers.last().unwrap().hash().as_byte_array();
        let superblock = super::Superblock {
            state: super::SuperblockState::Pending(super::PendingReorg {
                sequence: super::PendingSuperblockSequence::new(2).unwrap(),
                start_sector: start_sector as u64,
                sector_count: staged_sectors as u64,
                staging_digest: prev_digest,
            }),
            header_count: total_headers as u64,
            full_sectors: total_full_sectors as u64,
            last_sector_digest: prev_digest,
            tip_hash,
            tip_work: crate::pow::Work::ZERO,
            tail,
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        super::write_superblock_slot(storage.as_mut(), network, &superblock).unwrap();
        disk = shared.disk().reboot();

        let mut corrupt_disk = disk.clone();
        let last_sector_byte = (staged_sectors - 1) * super::SECTOR_SIZE + 64;
        corrupt_disk.corrupt_bit(super::FileId::Reorg, last_sector_byte, 0);
        let corrupt_shared = super::test_support::SharedSimStorage::new(corrupt_disk);
        let corrupt_err =
            super::HeaderStore::open(Box::new(corrupt_shared.clone()), network).unwrap_err();
        assert_eq!(
            corrupt_err,
            super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
        );
        assert_eq!(
            corrupt_shared.disk().durable_bytes(super::FileId::Headers),
            disk.durable_bytes(super::FileId::Headers)
        );

        let mut forged_last_headers = headers[(total_full_sectors - 1) * super::HEADERS_PER_SECTOR
            ..total_full_sectors * super::HEADERS_PER_SECTOR]
            .to_vec();
        forged_last_headers[0].nonce ^= 1;
        let (forged_last_sector, forged_last_digest) = super::encode_chained_rows(
            network,
            (total_full_sectors - 1) as u64,
            penultimate_digest,
            &forged_last_headers,
        );
        assert_ne!(forged_last_digest, prev_digest);
        for replacement_sector in [super::Sector::ZERO, forged_last_sector] {
            let pass2_shared = super::test_support::SharedSimStorage::new(disk.clone());
            let pass2_storage = SecondPassMutatingReorgStorage {
                inner: pass2_shared.clone(),
                reorg_reads: std::sync::atomic::AtomicUsize::new(0),
                mutate_on_read: 3,
                replacement_sector,
            };
            let pass2_err = super::HeaderStore::open(Box::new(pass2_storage), network).unwrap_err();
            assert_eq!(
                pass2_err,
                super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
            );
            assert_eq!(
                pass2_shared.disk().durable_bytes(super::FileId::Reorg),
                disk.durable_bytes(super::FileId::Reorg)
            );
            assert_eq!(
                pass2_shared.disk().durable_bytes(super::FileId::Superblock),
                disk.durable_bytes(super::FileId::Superblock)
            );
            let (_, recovered_loaded, _) = open_sim(pass2_shared.disk().reboot(), network).unwrap();
            assert_eq!(recovered_loaded.headers, headers);
        }

        let (_, loaded, reopened_shared) = open_sim(disk, network).unwrap();
        assert_eq!(loaded.headers, headers);
        assert_eq!(loaded.tip_hash, headers.last().unwrap().hash());
        assert_eq!(
            reopened_shared
                .disk()
                .durable_bytes(super::FileId::Headers)
                .len(),
            total_full_sectors * super::SECTOR_SIZE
        );
        assert!(
            reopened_shared
                .disk()
                .durable_bytes(super::FileId::Reorg)
                .is_empty()
        );
    }

    #[test]
    fn superblock_sequence_types_enforce_domain_bounds() {
        assert_eq!(super::SuperblockSequence::new(0), None);
        assert_eq!(super::PendingSuperblockSequence::new(0), None);
        assert_eq!(super::PendingSuperblockSequence::new(u64::MAX), None);

        let initial = super::SuperblockSequence::INITIAL;
        assert_eq!(initial.get(), 1);
        assert_eq!(initial.slot(), 1);
        let second = initial.next().unwrap();
        assert_eq!(second.get(), 2);
        assert_eq!(second.slot(), 0);

        let before_max_two = super::SuperblockSequence::new(u64::MAX - 2).unwrap();
        let pending_max = before_max_two.next_pending().unwrap();
        assert_eq!(pending_max.get(), u64::MAX - 1);
        assert_eq!(pending_max.as_sequence().get(), u64::MAX - 1);
        let max_clean = pending_max.next_clean();
        assert_eq!(max_clean.get(), u64::MAX);
        assert_eq!(max_clean.slot(), 1);

        let before_max = super::SuperblockSequence::new(u64::MAX - 1).unwrap();
        assert_eq!(before_max.next().unwrap(), max_clean);
        let err = before_max.next_pending().unwrap_err();
        assert_eq!(err.file, super::FileId::Superblock);
        assert_eq!(err.operation, super::Operation::Write);
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(err.os_code, None);

        let err = max_clean.next().unwrap_err();
        assert_eq!(err.file, super::FileId::Superblock);
        assert_eq!(err.operation, super::Operation::Write);
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(err.os_code, None);

        let err = max_clean.next_pending().unwrap_err();
        assert_eq!(err.file, super::FileId::Superblock);
        assert_eq!(err.operation, super::Operation::Write);
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(err.os_code, None);
    }

    #[test]
    fn open_rejects_pending_reorg_at_max_sequence_and_falls_back_to_valid_copy() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(49);
        let work = work_of_chain(network, &headers);
        let (sector0, digest0) = super::encode_chained_rows(network, 0, [0; 32], &headers);

        let pending_near_max = super::Superblock {
            state: super::SuperblockState::Pending(super::PendingReorg {
                sequence: super::PendingSuperblockSequence::new(u64::MAX - 1).unwrap(),
                start_sector: 0,
                sector_count: 1,
                staging_digest: digest0,
            }),
            header_count: 50,
            full_sectors: 1,
            last_sector_digest: digest0,
            tip_hash: *headers[49].hash().as_byte_array(),
            tip_work: work,
            tail: Vec::new(),
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };

        let write_crafted_pending_max = |storage: &mut super::test_support::SharedSimStorage| {
            let slot = super::SuperblockSequence::new(u64::MAX).unwrap().slot();
            let first_copy = (slot * super::SUPERBLOCK_MIRRORS_COUNT) as u32;
            for mirror in 0..super::SUPERBLOCK_MIRRORS_COUNT as u32 {
                let copy_index = first_copy + mirror;
                let mut sectors = super::encode_superblock(network, copy_index, &pending_near_max);
                sectors[0].0[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
                resign_superblock_meta(&mut sectors[0].0);
                let start = super::copy_start_sector(copy_index);
                super::Storage::write_sectors(
                    storage,
                    super::FileId::Superblock,
                    start + 1,
                    &sectors[1..],
                )
                .unwrap();
                super::Storage::write_sectors(
                    storage,
                    super::FileId::Superblock,
                    start,
                    &sectors[..1],
                )
                .unwrap();
                super::Storage::sync(storage, super::FileId::Superblock).unwrap();
            }
        };

        let mut pending_disk = super::test_support::SimDisk::new();
        {
            let mut storage = super::test_support::SharedSimStorage::new(pending_disk.clone());
            super::Storage::write_sectors(&mut storage, super::FileId::Reorg, 0, &[sector0])
                .unwrap();
            super::Storage::sync(&mut storage, super::FileId::Reorg).unwrap();
            write_crafted_pending_max(&mut storage);
            pending_disk = storage.disk().reboot();
        }
        assert_eq!(
            open_sim(pending_disk, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::Superblock)
        );

        let mut replayable_disk = super::test_support::SimDisk::new();
        {
            let mut storage = super::test_support::SharedSimStorage::new(replayable_disk.clone());
            super::Storage::write_sectors(&mut storage, super::FileId::Reorg, 0, &[sector0])
                .unwrap();
            super::Storage::sync(&mut storage, super::FileId::Reorg).unwrap();
            super::write_superblock_slot(&mut storage, network, &pending_near_max).unwrap();
            replayable_disk = storage.disk().reboot();
        }
        let (replayed, loaded, replayed_shared) = open_sim(replayable_disk, network).unwrap();
        assert_eq!(replayed.sequence.get(), u64::MAX);
        assert_eq!(loaded.headers, headers);
        let mut damaged_mirror_disk = replayed_shared.disk().reboot();
        let mirror_offset = sb_copy_byte_offset(3);
        damaged_mirror_disk.corrupt_bit(super::FileId::Superblock, mirror_offset, 0);
        let (reopened, reopened_loaded, healed_shared) =
            open_sim(damaged_mirror_disk, network).unwrap();
        assert_eq!(reopened.sequence.get(), u64::MAX);
        assert_eq!(reopened_loaded.headers, headers);
        let (after_heal, after_heal_loaded, _) =
            open_sim(healed_shared.disk().reboot(), network).unwrap();
        assert_eq!(after_heal.sequence.get(), u64::MAX);
        assert_eq!(after_heal_loaded.headers, headers);

        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        store
            .commit(0, &[], &headers[0], &headers[1..], headers[49].hash(), work)
            .unwrap();
        assert_eq!(store.sequence.get(), 2);
        let mut fallback_disk = shared.disk().reboot();
        {
            let mut storage = super::test_support::SharedSimStorage::new(fallback_disk.clone());
            write_crafted_pending_max(&mut storage);
            fallback_disk = storage.disk().reboot();
        }
        let (recovered, loaded, _) = open_sim(fallback_disk, network).unwrap();
        assert_eq!(recovered.sequence.get(), 2);
        assert_eq!(loaded.headers, headers);
    }

    #[test]
    fn commit_and_block_mutations_reject_sequence_overflow() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(120);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..105],
                headers[104].hash(),
                work_of_chain(network, &headers[..105]),
            )
            .unwrap();
        let payloads: Vec<(Vec<u8>, Vec<u8>)> = (0..35u8)
            .map(|index| {
                (
                    synthetic_payload(index * 2 + 1, 300),
                    synthetic_payload(index * 2 + 2, 90),
                )
            })
            .collect();
        let records: Vec<_> = payloads
            .iter()
            .map(|(raw_block, raw_undo)| super::BlockRecord {
                raw_block,
                raw_undo,
                tx_count: 1,
                out_count: 1,
            })
            .collect();
        store.append_blocks(&records).unwrap();
        assert_eq!(store.blocks_height(), 35);

        let assert_sequence_overflow = |err: super::StorageError| {
            assert_eq!(err.file, super::FileId::Superblock);
            assert_eq!(err.operation, super::Operation::Write);
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(err.os_code, None);
        };

        let seq_max = super::SuperblockSequence::new(u64::MAX).unwrap();
        let seq_before_max = super::SuperblockSequence::new(u64::MAX - 1).unwrap();
        let seq_before_max_two = super::SuperblockSequence::new(u64::MAX - 2).unwrap();

        let genesis_filter = synthetic_payload(1, 20);
        let genesis_fhash = bitcoin_hashes::sha256d::Hash::hash(&genesis_filter);
        let genesis_fhdr = crate::blockfilter::filter_header(
            genesis_fhash,
            crate::blockfilter::GENESIS_PREV_FILTER_HEADER,
        );
        let genesis_frec = super::FilterRecord {
            block_hash: *headers[0].hash().as_byte_array(),
            filter_hash: *genesis_fhash.as_byte_array(),
            filter_header: *genesis_fhdr.as_byte_array(),
            raw_filter: &genesis_filter,
        };
        store.set_filter_buffer_budget(1, 1);
        store.sequence = seq_max;
        shared.disk().clear_trace();
        let err = store.append_filters(&[genesis_frec]).unwrap_err();
        assert_sequence_overflow(err);
        assert!(shared.disk().ops().is_empty());

        store.sequence = seq_before_max;
        store.append_filters(&[genesis_frec]).unwrap();
        assert_eq!(store.sequence, seq_max);

        shared.disk().clear_trace();
        store.truncate_filters_to(1).unwrap();
        assert!(shared.disk().ops().is_empty());

        shared.disk().clear_trace();
        shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::PermissionDenied);
        let err = store.truncate_filters_to(0).unwrap_err();
        shared.disk().clear_fail();
        assert_sequence_overflow(err);
        assert!(shared.disk().ops().is_empty());

        store.sequence = seq_before_max;
        store.truncate_filters_to(0).unwrap();
        assert_eq!(store.sequence, seq_max);

        store.sequence = seq_max;
        shared.disk().clear_trace();
        let err = store
            .commit(
                104,
                &headers[..104],
                &headers[104],
                &headers[105..],
                headers[120].hash(),
                work_of_chain(network, &headers),
            )
            .unwrap_err();
        assert_sequence_overflow(err);
        assert!(shared.disk().ops().is_empty());

        let short_branch = crate::fixtures::branch_on(&headers[10], 5);
        let mut short_chain = headers[..=10].to_vec();
        short_chain.extend(&short_branch);
        shared.disk().clear_trace();
        shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::PermissionDenied);
        let err = store
            .commit(
                10,
                &headers[..104],
                &headers[104],
                &short_branch,
                short_chain.last().unwrap().hash(),
                work_of_chain(network, &short_chain),
            )
            .unwrap_err();
        shared.disk().clear_fail();
        assert_sequence_overflow(err);
        assert!(shared.disk().ops().is_empty());

        let deep_branch = crate::fixtures::branch_on(&headers[10], 100);
        let mut deep_chain = headers[..=10].to_vec();
        deep_chain.extend(&deep_branch);
        for sequence in [seq_before_max, seq_max] {
            store.sequence = sequence;
            shared.disk().clear_trace();
            shared
                .disk()
                .set_fail_at(0, std::io::ErrorKind::PermissionDenied);
            let err = store
                .commit(
                    10,
                    &headers[..104],
                    &headers[104],
                    &deep_branch,
                    deep_chain.last().unwrap().hash(),
                    work_of_chain(network, &deep_chain),
                )
                .unwrap_err();
            shared.disk().clear_fail();
            assert_sequence_overflow(err);
            assert!(shared.disk().ops().is_empty());
        }

        let block_extra = synthetic_payload(99, 300);
        let undo_extra = synthetic_payload(100, 90);
        store.sequence = seq_max;
        shared.disk().clear_trace();
        let err = store
            .append_blocks(&[super::BlockRecord {
                raw_block: &block_extra,
                raw_undo: &undo_extra,
                tx_count: 1,
                out_count: 1,
            }])
            .unwrap_err();
        assert_sequence_overflow(err);
        assert!(shared.disk().ops().is_empty());

        shared.disk().clear_trace();
        store.truncate_blocks_to(35).unwrap();
        assert!(shared.disk().ops().is_empty());

        shared.disk().clear_trace();
        shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::PermissionDenied);
        let err = store.truncate_blocks_to(5).unwrap_err();
        shared.disk().clear_fail();
        assert_sequence_overflow(err);
        assert!(shared.disk().ops().is_empty());

        store.sequence = seq_before_max;
        store
            .append_blocks(&[super::BlockRecord {
                raw_block: &block_extra,
                raw_undo: &undo_extra,
                tx_count: 1,
                out_count: 1,
            }])
            .unwrap();
        assert_eq!(store.sequence, seq_max);

        store.sequence = seq_before_max;
        store.truncate_blocks_to(5).unwrap();
        assert_eq!(store.sequence, seq_max);

        store.sequence = seq_before_max;
        store
            .commit(
                104,
                &headers[..104],
                &headers[104],
                &headers[105..],
                headers[120].hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        assert_eq!(store.sequence, seq_max);

        store.sequence = seq_before_max_two;
        store
            .commit(
                10,
                &headers[..120],
                &headers[120],
                &deep_branch,
                deep_chain.last().unwrap().hash(),
                work_of_chain(network, &deep_chain),
            )
            .unwrap();
        assert_eq!(store.sequence, seq_max);
        let (reopened, reopened_loaded, _) = open_sim(shared.disk().reboot(), network).unwrap();
        assert_eq!(reopened.sequence, seq_max);
        assert_eq!(reopened_loaded.headers, deep_chain);

        store.sequence = seq_before_max;
        store
            .commit(
                10,
                &deep_chain[..deep_chain.len() - 1],
                deep_chain.last().unwrap(),
                &short_branch,
                short_chain.last().unwrap().hash(),
                work_of_chain(network, &short_chain),
            )
            .unwrap();
        assert_eq!(store.sequence, seq_max);
        let (reopened_short, reopened_short_loaded, _) =
            open_sim(shared.disk().reboot(), network).unwrap();
        assert_eq!(reopened_short.sequence, seq_max);
        assert_eq!(reopened_short_loaded.headers, short_chain);
    }

    #[test]
    fn posix_storage_multi_chunk_roundtrip_and_short_reads() {
        use super::Storage;

        let dir =
            std::env::temp_dir().join(format!("elo-storage-posix-chunks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let make_sector = |tag: u64| {
            let mut sector = super::Sector::ZERO;
            let bytes = sector.as_bytes_mut();
            bytes[0..8].copy_from_slice(&tag.to_le_bytes());
            bytes[super::SECTOR_SIZE - 8..].copy_from_slice(&(!tag).to_le_bytes());
            sector
        };

        {
            let mut storage = super::PosixStorage::open(&dir).unwrap();
            let written: Vec<_> = (0u64..130).map(make_sector).collect();
            storage
                .write_sectors(super::FileId::Headers, 0, &written)
                .unwrap();

            let mut read_back = vec![super::Sector::ZERO; 130];
            storage
                .read_sectors(super::FileId::Headers, 0, &mut read_back)
                .unwrap();
            assert_eq!(read_back, written);

            let mut single = [super::Sector::ZERO; 1];
            storage
                .read_sectors(super::FileId::Headers, 64, &mut single)
                .unwrap();
            assert_eq!(single[0], written[64]);

            let offset_written: Vec<_> = (1000u64..1070).map(make_sector).collect();
            storage
                .write_sectors(super::FileId::Headers, 5, &offset_written)
                .unwrap();

            let mut offset_read = vec![super::Sector::ZERO; 70];
            storage
                .read_sectors(super::FileId::Headers, 5, &mut offset_read)
                .unwrap();
            assert_eq!(offset_read, offset_written);

            let mut prefix = vec![super::Sector::ZERO; 5];
            storage
                .read_sectors(super::FileId::Headers, 0, &mut prefix)
                .unwrap();
            assert_eq!(prefix, written[..5]);

            let empty_err = storage
                .read_sectors(super::FileId::Reorg, 0, &mut single)
                .unwrap_err();
            assert_eq!(empty_err.kind(), std::io::ErrorKind::UnexpectedEof);

            storage
                .write_sectors(super::FileId::Reorg, 0, &written[..70])
                .unwrap();
            let mut too_many = vec![super::Sector::ZERO; 130];
            let short_chunk_err = storage
                .read_sectors(super::FileId::Reorg, 0, &mut too_many)
                .unwrap_err();
            assert_eq!(short_chunk_err.kind(), std::io::ErrorKind::UnexpectedEof);

            let max_sector = u64::MAX / super::SECTOR_SIZE as u64;
            let mut two = [super::Sector::ZERO; 2];
            let read_overflow = storage
                .read_sectors(super::FileId::Headers, u64::MAX, &mut single)
                .unwrap_err();
            assert_eq!(read_overflow.kind(), std::io::ErrorKind::InvalidInput);
            let read_end_overflow = storage
                .read_sectors(super::FileId::Headers, max_sector, &mut two)
                .unwrap_err();
            assert_eq!(read_end_overflow.kind(), std::io::ErrorKind::InvalidInput);
            let write_overflow = storage
                .write_sectors(super::FileId::Headers, u64::MAX, &single)
                .unwrap_err();
            assert_eq!(write_overflow.kind(), std::io::ErrorKind::InvalidInput);
            let write_end_overflow = storage
                .write_sectors(super::FileId::Headers, max_sector, &two)
                .unwrap_err();
            assert_eq!(write_end_overflow.kind(), std::io::ErrorKind::InvalidInput);

            let max_posix_end_sector = (i64::MAX as u64) / (super::SECTOR_SIZE as u64);
            let before_straddle_len = storage.file_bytes(super::FileId::BlockMeta).unwrap();
            let straddle_write_err = storage
                .write_sectors(
                    super::FileId::BlockMeta,
                    max_posix_end_sector - super::IO_CHUNK_SECTORS_MAX_U64,
                    &written[..super::IO_CHUNK_SECTORS_MAX + 1],
                )
                .unwrap_err();
            assert_eq!(straddle_write_err.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(
                storage.file_bytes(super::FileId::BlockMeta).unwrap(),
                before_straddle_len
            );
            let mut straddle_read_buf = vec![super::Sector::ZERO; super::IO_CHUNK_SECTORS_MAX + 1];
            let straddle_read_err = storage
                .read_sectors(
                    super::FileId::Headers,
                    max_posix_end_sector - super::IO_CHUNK_SECTORS_MAX_U64,
                    &mut straddle_read_buf,
                )
                .unwrap_err();
            assert_eq!(straddle_read_err.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(straddle_read_buf[0], super::Sector::ZERO);
        }

        let reorg_path = dir.join(super::FileId::Reorg.name());
        let reorg_file = std::fs::OpenOptions::new()
            .write(true)
            .open(&reorg_path)
            .unwrap();
        reorg_file
            .set_len(2 * super::SECTOR_SIZE as u64 + 137)
            .unwrap();
        reorg_file.sync_all().unwrap();

        {
            let storage = super::PosixStorage::open(&dir).unwrap();
            let mut three = vec![super::Sector::ZERO; 3];
            let torn_err = storage
                .read_sectors(super::FileId::Reorg, 0, &mut three)
                .unwrap_err();
            assert_eq!(torn_err.kind(), std::io::ErrorKind::UnexpectedEof);
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn aligned_io_buffer_sector_range_and_read_exact() {
        assert_eq!(super::aligned_buffer_offset(0), 0);
        assert_eq!(super::aligned_buffer_offset(1), super::SECTOR_SIZE - 1);
        assert_eq!(super::aligned_buffer_offset(16), super::SECTOR_SIZE - 16);
        assert_eq!(super::aligned_buffer_offset(super::SECTOR_SIZE - 1), 1);
        assert_eq!(super::aligned_buffer_offset(super::SECTOR_SIZE), 0);
        assert_eq!(
            super::aligned_buffer_offset(super::SECTOR_SIZE + 1),
            super::SECTOR_SIZE - 1
        );

        for capacity in [1usize, 2, 3, super::IO_CHUNK_SECTORS_MAX] {
            let mut buffer = super::AlignedSectorBuf::new(capacity);
            let slice = buffer.as_slice_mut(capacity);
            assert_eq!(slice.len(), capacity * super::SECTOR_SIZE);
            assert_eq!(slice.as_ptr().addr() % super::SECTOR_SIZE, 0);
        }

        let max_posix_end_sector = (i64::MAX as u64) / (super::SECTOR_SIZE as u64);
        let at_limit = super::SectorByteRange::new(
            max_posix_end_sector - 1,
            1,
            super::FileId::Headers,
            super::Operation::Read,
        )
        .unwrap();
        assert_eq!(
            at_limit.byte_offset_at(0),
            (max_posix_end_sector - 1) * super::SECTOR_SIZE as u64
        );
        let past_limit = super::SectorByteRange::new(
            max_posix_end_sector,
            1,
            super::FileId::Headers,
            super::Operation::Read,
        )
        .unwrap_err();
        assert_eq!(past_limit.kind(), std::io::ErrorKind::InvalidInput);

        let multi =
            super::SectorByteRange::new(5, 70, super::FileId::Headers, super::Operation::Write)
                .unwrap();
        assert_eq!(multi.byte_offset_at(0), 5 * super::SECTOR_SIZE as u64);
        assert_eq!(multi.byte_offset_at(64), 69 * super::SECTOR_SIZE as u64);

        let mut io_buf = super::AlignedSectorBuf::new(2);
        let base_offset = 3 * super::SECTOR_SIZE as u64;
        let mut seen_offsets = Vec::new();
        let mut call_index = 0usize;
        super::read_aligned_exact(
            super::FileId::Headers,
            base_offset,
            io_buf.as_slice_mut(2),
            |dst, offset| {
                seen_offsets.push(offset);
                call_index += 1;
                if call_index == 1 {
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                let fill = if call_index == 2 { 0xaa } else { 0xbb };
                dst[..super::SECTOR_SIZE].fill(fill);
                Ok(super::SECTOR_SIZE)
            },
        )
        .unwrap();
        assert_eq!(
            seen_offsets,
            vec![
                base_offset,
                base_offset,
                base_offset + super::SECTOR_SIZE as u64
            ]
        );
        let filled = io_buf.as_slice_mut(2);
        assert!(filled[..super::SECTOR_SIZE].iter().all(|&b| b == 0xaa));
        assert!(filled[super::SECTOR_SIZE..].iter().all(|&b| b == 0xbb));

        let mut exact_retries = 0usize;
        super::read_aligned_exact(
            super::FileId::Headers,
            0,
            io_buf.as_slice_mut(1),
            |dst, _| {
                if exact_retries < super::READ_EINTR_RETRIES_MAX {
                    exact_retries += 1;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                dst.fill(0xcc);
                Ok(super::SECTOR_SIZE)
            },
        )
        .unwrap();
        assert_eq!(exact_retries, super::READ_EINTR_RETRIES_MAX);

        let mut too_many_retries = 0usize;
        let eintr_err =
            super::read_aligned_exact(super::FileId::Headers, 0, io_buf.as_slice_mut(1), |_, _| {
                too_many_retries += 1;
                Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
            })
            .unwrap_err();
        assert_eq!(eintr_err.kind(), std::io::ErrorKind::Interrupted);
        assert_eq!(too_many_retries, super::READ_EINTR_RETRIES_MAX + 1);

        let mut perm_calls = 0usize;
        let perm_err =
            super::read_aligned_exact(super::FileId::Headers, 0, io_buf.as_slice_mut(1), |_, _| {
                perm_calls += 1;
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            })
            .unwrap_err();
        assert_eq!(perm_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(perm_calls, 1);

        let zero_err =
            super::read_aligned_exact(super::FileId::Headers, 0, io_buf.as_slice_mut(1), |_, _| {
                Ok(0)
            })
            .unwrap_err();
        assert_eq!(zero_err.kind(), std::io::ErrorKind::UnexpectedEof);

        let unaligned_err =
            super::read_aligned_exact(super::FileId::Headers, 0, io_buf.as_slice_mut(2), |_, _| {
                Ok(super::SECTOR_SIZE + 1)
            })
            .unwrap_err();
        assert_eq!(unaligned_err.kind(), std::io::ErrorKind::UnexpectedEof);

        assert_eq!(
            format!("{io_buf:?}"),
            "AlignedSectorBuf { sector_count: 2, .. }"
        );

        for count in [
            1usize,
            2,
            16,
            super::IO_CHUNK_SECTORS_MAX,
            super::IO_CHUNK_SECTORS_MAX + 3,
        ] {
            let mut aligned = super::AlignedSectorBuf::new(count);
            assert_eq!(aligned.as_bytes().len(), count * super::SECTOR_SIZE);
            assert_eq!(aligned.as_bytes().as_ptr().addr() % super::SECTOR_SIZE, 0);
            assert_eq!(aligned.sectors().len(), count);
            aligned.sectors_mut()[0][0] = 0x5a;
            aligned.sectors_mut()[count - 1][super::SECTOR_SIZE - 1] = 0xa5;
            assert_eq!(aligned.sectors()[0][0], 0x5a);
            assert_eq!(aligned.sectors()[count - 1][super::SECTOR_SIZE - 1], 0xa5);
            let sub = aligned.as_slice_mut(1);
            assert_eq!(sub.len(), super::SECTOR_SIZE);
            assert_eq!(sub.as_ptr().addr() % super::SECTOR_SIZE, 0);
            assert_eq!(sub[0], 0x5a);
            let cloned = aligned.clone();
            assert_eq!(cloned.as_bytes(), aligned.as_bytes());
            assert_eq!(cloned.as_bytes().as_ptr().addr() % super::SECTOR_SIZE, 0);
        }

        let scratch = super::IoScratch::default();
        let first_addr =
            super::with_io_scratch(Some(&scratch), 2, |buf| buf.as_slice_mut(2).as_ptr().addr());
        let second_addr =
            super::with_io_scratch(Some(&scratch), 2, |buf| buf.as_slice_mut(2).as_ptr().addr());
        assert_eq!(first_addr, second_addr);

        let held = scratch.buffer.lock().unwrap();
        let contended_addr = super::with_io_scratch(Some(&scratch), 2, |buf| {
            let slice = buf.as_slice_mut(2);
            assert_eq!(slice.as_ptr().addr() % super::SECTOR_SIZE, 0);
            slice.as_ptr().addr()
        });
        assert_ne!(contended_addr, first_addr);
        drop(held);

        let none_addr = super::with_io_scratch(None, 2, |buf| {
            let slice = buf.as_slice_mut(2);
            assert_eq!(slice.as_ptr().addr() % super::SECTOR_SIZE, 0);
            slice.as_ptr().addr()
        });
        assert_ne!(none_addr, first_addr);
    }

    #[test]
    fn aligned_reader_without_scratch_copies_only_complete_reads() {
        use super::Storage;

        let mut storage =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        assert!(storage.io_scratch().is_none());
        let file = super::FileId::UtxoGrid;
        let mut block = super::AlignedSectorBuf::new(2);
        block.sectors_mut()[0].fill(0x5a);
        block.sectors_mut()[1].fill(0xc3);
        storage.write_aligned_bytes(file, 3, &block).unwrap();
        storage.sync(file).unwrap();

        let reader = storage.sector_reader(file).unwrap();
        let mut out = super::AlignedSectorBuf::new(2);
        reader.read_aligned_bytes(3, out.read_buffer(2)).unwrap();
        assert_eq!(out.as_bytes(), block.as_bytes());
        let error = reader
            .read_aligned_bytes(4, out.read_buffer(2))
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(out.as_bytes(), block.as_bytes());
    }

    #[test]
    fn payload_read_propagates_second_chunk_errors_and_retries_from_start() {
        use super::Storage;

        let mut storage =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let file = super::FileId::UndoSegment(2);
        let start = 7u32;
        let mut payload = vec![0xab; super::IO_CHUNK_SECTORS_MAX * super::SECTOR_SIZE];
        payload.push(0xcd);
        let len = u32::try_from(payload.len()).unwrap();
        storage
            .write_padded_bytes(file, u64::from(start), &payload)
            .unwrap();
        storage.sync(file).unwrap();

        let read = || super::read_payload_sectors(&storage, file, start, len);
        storage
            .disk()
            .set_fail_once_at(1, std::io::ErrorKind::PermissionDenied);
        let super::ReadBlockError::Io(error) = read().unwrap_err() else {
            panic!("second chunk read must preserve I/O errors");
        };
        assert_eq!(error.file, file);
        assert_eq!(error.operation, super::Operation::Read);
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(read().unwrap(), payload);

        storage
            .disk()
            .set_fail_once_at(1, std::io::ErrorKind::UnexpectedEof);
        assert_eq!(read().unwrap_err(), super::ReadBlockError::Corrupt);
        assert_eq!(read().unwrap(), payload);
    }

    #[test]
    fn posix_storage_aligned_bytes_padded_writes_and_contended_scratch() {
        use super::Storage;

        let dir =
            std::env::temp_dir().join(format!("elo-storage-posix-aligned-{}", std::process::id()));
        if let Err(error) = std::fs::remove_dir_all(&dir) {
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        }

        {
            let mut storage = super::PosixStorage::open(&dir).unwrap();

            let large_len = (super::IO_CHUNK_SECTORS_MAX + 1) * super::SECTOR_SIZE + 137;
            let large_payload: Vec<u8> = (0..large_len)
                .map(|i| ((i * 29 + 11) & 0xff) as u8 | 1)
                .collect();
            storage
                .write_padded_bytes(super::FileId::BlockSegment(0), 0, &large_payload)
                .unwrap();

            let scratch_address = super::with_io_scratch(storage.io_scratch(), 1, |buf| {
                buf.as_bytes_mut().fill(0);
                buf.as_bytes().as_ptr().addr()
            });
            let read_large = super::read_payload_sectors(
                &storage,
                super::FileId::BlockSegment(0),
                0,
                u32::try_from(large_len).unwrap(),
            )
            .unwrap();
            assert_eq!(read_large, large_payload);
            {
                let held = storage.io_scratch.buffer.lock().unwrap();
                let scratch = held.as_ref().unwrap().as_bytes();
                assert_eq!(scratch.as_ptr().addr(), scratch_address);
                let tail = &large_payload[super::IO_CHUNK_SECTORS_MAX * super::SECTOR_SIZE..];
                assert_eq!(&scratch[..tail.len()], tail);
                assert_eq!(
                    super::read_payload_sectors(
                        &storage,
                        super::FileId::BlockSegment(0),
                        0,
                        u32::try_from(large_len).unwrap(),
                    )
                    .unwrap(),
                    large_payload
                );
            }

            let small_sector = super::sectors_for_bytes(u32::try_from(large_len).unwrap());
            let small_payload = [0x33u8; 17];
            storage
                .write_padded_bytes(
                    super::FileId::BlockSegment(0),
                    u64::from(small_sector),
                    &small_payload,
                )
                .unwrap();
            let mut verify_sector = super::AlignedSectorBuf::new(1);
            storage
                .read_aligned_bytes(
                    super::FileId::BlockSegment(0),
                    u64::from(small_sector),
                    verify_sector.read_buffer(1),
                )
                .unwrap();
            assert_eq!(&verify_sector.as_bytes()[..17], &small_payload);
            assert!(verify_sector.as_bytes()[17..].iter().all(|&byte| byte == 0));

            let last_large_sector = small_sector - 1;
            let mut corrupt_tail = super::AlignedSectorBuf::new(1);
            storage
                .read_aligned_bytes(
                    super::FileId::BlockSegment(0),
                    u64::from(last_large_sector),
                    corrupt_tail.read_buffer(1),
                )
                .unwrap();
            corrupt_tail.as_bytes_mut()[super::SECTOR_SIZE - 1] = 0x7f;
            storage
                .write_aligned_bytes(
                    super::FileId::BlockSegment(0),
                    u64::from(last_large_sector),
                    &corrupt_tail,
                )
                .unwrap();
            assert_eq!(
                super::read_payload_sectors(
                    &storage,
                    super::FileId::BlockSegment(0),
                    0,
                    u32::try_from(large_len).unwrap(),
                )
                .unwrap_err(),
                super::ReadBlockError::Corrupt
            );

            let multi_sectors = super::IO_CHUNK_SECTORS_MAX + 6;
            let mut aligned_write = super::AlignedSectorBuf::new(multi_sectors);
            for (idx, sector) in aligned_write.sectors_mut().iter_mut().enumerate() {
                sector.fill(((idx * 7 + 3) & 0xff) as u8);
            }
            let lazy_file = super::FileId::TxidGrid;
            let past_end =
                (i64::MAX as u64) / (super::SECTOR_SIZE as u64) - super::IO_CHUNK_SECTORS_MAX_U64;
            let error = storage
                .write_aligned_bytes(lazy_file, past_end, &aligned_write)
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            let error = storage
                .write_padded_bytes(lazy_file, past_end, &large_payload)
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(!dir.join(lazy_file.name()).exists());

            storage
                .write_aligned_bytes(super::FileId::Headers, 0, &aligned_write)
                .unwrap();

            let mut aligned_read = super::AlignedSectorBuf::new(multi_sectors);
            storage
                .read_aligned_bytes(
                    super::FileId::Headers,
                    0,
                    aligned_read.read_buffer(multi_sectors),
                )
                .unwrap();
            assert_eq!(aligned_read.as_bytes(), aligned_write.as_bytes());

            let mut zero_visits = 0usize;
            super::for_each_sector_chunk(&storage, super::FileId::Headers, 0, |_, _| {
                zero_visits += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(zero_visits, 0);

            let mut visited = 0u64;
            super::for_each_sector_chunk(
                &storage,
                super::FileId::Headers,
                multi_sectors as u64,
                |sector_index, sector_bytes| {
                    assert_eq!(sector_index, visited);
                    assert_eq!(
                        sector_bytes,
                        &aligned_write.sectors()[usize::try_from(sector_index).unwrap()]
                    );
                    visited += 1;
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(visited, multi_sectors as u64);

            let held = storage.io_scratch.buffer.lock().unwrap();
            let mut contended_read = vec![super::Sector::ZERO; multi_sectors];
            storage
                .read_sectors(super::FileId::Headers, 0, &mut contended_read)
                .unwrap();
            drop(held);
            for (sector, expected) in contended_read.iter().zip(aligned_write.sectors()) {
                assert_eq!(sector.as_bytes(), expected);
            }

            let mut grid_write = super::AlignedSectorBuf::new(16);
            for (idx, sector) in grid_write.sectors_mut().iter_mut().enumerate() {
                sector.fill(((idx * 13 + 5) & 0xff) as u8);
            }
            storage
                .write_aligned_bytes(super::FileId::UtxoGrid, 0, &grid_write)
                .unwrap();
            let reader = storage.sector_reader(super::FileId::UtxoGrid).unwrap();
            let mut grid_read = super::AlignedSectorBuf::new(16);
            reader
                .read_aligned_bytes(0, grid_read.read_buffer(16))
                .unwrap();
            assert_eq!(grid_read.as_bytes(), grid_write.as_bytes());
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn posix_storage_segment_sync_state_preserves_dirty_handle() {
        use super::Storage;

        let dir = std::env::temp_dir().join(format!(
            "elo-storage-posix-segment-sync-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut storage = super::PosixStorage::open(&dir).unwrap();
            let sector = super::Sector::ZERO;

            assert!(
                !storage
                    .flush_active_segment_if_dirty(super::SegmentKind::Block)
                    .unwrap()
            );
            storage
                .write_sectors(super::FileId::BlockSegment(0), 0, &[sector])
                .unwrap();
            assert_eq!(
                storage
                    .active_block
                    .as_ref()
                    .map(|a| (a.segment, a.sync_state)),
                Some((0, super::SegmentSyncState::Dirty))
            );
            assert!(
                storage
                    .flush_active_segment_if_dirty(super::SegmentKind::Block)
                    .unwrap()
            );
            assert_eq!(
                storage
                    .active_block
                    .as_ref()
                    .map(|a| (a.segment, a.sync_state)),
                Some((0, super::SegmentSyncState::Clean))
            );
            assert!(
                !storage
                    .flush_active_segment_if_dirty(super::SegmentKind::Block)
                    .unwrap()
            );

            storage
                .write_sectors(super::FileId::BlockSegment(0), 1, &[sector])
                .unwrap();
            assert_eq!(
                storage
                    .active_block
                    .as_ref()
                    .map(|a| (a.segment, a.sync_state)),
                Some((0, super::SegmentSyncState::Dirty))
            );
            storage
                .write_sectors(super::FileId::BlockSegment(1), 0, &[sector])
                .unwrap();
            assert_eq!(
                storage
                    .active_block
                    .as_ref()
                    .map(|a| (a.segment, a.sync_state)),
                Some((1, super::SegmentSyncState::Dirty))
            );
            storage.sync(super::FileId::BlockSegment(0)).unwrap();
            assert_eq!(
                storage
                    .active_block
                    .as_ref()
                    .map(|a| (a.segment, a.sync_state)),
                Some((1, super::SegmentSyncState::Dirty))
            );
            storage.sync(super::FileId::BlockSegment(1)).unwrap();
            assert_eq!(
                storage
                    .active_block
                    .as_ref()
                    .map(|a| (a.segment, a.sync_state)),
                Some((1, super::SegmentSyncState::Clean))
            );
            storage
                .truncate_sectors(super::FileId::BlockSegment(1), 0)
                .unwrap();
            assert_eq!(
                storage
                    .active_block
                    .as_ref()
                    .map(|a| (a.segment, a.sync_state)),
                Some((1, super::SegmentSyncState::Dirty))
            );

            storage
                .write_sectors(super::FileId::UndoSegment(0), 0, &[sector])
                .unwrap();
            storage
                .write_sectors(super::FileId::UndoSegment(1), 0, &[sector])
                .unwrap();
            storage.sync(super::FileId::UndoSegment(0)).unwrap();
            assert_eq!(
                storage
                    .active_undo
                    .as_ref()
                    .map(|a| (a.segment, a.sync_state)),
                Some((1, super::SegmentSyncState::Dirty))
            );
            storage.sync(super::FileId::UndoSegment(1)).unwrap();
            assert_eq!(
                storage
                    .active_undo
                    .as_ref()
                    .map(|a| (a.segment, a.sync_state)),
                Some((1, super::SegmentSyncState::Clean))
            );

            storage
                .remove_segments_above(super::SegmentKind::Block, 0)
                .unwrap();
            assert!(storage.active_block.is_none());
            storage
                .remove_segments_above(super::SegmentKind::Undo, 0)
                .unwrap();
            assert!(storage.active_undo.is_none());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn header_store_open_chunk_boundaries_63_64_65_sectors() {
        let network = crate::chainparams::Network::Regtest;
        let max_headers = 65 * super::HEADERS_PER_SECTOR;
        let all_headers = regtest_chain_headers(max_headers);

        for sector_count in [63usize, 64, 65] {
            let slice_end = sector_count * super::HEADERS_PER_SECTOR;
            let expected = &all_headers[..=slice_end];

            let (mut store, _, shared) =
                open_sim(super::test_support::SimDisk::new(), network).unwrap();
            store
                .commit(
                    0,
                    &[],
                    &expected[0],
                    &expected[1..],
                    expected[slice_end].hash(),
                    work_of_chain(network, expected),
                )
                .unwrap();

            let (reopened, loaded, _) = open_sim(shared.disk().reboot(), network).unwrap();
            assert_eq!(reopened.sector_digests.len(), sector_count);
            assert_eq!(loaded.headers, expected);

            if sector_count == 65 {
                let mut corrupted = shared.disk().reboot();
                corrupted.corrupt_bit(super::FileId::Headers, 64 * super::SECTOR_SIZE + 64, 0);
                assert_eq!(
                    open_sim(corrupted, network).unwrap_err(),
                    super::OpenError::Corrupt(super::CorruptReason::HeaderSector)
                );
            }
        }
    }

    #[test]
    fn decode_superblock_and_filter_meta_reject_every_malformed_field() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(40);
        let work = work_of_chain(network, &headers);
        let genesis_hash = *headers[0].hash().as_byte_array();

        let filter_bytes = vec![0x01, 0xaa, 0xbb];
        let filter_hash = *bitcoin_hashes::sha256d::Hash::hash(&filter_bytes).as_byte_array();
        let filter_header = *crate::blockfilter::filter_header(
            bitcoin_hashes::sha256d::Hash::from_byte_array(filter_hash),
            crate::blockfilter::GENESIS_PREV_FILTER_HEADER,
        )
        .as_byte_array();
        let valid_row = super::FilterMeta {
            filter_segment: 0,
            filter_sector: 0,
            filter_len: 3,
            block_hash: genesis_hash,
            filter_hash,
            filter_header,
        };
        let mut row_bytes = [0u8; super::FILTER_META_ROW_SIZE];
        valid_row.encode_into(&mut row_bytes);
        assert_eq!(super::FilterMeta::decode(&row_bytes), Some(valid_row));

        for (offset, val) in [
            (8usize, 0u32),
            (8, (super::FILTER_RAW_SIZE_MAX as u32) + 1),
            (4, u32::MAX),
            (12, 1),
            (112, 1),
            (124, 1),
        ] {
            let mut bad = row_bytes;
            bad[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
            assert_eq!(super::FilterMeta::decode(&bad), None, "offset {offset}");
        }
        let min_row = super::FilterMeta {
            filter_len: super::FILTER_RAW_SIZE_MIN,
            ..valid_row
        };
        min_row.encode_into(&mut row_bytes);
        assert_eq!(super::FilterMeta::decode(&row_bytes), Some(min_row));

        let max_row = super::FilterMeta {
            filter_len: super::FILTER_RAW_SIZE_MAX as u32,
            ..valid_row
        };
        max_row.encode_into(&mut row_bytes);
        assert_eq!(super::FilterMeta::decode(&row_bytes), Some(max_row));

        let rows = vec![valid_row; super::FILTER_METAS_PER_SECTOR];
        let (fsector0, fdigest0) = super::encode_chained_rows(network, 0, [0; 32], &rows);
        let (fsector1, fdigest1) = super::encode_chained_rows(network, 1, fdigest0, &rows);
        let mut fout = Vec::<super::FilterMeta>::new();
        assert_eq!(
            super::decode_chained_rows(network, 0, [0; 32], &fsector0, &mut fout),
            Some(fdigest0)
        );
        assert_eq!(
            super::decode_chained_rows(network, 1, fdigest0, &fsector1, &mut fout),
            Some(fdigest1)
        );
        for mutate in [
            |s: &mut [u8]| s[0] ^= 1,
            |s: &mut [u8]| {
                s[4..8].copy_from_slice(&1u32.to_le_bytes());
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[8..12].copy_from_slice(&crate::chainparams::Network::Mainnet.magic());
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[12..16].copy_from_slice(&30u32.to_le_bytes());
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[16..24].copy_from_slice(&9u64.to_le_bytes());
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[24] ^= 1;
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[56] = 1;
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[super::HEADER_SECTOR_HEADER_SIZE
                    + super::FILTER_METAS_PER_SECTOR * super::FILTER_META_ROW_SIZE] = 1;
                resign_sector(s);
            },
            |s: &mut [u8]| {
                s[super::HEADER_SECTOR_HEADER_SIZE + 8..super::HEADER_SECTOR_HEADER_SIZE + 12]
                    .copy_from_slice(&0u32.to_le_bytes());
                resign_sector(s);
            },
            |s: &mut [u8]| s[super::SECTOR_SIZE - 1] ^= 1,
        ] {
            let mut bad = fsector1;
            mutate(&mut bad.0);
            assert_eq!(
                super::decode_chained_rows(network, 1, fdigest0, &bad, &mut fout),
                None
            );
        }

        let sb = super::Superblock {
            state: super::SuperblockState::Clean {
                sequence: super::SuperblockSequence::new(2).unwrap(),
            },
            header_count: 41,
            full_sectors: 0,
            last_sector_digest: [0; 32],
            tip_hash: *headers[40].hash().as_byte_array(),
            tip_work: work,
            tail: headers.clone(),
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Populated(super::NonEmptyFilterCursor {
                count: std::num::NonZeroU64::new(63).unwrap(),
                active_segment: 0,
                active_sectors: std::num::NonZeroU32::new(1).unwrap(),
                meta_full_sectors: 2,
                meta_last_digest: fdigest1,
                tip_filter_header: filter_header,
                tip_block_hash: genesis_hash,
            }),
            filter_meta_tail: vec![valid_row],
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let encoded = super::encode_superblock(network, 1, &sb);
        let [
            meta,
            tail,
            mtail,
            ftail,
            txpos_m,
            txpos_d,
            txpos_data,
            txid_m,
        ] = encoded;
        assert!(matches!(
            super::decode_superblock(network, 1, &encoded),
            super::DecodedSuperblock::Valid(_)
        ));
        let make_filter_sectors = |m: super::Sector, ft: super::Sector| {
            [m, tail, mtail, ft, txpos_m, txpos_d, txpos_data, txid_m]
        };
        let check_corrupt = |m: super::Sector, ft: super::Sector| {
            assert!(matches!(
                super::decode_superblock(network, 1, &make_filter_sectors(m, ft)),
                super::DecodedSuperblock::Corrupt
            ));
        };

        let mut bad = meta;
        bad.0[372] = 1;
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, ftail);

        let make_filter_count_meta = |count: u64, tail_rows: &[super::FilterMeta]| {
            let ftail_sector = super::encode_tail_sector(tail_rows);
            let ftail_digest = super::sha256_bytes(ftail_sector.as_bytes());
            let mut m = meta;
            m.0[344..352].copy_from_slice(&count.to_le_bytes());
            m.0[360..368]
                .copy_from_slice(&(count / super::FILTER_METAS_PER_SECTOR as u64).to_le_bytes());
            m.0[368..372].copy_from_slice(
                &((count % super::FILTER_METAS_PER_SECTOR as u64) as u32).to_le_bytes(),
            );
            m.0[408..440].copy_from_slice(&ftail_digest);
            resign_superblock_meta(&mut m.0);
            (m, ftail_sector)
        };
        let max_tail_count =
            (super::HEADER_COUNT_MAX % super::FILTER_METAS_PER_SECTOR as u64) as usize;
        let max_tail_rows = vec![valid_row; max_tail_count];
        let (max_meta, max_ftail) = make_filter_count_meta(super::HEADER_COUNT_MAX, &max_tail_rows);
        assert!(matches!(
            super::decode_superblock(network, 1, &make_filter_sectors(max_meta, max_ftail)),
            super::DecodedSuperblock::Valid(_)
        ));
        for over in [
            super::HEADER_COUNT_MAX + super::FILTER_METAS_PER_SECTOR as u64,
            super::HEADER_COUNT_MAX + 2 * super::FILTER_METAS_PER_SECTOR as u64,
        ] {
            let (bad_m, bad_ft) = make_filter_count_meta(over, &max_tail_rows);
            check_corrupt(bad_m, bad_ft);
        }

        let mut bad = meta;
        bad.0[360..368].copy_from_slice(&1u64.to_le_bytes());
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, ftail);

        let mut bad = meta;
        bad.0[368..372].copy_from_slice(&2u32.to_le_bytes());
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, ftail);

        let mut bad = meta;
        bad.0[356..360].copy_from_slice(&0u32.to_le_bytes());
        resign_superblock_meta(&mut bad.0);
        check_corrupt(bad, ftail);

        for offset in [352usize, 356, 440, 472] {
            let mut bad = meta;
            bad.0[offset] ^= 1;
            resign_superblock_meta(&mut bad.0);
            check_corrupt(bad, ftail);
        }

        let mut bad_ftail = ftail;
        bad_ftail.0[0] ^= 1;
        check_corrupt(meta, bad_ftail);

        let mut bad_ftail_pad = ftail;
        bad_ftail_pad.0[super::SECTOR_SIZE - 1] = 1;
        let mut meta_pad = meta;
        meta_pad.0[408..440].copy_from_slice(&super::sha256_bytes(bad_ftail_pad.as_bytes()));
        resign_superblock_meta(&mut meta_pad.0);
        check_corrupt(meta_pad, bad_ftail_pad);

        let empty_sb = super::Superblock {
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            ..sb
        };
        let empty_sectors = super::encode_superblock(network, 0, &empty_sb);
        for offset in [352usize, 356, 376, 440, 472] {
            let mut bad = empty_sectors;
            bad[0].0[offset] = 1;
            resign_superblock_meta(&mut bad[0].0);
            assert!(matches!(
                super::decode_superblock(network, 0, &bad),
                super::DecodedSuperblock::Corrupt
            ));
        }
    }

    #[test]
    fn out_of_order_flushes_fresh_and_append_preserve_atomicity() {
        let network = crate::chainparams::Network::Regtest;
        let torn_offsets = [0usize, 1, 64, 4064, 4095];

        let base_headers = regtest_chain_headers(120);
        let base_work = work_of_chain(network, &base_headers);

        let (_, _, fresh_shared) = open_sim(super::test_support::SimDisk::new(), network).unwrap();
        let fresh_ops = fresh_shared.disk().ops().to_vec();
        assert!(!fresh_ops.is_empty());
        for stop_op in 0..fresh_ops.len() {
            let staged = super::test_support::SimDisk::apply_recorded_barriers(
                &super::test_support::SimDisk::new(),
                &fresh_ops,
                stop_op,
            );
            for crashed in staged.crash_variants(&torn_offsets) {
                match open_sim(crashed, network) {
                    Ok((_, loaded, _)) => assert_eq!(loaded.headers, vec![base_headers[0]]),
                    Err(super::OpenError::Corrupt(super::CorruptReason::Superblock)) => {}
                    Err(other) => panic!("unexpected fresh-store crash error: {other:?}"),
                }
            }
        }

        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        let first_work = work_of_chain(network, &base_headers[..=30]);
        store
            .commit(
                0,
                &[],
                &base_headers[0],
                &base_headers[1..=30],
                base_headers[30].hash(),
                first_work,
            )
            .unwrap();
        let before_append = shared.disk().reboot();
        shared.disk().clear_trace();
        store
            .commit(
                30,
                &base_headers[..30],
                &base_headers[30],
                &base_headers[31..=120],
                base_headers[120].hash(),
                base_work,
            )
            .unwrap();
        let append_ops = shared.disk().ops().to_vec();
        for stop_op in 0..append_ops.len() {
            let staged = super::test_support::SimDisk::apply_recorded_barriers(
                &before_append,
                &append_ops,
                stop_op,
            );
            for crashed in staged.crash_variants(&torn_offsets) {
                let (_, loaded, reopened) = open_sim(crashed, network).unwrap();
                assert!(
                    loaded.headers == base_headers[..=30] || loaded.headers == base_headers[..=120]
                );
                assert_eq!(
                    reopened.disk().durable_bytes(super::FileId::Headers).len(),
                    (loaded.headers.len() / super::HEADERS_PER_SECTOR) * super::SECTOR_SIZE
                );
            }
        }

        let append_without_headers_sync: Vec<_> = append_ops
            .iter()
            .filter(|op| {
                !matches!(
                    op,
                    super::test_support::RecordedOp::Sync {
                        file: super::FileId::Headers
                    }
                )
            })
            .cloned()
            .collect();
        let unsynced_headers_disk = super::test_support::SimDisk::apply_recorded_barriers(
            &before_append,
            &append_without_headers_sync,
            append_without_headers_sync.len() - 1,
        )
        .reboot();
        assert_eq!(
            open_sim(unsynced_headers_disk, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::HeadersTruncated)
        );
    }

    #[test]
    fn out_of_order_flushes_reorgs_and_replay_preserve_atomicity() {
        let network = crate::chainparams::Network::Regtest;
        let torn_offsets = [0usize, 1, 64, 4064, 4095];

        let base_headers = regtest_chain_headers(120);
        let base_work = work_of_chain(network, &base_headers);

        let deep_fork = {
            let mut branch = base_headers[..=10].to_vec();
            branch.extend(crate::fixtures::branch_on(&base_headers[10], 115));
            branch
        };
        let shorter_fork = {
            let mut branch = base_headers[..=60].to_vec();
            branch.extend(crate::fixtures::branch_on(&base_headers[60], 20));
            branch
        };
        let shallow_fork = {
            let mut branch = base_headers[..=105].to_vec();
            branch.extend(crate::fixtures::branch_on(&base_headers[105], 20));
            branch
        };
        let reset_fork = vec![base_headers[0]];

        for (fork_height, new_chain) in [
            (10usize, deep_fork.clone()),
            (60, shorter_fork),
            (105, shallow_fork),
            (0, reset_fork),
        ] {
            let (mut reorg_store, _, reorg_shared) =
                open_sim(super::test_support::SimDisk::new(), network).unwrap();
            reorg_store
                .commit(
                    0,
                    &[],
                    &base_headers[0],
                    &base_headers[1..],
                    base_headers[120].hash(),
                    base_work,
                )
                .unwrap();
            let before_reorg = reorg_shared.disk().reboot();
            reorg_shared.disk().clear_trace();
            let new_work = work_of_chain(network, &new_chain);
            reorg_store
                .commit(
                    fork_height,
                    &base_headers[..120],
                    &base_headers[120],
                    &new_chain[fork_height + 1..],
                    new_chain.last().unwrap().hash(),
                    new_work,
                )
                .unwrap();
            let reorg_ops = reorg_shared.disk().ops().to_vec();
            for stop_op in 0..reorg_ops.len() {
                let staged = super::test_support::SimDisk::apply_recorded_barriers(
                    &before_reorg,
                    &reorg_ops,
                    stop_op,
                );
                for crashed in staged.crash_variants(&torn_offsets) {
                    let (_, loaded, reopened) = open_sim(crashed, network).unwrap();
                    assert!(loaded.headers == base_headers || loaded.headers == new_chain);
                    assert!(
                        reopened
                            .disk()
                            .durable_bytes(super::FileId::Reorg)
                            .is_empty()
                    );
                }
            }

            if fork_height == 10 {
                let pending_stop = reorg_ops
                    .iter()
                    .position(|op| {
                        matches!(
                            op,
                            super::test_support::RecordedOp::Write {
                                file: super::FileId::Headers,
                                ..
                            }
                        )
                    })
                    .unwrap()
                    - 1;
                let pending_disk = super::test_support::SimDisk::apply_recorded_barriers(
                    &before_reorg,
                    &reorg_ops,
                    pending_stop,
                )
                .reboot();
                let (_, loaded_replay, replay_shared) =
                    open_sim(pending_disk.clone(), network).unwrap();
                assert_eq!(loaded_replay.headers, new_chain);
                let replay_ops = replay_shared.disk().ops().to_vec();
                for stop_op in 0..replay_ops.len() {
                    let staged = super::test_support::SimDisk::apply_recorded_barriers(
                        &pending_disk,
                        &replay_ops,
                        stop_op,
                    );
                    for crashed in staged.crash_variants(&torn_offsets) {
                        let (_, loaded, reopened) = open_sim(crashed, network).unwrap();
                        assert_eq!(loaded.headers, new_chain);
                        assert!(
                            reopened
                                .disk()
                                .durable_bytes(super::FileId::Reorg)
                                .is_empty()
                        );
                    }
                }

                let without_reorg_sync: Vec<_> = reorg_ops[..=pending_stop]
                    .iter()
                    .filter(|op| {
                        !matches!(
                            op,
                            super::test_support::RecordedOp::Sync {
                                file: super::FileId::Reorg
                            }
                        )
                    })
                    .cloned()
                    .collect();
                let unsynced_reorg_disk = super::test_support::SimDisk::apply_recorded_barriers(
                    &before_reorg,
                    &without_reorg_sync,
                    without_reorg_sync.len() - 1,
                )
                .reboot();
                assert_eq!(
                    open_sim(unsynced_reorg_disk, network).unwrap_err(),
                    super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
                );
            }
        }
    }

    #[test]
    fn out_of_order_flushes_blocks_and_truncate_preserve_atomicity() {
        let network = crate::chainparams::Network::Regtest;
        let torn_offsets = [0usize, 1, 64, 4064, 4095];

        let block_headers = regtest_chain_headers(45);
        let (mut blk_store, _, blk_shared) =
            open_sim_limit(super::test_support::SimDisk::new(), network, 4).unwrap();
        blk_store
            .commit(
                0,
                &[],
                &block_headers[0],
                &block_headers[1..],
                block_headers[45].hash(),
                work_of_chain(network, &block_headers),
            )
            .unwrap();
        let payloads: Vec<(Vec<u8>, Vec<u8>, u32, u32)> = (1..=40)
            .map(|height| {
                let blk_len = if height % 3 == 0 {
                    4_500
                } else {
                    400 + height * 11
                };
                let undo_len = if height % 5 == 0 {
                    4_300
                } else {
                    90 + height * 3
                };
                (
                    synthetic_payload(height as u8, blk_len),
                    synthetic_payload((height as u8).wrapping_add(77), undo_len),
                    (height % 4 + 1) as u32,
                    (height % 5 + 1) as u32,
                )
            })
            .collect();
        let batch1: Vec<_> = payloads[..29]
            .iter()
            .map(|(b, u, t, o)| super::BlockRecord {
                raw_block: b,
                raw_undo: u,
                tx_count: *t,
                out_count: *o,
            })
            .collect();
        blk_store.append_blocks(&batch1).unwrap();

        let before_blk_batch2 = blk_shared.disk().reboot();
        blk_shared.disk().clear_trace();
        let batch2: Vec<_> = payloads[29..40]
            .iter()
            .map(|(b, u, t, o)| super::BlockRecord {
                raw_block: b,
                raw_undo: u,
                tx_count: *t,
                out_count: *o,
            })
            .collect();
        blk_store.append_blocks(&batch2).unwrap();
        let blk_ops = blk_shared.disk().ops().to_vec();
        for stop_op in 0..blk_ops.len() {
            let staged = super::test_support::SimDisk::apply_recorded_barriers(
                &before_blk_batch2,
                &blk_ops,
                stop_op,
            );
            for crashed in staged.crash_variants(&torn_offsets) {
                let (recovered, _, _) = open_sim_limit(crashed, network, 4).unwrap();
                let height = recovered.blocks_height();
                assert!(height == 29 || height == 40);
                let tip_nz = std::num::NonZeroUsize::new(height).unwrap();
                assert_eq!(
                    recovered.read_block(tip_nz).unwrap(),
                    payloads[height - 1].0
                );
                assert_eq!(recovered.read_undo(tip_nz).unwrap(), payloads[height - 1].1);
            }
        }

        let without_meta_sync: Vec<_> = blk_ops
            .iter()
            .filter(|op| {
                !matches!(
                    op,
                    super::test_support::RecordedOp::Sync {
                        file: super::FileId::BlockMeta
                    }
                )
            })
            .cloned()
            .collect();
        let unsynced_meta_disk = super::test_support::SimDisk::apply_recorded_barriers(
            &before_blk_batch2,
            &without_meta_sync,
            without_meta_sync.len() - 1,
        )
        .reboot();
        assert_eq!(
            open_sim_limit(unsynced_meta_disk, network, 4).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::BlockMetaTruncated)
        );

        let without_blk_seg_sync: Vec<_> = blk_ops
            .iter()
            .filter(|op| {
                !matches!(
                    op,
                    super::test_support::RecordedOp::Sync {
                        file: super::FileId::BlockSegment(_)
                    }
                )
            })
            .cloned()
            .collect();
        let unsynced_blk_seg_disk = super::test_support::SimDisk::apply_recorded_barriers(
            &before_blk_batch2,
            &without_blk_seg_sync,
            without_blk_seg_sync.len() - 1,
        )
        .reboot();
        let (corrupt_blk_store, _, _) = open_sim_limit(unsynced_blk_seg_disk, network, 4).unwrap();
        assert_eq!(corrupt_blk_store.blocks_height(), 40);
        assert_eq!(
            corrupt_blk_store
                .read_block(std::num::NonZeroUsize::new(40).unwrap())
                .unwrap_err(),
            super::ReadBlockError::Corrupt
        );

        let before_truncate = blk_shared.disk().reboot();
        blk_shared.disk().clear_trace();
        blk_store.truncate_blocks_to(20).unwrap();
        let trunc_ops = blk_shared.disk().ops().to_vec();
        for stop_op in 0..trunc_ops.len() {
            let staged = super::test_support::SimDisk::apply_recorded_barriers(
                &before_truncate,
                &trunc_ops,
                stop_op,
            );
            for crashed in staged.crash_variants(&torn_offsets) {
                let (recovered, _, _) = open_sim_limit(crashed, network, 4).unwrap();
                let height = recovered.blocks_height();
                assert!(height == 40 || height == 20);
                let tip_nz = std::num::NonZeroUsize::new(height).unwrap();
                assert_eq!(
                    recovered.read_block(tip_nz).unwrap(),
                    payloads[height - 1].0
                );
            }
        }
    }

    #[test]
    fn out_of_order_flushes_grid_checkpoint_preserves_atomicity() {
        let torn_offsets = [0usize, 1, 64, 4064, 4095];
        let grid_file = super::FileId::Reorg;
        let grid_cap = 16u64;
        let grid_shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let mut grid = crate::grid::Grid::open(grid_shared.clone(), grid_file, grid_cap).unwrap();
        let p1 = grid
            .write_block(crate::grid::UserBlockKind::Manifest, b"gen-1")
            .unwrap();
        grid.checkpoint(Some(p1)).unwrap();

        let before_grid_ckpt = grid_shared.disk().reboot();
        grid_shared.disk().clear_trace();
        let p2 = grid
            .write_block(crate::grid::UserBlockKind::TableData, &[0x55; 9000])
            .unwrap();
        let p3 = grid
            .write_block(crate::grid::UserBlockKind::Filter, &[0x66; 5000])
            .unwrap();
        grid.checkpoint(Some(p2)).unwrap();
        let grid_ops = grid_shared.disk().ops().to_vec();
        for stop_op in 0..grid_ops.len() {
            let staged = super::test_support::SimDisk::apply_recorded_barriers(
                &before_grid_ckpt,
                &grid_ops,
                stop_op,
            );
            for crashed in staged.crash_variants(&torn_offsets) {
                let reopened = crate::grid::Grid::open(
                    super::test_support::SharedSimStorage::new(crashed),
                    grid_file,
                    grid_cap,
                )
                .unwrap();
                assert!(reopened.sequence() == 2 || reopened.sequence() == 3);
                if reopened.sequence() == 2 {
                    assert_eq!(reopened.user_root(), Some(p1));
                    assert_eq!(
                        reopened
                            .read_block(p1, crate::grid::UserBlockKind::Manifest)
                            .unwrap(),
                        b"gen-1"
                    );
                } else {
                    assert_eq!(reopened.user_root(), Some(p2));
                    assert_eq!(
                        reopened
                            .read_block(p2, crate::grid::UserBlockKind::TableData)
                            .unwrap(),
                        vec![0x55; 9000]
                    );
                    assert_eq!(
                        reopened
                            .read_block(p3, crate::grid::UserBlockKind::Filter)
                            .unwrap(),
                        vec![0x66; 5000]
                    );
                }
            }
        }

        let first_grid_sync = grid_ops
            .iter()
            .position(|op| matches!(op, super::test_support::RecordedOp::Sync { .. }))
            .unwrap();
        let mut grid_without_data_sync = grid_ops.clone();
        grid_without_data_sync.remove(first_grid_sync);
        let grid_first_sb_sync = grid_without_data_sync
            .iter()
            .position(|op| matches!(op, super::test_support::RecordedOp::Sync { .. }))
            .unwrap();
        let unsynced_grid_disk = super::test_support::SimDisk::apply_recorded_barriers(
            &before_grid_ckpt,
            &grid_without_data_sync,
            grid_first_sb_sync - 1,
        );
        let sb_only = unsynced_grid_disk
            .crash_variants(&[])
            .into_iter()
            .find(|candidate| {
                crate::grid::Grid::open(
                    super::test_support::SharedSimStorage::new(candidate.clone()),
                    grid_file,
                    grid_cap,
                )
                .is_err()
            });
        assert!(sb_only.is_some());
    }

    #[test]
    fn multi_segment_filters_and_filter_meta_roundtrip_truncate_and_survive_crashes() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(40);
        let (mut store, _, shared) =
            open_sim_limit(super::test_support::SimDisk::new(), network, 4).unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers[40].hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let blk_payloads: Vec<(Vec<u8>, Vec<u8>)> = (1..=36)
            .map(|h| {
                (
                    synthetic_payload(h as u8, 200 + h),
                    synthetic_payload((h + 50) as u8, 80 + h),
                )
            })
            .collect();
        let blk_records: Vec<_> = blk_payloads
            .iter()
            .map(|(b, u)| super::BlockRecord {
                raw_block: b,
                raw_undo: u,
                tx_count: 1,
                out_count: 1,
            })
            .collect();
        store.append_blocks(&blk_records).unwrap();
        assert_eq!(store.filter_count(), 0);
        assert_eq!(store.filter_tip(), None);
        assert!(
            shared
                .disk()
                .durable_bytes(super::FileId::FilterMeta)
                .is_empty()
        );
        assert!(
            shared
                .disk()
                .segment_ids(super::SegmentKind::Filter)
                .is_empty()
        );

        let mut filter_payloads = Vec::with_capacity(37);
        let mut filter_hashes = Vec::with_capacity(37);
        let mut filter_headers = Vec::with_capacity(37);
        let mut prev_header = crate::blockfilter::GENESIS_PREV_FILTER_HEADER;
        for height in 0..=36 {
            let len = if height % 7 == 0 {
                5000
            } else {
                1 + height * 13
            };
            let raw = synthetic_payload((height as u8).wrapping_add(7), len);
            let fhash = bitcoin_hashes::sha256d::Hash::hash(&raw);
            let fheader = crate::blockfilter::filter_header(fhash, prev_header);
            prev_header = fheader;
            filter_payloads.push(raw);
            filter_hashes.push(*fhash.as_byte_array());
            filter_headers.push(*fheader.as_byte_array());
        }
        let make_records =
            |range: std::ops::RangeInclusive<usize>| -> Vec<super::FilterRecord<'_>> {
                range
                    .map(|h| super::FilterRecord {
                        block_hash: *headers[h].hash().as_byte_array(),
                        filter_hash: filter_hashes[h],
                        filter_header: filter_headers[h],
                        raw_filter: &filter_payloads[h],
                    })
                    .collect()
            };

        store.set_filter_buffer_budget(1, 1);
        let seq_before_append = store.sequence.get();
        store.append_filters(&make_records(0..=10)).unwrap();
        assert_eq!(store.sequence.get(), seq_before_append + 1);
        assert_eq!(store.filter_count(), 11);
        assert_eq!(
            store.filter_tip(),
            Some(super::FilterTip {
                height: 10,
                block_hash: headers[10].hash(),
                filter_header: bitcoin_hashes::sha256d::Hash::from_byte_array(filter_headers[10]),
            })
        );

        let before_append = shared.disk().reboot();
        shared.disk().clear_trace();
        let seq_before_second_append = store.sequence.get();
        store.append_filters(&make_records(11..=36)).unwrap();
        assert_eq!(store.sequence.get(), seq_before_second_append + 1);
        let append_ops = shared.disk().ops().to_vec();
        assert!(shared.disk().segment_ids(super::SegmentKind::Filter).len() > 2);

        for (op_index, op) in append_ops.iter().enumerate() {
            let crashed = super::test_support::SimDisk::apply_recorded_prefix(
                &before_append,
                &append_ops,
                op_index,
                None,
            );
            let (recovered, _, _) = open_sim_limit(crashed, network, 4).unwrap();
            assert!(recovered.filter_count() == 11 || recovered.filter_count() == 37);
            for h in 0..recovered.filter_count() {
                let (meta, bytes) = recovered.read_filter(h).unwrap();
                assert_eq!(bytes, filter_payloads[h]);
                assert_eq!(meta.filter_hash, filter_hashes[h]);
                assert_eq!(meta.filter_header, filter_headers[h]);
                assert_eq!(meta.block_hash, *headers[h].hash().as_byte_array());
            }
            if matches!(op, super::test_support::RecordedOp::Write { .. }) {
                for limit in [0, 512, 4095] {
                    let torn = super::test_support::SimDisk::apply_recorded_prefix(
                        &before_append,
                        &append_ops,
                        op_index,
                        Some(limit),
                    );
                    let (recovered, _, _) = open_sim_limit(torn, network, 4).unwrap();
                    assert!(recovered.filter_count() == 11 || recovered.filter_count() == 37);
                }
            }
        }

        store.truncate_filters_to(37).unwrap();
        assert_eq!(store.filter_count(), 37);

        let full_disk = shared.disk().reboot();
        {
            let mut bad_payload = full_disk.clone();
            bad_payload.corrupt_bit(super::FileId::FilterSegment(0), 0, 0);
            let (check_store, _, _) = open_sim_limit(bad_payload, network, 4).unwrap();
            assert_eq!(
                check_store.read_filter(0).unwrap_err(),
                super::ReadBlockError::Corrupt
            );

            let mut bad_pad = full_disk.clone();
            let seg0 = bad_pad.durable_bytes_mut(super::FileId::FilterSegment(0));
            seg0[super::SECTOR_SIZE * 2 - 1] = 1;
            let (check_store, _, _) = open_sim_limit(bad_pad, network, 4).unwrap();
            assert_eq!(
                check_store.read_filter(0).unwrap_err(),
                super::ReadBlockError::Corrupt
            );

            let mut short_seg = full_disk.clone();
            short_seg
                .durable_bytes_mut(super::FileId::FilterSegment(0))
                .truncate(super::SECTOR_SIZE);
            let (check_store, _, _) = open_sim_limit(short_seg, network, 4).unwrap();
            assert_eq!(
                check_store.read_filter(0).unwrap_err(),
                super::ReadBlockError::Corrupt
            );

            let mut short_fmeta = full_disk.clone();
            short_fmeta
                .durable_bytes_mut(super::FileId::FilterMeta)
                .clear();
            assert_eq!(
                open_sim_limit(short_fmeta, network, 4).unwrap_err(),
                super::OpenError::Corrupt(super::CorruptReason::FilterMetaTruncated)
            );

            let mut bad_fmeta = full_disk.clone();
            bad_fmeta.corrupt_bit(super::FileId::FilterMeta, 100, 0);
            assert_eq!(
                open_sim_limit(bad_fmeta, network, 4).unwrap_err(),
                super::OpenError::Corrupt(super::CorruptReason::FilterMetaSector)
            );

            let mut bad_genesis = full_disk.clone();
            let fmeta_bytes = bad_genesis.durable_bytes_mut(super::FileId::FilterMeta);
            let row0 = super::HEADER_SECTOR_HEADER_SIZE;
            fmeta_bytes[row0 + 16] ^= 1;
            let new_digest = resign_sector(&mut fmeta_bytes[..super::SECTOR_SIZE]);
            let active_slot = store.sequence.slot();
            let sb = bad_genesis.durable_bytes_mut(super::FileId::Superblock);
            for mirror in 0..super::SUPERBLOCK_MIRRORS_COUNT {
                let copy = active_slot * super::SUPERBLOCK_MIRRORS_COUNT + mirror;
                let off = sb_copy_byte_offset(copy);
                let sector = &mut sb[off..off + super::SECTOR_SIZE];
                sector[376..408].copy_from_slice(&new_digest);
                resign_superblock_meta(sector);
            }
            let other_slot = 1 - active_slot;
            for mirror in 0..super::SUPERBLOCK_MIRRORS_COUNT {
                let copy = other_slot * super::SUPERBLOCK_MIRRORS_COUNT + mirror;
                sb[sb_copy_byte_offset(copy)] ^= 0xff;
            }
            assert_eq!(
                open_sim_limit(bad_genesis, network, 4).unwrap_err(),
                super::OpenError::Corrupt(super::CorruptReason::FilterMetaSector)
            );

            let mut torn_fmeta = full_disk.clone();
            torn_fmeta
                .durable_bytes_mut(super::FileId::FilterMeta)
                .resize(2 * super::SECTOR_SIZE, 0xaa);
            let (_, _, torn_shared) = open_sim_limit(torn_fmeta, network, 4).unwrap();
            assert_eq!(
                torn_shared
                    .disk()
                    .durable_bytes(super::FileId::FilterMeta)
                    .len(),
                super::SECTOR_SIZE
            );

            let (live_store, _, live_shared) =
                open_sim_limit(full_disk.clone(), network, 4).unwrap();
            live_shared
                .disk()
                .set_fail_at(0, std::io::ErrorKind::PermissionDenied);
            assert!(matches!(
                live_store.filter_meta(0),
                Err(super::ReadBlockError::Io(_))
            ));
            live_shared.disk().clear_fail();
            live_shared
                .disk()
                .durable_bytes_mut(super::FileId::FilterMeta)
                .clear();
            assert_eq!(
                live_store.filter_meta(0).unwrap_err(),
                super::ReadBlockError::Corrupt
            );

            let (mut exact_store, _, exact_shared) =
                open_sim_limit(full_disk.clone(), network, 4).unwrap();
            exact_store.truncate_filters_to(31).unwrap();
            let exact_disk = exact_shared.disk().reboot();
            let exact_slot = exact_store.sequence.slot();
            for offset in [352usize, 356, 440, 472] {
                let mut mismatch = exact_disk.clone();
                let sb = mismatch.durable_bytes_mut(super::FileId::Superblock);
                for mirror in 0..super::SUPERBLOCK_MIRRORS_COUNT {
                    let copy = exact_slot * super::SUPERBLOCK_MIRRORS_COUNT + mirror;
                    let off = sb_copy_byte_offset(copy);
                    let sector = &mut sb[off..off + super::SECTOR_SIZE];
                    sector[offset] ^= 1;
                    resign_superblock_meta(sector);
                }
                let other_slot = 1 - exact_slot;
                for mirror in 0..super::SUPERBLOCK_MIRRORS_COUNT {
                    let copy = other_slot * super::SUPERBLOCK_MIRRORS_COUNT + mirror;
                    sb[sb_copy_byte_offset(copy)] ^= 0xff;
                }
                assert_eq!(
                    open_sim_limit(mismatch, network, 4).unwrap_err(),
                    super::OpenError::Corrupt(super::CorruptReason::FilterMetaSector),
                    "cursor mismatch at offset {offset}"
                );
            }

            let (mut same_sector_store, _, same_sector_shared) =
                open_sim_limit(full_disk.clone(), network, 4).unwrap();
            same_sector_shared.disk().clear_trace();
            same_sector_store.truncate_filters_to(35).unwrap();
            assert!(!same_sector_shared.disk().ops().iter().any(|op| matches!(
                op,
                super::test_support::RecordedOp::Truncate {
                    file: super::FileId::FilterMeta,
                    ..
                }
            )));
        }

        let before_trunc = shared.disk().reboot();
        shared.disk().clear_trace();
        let seq_before_trunc = store.sequence.get();
        store.truncate_filters_to(12).unwrap();
        assert_eq!(store.sequence.get(), seq_before_trunc + 1);
        assert!(
            shared
                .disk()
                .durable_bytes(super::FileId::FilterMeta)
                .is_empty()
        );
        let trunc_ops = shared.disk().ops().to_vec();
        assert_eq!(store.filter_count(), 12);
        for (op_index, op) in trunc_ops.iter().enumerate() {
            let crashed = super::test_support::SimDisk::apply_recorded_prefix(
                &before_trunc,
                &trunc_ops,
                op_index,
                None,
            );
            let (recovered, _, _) = open_sim_limit(crashed, network, 4).unwrap();
            assert!(recovered.filter_count() == 37 || recovered.filter_count() == 12);
            for (h, expected) in filter_payloads
                .iter()
                .enumerate()
                .take(recovered.filter_count())
            {
                let (_, bytes) = recovered.read_filter(h).unwrap();
                assert_eq!(&bytes, expected);
            }
            if matches!(op, super::test_support::RecordedOp::Write { .. }) {
                for limit in [0, 512, 4095] {
                    let torn = super::test_support::SimDisk::apply_recorded_prefix(
                        &before_trunc,
                        &trunc_ops,
                        op_index,
                        Some(limit),
                    );
                    let (recovered, _, _) = open_sim_limit(torn, network, 4).unwrap();
                    assert!(recovered.filter_count() == 37 || recovered.filter_count() == 12);
                }
            }
        }

        store.truncate_filters_to(3).unwrap();
        assert_eq!(store.filter_count(), 3);
        store.truncate_filters_to(0).unwrap();
        assert_eq!(store.filter_count(), 0);
        assert_eq!(store.filter_tip(), None);
        let (reopened_empty, _, _) = open_sim_limit(shared.disk().reboot(), network, 4).unwrap();
        assert_eq!(reopened_empty.filter_count(), 0);

        let deep_headers = regtest_chain_headers(64);
        let (mut multi_sector_store, _, _) =
            open_sim_limit(super::test_support::SimDisk::new(), network, 64).unwrap();
        multi_sector_store
            .commit(
                0,
                &[],
                &deep_headers[0],
                &deep_headers[1..],
                deep_headers[64].hash(),
                work_of_chain(network, &deep_headers),
            )
            .unwrap();
        let multi_blks: Vec<(Vec<u8>, Vec<u8>)> = (1..=63)
            .map(|h| {
                (
                    synthetic_payload(h as u8, 128),
                    synthetic_payload((h + 64) as u8, 64),
                )
            })
            .collect();
        let multi_blk_recs: Vec<_> = multi_blks
            .iter()
            .map(|(b, u)| super::BlockRecord {
                raw_block: b,
                raw_undo: u,
                tx_count: 1,
                out_count: 1,
            })
            .collect();
        multi_sector_store.append_blocks(&multi_blk_recs).unwrap();
        let mut multi_payloads = Vec::with_capacity(64);
        let mut multi_hashes = Vec::with_capacity(64);
        let mut multi_fheaders = Vec::with_capacity(64);
        let mut multi_prev = crate::blockfilter::GENESIS_PREV_FILTER_HEADER;
        for h in 0..=63 {
            let raw = synthetic_payload((h as u8).wrapping_add(19), 32 + h);
            let fh = bitcoin_hashes::sha256d::Hash::hash(&raw);
            let fhdr = crate::blockfilter::filter_header(fh, multi_prev);
            multi_prev = fhdr;
            multi_payloads.push(raw);
            multi_hashes.push(*fh.as_byte_array());
            multi_fheaders.push(*fhdr.as_byte_array());
        }
        let multi_frecs: Vec<_> = (0..=63)
            .map(|h| super::FilterRecord {
                block_hash: *deep_headers[h].hash().as_byte_array(),
                filter_hash: multi_hashes[h],
                filter_header: multi_fheaders[h],
                raw_filter: &multi_payloads[h],
            })
            .collect();
        multi_sector_store.append_filters(&multi_frecs).unwrap();
        let (meta31, raw31) = multi_sector_store.read_filter(31).unwrap();
        assert_eq!(meta31.filter_hash, multi_hashes[31]);
        assert_eq!(raw31, multi_payloads[31]);
        let (meta61, raw61) = multi_sector_store.read_filter(61).unwrap();
        assert_eq!(meta61.filter_hash, multi_hashes[61]);
        assert_eq!(raw61, multi_payloads[61]);
    }

    #[test]
    fn posix_storage_keeps_filter_files_absent_until_written_and_roundtrips_segments() {
        use super::Storage;

        let network = crate::chainparams::Network::Regtest;
        let dir = std::env::temp_dir().join(format!(
            "elo-storage-filter-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        {
            let mut storage = super::PosixStorage::open(&dir).unwrap();
            assert!(!dir.join("filter_meta").exists());
            assert!(!dir.join("filters").exists());
            assert_eq!(storage.file_bytes(super::FileId::FilterMeta).unwrap(), 0);
            assert_eq!(
                storage.file_bytes(super::FileId::FilterSegment(0)).unwrap(),
                0
            );
            storage
                .remove_segments_above(super::SegmentKind::Filter, 0)
                .unwrap();
            let mut one = [super::Sector::ZERO; 1];
            assert_eq!(
                storage
                    .read_sectors(super::FileId::FilterMeta, 0, &mut one)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::UnexpectedEof
            );
            assert_eq!(
                storage
                    .read_sectors(super::FileId::FilterSegment(0), 0, &mut one)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::UnexpectedEof
            );
            assert!(!dir.join("filter_meta").exists());
            assert!(!dir.join("filters").exists());

            let fmeta_loop = dir.join("filter_meta");
            std::os::unix::fs::symlink(&fmeta_loop, &fmeta_loop).unwrap();
            assert_ne!(
                storage
                    .read_sectors(super::FileId::FilterMeta, 0, &mut one)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::UnexpectedEof
            );
            assert_ne!(
                storage
                    .file_bytes(super::FileId::FilterMeta)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::NotFound
            );
            std::fs::remove_file(&fmeta_loop).unwrap();

            let filters_file = dir.join("filters");
            std::fs::write(&filters_file, b"not a dir").unwrap();
            assert!(
                storage
                    .remove_segments_above(super::SegmentKind::Filter, 0)
                    .is_err()
            );
            std::fs::remove_file(&filters_file).unwrap();

            let blocks_dir = dir.join("blocks");
            std::fs::remove_dir(&blocks_dir).unwrap();
            assert_eq!(
                storage
                    .remove_segments_above(super::SegmentKind::Block, 0)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::NotFound
            );
            std::fs::create_dir(&blocks_dir).unwrap();

            let (mut store, _) =
                super::HeaderStore::open_with_segment_limit(Box::new(storage), network, 20)
                    .unwrap();
            assert!(!dir.join("filter_meta").exists());
            assert!(!dir.join("filters").exists());

            let headers = regtest_chain_headers(40);
            store
                .commit(
                    0,
                    &[],
                    &headers[0],
                    &headers[1..],
                    headers[40].hash(),
                    work_of_chain(network, &headers),
                )
                .unwrap();
            let blks: Vec<(Vec<u8>, Vec<u8>)> = (1..=35)
                .map(|h| {
                    (
                        synthetic_payload(h as u8, 200),
                        synthetic_payload((h + 10) as u8, 80),
                    )
                })
                .collect();
            let brecs: Vec<_> = blks
                .iter()
                .map(|(b, u)| super::BlockRecord {
                    raw_block: b,
                    raw_undo: u,
                    tx_count: 1,
                    out_count: 1,
                })
                .collect();
            store.append_blocks(&brecs).unwrap();
            assert!(!dir.join("filter_meta").exists());
            assert!(!dir.join("filters").exists());

            let mut payloads = Vec::new();
            let mut hashes = Vec::new();
            let mut fheaders = Vec::new();
            let mut prev = crate::blockfilter::GENESIS_PREV_FILTER_HEADER;
            for h in 0..=34 {
                let raw = synthetic_payload(h as u8, 100 + h);
                let fh = bitcoin_hashes::sha256d::Hash::hash(&raw);
                let fhdr = crate::blockfilter::filter_header(fh, prev);
                prev = fhdr;
                payloads.push(raw);
                hashes.push(*fh.as_byte_array());
                fheaders.push(*fhdr.as_byte_array());
            }
            let frecs: Vec<_> = (0..=34)
                .map(|h| super::FilterRecord {
                    block_hash: *headers[h].hash().as_byte_array(),
                    filter_hash: hashes[h],
                    filter_header: fheaders[h],
                    raw_filter: &payloads[h],
                })
                .collect();
            store.append_filters(&frecs).unwrap();
            store.flush_filters().unwrap();
            assert!(dir.join("filter_meta").exists());
            assert!(dir.join("filters").join("fltr00000.dat").exists());
            assert!(dir.join("filters").join("fltr00001.dat").exists());
            for (h, expected) in payloads.iter().enumerate() {
                let (_, got) = store.read_filter(h).unwrap();
                assert_eq!(&got, expected);
            }
        }

        {
            let storage = super::PosixStorage::open(&dir).unwrap();
            let (mut store, _) =
                super::HeaderStore::open_with_segment_limit(Box::new(storage), network, 20)
                    .unwrap();
            assert_eq!(store.filter_count(), 35);
            let (_, got0) = store.read_filter(0).unwrap();
            assert_eq!(got0, synthetic_payload(0, 100));
            let (_, got34) = store.read_filter(34).unwrap();
            assert_eq!(got34, synthetic_payload(34, 134));
            store.truncate_filters_to(1).unwrap();
            assert_eq!(store.filter_count(), 1);
            assert!(dir.join("filters").join("fltr00000.dat").exists());
            assert!(!dir.join("filters").join("fltr00001.dat").exists());
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn superblock_v3_utxo_checkpoint_roundtrip_and_corrupt_validation() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let headers = vec![genesis];
        let work = crate::pow::proven(&genesis, network).unwrap().1;
        let ptr = |addr: u64, fill: u8| crate::grid::BlockPointer {
            address: crate::grid::BlockAddress::new(addr).unwrap(),
            checksum: [fill; 32],
        };
        let block_count_max = crate::grid::GRID_BLOCKS_MIN;
        let expected_chunks = crate::grid::free_set_chunk_count(block_count_max);
        let free_set_pointers: Vec<_> = (0..expected_chunks)
            .map(|i| ptr((i + 1) as u64, (i + 0x10) as u8))
            .collect();
        let user_root = Some(ptr((expected_chunks + 1) as u64, 0xAA));
        let valid_grid = crate::grid::GridCheckpoint {
            block_count_max,
            allocated_count: (expected_chunks + 1) as u64,
            user_root,
            free_set_pointers: free_set_pointers.clone(),
        };
        let valid_sb = super::Superblock {
            state: super::SuperblockState::Clean {
                sequence: super::SuperblockSequence::INITIAL,
            },
            header_count: 1,
            full_sectors: 0,
            last_sector_digest: [0; 32],
            tip_hash: genesis.hash().to_byte_array(),
            tip_work: work,
            tail: headers.clone(),
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint {
                coins_count: 0,
                grid: Some(crate::grid::GridCheckpoint {
                    block_count_max,
                    allocated_count: expected_chunks as u64,
                    user_root: None,
                    free_set_pointers: free_set_pointers.clone(),
                }),
            },
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let encoded_empty_root = super::encode_superblock(network, 0, &valid_sb);
        match super::decode_superblock(network, 0, &encoded_empty_root) {
            super::DecodedSuperblock::Valid(decoded) => assert_eq!(*decoded, valid_sb),
            _ => panic!("expected valid superblock with empty user_root"),
        }

        let mut with_blocks = valid_sb.clone();
        let h1 = crate::fixtures::branch_on(&genesis, 1)[0];
        with_blocks.header_count = 2;
        with_blocks.tail = vec![genesis, h1];
        with_blocks.tip_hash = h1.hash().to_byte_array();
        with_blocks.tip_work = work.saturating_add(crate::pow::proven(&h1, network).unwrap().1);
        with_blocks.blocks = super::BlockCursor {
            height: 1,
            blk_active_segment: 0,
            blk_active_sectors: 1,
            undo_active_segment: 0,
            undo_active_sectors: 1,
            meta_full_sectors: 0,
            meta_last_digest: [0; 32],
            next_tx_num: 1,
            next_out_num: 5,
        };
        with_blocks.block_meta_tail = vec![super::BlockMeta {
            blk_segment: 0,
            blk_sector: 0,
            blk_len: 100,
            undo_segment: 0,
            undo_sector: 0,
            undo_len: 38,
            first_tx_num: 0,
            tx_count: 1,
            out_count: 5,
            first_out_num: 0,
            blk_digest: [1; 32],
            undo_digest: [2; 32],
        }];
        with_blocks.utxo = super::UtxoCheckpoint {
            coins_count: 5,
            grid: Some(valid_grid),
        };
        let encoded = super::encode_superblock(network, 1, &with_blocks);
        match super::decode_superblock(network, 1, &encoded) {
            super::DecodedSuperblock::Valid(decoded) => assert_eq!(*decoded, with_blocks),
            _ => panic!("expected valid superblock with grid checkpoint"),
        }

        let reseal = |mut sectors: [super::Sector; 8], mutate: &dyn Fn(&mut [u8; 4096])| {
            mutate(&mut sectors[0].0);
            let digest = super::sha256_bytes(&sectors[0].0[..super::SUPERBLOCK_BODY_SIZE]);
            sectors[0].0[super::SUPERBLOCK_BODY_SIZE..].copy_from_slice(&digest);
            sectors
        };

        let u = super::SUPERBLOCK_UTXO_OFFSET;
        type SuperblockMutator<'a> = Box<dyn Fn(&mut [u8; 4096]) + 'a>;
        let corrupt_cases: Vec<SuperblockMutator<'_>> = vec![
            Box::new(move |b| b[u + 68] = 1),
            Box::new(|b| b[super::SUPERBLOCK_USED_SIZE] = 1),
            Box::new(move |b| {
                b[u + 8..u + 16].copy_from_slice(&0u64.to_le_bytes());
            }),
            Box::new(move |b| {
                b[u + 8..u + 16].copy_from_slice(&(crate::grid::GRID_BLOCKS_MIN - 1).to_le_bytes());
            }),
            Box::new(move |b| {
                b[u + 64..u + 68].copy_from_slice(&((expected_chunks as u32) + 1).to_le_bytes());
            }),
            Box::new(move |b| {
                b[u + 24..u + 32].copy_from_slice(&0u64.to_le_bytes());
            }),
            Box::new(move |b| {
                b[u + 24..u + 32].copy_from_slice(&0u64.to_le_bytes());
                b[u + 32..u + 64].fill(0);
            }),
            Box::new(move |b| {
                b[u + 24..u + 32].copy_from_slice(&(block_count_max + 1).to_le_bytes());
            }),
            Box::new(move |b| {
                b[u + 16..u + 24].copy_from_slice(&0u64.to_le_bytes());
            }),
            Box::new(move |b| {
                b[u + 16..u + 24].copy_from_slice(&block_count_max.to_le_bytes());
            }),
            Box::new(|b| {
                let off = super::SUPERBLOCK_FREE_SET_OFFSET;
                b[off..off + 8].copy_from_slice(&0u64.to_le_bytes());
            }),
            Box::new(|b| {
                let off = super::SUPERBLOCK_FREE_SET_OFFSET;
                b[off..off + 8].copy_from_slice(&(block_count_max + 1).to_le_bytes());
            }),
            Box::new(|b| {
                let off = super::SUPERBLOCK_FREE_SET_OFFSET;
                b[off..off + 8].copy_from_slice(&((expected_chunks + 1) as u64).to_le_bytes());
            }),
            Box::new(|b| {
                let off = super::SUPERBLOCK_FREE_SET_OFFSET
                    + expected_chunks * crate::grid::BLOCK_POINTER_SIZE;
                b[off] = 0x55;
            }),
            Box::new(|b| {
                b[super::SUPERBLOCK_UTXO_OFFSET..super::SUPERBLOCK_UTXO_OFFSET + 8]
                    .copy_from_slice(&6u64.to_le_bytes());
            }),
        ];
        for (idx, mutate) in corrupt_cases.iter().enumerate() {
            let bad = reseal(encoded, mutate.as_ref());
            assert!(
                matches!(
                    super::decode_superblock(network, 1, &bad),
                    super::DecodedSuperblock::Corrupt
                ),
                "case {idx} should be corrupt"
            );
        }

        let checksum_without_root = reseal(encoded_empty_root, &|b| b[u + 32] = 1);
        assert!(matches!(
            super::decode_superblock(network, 0, &checksum_without_root),
            super::DecodedSuperblock::Corrupt
        ));

        let bad_empty = reseal(encoded_empty_root, &|b| {
            b[u + 8..u + 16].copy_from_slice(&0u64.to_le_bytes());
            b[u + 16..u + 24].copy_from_slice(&0u64.to_le_bytes());
            b[u + 24..u + 32].copy_from_slice(&0u64.to_le_bytes());
            b[u + 32..u + 64].fill(0);
            b[u + 64..u + 68].copy_from_slice(&0u32.to_le_bytes());
            b[super::SUPERBLOCK_FREE_SET_OFFSET..super::SUPERBLOCK_USED_SIZE].fill(0);
            b[super::SUPERBLOCK_UTXO_OFFSET..super::SUPERBLOCK_UTXO_OFFSET + 8]
                .copy_from_slice(&1u64.to_le_bytes());
        });
        assert!(matches!(
            super::decode_superblock(network, 0, &bad_empty),
            super::DecodedSuperblock::Corrupt
        ));

        let clear_grid = |b: &mut [u8; 4096]| {
            b[super::SUPERBLOCK_UTXO_OFFSET..super::SUPERBLOCK_USED_SIZE].fill(0);
        };
        let empty_grid_corrupt_cases: Vec<SuperblockMutator<'_>> = vec![
            Box::new(move |b| {
                clear_grid(b);
                b[u + 16..u + 24].copy_from_slice(&1u64.to_le_bytes());
            }),
            Box::new(move |b| {
                clear_grid(b);
                b[u + 24..u + 32].copy_from_slice(&1u64.to_le_bytes());
            }),
            Box::new(move |b| {
                clear_grid(b);
                b[u + 32] = 1;
            }),
            Box::new(move |b| {
                clear_grid(b);
                b[u + 64..u + 68].copy_from_slice(&1u32.to_le_bytes());
            }),
            Box::new(|b| {
                clear_grid(b);
                b[super::SUPERBLOCK_FREE_SET_OFFSET] = 1;
            }),
        ];
        for (idx, mutate) in empty_grid_corrupt_cases.iter().enumerate() {
            let bad = reseal(encoded_empty_root, mutate.as_ref());
            assert!(
                matches!(
                    super::decode_superblock(network, 0, &bad),
                    super::DecodedSuperblock::Corrupt
                ),
                "empty grid case {idx} should be corrupt"
            );
        }

        let mut at_max_addr = with_blocks.clone();
        at_max_addr.utxo = super::UtxoCheckpoint {
            coins_count: 5,
            grid: Some(crate::grid::GridCheckpoint {
                block_count_max,
                allocated_count: (expected_chunks + 1) as u64,
                user_root: Some(ptr(block_count_max, 0xBB)),
                free_set_pointers: (0..expected_chunks)
                    .map(|i| ptr((i + 1) as u64, (i + 0x20) as u8))
                    .collect(),
            }),
        };
        let encoded_root_max = super::encode_superblock(network, 1, &at_max_addr);
        assert!(matches!(
            super::decode_superblock(network, 1, &encoded_root_max),
            super::DecodedSuperblock::Valid(_)
        ));
        let bad_min_alloc = reseal(encoded_root_max, &|b| {
            b[u + 16..u + 24].copy_from_slice(&(expected_chunks as u64).to_le_bytes());
        });
        assert!(matches!(
            super::decode_superblock(network, 1, &bad_min_alloc),
            super::DecodedSuperblock::Corrupt
        ));

        let mut fs_at_max = with_blocks.clone();
        let mut fs_max_ptrs: Vec<_> = (0..expected_chunks)
            .map(|i| ptr((i + 1) as u64, (i + 0x30) as u8))
            .collect();
        fs_max_ptrs[expected_chunks - 1] = ptr(block_count_max, 0xCC);
        fs_at_max.utxo = super::UtxoCheckpoint {
            coins_count: 5,
            grid: Some(crate::grid::GridCheckpoint {
                block_count_max,
                allocated_count: (expected_chunks + 1) as u64,
                user_root: Some(ptr(block_count_max - 1, 0xDD)),
                free_set_pointers: fs_max_ptrs,
            }),
        };
        let encoded_fs_max = super::encode_superblock(network, 1, &fs_at_max);
        assert!(matches!(
            super::decode_superblock(network, 1, &encoded_fs_max),
            super::DecodedSuperblock::Valid(_)
        ));

        let mut height_zero_with_root = encoded_empty_root;
        height_zero_with_root = reseal(height_zero_with_root, &|b| {
            b[u + 16..u + 24].copy_from_slice(&((expected_chunks + 1) as u64).to_le_bytes());
            b[u + 24..u + 32].copy_from_slice(&((expected_chunks + 1) as u64).to_le_bytes());
            b[u + 32..u + 64].fill(0xAA);
        });
        assert!(matches!(
            super::decode_superblock(network, 0, &height_zero_with_root),
            super::DecodedSuperblock::Corrupt
        ));
    }

    #[test]
    fn staged_blocks_discard_utxo_only_commit_reset_and_posix_multi_sector_io() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(10);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(shared.clone()), network, 2)
                .unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();

        let mk_rec = |tag: u8| (synthetic_payload(tag, 300), synthetic_payload(tag + 50, 90));
        let (b1, u1) = mk_rec(1);
        let (b2, u2) = mk_rec(2);
        let (b3, u3) = mk_rec(3);
        let (b4, u4) = mk_rec(4);
        let (b5, u5) = mk_rec(5);
        store
            .append_blocks(&[
                super::BlockRecord {
                    raw_block: &b1,
                    raw_undo: &u1,
                    tx_count: 1,
                    out_count: 1,
                },
                super::BlockRecord {
                    raw_block: &b2,
                    raw_undo: &u2,
                    tx_count: 1,
                    out_count: 2,
                },
            ])
            .unwrap();
        assert_eq!(store.blocks_height(), 2);

        store
            .stage_blocks(&[
                super::BlockRecord {
                    raw_block: &b3,
                    raw_undo: &u3,
                    tx_count: 1,
                    out_count: 1,
                },
                super::BlockRecord {
                    raw_block: &b4,
                    raw_undo: &u4,
                    tx_count: 2,
                    out_count: 3,
                },
                super::BlockRecord {
                    raw_block: &b5,
                    raw_undo: &u5,
                    tx_count: 1,
                    out_count: 1,
                },
            ])
            .unwrap();
        assert_eq!(store.staged_blocks_height(), 5);
        let (m4, rb4, ru4) = store
            .read_block_and_undo(std::num::NonZeroUsize::new(4).unwrap())
            .unwrap();
        assert_eq!(m4.tx_count, 2);
        assert_eq!(rb4, b4);
        assert_eq!(ru4, u4);
        assert!(store.staged.touched_blk_segments.contains(&1));
        assert!(store.staged.touched_blk_segments.contains(&2));

        store.discard_staged_blocks_to(3);
        assert_eq!(store.staged_blocks_height(), 3);
        assert_eq!(store.staged_next_out_num(), 4);
        assert!(store.staged.touched_blk_segments.iter().all(|&s| s <= 1));
        assert!(store.staged.touched_undo_segments.iter().all(|&s| s <= 1));
        let (m3, rb3, _) = store
            .read_block_and_undo(std::num::NonZeroUsize::new(3).unwrap())
            .unwrap();
        assert_eq!(m3.first_out_num, 3);
        assert_eq!(rb3, b3);

        let block_count_max = crate::grid::GRID_BLOCKS_MIN;
        let chunks = crate::grid::free_set_chunk_count(block_count_max);
        let utxo_cp = super::UtxoCheckpoint {
            coins_count: 3,
            grid: Some(crate::grid::GridCheckpoint {
                block_count_max,
                allocated_count: (chunks + 1) as u64,
                user_root: Some(crate::grid::BlockPointer {
                    address: crate::grid::BlockAddress::new((chunks + 1) as u64).unwrap(),
                    checksum: [0x77; 32],
                }),
                free_set_pointers: (0..chunks)
                    .map(|i| crate::grid::BlockPointer {
                        address: crate::grid::BlockAddress::new((i + 1) as u64).unwrap(),
                        checksum: [(i + 1) as u8; 32],
                    })
                    .collect(),
            }),
        };
        store.commit_utxo_only(utxo_cp.clone()).unwrap();
        let (reopened_utxo, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            2,
        )
        .unwrap();
        assert_eq!(reopened_utxo.utxo_checkpoint(), &utxo_cp);

        store.discard_staged_blocks_to(store.blocks_height());
        assert_eq!(store.staged_blocks_height(), store.blocks_height());
        super::Storage::write_sectors(
            store.storage_mut(),
            super::FileId::UtxoGrid,
            0,
            &[super::Sector::ZERO],
        )
        .unwrap();
        super::Storage::sync(store.storage_mut(), super::FileId::UtxoGrid).unwrap();
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::UtxoGrid).unwrap(),
            super::SECTOR_SIZE as u64
        );

        store
            .reset_blocks_and_utxo(super::UtxoCheckpoint::EMPTY)
            .unwrap();
        assert_eq!(store.blocks_height(), 0);
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::BlockSegment(0)).unwrap(),
            0
        );
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::UtxoGrid).unwrap(),
            0
        );

        store
            .stage_blocks(&[super::BlockRecord {
                raw_block: &b1,
                raw_undo: &u1,
                tx_count: 1,
                out_count: 1,
            }])
            .unwrap();
        assert_eq!(store.blocks_height(), 0);
        assert_eq!(store.staged_blocks_height(), 1);
        assert!(
            super::Storage::file_bytes(store.storage(), super::FileId::BlockSegment(0)).unwrap()
                > 0
        );
        store
            .reset_blocks_and_utxo(super::UtxoCheckpoint::EMPTY)
            .unwrap();
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::BlockSegment(0)).unwrap(),
            0
        );

        shared.disk().clear_trace();
        store
            .reset_blocks_and_utxo(super::UtxoCheckpoint::EMPTY)
            .unwrap();
        let ops = shared.disk().ops().to_vec();
        assert!(!ops.iter().any(|op| matches!(
            op,
            super::test_support::RecordedOp::Truncate {
                file: super::FileId::BlockMeta,
                ..
            }
        )));

        assert!(!store.needs_recovery());
        shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::StorageFull);
        assert!(
            store
                .reset_blocks_and_utxo(super::UtxoCheckpoint::EMPTY)
                .is_err()
        );
        shared.disk().clear_fail();
        assert!(store.needs_recovery());
        assert!(
            store
                .stage_blocks(&[super::BlockRecord {
                    raw_block: &b1,
                    raw_undo: &u1,
                    tx_count: 1,
                    out_count: 1,
                }])
                .is_err()
        );
        assert!(
            store
                .reset_blocks_and_utxo(super::UtxoCheckpoint::EMPTY)
                .is_err()
        );

        let dir = std::env::temp_dir().join(format!("elo-posix-multi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut posix = super::PosixStorage::open(&dir).unwrap();
        let mut sectors = vec![super::Sector::ZERO; 17];
        for (idx, sector) in sectors.iter_mut().enumerate() {
            sector.as_bytes_mut().fill((idx as u8).wrapping_add(0x21));
        }
        super::Storage::write_sectors(&mut posix, super::FileId::UtxoGrid, 0, &sectors).unwrap();
        let mut read_back = vec![super::Sector::ZERO; 17];
        super::Storage::read_sectors(&posix, super::FileId::UtxoGrid, 0, &mut read_back).unwrap();
        assert_eq!(read_back, sectors);

        assert!(super::Storage::sector_reader(&posix, super::FileId::TxidGrid).is_none());
        let grid_reader = super::Storage::sector_reader(&posix, super::FileId::UtxoGrid).unwrap();
        let mut grid_read_back = vec![super::Sector::ZERO; 17];
        grid_reader.read_sectors(0, &mut grid_read_back).unwrap();
        assert_eq!(grid_read_back, sectors);

        super::Storage::truncate_sectors(&mut posix, super::FileId::UtxoGrid, 1).unwrap();
        let mut short_buf = vec![super::Sector::ZERO; 16];
        let short_err =
            super::Storage::read_sectors(&posix, super::FileId::UtxoGrid, 0, &mut short_buf)
                .unwrap_err();
        assert_eq!(short_err.kind(), std::io::ErrorKind::UnexpectedEof);
        let mut grid_short_buf = vec![super::Sector::ZERO; 16];
        let grid_short_err = grid_reader
            .read_sectors(0, &mut grid_short_buf)
            .unwrap_err();
        assert_eq!(grid_short_err.kind(), std::io::ErrorKind::UnexpectedEof);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn size_on_disk_tracks_empty_staged_multi_segment_committed_and_reset_blocks() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(2);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(shared.clone()), network, 1)
                .unwrap();
        assert_eq!(store.size_on_disk(), 0);

        let genesis = network.genesis();
        store
            .commit(
                0,
                &[],
                &genesis,
                &headers,
                headers.last().unwrap().hash(),
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(store.size_on_disk(), 0);

        let b1 = vec![0x11_u8; 200];
        let u1 = vec![0x22_u8; 64];
        let b2 = vec![0x33_u8; 300];
        let u2 = vec![0x44_u8; 96];
        store
            .stage_blocks(&[
                super::BlockRecord {
                    raw_block: &b1,
                    raw_undo: &u1,
                    tx_count: 1,
                    out_count: 1,
                },
                super::BlockRecord {
                    raw_block: &b2,
                    raw_undo: &u2,
                    tx_count: 1,
                    out_count: 1,
                },
            ])
            .unwrap();
        let expected_staged = 4 * (super::SECTOR_SIZE as u64);
        assert_eq!(store.size_on_disk(), expected_staged);

        let prepared = store.prepare_staged_blocks_for_commit().unwrap();
        store
            .commit_prepared_blocks_and_utxo(prepared, super::UtxoCheckpoint::EMPTY)
            .unwrap();
        assert_eq!(store.size_on_disk(), expected_staged);

        store
            .reset_blocks_and_utxo(super::UtxoCheckpoint::EMPTY)
            .unwrap();
        assert_eq!(store.size_on_disk(), 0);
    }

    #[derive(Clone, Debug)]
    struct CountingFileBytesStorage {
        inner: super::test_support::SharedSimStorage,
        file_bytes_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CountingFileBytesStorage {
        fn new(inner: super::test_support::SharedSimStorage) -> CountingFileBytesStorage {
            CountingFileBytesStorage {
                inner,
                file_bytes_calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }
        }

        fn take_file_bytes_calls(&self) -> usize {
            self.file_bytes_calls
                .swap(0, std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl super::Storage for CountingFileBytesStorage {
        fn read_sectors(
            &self,
            file: super::FileId,
            start_sector: u64,
            out: &mut [super::Sector],
        ) -> Result<(), super::StorageError> {
            self.inner.read_sectors(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: super::FileId,
            start_sector: u64,
            data: &[super::Sector],
        ) -> Result<(), super::StorageError> {
            self.inner.write_sectors(file, start_sector, data)
        }

        fn sync(&mut self, file: super::FileId) -> Result<(), super::StorageError> {
            self.inner.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: super::FileId,
            sector_count: u64,
        ) -> Result<(), super::StorageError> {
            self.inner.truncate_sectors(file, sector_count)
        }

        fn file_bytes(&self, file: super::FileId) -> Result<u64, super::StorageError> {
            self.file_bytes_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            kind: super::SegmentKind,
            max_segment: u32,
        ) -> Result<(), super::StorageError> {
            self.inner.remove_segments_above(kind, max_segment)
        }

        fn block_sector_reader(&self) -> super::BlockSectorReader {
            self.inner.block_sector_reader()
        }
    }

    fn sum_active_and_sealed_segments(
        storage: &super::test_support::SharedSimStorage,
        blk_active: u32,
        undo_active: u32,
    ) -> u64 {
        let mut total = 0_u64;
        for segment in 0..=blk_active {
            total = total.saturating_add(
                super::Storage::file_bytes(storage, super::FileId::BlockSegment(segment))
                    .unwrap_or(0),
            );
        }
        for segment in 0..=undo_active {
            total = total.saturating_add(
                super::Storage::file_bytes(storage, super::FileId::UndoSegment(segment))
                    .unwrap_or(0),
            );
        }
        total
    }

    #[test]
    fn size_on_disk_caches_sealed_segments_across_all_lifecycle_transitions() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(12);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let counting = CountingFileBytesStorage::new(shared.clone());
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(counting.clone()), network, 2)
                .unwrap();

        let assert_cached_size =
            |store: &super::HeaderStore, counting: &CountingFileBytesStorage| {
                let _ = counting.take_file_bytes_calls();
                let actual = store.size_on_disk();
                let calls = counting.take_file_bytes_calls();
                if store.staged_blocks_height() == 0 {
                    assert_eq!(actual, 0);
                    assert_eq!(calls, 0);
                } else {
                    assert_eq!(calls, 2);
                    let expected = sum_active_and_sealed_segments(
                        &shared,
                        store.staged.blk_active_segment,
                        store.staged.undo_active_segment,
                    );
                    assert_eq!(actual, expected);
                }
            };

        assert_cached_size(&store, &counting);

        let genesis = network.genesis();
        store
            .commit(
                0,
                &[],
                &genesis,
                &headers,
                headers.last().unwrap().hash(),
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_cached_size(&store, &counting);

        let blk_two_sectors = vec![0x11_u8; super::SECTOR_SIZE + 100];
        let blk_one_sector = vec![0x33_u8; 300];
        let undo_one_sector = vec![0x22_u8; 64];

        fn make_records<'a>(
            count: usize,
            blk: &'a [u8],
            undo: &'a [u8],
        ) -> Vec<super::BlockRecord<'a>> {
            (0..count)
                .map(|_| super::BlockRecord {
                    raw_block: blk,
                    raw_undo: undo,
                    tx_count: 1,
                    out_count: 1,
                })
                .collect()
        }

        store
            .stage_blocks(&make_records(6, &blk_two_sectors, &undo_one_sector))
            .unwrap();
        assert_eq!(store.staged.blk_active_segment, 5);
        assert_eq!(store.staged.undo_active_segment, 2);
        assert_cached_size(&store, &counting);

        store.discard_staged_blocks_to(3);
        assert_eq!(store.staged.blk_active_segment, 2);
        assert_eq!(store.staged.undo_active_segment, 1);
        assert_cached_size(&store, &counting);

        store
            .stage_blocks(&make_records(3, &blk_one_sector, &undo_one_sector))
            .unwrap();
        assert_cached_size(&store, &counting);

        shared
            .disk()
            .set_fail_at(1, std::io::ErrorKind::StorageFull);
        assert!(
            store
                .stage_blocks(&make_records(2, &blk_two_sectors, &undo_one_sector))
                .is_err()
        );
        shared.disk().clear_fail();
        assert_cached_size(&store, &counting);

        let prepared = store.prepare_staged_blocks_for_commit().unwrap();
        store
            .commit_prepared_blocks_and_utxo(prepared, super::UtxoCheckpoint::EMPTY)
            .unwrap();
        assert_cached_size(&store, &counting);

        drop(store);
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(counting.clone()), network, 2)
                .unwrap();
        assert_cached_size(&store, &counting);

        store
            .append_blocks(&make_records(4, &blk_two_sectors, &undo_one_sector))
            .unwrap();
        assert!(store.staged.blk_active_segment >= 7);
        assert!(store.staged.undo_active_segment >= 4);
        assert_cached_size(&store, &counting);

        store.truncate_blocks_to(4).unwrap();
        assert_cached_size(&store, &counting);

        let mut fork_headers = Vec::new();
        let mut prev = headers[1];
        for i in 0..4_u32 {
            let next = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: [0x90 + (i as u8); 32],
                time: prev.time + 10,
                ..prev
            });
            fork_headers.push(next);
            prev = next;
        }
        let mut kept_headers = Vec::with_capacity(3);
        kept_headers.push(genesis);
        kept_headers.extend_from_slice(&headers[..2]);
        store
            .commit(
                2,
                &kept_headers,
                &headers[1],
                &fork_headers,
                fork_headers.last().unwrap().hash(),
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(store.blocks_height(), 2);
        assert_cached_size(&store, &counting);

        store
            .reset_blocks_and_utxo(super::UtxoCheckpoint::EMPTY)
            .unwrap();
        assert_cached_size(&store, &counting);

        store
            .stage_blocks(&make_records(2, &blk_two_sectors, &undo_one_sector))
            .unwrap();
        assert_cached_size(&store, &counting);

        store.discard_staged_blocks_to(store.blocks_height());
        assert_cached_size(&store, &counting);

        store
            .stage_blocks(&make_records(4, &blk_two_sectors, &undo_one_sector))
            .unwrap();
        let prepared = store.prepare_staged_blocks_for_commit().unwrap();
        store
            .commit_prepared_blocks_and_utxo(prepared, super::UtxoCheckpoint::EMPTY)
            .unwrap();
        assert!(store.staged.blk_active_segment >= 3);
        assert!(store.staged.undo_active_segment >= 1);
        assert_cached_size(&store, &counting);
        drop(store);

        let mut v3_disk = shared.disk().reboot();
        super::test_support::downgrade_sim_disk_to_v3(&mut v3_disk, network);
        let v3_shared = super::test_support::SharedSimStorage::new(v3_disk);
        let v3_counting = CountingFileBytesStorage::new(v3_shared.clone());
        let super::OpenedStore::LegacyV3 { store: legacy, .. } =
            super::HeaderStore::open_with_segment_limit_or_migrate(
                Box::new(v3_counting.clone()),
                network,
                2,
            )
            .unwrap()
        else {
            panic!("expected LegacyV3");
        };
        let migrated = legacy
            .finish_migration(super::V3MigrationOutcome::KeepBlocks {
                coins_count: 1,
                grid: crate::grid::GridCheckpoint {
                    block_count_max: crate::grid::GRID_BLOCKS_MIN,
                    allocated_count: 2,
                    user_root: Some(crate::grid::BlockPointer {
                        address: crate::grid::BlockAddress::new(2).unwrap(),
                        checksum: [0x42; 32],
                    }),
                    free_set_pointers: vec![crate::grid::BlockPointer {
                        address: crate::grid::BlockAddress::new(1).unwrap(),
                        checksum: [0x24; 32],
                    }],
                },
            })
            .unwrap();
        let _ = v3_counting.take_file_bytes_calls();
        let migrated_actual = migrated.size_on_disk();
        assert_eq!(v3_counting.take_file_bytes_calls(), 2);
        assert_eq!(
            migrated_actual,
            sum_active_and_sealed_segments(
                &v3_shared,
                migrated.staged.blk_active_segment,
                migrated.staged.undo_active_segment,
            )
        );
    }

    #[test]
    fn storage_error_display_preserves_segment_filenames() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        let block_err = super::StorageError::from_io(
            super::FileId::BlockSegment(7),
            super::Operation::Read,
            &io_err,
        );
        assert_eq!(
            block_err.to_string(),
            "blocks/blk00007.dat read: entity not found"
        );

        let undo_err = super::StorageError::from_io(
            super::FileId::UndoSegment(42),
            super::Operation::Write,
            &io_err,
        );
        assert_eq!(
            undo_err.to_string(),
            "undo/rev00042.dat write: entity not found"
        );

        let filter_err = super::StorageError::from_io(
            super::FileId::FilterSegment(3),
            super::Operation::Sync,
            &io_err,
        );
        assert_eq!(
            filter_err.to_string(),
            "filters/fltr00003.dat sync: entity not found"
        );

        let headers_err =
            super::StorageError::from_io(super::FileId::Headers, super::Operation::Open, &io_err);
        assert_eq!(headers_err.to_string(), "headers open: entity not found");
    }

    #[test]
    fn open_error_wrong_network_display_names_known_and_unknown_networks() {
        let known = super::OpenError::WrongNetwork {
            expected: crate::chainparams::Network::Regtest,
            found: crate::chainparams::Network::Mainnet.magic(),
        };
        assert_eq!(
            known.to_string(),
            "data directory belongs to mainnet, not regtest"
        );

        let unknown = super::OpenError::WrongNetwork {
            expected: crate::chainparams::Network::Regtest,
            found: [0xde, 0xad, 0xbe, 0xef],
        };
        assert_eq!(
            unknown.to_string(),
            "data directory belongs to unknown network deadbeef, not regtest"
        );
    }

    #[test]
    fn block_out_ranges_reads_full_sectors_tail_staged_and_propagates_errors() {
        let network = crate::chainparams::Network::Regtest;
        let committed = 2 * super::BLOCK_METAS_PER_SECTOR + 2;
        let total = committed + 3;
        let headers = regtest_chain_headers(total);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) = super::HeaderStore::open(Box::new(shared.clone()), network).unwrap();
        let genesis = network.genesis();
        store
            .commit(
                0,
                &[],
                &genesis,
                &headers,
                headers.last().unwrap().hash(),
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(store.block_out_ranges(0), Ok(Vec::new()));

        let raw_block = vec![0xaa_u8; 128];
        let raw_undo = vec![0xbb_u8; 64];
        let out_counts: Vec<u32> = (0..total).map(|index| (index % 4 + 1) as u32).collect();
        let committed_records: Vec<super::BlockRecord<'_>> = out_counts[..committed]
            .iter()
            .map(|&out_count| super::BlockRecord {
                raw_block: &raw_block,
                raw_undo: &raw_undo,
                tx_count: 1,
                out_count,
            })
            .collect();
        store.stage_blocks(&committed_records).unwrap();
        let prepared = store.prepare_staged_blocks_for_commit().unwrap();
        store
            .commit_prepared_blocks_and_utxo(prepared, super::UtxoCheckpoint::EMPTY)
            .unwrap();

        let staged_records: Vec<super::BlockRecord<'_>> = out_counts[committed..]
            .iter()
            .map(|&out_count| super::BlockRecord {
                raw_block: &raw_block,
                raw_undo: &raw_undo,
                tx_count: 1,
                out_count,
            })
            .collect();
        store.stage_blocks(&staged_records).unwrap();

        let mut expected_all = Vec::with_capacity(total);
        let mut cursor = 0u64;
        for &out_count in &out_counts {
            expected_all.push(
                crate::swiftsync::BlockOutRange::new(
                    cursor,
                    std::num::NonZeroU32::new(out_count).unwrap(),
                )
                .unwrap(),
            );
            cursor += u64::from(out_count);
        }

        for stop_height in [
            0,
            1,
            super::BLOCK_METAS_PER_SECTOR - 5,
            super::BLOCK_METAS_PER_SECTOR,
            super::BLOCK_METAS_PER_SECTOR + 5,
            2 * super::BLOCK_METAS_PER_SECTOR,
            committed,
            total,
        ] {
            let ranges = store.block_out_ranges(stop_height).unwrap();
            assert_eq!(ranges, expected_all[..stop_height]);
        }

        shared.disk().corrupt_bit(super::FileId::BlockMeta, 10, 0);
        assert_eq!(
            store.block_out_ranges(total),
            Err(super::ReadBlockError::Corrupt)
        );
    }

    #[test]
    fn legacy_v3_superblock_codec_and_pending_migration_validation() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let (genesis_hash, genesis_work) = crate::pow::proven(&genesis, network).unwrap();
        let base = super::Superblock {
            state: super::SuperblockState::Clean {
                sequence: super::SuperblockSequence::new(7).unwrap(),
            },
            header_count: 1,
            full_sectors: 0,
            last_sector_digest: [0; super::DIGEST_SIZE],
            tip_hash: *genesis_hash.as_byte_array(),
            tip_work: genesis_work,
            tail: vec![genesis],
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let encoded_v3 = super::encode_legacy_v3_superblock(network, 2, &base);
        assert_eq!(
            u32::from_le_bytes(encoded_v3[0].0[4..8].try_into().unwrap()),
            super::LEGACY_V3_FORMAT_VERSION
        );
        assert!(
            encoded_v3[0].0[super::LEGACY_SUPERBLOCK_USED_SIZE..super::SUPERBLOCK_BODY_SIZE]
                .iter()
                .all(|&b| b == 0)
        );
        match super::decode_legacy_superblock(network, 2, &encoded_v3) {
            super::DecodedSuperblock::LegacyV3(decoded) => assert_eq!(*decoded, base),
            _ => panic!("expected LegacyV3"),
        }
        assert!(matches!(
            super::decode_legacy_superblock(crate::chainparams::Network::Signet, 2, &encoded_v3),
            super::DecodedSuperblock::WrongNetwork(found) if found == network.magic()
        ));

        let mut dirty_utxo_v3 = encoded_v3;
        dirty_utxo_v3[0].0[super::LEGACY_SUPERBLOCK_USED_SIZE] = 1;
        resign_superblock_meta(&mut dirty_utxo_v3[0].0);
        assert!(matches!(
            super::decode_legacy_superblock(network, 2, &dirty_utxo_v3),
            super::DecodedSuperblock::Corrupt
        ));

        let mut bad_flag_v3 = encoded_v3;
        bad_flag_v3[0].0[44..48]
            .copy_from_slice(&super::SUPERBLOCK_FLAG_PENDING_MIGRATION.to_le_bytes());
        resign_superblock_meta(&mut bad_flag_v3[0].0);
        assert!(matches!(
            super::decode_legacy_superblock(network, 2, &bad_flag_v3),
            super::DecodedSuperblock::Corrupt
        ));

        let mut zero_sectors_pending_mig = super::encode_superblock(network, 0, &base);
        zero_sectors_pending_mig[0].0[44..48]
            .copy_from_slice(&super::SUPERBLOCK_FLAG_PENDING_MIGRATION.to_le_bytes());
        resign_superblock_meta(&mut zero_sectors_pending_mig[0].0);
        assert!(matches!(
            super::decode_superblock(network, 0, &zero_sectors_pending_mig),
            super::DecodedSuperblock::Corrupt
        ));

        let headers = regtest_chain_headers(super::HEADERS_PER_SECTOR);
        let (_, sector0_digest) = super::encode_chained_rows(
            network,
            0,
            [0; super::DIGEST_SIZE],
            &headers[..super::HEADERS_PER_SECTOR],
        );
        let tip = headers.last().unwrap();
        let pending_mig_sb = super::Superblock {
            state: super::SuperblockState::PendingMigration {
                sequence: super::PendingSuperblockSequence::new(9).unwrap(),
                from: super::LegacyFormatVersion::V3,
            },
            header_count: headers.len() as u64,
            full_sectors: 1,
            last_sector_digest: sector0_digest,
            tip_hash: *tip.hash().as_byte_array(),
            tip_work: work_of_chain(network, &headers),
            tail: vec![*tip],
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let encoded_pm = super::encode_superblock(network, 1, &pending_mig_sb);
        match super::decode_superblock(network, 1, &encoded_pm) {
            super::DecodedSuperblock::Valid(decoded) => assert_eq!(*decoded, pending_mig_sb),
            _ => panic!("expected Valid PendingMigration"),
        }

        let mut pm_max_seq = encoded_pm;
        pm_max_seq[0].0[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        resign_superblock_meta(&mut pm_max_seq[0].0);
        assert!(matches!(
            super::decode_superblock(network, 1, &pm_max_seq),
            super::DecodedSuperblock::Corrupt
        ));

        let mut pm_bad_reorg_field = encoded_pm;
        pm_bad_reorg_field[0].0[184..192].copy_from_slice(&1u64.to_le_bytes());
        resign_superblock_meta(&mut pm_bad_reorg_field[0].0);
        assert!(matches!(
            super::decode_superblock(network, 1, &pm_bad_reorg_field),
            super::DecodedSuperblock::Corrupt
        ));
    }

    #[test]
    fn migrate_v3_tail_only_and_multi_sector_survives_every_crash_and_torn_write() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let make_grid_checkpoint = || crate::grid::GridCheckpoint {
            block_count_max: crate::grid::GRID_BLOCKS_MIN,
            allocated_count: 2,
            user_root: Some(crate::grid::BlockPointer {
                address: crate::grid::BlockAddress::new(2).unwrap(),
                checksum: [0x42; 32],
            }),
            free_set_pointers: vec![crate::grid::BlockPointer {
                address: crate::grid::BlockAddress::new(1).unwrap(),
                checksum: [0x24; 32],
            }],
        };

        let run_crash_matrix =
            |v3_base: super::test_support::SimDisk,
             expected_headers: &[crate::block::BlockHeader],
             expected_blocks: usize,
             expected_filters: usize,
             outcome_fn: &dyn Fn() -> super::V3MigrationOutcome| {
                let shared = super::test_support::SharedSimStorage::new(v3_base.clone());
                shared.disk().clear_trace();
                let opened =
                    super::HeaderStore::open_or_migrate(Box::new(shared.clone()), network).unwrap();
                let (legacy, loaded) = match opened {
                    super::OpenedStore::LegacyV3 { store, loaded } => (store, loaded),
                    super::OpenedStore::Ready { .. } | super::OpenedStore::LegacyV4 { .. } => {
                        panic!("expected LegacyV3")
                    }
                };
                assert_eq!(loaded.headers, expected_headers);
                let migrated = legacy.finish_migration(outcome_fn()).unwrap();
                assert_eq!(migrated.blocks_height(), expected_blocks);
                assert_eq!(migrated.filter_count(), expected_filters);
                drop(migrated);

                let ops = shared.disk().ops().to_vec();
                assert!(!ops.is_empty());

                let final_disk = shared.disk().reboot();
                let idempotent_shared =
                    super::test_support::SharedSimStorage::new(final_disk.clone());
                idempotent_shared.disk().clear_trace();
                match super::HeaderStore::open_or_migrate(
                    Box::new(idempotent_shared.clone()),
                    network,
                )
                .unwrap()
                {
                    super::OpenedStore::Ready {
                        store,
                        loaded: reloaded,
                        recovered_migration,
                    } => {
                        assert!(recovered_migration.is_none());
                        assert_eq!(reloaded.headers, expected_headers);
                        assert_eq!(store.blocks_height(), expected_blocks);
                        assert_eq!(store.filter_count(), expected_filters);
                        assert!(!idempotent_shared.disk().ops().iter().any(|op| matches!(
                            op,
                            super::test_support::RecordedOp::Write { .. }
                                | super::test_support::RecordedOp::Truncate { .. }
                                | super::test_support::RecordedOp::Sync { .. }
                        )));
                    }
                    super::OpenedStore::LegacyV3 { .. } | super::OpenedStore::LegacyV4 { .. } => {
                        panic!("already migrated to v5")
                    }
                }

                let torn_offsets = [0usize, 4, 16, 44, 4064];
                for prefix_len in 0..=ops.len() {
                    let crashed = super::test_support::SimDisk::apply_recorded_prefix(
                        &v3_base, &ops, prefix_len, None,
                    );
                    let mut candidates = vec![crashed];
                    if prefix_len > 0
                        && matches!(
                            ops[prefix_len - 1],
                            super::test_support::RecordedOp::Write { .. }
                        )
                    {
                        for &offset in &torn_offsets {
                            candidates.push(super::test_support::SimDisk::apply_recorded_prefix(
                                &v3_base,
                                &ops,
                                prefix_len,
                                Some(offset),
                            ));
                        }
                    }
                    for disk in candidates {
                        let recovery_shared = super::test_support::SharedSimStorage::new(disk);
                        let recovered_store = match super::HeaderStore::open_or_migrate(
                            Box::new(recovery_shared.clone()),
                            network,
                        )
                        .unwrap()
                        {
                            super::OpenedStore::Ready {
                                store,
                                loaded: reloaded,
                                ..
                            } => {
                                assert_eq!(reloaded.headers, expected_headers);
                                *store
                            }
                            super::OpenedStore::LegacyV3 {
                                store: legacy_again,
                                loaded: reloaded,
                            } => {
                                assert_eq!(reloaded.headers, expected_headers);
                                legacy_again.finish_migration(outcome_fn()).unwrap()
                            }
                            super::OpenedStore::LegacyV4 { .. } => {
                                panic!("unexpected LegacyV4 during v3 migration")
                            }
                        };
                        assert_eq!(recovered_store.blocks_height(), expected_blocks);
                        assert_eq!(recovered_store.filter_count(), expected_filters);
                        drop(recovered_store);

                        let post = recovery_shared.disk().reboot();
                        match super::HeaderStore::open_or_migrate(
                            Box::new(super::test_support::SharedSimStorage::new(post)),
                            network,
                        )
                        .unwrap()
                        {
                            super::OpenedStore::Ready {
                                store,
                                loaded: reloaded,
                                recovered_migration,
                            } => {
                                assert!(recovered_migration.is_none());
                                assert_eq!(reloaded.headers, expected_headers);
                                assert_eq!(store.blocks_height(), expected_blocks);
                                assert_eq!(store.filter_count(), expected_filters);
                            }
                            super::OpenedStore::LegacyV3 { .. }
                            | super::OpenedStore::LegacyV4 { .. } => {
                                panic!("must be v5 after recovery at prefix {prefix_len}")
                            }
                        }
                    }
                }
            };

        let tail_headers = regtest_chain_headers(12);
        let tail_v3_disk = {
            let shared =
                super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
            let (mut store, _) =
                super::HeaderStore::open(Box::new(shared.clone()), network).unwrap();
            store
                .commit(
                    0,
                    &[],
                    &genesis,
                    &tail_headers[1..],
                    tail_headers.last().unwrap().hash(),
                    work_of_chain(network, &tail_headers),
                )
                .unwrap();
            drop(store);
            let mut disk = shared.disk().reboot();
            super::test_support::downgrade_sim_disk_to_v3(&mut disk, network);
            disk
        };
        run_crash_matrix(tail_v3_disk, &tail_headers, 0, 0, &|| {
            super::V3MigrationOutcome::ResetBlocks
        });

        let full_count = 2 * super::HEADERS_PER_SECTOR + 5;
        let full_headers = regtest_chain_headers(full_count);
        let blocks_count = 2 * super::BLOCK_METAS_PER_SECTOR + 4;
        let filters_count = 2 * super::FILTER_METAS_PER_SECTOR + 3;
        let full_v3_disk = {
            let shared =
                super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
            let (mut store, _) =
                super::HeaderStore::open(Box::new(shared.clone()), network).unwrap();
            store
                .commit(
                    0,
                    &[],
                    &genesis,
                    &full_headers[1..],
                    full_headers.last().unwrap().hash(),
                    work_of_chain(network, &full_headers),
                )
                .unwrap();
            let raw_block = vec![0xaa_u8; 128];
            let raw_undo = vec![0xbb_u8; 64];
            let records: Vec<super::BlockRecord<'_>> = (0..blocks_count)
                .map(|_| super::BlockRecord {
                    raw_block: &raw_block,
                    raw_undo: &raw_undo,
                    tx_count: 1,
                    out_count: 2,
                })
                .collect();
            store.append_blocks(&records).unwrap();
            let mut prev_filter_header = bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]);
            let mut filter_payloads = Vec::with_capacity(filters_count);
            let mut filter_hashes = Vec::with_capacity(filters_count);
            let mut filter_headers = Vec::with_capacity(filters_count);
            for height in 0..filters_count {
                let payload = vec![(height as u8).wrapping_add(1); 16];
                let filter_hash = bitcoin_hashes::sha256d::Hash::hash(&payload);
                let filter_header =
                    crate::blockfilter::filter_header(filter_hash, prev_filter_header);
                prev_filter_header = filter_header;
                filter_payloads.push(payload);
                filter_hashes.push(*filter_hash.as_byte_array());
                filter_headers.push(*filter_header.as_byte_array());
            }
            let filter_records: Vec<super::FilterRecord<'_>> = (0..filters_count)
                .map(|height| super::FilterRecord {
                    block_hash: *full_headers[height].hash().as_byte_array(),
                    filter_hash: filter_hashes[height],
                    filter_header: filter_headers[height],
                    raw_filter: &filter_payloads[height],
                })
                .collect();
            store.append_filters(&filter_records).unwrap();
            store.flush_filters().unwrap();
            drop(store);
            let mut disk = shared.disk().reboot();
            super::test_support::downgrade_sim_disk_to_v3(&mut disk, network);
            disk
        };
        run_crash_matrix(
            full_v3_disk.clone(),
            &full_headers,
            blocks_count,
            filters_count,
            &|| super::V3MigrationOutcome::KeepBlocks {
                coins_count: 10,
                grid: make_grid_checkpoint(),
            },
        );
        run_crash_matrix(full_v3_disk, &full_headers, 0, filters_count, &|| {
            super::V3MigrationOutcome::ResetBlocks
        });
    }

    #[test]
    fn migrate_v3_pending_reorg_and_corrupt_pending_migration_staging() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let old_headers = regtest_chain_headers(super::HEADERS_PER_SECTOR + 5);
        let mut alt_headers = vec![genesis];
        let mut alt_prev = genesis;
        for step in 1..=(super::HEADERS_PER_SECTOR + 7) {
            let next = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: alt_prev.hash(),
                merkle_root: [step as u8; 32],
                time: alt_prev.time + 2,
                bits: genesis.bits,
                nonce: 0,
            });
            alt_headers.push(next);
            alt_prev = next;
        }
        let mut disk = super::test_support::SimDisk::new();
        let old_sector_v3 = super::encode_chained_sector_versioned(
            super::FormatVersion::V3,
            super::HEADER_SECTOR_LAYOUT,
            network,
            0,
            [0; super::DIGEST_SIZE],
            |payload| {
                let mut encoded = Vec::with_capacity(crate::block::BLOCK_HEADER_SIZE);
                for (index, header) in old_headers[..super::HEADERS_PER_SECTOR].iter().enumerate() {
                    encoded.clear();
                    crate::serialize::Encode::encode(header, &mut encoded);
                    let start = index * crate::block::BLOCK_HEADER_SIZE;
                    payload[start..start + crate::block::BLOCK_HEADER_SIZE]
                        .copy_from_slice(&encoded);
                }
            },
        );
        let new_sector_v3 = super::encode_chained_sector_versioned(
            super::FormatVersion::V3,
            super::HEADER_SECTOR_LAYOUT,
            network,
            0,
            [0; super::DIGEST_SIZE],
            |payload| {
                let mut encoded = Vec::with_capacity(crate::block::BLOCK_HEADER_SIZE);
                for (index, header) in alt_headers[..super::HEADERS_PER_SECTOR].iter().enumerate() {
                    encoded.clear();
                    crate::serialize::Encode::encode(header, &mut encoded);
                    let start = index * crate::block::BLOCK_HEADER_SIZE;
                    payload[start..start + crate::block::BLOCK_HEADER_SIZE]
                        .copy_from_slice(&encoded);
                }
            },
        );
        disk.durable_bytes_mut(super::FileId::Headers)
            .extend_from_slice(old_sector_v3.0.as_bytes());
        disk.durable_bytes_mut(super::FileId::Reorg)
            .extend_from_slice(new_sector_v3.0.as_bytes());
        let pending_reorg_v3 = super::Superblock {
            state: super::SuperblockState::Pending(super::PendingReorg {
                sequence: super::PendingSuperblockSequence::new(2).unwrap(),
                start_sector: 0,
                sector_count: 1,
                staging_digest: new_sector_v3.1,
            }),
            header_count: alt_headers.len() as u64,
            full_sectors: 1,
            last_sector_digest: new_sector_v3.1,
            tip_hash: *alt_headers.last().unwrap().hash().as_byte_array(),
            tip_work: work_of_chain(network, &alt_headers),
            tail: alt_headers[super::HEADERS_PER_SECTOR..].to_vec(),
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let sb_bytes = disk.durable_bytes_mut(super::FileId::Superblock);
        sb_bytes.resize(
            super::SUPERBLOCK_COPIES_COUNT
                * (super::LEGACY_SUPERBLOCK_COPY_SECTORS as usize)
                * super::SECTOR_SIZE,
            0,
        );
        for copy in 0..2u32 {
            let encoded = super::encode_legacy_v3_superblock(network, copy, &pending_reorg_v3);
            let base = (copy as usize)
                * (super::LEGACY_SUPERBLOCK_COPY_SECTORS as usize)
                * super::SECTOR_SIZE;
            for (slot, sector) in encoded.iter().enumerate() {
                let off = base + slot * super::SECTOR_SIZE;
                sb_bytes[off..off + super::SECTOR_SIZE].copy_from_slice(sector.as_bytes());
            }
        }
        let replayed_shared = super::test_support::SharedSimStorage::new(disk.clone());
        match super::HeaderStore::open_or_migrate(Box::new(replayed_shared.clone()), network)
            .unwrap()
        {
            super::OpenedStore::LegacyV3 { loaded, .. } => {
                assert_eq!(loaded.headers, alt_headers);
            }
            super::OpenedStore::Ready { .. } | super::OpenedStore::LegacyV4 { .. } => {
                panic!("must stay v3 before migration")
            }
        }
        let post_reorg_v3 = replayed_shared.disk().reboot();
        match super::HeaderStore::open_or_migrate(
            Box::new(super::test_support::SharedSimStorage::new(post_reorg_v3)),
            network,
        )
        .unwrap()
        {
            super::OpenedStore::LegacyV3 { loaded, .. } => {
                assert_eq!(loaded.headers, alt_headers);
            }
            super::OpenedStore::Ready { .. } | super::OpenedStore::LegacyV4 { .. } => {
                panic!("must remain readable v3 after replay")
            }
        }

        let shared = super::test_support::SharedSimStorage::new(disk);
        let (store, loaded) = super::HeaderStore::open(Box::new(shared.clone()), network).unwrap();
        assert_eq!(loaded.headers, alt_headers);
        drop(store);
        let post = shared.disk().reboot();
        match super::HeaderStore::open_or_migrate(
            Box::new(super::test_support::SharedSimStorage::new(post)),
            network,
        )
        .unwrap()
        {
            super::OpenedStore::Ready {
                loaded: reloaded,
                recovered_migration,
                ..
            } => {
                assert!(recovered_migration.is_none());
                assert_eq!(reloaded.headers, alt_headers);
            }
            super::OpenedStore::LegacyV3 { .. } | super::OpenedStore::LegacyV4 { .. } => {
                panic!("must be v5")
            }
        }

        let (v4_sector0, v4_digest0) = super::encode_chained_rows(
            network,
            0,
            [0; super::DIGEST_SIZE],
            &alt_headers[..super::HEADERS_PER_SECTOR],
        );
        let pm_sb = super::Superblock {
            state: super::SuperblockState::PendingMigration {
                sequence: super::PendingSuperblockSequence::new(4).unwrap(),
                from: super::LegacyFormatVersion::V3,
            },
            header_count: alt_headers.len() as u64,
            full_sectors: 1,
            last_sector_digest: v4_digest0,
            tip_hash: *alt_headers.last().unwrap().hash().as_byte_array(),
            tip_work: work_of_chain(network, &alt_headers),
            tail: alt_headers[super::HEADERS_PER_SECTOR..].to_vec(),
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let mut pm_disk = super::test_support::SimDisk::new();
        pm_disk
            .durable_bytes_mut(super::FileId::Reorg)
            .extend_from_slice(v4_sector0.as_bytes());
        let pm_sb_bytes = pm_disk.durable_bytes_mut(super::FileId::Superblock);
        pm_sb_bytes.resize(
            super::SUPERBLOCK_COPIES_COUNT
                * (super::SUPERBLOCK_COPY_SECTORS as usize)
                * super::SECTOR_SIZE,
            0,
        );
        for copy in 0..2u32 {
            let encoded = super::encode_superblock(network, copy, &pm_sb);
            let base =
                (copy as usize) * (super::SUPERBLOCK_COPY_SECTORS as usize) * super::SECTOR_SIZE;
            for (slot, sector) in encoded.iter().enumerate() {
                let off = base + slot * super::SECTOR_SIZE;
                pm_sb_bytes[off..off + super::SECTOR_SIZE].copy_from_slice(sector.as_bytes());
            }
        }
        let mut truncated_reorg = pm_disk.clone();
        truncated_reorg
            .durable_bytes_mut(super::FileId::Reorg)
            .clear();
        assert_eq!(
            super::HeaderStore::open_or_migrate(
                Box::new(super::test_support::SharedSimStorage::new(truncated_reorg)),
                network,
            )
            .unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
        );
        let mut bad_reorg_byte = pm_disk.clone();
        bad_reorg_byte.corrupt_bit(super::FileId::Reorg, 100, 0);
        assert_eq!(
            super::HeaderStore::open_or_migrate(
                Box::new(super::test_support::SharedSimStorage::new(bad_reorg_byte)),
                network,
            )
            .unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
        );
        match super::HeaderStore::open_or_migrate(
            Box::new(super::test_support::SharedSimStorage::new(pm_disk)),
            network,
        )
        .unwrap()
        {
            super::OpenedStore::Ready {
                loaded: reloaded,
                recovered_migration,
                ..
            } => {
                assert_eq!(recovered_migration, Some(super::LegacyFormatVersion::V3));
                assert_eq!(reloaded.headers, alt_headers);
            }
            super::OpenedStore::LegacyV3 { .. } | super::OpenedStore::LegacyV4 { .. } => {
                panic!("expected Ready")
            }
        }

        let mut overflow_disk = super::test_support::SimDisk::new();
        let overflow_sb = super::Superblock {
            state: super::SuperblockState::Clean {
                sequence: super::SuperblockSequence::new(u64::MAX).unwrap(),
            },
            header_count: 1,
            full_sectors: 0,
            last_sector_digest: [0; super::DIGEST_SIZE],
            tip_hash: *genesis.hash().as_byte_array(),
            tip_work: work_of_chain(network, &[genesis]),
            tail: vec![genesis],
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let ov_sb_bytes = overflow_disk.durable_bytes_mut(super::FileId::Superblock);
        ov_sb_bytes.resize(
            super::SUPERBLOCK_COPIES_COUNT
                * (super::LEGACY_SUPERBLOCK_COPY_SECTORS as usize)
                * super::SECTOR_SIZE,
            0,
        );
        for copy in 2..4u32 {
            let encoded = super::encode_legacy_v3_superblock(network, copy, &overflow_sb);
            let base = (copy as usize)
                * (super::LEGACY_SUPERBLOCK_COPY_SECTORS as usize)
                * super::SECTOR_SIZE;
            for (slot, sector) in encoded.iter().enumerate() {
                let off = base + slot * super::SECTOR_SIZE;
                ov_sb_bytes[off..off + super::SECTOR_SIZE].copy_from_slice(sector.as_bytes());
            }
        }
        assert!(matches!(
            super::HeaderStore::open(
                Box::new(super::test_support::SharedSimStorage::new(overflow_disk)),
                network,
            ),
            Err(super::OpenError::Io(err)) if err.kind() == std::io::ErrorKind::InvalidData
        ));
    }

    #[test]
    fn migrate_v3_multi_chunk_stream_and_legacy_meta_sector_errors() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let multi_chunk_sectors = super::REORG_REPLAY_CHUNK_SECTORS_MAX + 3;
        let header_count = multi_chunk_sectors * super::HEADERS_PER_SECTOR + 2;
        let headers = regtest_chain_headers(header_count);

        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) = super::HeaderStore::open(Box::new(shared.clone()), network).unwrap();
        store
            .commit(
                0,
                &[],
                &genesis,
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let raw_block = vec![0xaa_u8; 128];
        let raw_undo = vec![0xbb_u8; 64];
        let blocks_count = super::BLOCK_METAS_PER_SECTOR + 1;
        let records: Vec<super::BlockRecord<'_>> = (0..blocks_count)
            .map(|_| super::BlockRecord {
                raw_block: &raw_block,
                raw_undo: &raw_undo,
                tx_count: 1,
                out_count: 1,
            })
            .collect();
        store.append_blocks(&records).unwrap();
        store
            .append_blocks(&records[..super::BLOCK_METAS_PER_SECTOR])
            .unwrap();
        drop(store);

        let mut v3_disk = shared.disk().reboot();
        super::test_support::downgrade_sim_disk_to_v3(&mut v3_disk, network);

        let err_shared = super::test_support::SharedSimStorage::new(v3_disk.clone());
        let super::OpenedStore::LegacyV3 { store: legacy, .. } =
            super::HeaderStore::open_or_migrate(Box::new(err_shared.clone()), network).unwrap()
        else {
            panic!("expected LegacyV3");
        };
        for height in [
            super::BLOCK_METAS_PER_SECTOR,
            super::BLOCK_METAS_PER_SECTOR + 1,
            2 * super::BLOCK_METAS_PER_SECTOR,
            2 * super::BLOCK_METAS_PER_SECTOR + 1,
        ] {
            let (meta, block, undo) = legacy
                .read_block_and_undo(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            assert_eq!(meta.first_tx_num, (height - 1) as u64);
            assert_eq!(block, raw_block);
            assert_eq!(undo, raw_undo);
        }
        let height_1 = std::num::NonZeroUsize::new(1).unwrap();
        err_shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            legacy.read_block_and_undo(height_1),
            Err(super::ReadBlockError::Io(err))
                if err.kind() == std::io::ErrorKind::PermissionDenied
        ));
        err_shared.disk().clear_fail();
        err_shared
            .disk()
            .durable_bytes_mut(super::FileId::BlockMeta)
            .clear();
        assert_eq!(
            legacy.read_block_and_undo(height_1),
            Err(super::ReadBlockError::Corrupt)
        );
        drop(legacy);

        let migrate_shared = super::test_support::SharedSimStorage::new(v3_disk);
        let super::OpenedStore::LegacyV3 {
            store: legacy,
            loaded,
        } = super::HeaderStore::open_or_migrate(Box::new(migrate_shared.clone()), network).unwrap()
        else {
            panic!("expected LegacyV3");
        };
        assert_eq!(loaded.headers.len(), headers.len());
        let migrated = legacy
            .finish_migration(super::V3MigrationOutcome::ResetBlocks)
            .unwrap();
        assert_eq!(migrated.blocks_height(), 0);
        drop(migrated);

        match super::HeaderStore::open_or_migrate(
            Box::new(super::test_support::SharedSimStorage::new(
                migrate_shared.disk().reboot(),
            )),
            network,
        )
        .unwrap()
        {
            super::OpenedStore::Ready {
                store,
                loaded: reloaded,
                recovered_migration,
            } => {
                assert!(recovered_migration.is_none());
                assert_eq!(reloaded.headers, headers);
                assert_eq!(store.blocks_height(), 0);
            }
            super::OpenedStore::LegacyV3 { .. } | super::OpenedStore::LegacyV4 { .. } => {
                panic!("must be v5")
            }
        }

        let tail_only_headers = regtest_chain_headers(super::BLOCK_METAS_PER_SECTOR + 5);
        assert!(tail_only_headers.len() < super::HEADERS_PER_SECTOR);
        let reset_meta_shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut reset_meta_store, _) =
            super::HeaderStore::open(Box::new(reset_meta_shared.clone()), network).unwrap();
        reset_meta_store
            .commit(
                0,
                &[],
                &genesis,
                &tail_only_headers[1..],
                tail_only_headers.last().unwrap().hash(),
                work_of_chain(network, &tail_only_headers),
            )
            .unwrap();
        reset_meta_store.append_blocks(&records).unwrap();
        drop(reset_meta_store);
        let mut reset_meta_v3 = reset_meta_shared.disk().reboot();
        super::test_support::downgrade_sim_disk_to_v3(&mut reset_meta_v3, network);
        assert!(
            !reset_meta_v3
                .durable_bytes(super::FileId::BlockMeta)
                .is_empty()
        );
        let reset_run_shared = super::test_support::SharedSimStorage::new(reset_meta_v3);
        let super::OpenedStore::LegacyV3 {
            store: mut legacy_reset,
            ..
        } = super::HeaderStore::open_or_migrate(Box::new(reset_run_shared.clone()), network)
            .unwrap()
        else {
            panic!("expected LegacyV3");
        };
        legacy_reset
            .storage_mut()
            .write_sectors(super::FileId::UtxoGrid, 0, &[super::Sector::ZERO])
            .unwrap();
        legacy_reset
            .storage_mut()
            .sync(super::FileId::UtxoGrid)
            .unwrap();
        let migrated_reset = legacy_reset
            .finish_migration(super::V3MigrationOutcome::ResetBlocks)
            .unwrap();
        assert_eq!(migrated_reset.blocks_height(), 0);
        drop(migrated_reset);
        let after_reset = reset_run_shared.disk().reboot();
        assert!(
            after_reset
                .durable_bytes(super::FileId::BlockMeta)
                .is_empty()
        );
        assert!(
            after_reset
                .durable_bytes(super::FileId::UtxoGrid)
                .is_empty()
        );

        let verify_headers = regtest_chain_headers(super::HEADERS_PER_SECTOR + 5);
        let verify_shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut verify_store, _) =
            super::HeaderStore::open(Box::new(verify_shared.clone()), network).unwrap();
        verify_store
            .commit(
                0,
                &[],
                &genesis,
                &verify_headers[1..],
                verify_headers.last().unwrap().hash(),
                work_of_chain(network, &verify_headers),
            )
            .unwrap();
        verify_store.append_blocks(&records).unwrap();
        drop(verify_store);
        let mut verify_v3 = verify_shared.disk().reboot();
        super::test_support::downgrade_sim_disk_to_v3(&mut verify_v3, network);
        let original_v3_headers = verify_v3.durable_bytes(super::FileId::Headers).to_vec();
        let verify_mig_shared = super::test_support::SharedSimStorage::new(verify_v3.clone());
        verify_mig_shared.disk().clear_trace();
        let super::OpenedStore::LegacyV3 {
            store: verify_legacy,
            ..
        } = super::HeaderStore::open_or_migrate(Box::new(verify_mig_shared.clone()), network)
            .unwrap()
        else {
            panic!("expected LegacyV3");
        };
        let dummy_grid = crate::grid::GridCheckpoint {
            block_count_max: crate::grid::GRID_BLOCKS_MIN,
            allocated_count: 2,
            user_root: Some(crate::grid::BlockPointer {
                address: crate::grid::BlockAddress::new(2).unwrap(),
                checksum: [0x42; 32],
            }),
            free_set_pointers: vec![crate::grid::BlockPointer {
                address: crate::grid::BlockAddress::new(1).unwrap(),
                checksum: [0x24; 32],
            }],
        };
        let _ = verify_legacy
            .finish_migration(super::V3MigrationOutcome::KeepBlocks {
                coins_count: 1,
                grid: dummy_grid,
            })
            .unwrap();
        let verify_ops = verify_mig_shared.disk().ops().to_vec();
        let mut pending_disk = None;
        for prefix_len in 1..verify_ops.len() {
            let candidate = super::test_support::SimDisk::apply_recorded_prefix(
                &verify_v3,
                &verify_ops,
                prefix_len,
                None,
            );
            if candidate.durable_bytes(super::FileId::Headers) == original_v3_headers.as_slice()
                && candidate.durable_bytes(super::FileId::Reorg).len() == 2 * super::SECTOR_SIZE
            {
                let sb_bytes = candidate.durable_bytes(super::FileId::Superblock);
                let copy_bytes = (super::SUPERBLOCK_COPY_SECTORS as usize) * super::SECTOR_SIZE;
                let has_pending = (0..super::SUPERBLOCK_COPIES_COUNT).any(|copy_index| {
                    let start = copy_index * copy_bytes;
                    if sb_bytes.len() < start + copy_bytes {
                        return false;
                    }
                    let mut oct = [super::Sector::ZERO; 8];
                    for (slot, sector) in oct.iter_mut().enumerate() {
                        let off = start + slot * super::SECTOR_SIZE;
                        sector
                            .0
                            .copy_from_slice(&sb_bytes[off..off + super::SECTOR_SIZE]);
                    }
                    matches!(
                        super::decode_superblock(network, copy_index as u32, &oct),
                        super::DecodedSuperblock::Valid(sb)
                            if matches!(sb.state, super::SuperblockState::PendingMigration { .. })
                    )
                });
                if has_pending {
                    pending_disk = Some(candidate);
                    break;
                }
            }
        }
        let mut corrupt_second_stream = pending_disk.expect("found PendingMigration state");
        corrupt_second_stream.corrupt_bit(super::FileId::Reorg, super::SECTOR_SIZE + 100, 0);
        let corrupt_second_shared =
            super::test_support::SharedSimStorage::new(corrupt_second_stream);
        assert_eq!(
            super::HeaderStore::open_or_migrate(Box::new(corrupt_second_shared.clone()), network)
                .unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
        );
        assert_eq!(
            corrupt_second_shared
                .disk()
                .reboot()
                .durable_bytes(super::FileId::Headers),
            original_v3_headers.as_slice()
        );
    }

    #[test]
    fn rejects_mixed_v3_v5_superblock_with_equal_or_higher_v3_sequence() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let (genesis_hash, genesis_work) = crate::pow::proven(&genesis, network).unwrap();
        let make_sb = |seq: u64| super::Superblock {
            state: super::SuperblockState::Clean {
                sequence: super::SuperblockSequence::new(seq).unwrap(),
            },
            header_count: 1,
            full_sectors: 0,
            last_sector_digest: [0; super::DIGEST_SIZE],
            tip_hash: *genesis_hash.as_byte_array(),
            tip_work: genesis_work,
            tail: vec![genesis],
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let write_copy = |disk: &mut super::test_support::SimDisk,
                          version: super::FormatVersion,
                          copy: u32,
                          sb: &super::Superblock| {
            let copy_bytes = (version.copy_sectors() as usize) * super::SECTOR_SIZE;
            let sb_bytes = disk.durable_bytes_mut(super::FileId::Superblock);
            let total = super::SUPERBLOCK_COPIES_COUNT
                * (super::SUPERBLOCK_COPY_SECTORS as usize)
                * super::SECTOR_SIZE;
            if sb_bytes.len() < total {
                sb_bytes.resize(total, 0);
            }
            let base = (copy as usize) * copy_bytes;
            match version {
                super::FormatVersion::V3 => {
                    let encoded = super::encode_legacy_v3_superblock(network, copy, sb);
                    for (slot, sector) in encoded.iter().enumerate() {
                        let off = base + slot * super::SECTOR_SIZE;
                        sb_bytes[off..off + super::SECTOR_SIZE].copy_from_slice(sector.as_bytes());
                    }
                }
                super::FormatVersion::V4 => {
                    let encoded = super::encode_legacy_v4_superblock(network, copy, sb);
                    for (slot, sector) in encoded.iter().enumerate() {
                        let off = base + slot * super::SECTOR_SIZE;
                        sb_bytes[off..off + super::SECTOR_SIZE].copy_from_slice(sector.as_bytes());
                    }
                }
                super::FormatVersion::V5 => {
                    let encoded = super::encode_superblock(network, copy, sb);
                    for (slot, sector) in encoded.iter().enumerate() {
                        let off = base + slot * super::SECTOR_SIZE;
                        sb_bytes[off..off + super::SECTOR_SIZE].copy_from_slice(sector.as_bytes());
                    }
                }
            }
        };

        let mut same_seq_disk = super::test_support::SimDisk::new();
        let sb_seq_4 = make_sb(4);
        write_copy(&mut same_seq_disk, super::FormatVersion::V5, 0, &sb_seq_4);
        write_copy(&mut same_seq_disk, super::FormatVersion::V3, 2, &sb_seq_4);
        let same_seq_before = same_seq_disk
            .durable_bytes(super::FileId::Superblock)
            .to_vec();
        let same_seq_shared = super::test_support::SharedSimStorage::new(same_seq_disk);
        assert_eq!(
            super::HeaderStore::open_or_migrate(Box::new(same_seq_shared.clone()), network)
                .unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::Superblock)
        );
        assert_eq!(
            same_seq_shared
                .disk()
                .reboot()
                .durable_bytes(super::FileId::Superblock),
            same_seq_before.as_slice()
        );

        let mut higher_v3_disk = super::test_support::SimDisk::new();
        let sb_v5_seq_5 = make_sb(5);
        let sb_v3_seq_6 = make_sb(6);
        write_copy(
            &mut higher_v3_disk,
            super::FormatVersion::V5,
            2,
            &sb_v5_seq_5,
        );
        write_copy(
            &mut higher_v3_disk,
            super::FormatVersion::V5,
            3,
            &sb_v5_seq_5,
        );
        write_copy(
            &mut higher_v3_disk,
            super::FormatVersion::V3,
            0,
            &sb_v3_seq_6,
        );
        write_copy(
            &mut higher_v3_disk,
            super::FormatVersion::V3,
            1,
            &sb_v3_seq_6,
        );
        let higher_v3_before = higher_v3_disk
            .durable_bytes(super::FileId::Superblock)
            .to_vec();
        let higher_v3_shared = super::test_support::SharedSimStorage::new(higher_v3_disk);
        assert_eq!(
            super::HeaderStore::open_or_migrate(Box::new(higher_v3_shared.clone()), network)
                .unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::Superblock)
        );
        assert_eq!(
            higher_v3_shared
                .disk()
                .reboot()
                .durable_bytes(super::FileId::Superblock),
            higher_v3_before.as_slice()
        );
    }

    #[derive(Clone, Debug)]
    struct CountingReadStorage {
        inner: super::test_support::SharedSimStorage,
        block_meta_reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CountingReadStorage {
        fn new(inner: super::test_support::SharedSimStorage) -> CountingReadStorage {
            CountingReadStorage {
                inner,
                block_meta_reads: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }
        }

        fn reset_block_meta_reads(&self) {
            self.block_meta_reads
                .store(0, std::sync::atomic::Ordering::SeqCst);
        }

        fn block_meta_reads(&self) -> usize {
            self.block_meta_reads
                .load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl super::Storage for CountingReadStorage {
        fn read_sectors(
            &self,
            file: super::FileId,
            start_sector: u64,
            out: &mut [super::Sector],
        ) -> Result<(), super::StorageError> {
            if file == super::FileId::BlockMeta {
                self.block_meta_reads
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            self.inner.read_sectors(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: super::FileId,
            start_sector: u64,
            data: &[super::Sector],
        ) -> Result<(), super::StorageError> {
            self.inner.write_sectors(file, start_sector, data)
        }

        fn sync(&mut self, file: super::FileId) -> Result<(), super::StorageError> {
            self.inner.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: super::FileId,
            sector_count: u64,
        ) -> Result<(), super::StorageError> {
            self.inner.truncate_sectors(file, sector_count)
        }

        fn file_bytes(&self, file: super::FileId) -> Result<u64, super::StorageError> {
            self.inner.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            kind: super::SegmentKind,
            max_segment: u32,
        ) -> Result<(), super::StorageError> {
            self.inner.remove_segments_above(kind, max_segment)
        }

        fn block_sector_reader(&self) -> super::BlockSectorReader {
            std::sync::Arc::new(self.clone())
        }
    }

    #[test]
    fn block_metas_in_range_batches_reads_across_sectors_tail_and_staged() {
        let network = crate::chainparams::Network::Regtest;
        let committed = 2 * super::BLOCK_METAS_PER_SECTOR + 2;
        let total = committed + 3;
        let headers = regtest_chain_headers(total);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let counting = CountingReadStorage::new(shared.clone());
        let (mut store, _) = super::HeaderStore::open(Box::new(counting.clone()), network).unwrap();
        let genesis = network.genesis();
        store
            .commit(
                0,
                &[],
                &genesis,
                &headers,
                headers.last().unwrap().hash(),
                crate::pow::Work::ZERO,
            )
            .unwrap();

        let blocks: Vec<(Vec<u8>, Vec<u8>)> = (1..=total)
            .map(|h| {
                (
                    vec![(h & 0xff) as u8; 128],
                    vec![((h * 3) & 0xff) as u8; 64],
                )
            })
            .collect();
        let committed_records: Vec<super::BlockRecord<'_>> = blocks[..committed]
            .iter()
            .enumerate()
            .map(|(index, (raw_block, raw_undo))| super::BlockRecord {
                raw_block,
                raw_undo,
                tx_count: 1,
                out_count: (index % 4 + 1) as u32,
            })
            .collect();
        store.stage_blocks(&committed_records).unwrap();
        let prepared = store.prepare_staged_blocks_for_commit().unwrap();
        store
            .commit_prepared_blocks_and_utxo(prepared, super::UtxoCheckpoint::EMPTY)
            .unwrap();

        let staged_records: Vec<super::BlockRecord<'_>> = blocks[committed..]
            .iter()
            .enumerate()
            .map(|(index, (raw_block, raw_undo))| super::BlockRecord {
                raw_block,
                raw_undo,
                tx_count: 1,
                out_count: (index % 4 + 1) as u32,
            })
            .collect();
        store.stage_blocks(&staged_records).unwrap();

        let expected: Vec<super::BlockMeta> = (1..=total)
            .map(|h| {
                store
                    .block_meta_including_staged(std::num::NonZeroUsize::new(h).unwrap())
                    .unwrap()
            })
            .collect();

        let cases = [
            (1, total, 1),
            (10, 45, 1),
            (1, super::BLOCK_METAS_PER_SECTOR, 1),
            (
                super::BLOCK_METAS_PER_SECTOR + 1,
                2 * super::BLOCK_METAS_PER_SECTOR,
                1,
            ),
            (2 * super::BLOCK_METAS_PER_SECTOR + 1, total, 0),
            (committed + 1, total, 0),
            (1, 1, 1),
            (
                super::BLOCK_METAS_PER_SECTOR,
                super::BLOCK_METAS_PER_SECTOR,
                1,
            ),
            (
                super::BLOCK_METAS_PER_SECTOR + 1,
                super::BLOCK_METAS_PER_SECTOR + 1,
                1,
            ),
            (committed, committed, 0),
            (total, total, 0),
        ];
        for (start, end, expected_reads) in cases {
            counting.reset_block_meta_reads();
            let got = store
                .block_metas_in_range(
                    std::num::NonZeroUsize::new(start).unwrap(),
                    std::num::NonZeroUsize::new(end).unwrap(),
                )
                .unwrap();
            assert_eq!(got, expected[start - 1..end]);
            assert_eq!(counting.block_meta_reads(), expected_reads);
        }

        for (index, meta) in expected.iter().enumerate() {
            let height = std::num::NonZeroUsize::new(index + 1).unwrap();
            let (raw_block, raw_undo) = store.read_block_and_undo_with_meta(meta).unwrap();
            assert_eq!(raw_block, blocks[index].0);
            assert_eq!(raw_undo, blocks[index].1);
            let (meta_single, single_block, single_undo) =
                store.read_block_and_undo(height).unwrap();
            assert_eq!(meta_single, *meta);
            assert_eq!(single_block, raw_block);
            assert_eq!(single_undo, raw_undo);
        }

        shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            store.block_metas_in_range(
                std::num::NonZeroUsize::new(1).unwrap(),
                std::num::NonZeroUsize::new(total).unwrap(),
            ),
            Err(super::ReadBlockError::Io(_))
        ));
        shared.disk().clear_fail();

        shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::UnexpectedEof);
        assert_eq!(
            store.block_metas_in_range(
                std::num::NonZeroUsize::new(1).unwrap(),
                std::num::NonZeroUsize::new(total).unwrap(),
            ),
            Err(super::ReadBlockError::Corrupt)
        );
        shared.disk().clear_fail();

        shared
            .disk()
            .corrupt_bit(super::FileId::BlockMeta, super::SECTOR_SIZE + 10, 0);
        assert_eq!(
            store.block_metas_in_range(
                std::num::NonZeroUsize::new(1).unwrap(),
                std::num::NonZeroUsize::new(total).unwrap(),
            ),
            Err(super::ReadBlockError::Corrupt)
        );
        assert_eq!(
            store
                .block_metas_in_range(
                    std::num::NonZeroUsize::new(1).unwrap(),
                    std::num::NonZeroUsize::new(super::BLOCK_METAS_PER_SECTOR).unwrap(),
                )
                .unwrap(),
            expected[..super::BLOCK_METAS_PER_SECTOR]
        );
    }

    #[test]
    fn append_filters_coalesces_segment_writes_and_flushes_on_rollover() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(8);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(shared.clone()), network, 4)
                .unwrap();
        let genesis = network.genesis();
        store
            .commit(
                0,
                &[],
                &genesis,
                &headers,
                headers.last().unwrap().hash(),
                crate::pow::Work::ZERO,
            )
            .unwrap();
        let raw_block = vec![0xaa_u8; 128];
        let raw_undo = vec![0xbb_u8; 64];
        let block_records: Vec<super::BlockRecord<'_>> = (0..8)
            .map(|_| super::BlockRecord {
                raw_block: &raw_block,
                raw_undo: &raw_undo,
                tx_count: 1,
                out_count: 1,
            })
            .collect();
        store.append_blocks(&block_records).unwrap();

        struct OwnedFilter {
            block_hash: [u8; 32],
            filter_hash: [u8; 32],
            filter_header: [u8; 32],
            raw_filter: Vec<u8>,
        }

        let mut prev_header = crate::blockfilter::GENESIS_PREV_FILTER_HEADER;
        let mut owned: Vec<OwnedFilter> = Vec::new();
        for height in 0..7usize {
            let block_hash = if height == 0 {
                genesis.hash()
            } else {
                headers[height - 1].hash()
            };
            let raw_filter = vec![(height as u8).wrapping_add(1); 32];
            let filter_hash = bitcoin_hashes::sha256d::Hash::hash(&raw_filter);
            let filter_header = crate::blockfilter::filter_header(filter_hash, prev_header);
            prev_header = filter_header;
            owned.push(OwnedFilter {
                block_hash: *block_hash.as_byte_array(),
                filter_hash: *filter_hash.as_byte_array(),
                filter_header: *filter_header.as_byte_array(),
                raw_filter,
            });
        }

        let batch1: Vec<super::FilterRecord<'_>> = owned[..3]
            .iter()
            .map(|item| super::FilterRecord {
                block_hash: item.block_hash,
                filter_hash: item.filter_hash,
                filter_header: item.filter_header,
                raw_filter: &item.raw_filter,
            })
            .collect();
        shared.disk().clear_trace();
        store.append_filters(&batch1).unwrap();
        store.flush_filters().unwrap();
        {
            let disk = shared.disk();
            let seg_writes: Vec<(super::FileId, u64, usize)> = disk
                .ops()
                .iter()
                .filter_map(|op| match op {
                    super::test_support::RecordedOp::Write {
                        file: file @ super::FileId::FilterSegment(_),
                        start_sector,
                        data,
                    } => Some((*file, *start_sector, data.len())),
                    _ => None,
                })
                .collect();
            assert_eq!(seg_writes, vec![(super::FileId::FilterSegment(0), 0, 3)]);
        }

        let batch2: Vec<super::FilterRecord<'_>> = owned[3..]
            .iter()
            .map(|item| super::FilterRecord {
                block_hash: item.block_hash,
                filter_hash: item.filter_hash,
                filter_header: item.filter_header,
                raw_filter: &item.raw_filter,
            })
            .collect();
        shared.disk().clear_trace();
        store.append_filters(&batch2).unwrap();
        store.flush_filters().unwrap();
        {
            let disk = shared.disk();
            let seg_writes: Vec<(super::FileId, u64, usize)> = disk
                .ops()
                .iter()
                .filter_map(|op| match op {
                    super::test_support::RecordedOp::Write {
                        file: file @ super::FileId::FilterSegment(_),
                        start_sector,
                        data,
                    } => Some((*file, *start_sector, data.len())),
                    _ => None,
                })
                .collect();
            assert_eq!(
                seg_writes,
                vec![
                    (super::FileId::FilterSegment(0), 3, 1),
                    (super::FileId::FilterSegment(1), 0, 3),
                ]
            );
        }

        for (height, item) in owned.iter().enumerate() {
            let (meta, got_raw) = store.read_filter(height).unwrap();
            assert_eq!(meta.block_hash, item.block_hash);
            assert_eq!(meta.filter_hash, item.filter_hash);
            assert_eq!(meta.filter_header, item.filter_header);
            assert_eq!(got_raw, item.raw_filter);
        }
    }

    #[test]
    fn previous_format_version_has_migration_path() {
        const { assert!(super::FORMAT_VERSION > super::LEGACY_V3_FORMAT_VERSION) };
        for raw in super::LEGACY_V3_FORMAT_VERSION..super::FORMAT_VERSION {
            let legacy = super::LegacyFormatVersion::from_u32(raw).unwrap_or_else(|| {
                panic!(
                    "FORMAT_VERSION ({}) has no legacy migration support for format version {raw}",
                    super::FORMAT_VERSION
                )
            });
            assert_eq!(
                super::FormatVersion::from_u32(raw),
                Some(legacy.as_format_version())
            );
        }

        let prev_version = super::FORMAT_VERSION - 1;
        let prev_legacy = super::LegacyFormatVersion::from_u32(prev_version).unwrap_or_else(|| {
            panic!(
                "FORMAT_VERSION ({}) has no migration for previous format version {prev_version}",
                super::FORMAT_VERSION
            )
        });
        assert!(super::FormatVersion::from_u32(super::FORMAT_VERSION + 1).is_none());

        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let headers = regtest_chain_headers(super::HEADERS_PER_SECTOR + 3);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) = super::HeaderStore::open(Box::new(shared.clone()), network).unwrap();
        store
            .commit(
                0,
                &[],
                &genesis,
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        drop(store);
        let mut disk = shared.disk().reboot();
        match prev_legacy {
            super::LegacyFormatVersion::V3 => {
                super::test_support::downgrade_sim_disk_to_v3(&mut disk, network);
            }
            super::LegacyFormatVersion::V4 => {
                super::test_support::downgrade_sim_disk_to_v4(&mut disk, network);
            }
        }

        let migrate_shared = super::test_support::SharedSimStorage::new(disk);
        let migrated =
            match super::HeaderStore::open_or_migrate(Box::new(migrate_shared.clone()), network)
                .unwrap_or_else(|err| {
                    panic!(
                        "format version {prev_version} failed to open for migration to {}: {err}",
                        super::FORMAT_VERSION
                    )
                }) {
                super::OpenedStore::Ready { .. } => {
                    panic!("format version {prev_version} must migrate instead of opening as Ready")
                }
                super::OpenedStore::LegacyV3 { store, loaded } => {
                    assert_eq!(prev_legacy, super::LegacyFormatVersion::V3);
                    assert_eq!(loaded.headers, headers);
                    store
                        .finish_migration(super::V3MigrationOutcome::ResetBlocks)
                        .unwrap()
                }
                super::OpenedStore::LegacyV4 { store, loaded } => {
                    assert_eq!(prev_legacy, super::LegacyFormatVersion::V4);
                    assert_eq!(loaded.headers, headers);
                    store.finish_migration().unwrap()
                }
            };
        assert_eq!(migrated.header_count, headers.len() as u64);
        assert_eq!(migrated.txpos_count(), 0);
        assert_eq!(migrated.txid_count(), 0);
        drop(migrated);

        match super::HeaderStore::open_or_migrate(
            Box::new(super::test_support::SharedSimStorage::new(
                migrate_shared.disk().reboot(),
            )),
            network,
        )
        .unwrap()
        {
            super::OpenedStore::Ready {
                loaded,
                recovered_migration,
                ..
            } => {
                assert!(recovered_migration.is_none());
                assert_eq!(loaded.headers, headers);
            }
            super::OpenedStore::LegacyV3 { .. } | super::OpenedStore::LegacyV4 { .. } => {
                panic!(
                    "store must be at FORMAT_VERSION ({}) after migration",
                    super::FORMAT_VERSION
                )
            }
        }
    }

    #[test]
    fn legacy_v4_superblock_codec_and_pending_migration_validation() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(super::HEADERS_PER_SECTOR);
        let (_, sector0_digest) = super::encode_chained_sector_versioned(
            super::FormatVersion::V4,
            super::HEADER_SECTOR_LAYOUT,
            network,
            0,
            [0; super::DIGEST_SIZE],
            |payload| {
                let mut encoded = Vec::with_capacity(crate::block::BLOCK_HEADER_SIZE);
                for (index, header) in headers[..super::HEADERS_PER_SECTOR].iter().enumerate() {
                    encoded.clear();
                    crate::serialize::Encode::encode(header, &mut encoded);
                    let start = index * crate::block::BLOCK_HEADER_SIZE;
                    payload[start..start + crate::block::BLOCK_HEADER_SIZE]
                        .copy_from_slice(&encoded);
                }
            },
        );
        let tip = headers.last().unwrap();
        let grid = crate::grid::GridCheckpoint {
            block_count_max: crate::grid::GRID_BLOCKS_MIN,
            allocated_count: 2,
            user_root: Some(crate::grid::BlockPointer {
                address: crate::grid::BlockAddress::new(2).unwrap(),
                checksum: [0x55; 32],
            }),
            free_set_pointers: vec![crate::grid::BlockPointer {
                address: crate::grid::BlockAddress::new(1).unwrap(),
                checksum: [0x33; 32],
            }],
        };
        let block_meta = super::BlockMeta {
            blk_segment: 0,
            blk_sector: 0,
            blk_len: super::BLOCK_RAW_SIZE_MIN,
            undo_segment: 0,
            undo_sector: 0,
            undo_len: super::UNDO_RAW_SIZE_MIN,
            tx_count: 1,
            out_count: 1,
            first_tx_num: 0,
            first_out_num: 0,
            blk_digest: [0x11; 32],
            undo_digest: [0x22; 32],
        };
        let base_v4 = super::Superblock {
            state: super::SuperblockState::Clean {
                sequence: super::SuperblockSequence::new(6).unwrap(),
            },
            header_count: headers.len() as u64,
            full_sectors: 1,
            last_sector_digest: sector0_digest,
            tip_hash: *tip.hash().as_byte_array(),
            tip_work: work_of_chain(network, &headers),
            tail: vec![*tip],
            blocks: super::BlockCursor {
                height: 1,
                blk_active_segment: 0,
                blk_active_sectors: 1,
                undo_active_segment: 0,
                undo_active_sectors: 1,
                meta_full_sectors: 0,
                meta_last_digest: [0; super::DIGEST_SIZE],
                next_tx_num: 1,
                next_out_num: 1,
            },
            block_meta_tail: vec![block_meta],
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint {
                coins_count: 1,
                grid: Some(grid),
            },
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let encoded_v4 = super::encode_legacy_v4_superblock(network, 1, &base_v4);
        assert_eq!(
            u32::from_le_bytes(encoded_v4[0].0[4..8].try_into().unwrap()),
            super::LEGACY_V4_FORMAT_VERSION
        );
        assert!(
            encoded_v4[0].0[super::V4_SUPERBLOCK_USED_SIZE..super::SUPERBLOCK_BODY_SIZE]
                .iter()
                .all(|&b| b == 0)
        );
        match super::decode_legacy_superblock(network, 1, &encoded_v4) {
            super::DecodedSuperblock::LegacyV4(decoded) => assert_eq!(*decoded, base_v4),
            _ => panic!("expected LegacyV4"),
        }
        assert!(matches!(
            super::decode_legacy_superblock(crate::chainparams::Network::Signet, 1, &encoded_v4),
            super::DecodedSuperblock::WrongNetwork(found) if found == network.magic()
        ));

        let mut dirty_utxo_pad = encoded_v4;
        dirty_utxo_pad[0].0[super::SUPERBLOCK_UTXO_OFFSET + 68] = 1;
        resign_superblock_meta(&mut dirty_utxo_pad[0].0);
        assert!(matches!(
            super::decode_legacy_superblock(network, 1, &dirty_utxo_pad),
            super::DecodedSuperblock::Corrupt
        ));

        let mut dirty_tail_pad = encoded_v4;
        dirty_tail_pad[0].0[super::V4_SUPERBLOCK_USED_SIZE] = 1;
        resign_superblock_meta(&mut dirty_tail_pad[0].0);
        assert!(matches!(
            super::decode_legacy_superblock(network, 1, &dirty_tail_pad),
            super::DecodedSuperblock::Corrupt
        ));

        let mut pending_mig_v4 = base_v4.clone();
        pending_mig_v4.state = super::SuperblockState::PendingMigration {
            sequence: super::PendingSuperblockSequence::new(8).unwrap(),
            from: super::LegacyFormatVersion::V3,
        };
        let encoded_pm_v4 = super::encode_legacy_v4_superblock(network, 0, &pending_mig_v4);
        assert_eq!(&encoded_pm_v4[0].0[176..184], &0u64.to_le_bytes());
        match super::decode_legacy_superblock(network, 0, &encoded_pm_v4) {
            super::DecodedSuperblock::LegacyV4(decoded) => assert_eq!(*decoded, pending_mig_v4),
            _ => panic!("expected LegacyV4 PendingMigration"),
        }

        let mut bad_pm_v4_from = encoded_pm_v4;
        bad_pm_v4_from[0].0[176..184].copy_from_slice(&3u64.to_le_bytes());
        resign_superblock_meta(&mut bad_pm_v4_from[0].0);
        assert!(matches!(
            super::decode_legacy_superblock(network, 0, &bad_pm_v4_from),
            super::DecodedSuperblock::Corrupt
        ));

        let mut pending_mig_v5 = base_v4;
        pending_mig_v5.state = super::SuperblockState::PendingMigration {
            sequence: super::PendingSuperblockSequence::new(10).unwrap(),
            from: super::LegacyFormatVersion::V4,
        };
        let encoded_pm_v5 = super::encode_superblock(network, 0, &pending_mig_v5);
        assert_eq!(
            &encoded_pm_v5[0].0[176..184],
            &u64::from(super::LEGACY_V4_FORMAT_VERSION).to_le_bytes()
        );
        match super::decode_superblock(network, 0, &encoded_pm_v5) {
            super::DecodedSuperblock::Valid(decoded) => assert_eq!(*decoded, pending_mig_v5),
            _ => panic!("expected Valid PendingMigration from V4"),
        }

        for bad_from in [0u64, 2, u64::from(super::FORMAT_VERSION), u64::MAX] {
            let mut bad_pm_v5 = encoded_pm_v5;
            bad_pm_v5[0].0[176..184].copy_from_slice(&bad_from.to_le_bytes());
            resign_superblock_meta(&mut bad_pm_v5[0].0);
            assert!(matches!(
                super::decode_superblock(network, 0, &bad_pm_v5),
                super::DecodedSuperblock::Corrupt
            ));
        }
    }

    #[test]
    fn migrate_v4_tail_only_and_multi_sector_survives_every_crash_and_torn_write() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let make_grid_checkpoint = || crate::grid::GridCheckpoint {
            block_count_max: crate::grid::GRID_BLOCKS_MIN,
            allocated_count: 2,
            user_root: Some(crate::grid::BlockPointer {
                address: crate::grid::BlockAddress::new(2).unwrap(),
                checksum: [0x42; 32],
            }),
            free_set_pointers: vec![crate::grid::BlockPointer {
                address: crate::grid::BlockAddress::new(1).unwrap(),
                checksum: [0x24; 32],
            }],
        };

        let run_crash_matrix = |v4_base: super::test_support::SimDisk,
                                expected_headers: &[crate::block::BlockHeader],
                                expected_blocks: usize,
                                expected_filters: usize,
                                expected_utxo: &super::UtxoCheckpoint,
                                expect_pending_recovery: bool| {
            let shared = super::test_support::SharedSimStorage::new(v4_base.clone());
            shared.disk().clear_trace();
            let opened =
                super::HeaderStore::open_or_migrate(Box::new(shared.clone()), network).unwrap();
            let (legacy, loaded) = match opened {
                super::OpenedStore::LegacyV4 { store, loaded } => (store, loaded),
                super::OpenedStore::Ready { .. } | super::OpenedStore::LegacyV3 { .. } => {
                    panic!("expected LegacyV4")
                }
            };
            assert_eq!(loaded.headers, expected_headers);
            assert_eq!(legacy.blocks_height(), expected_blocks);
            assert_eq!(legacy.utxo_checkpoint(), expected_utxo);
            let migrated = legacy.finish_migration().unwrap();
            assert_eq!(migrated.blocks_height(), expected_blocks);
            assert_eq!(migrated.filter_count(), expected_filters);
            assert_eq!(migrated.utxo_checkpoint(), expected_utxo);
            assert_eq!(migrated.txpos_count(), 0);
            assert_eq!(migrated.txid_count(), 0);
            assert_eq!(migrated.txpos_tip(), None);
            assert_eq!(migrated.txid_tip(), None);
            drop(migrated);

            let ops = shared.disk().ops().to_vec();
            assert!(!ops.is_empty());

            let final_disk = shared.disk().reboot();
            let idempotent_shared = super::test_support::SharedSimStorage::new(final_disk.clone());
            idempotent_shared.disk().clear_trace();
            match super::HeaderStore::open_or_migrate(Box::new(idempotent_shared.clone()), network)
                .unwrap()
            {
                super::OpenedStore::Ready {
                    store,
                    loaded: reloaded,
                    recovered_migration,
                } => {
                    assert!(recovered_migration.is_none());
                    assert_eq!(reloaded.headers, expected_headers);
                    assert_eq!(store.blocks_height(), expected_blocks);
                    assert_eq!(store.filter_count(), expected_filters);
                    assert_eq!(store.utxo_checkpoint(), expected_utxo);
                    assert_eq!(store.txpos_count(), 0);
                    assert_eq!(store.txid_count(), 0);
                    assert!(!idempotent_shared.disk().ops().iter().any(|op| matches!(
                        op,
                        super::test_support::RecordedOp::Write { .. }
                            | super::test_support::RecordedOp::Truncate { .. }
                            | super::test_support::RecordedOp::Sync { .. }
                    )));
                }
                super::OpenedStore::LegacyV3 { .. } | super::OpenedStore::LegacyV4 { .. } => {
                    panic!("already migrated to v5")
                }
            }

            let torn_offsets = [0usize, 4, 16, 44, 4064];
            let mut saw_recover_v4 = false;
            for prefix_len in 0..=ops.len() {
                let crashed = super::test_support::SimDisk::apply_recorded_prefix(
                    &v4_base, &ops, prefix_len, None,
                );
                let mut candidates = vec![crashed];
                if prefix_len > 0
                    && matches!(
                        ops[prefix_len - 1],
                        super::test_support::RecordedOp::Write { .. }
                    )
                {
                    for &offset in &torn_offsets {
                        candidates.push(super::test_support::SimDisk::apply_recorded_prefix(
                            &v4_base,
                            &ops,
                            prefix_len,
                            Some(offset),
                        ));
                    }
                }
                for disk in candidates {
                    let recovery_shared = super::test_support::SharedSimStorage::new(disk);
                    let recovered_store = match super::HeaderStore::open_or_migrate(
                        Box::new(recovery_shared.clone()),
                        network,
                    )
                    .unwrap()
                    {
                        super::OpenedStore::Ready {
                            store,
                            loaded: reloaded,
                            recovered_migration,
                        } => {
                            if recovered_migration == Some(super::LegacyFormatVersion::V4) {
                                saw_recover_v4 = true;
                            }
                            assert_ne!(recovered_migration, Some(super::LegacyFormatVersion::V3));
                            assert_eq!(reloaded.headers, expected_headers);
                            *store
                        }
                        super::OpenedStore::LegacyV4 {
                            store: legacy_again,
                            loaded: reloaded,
                        } => {
                            assert_eq!(reloaded.headers, expected_headers);
                            legacy_again.finish_migration().unwrap()
                        }
                        super::OpenedStore::LegacyV3 { .. } => {
                            panic!("unexpected LegacyV3 during v4 migration")
                        }
                    };
                    assert_eq!(recovered_store.blocks_height(), expected_blocks);
                    assert_eq!(recovered_store.filter_count(), expected_filters);
                    assert_eq!(recovered_store.utxo_checkpoint(), expected_utxo);
                    assert_eq!(recovered_store.txpos_count(), 0);
                    assert_eq!(recovered_store.txid_count(), 0);
                    drop(recovered_store);

                    let post = recovery_shared.disk().reboot();
                    match super::HeaderStore::open_or_migrate(
                        Box::new(super::test_support::SharedSimStorage::new(post)),
                        network,
                    )
                    .unwrap()
                    {
                        super::OpenedStore::Ready {
                            store,
                            loaded: reloaded,
                            recovered_migration,
                        } => {
                            assert!(recovered_migration.is_none());
                            assert_eq!(reloaded.headers, expected_headers);
                            assert_eq!(store.blocks_height(), expected_blocks);
                            assert_eq!(store.filter_count(), expected_filters);
                            assert_eq!(store.utxo_checkpoint(), expected_utxo);
                        }
                        super::OpenedStore::LegacyV3 { .. }
                        | super::OpenedStore::LegacyV4 { .. } => {
                            panic!("must be v5 after recovery at prefix {prefix_len}")
                        }
                    }
                }
            }
            assert_eq!(saw_recover_v4, expect_pending_recovery);
        };

        let tail_headers = regtest_chain_headers(12);
        for extra_commit in [false, true] {
            let shared =
                super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
            let (mut store, _) =
                super::HeaderStore::open(Box::new(shared.clone()), network).unwrap();
            if extra_commit {
                store
                    .commit(
                        0,
                        &[],
                        &genesis,
                        &tail_headers[1..6],
                        tail_headers[5].hash(),
                        work_of_chain(network, &tail_headers[..6]),
                    )
                    .unwrap();
                store
                    .commit(
                        5,
                        &tail_headers[..5],
                        &tail_headers[5],
                        &tail_headers[6..],
                        tail_headers.last().unwrap().hash(),
                        work_of_chain(network, &tail_headers),
                    )
                    .unwrap();
            } else {
                store
                    .commit(
                        0,
                        &[],
                        &genesis,
                        &tail_headers[1..],
                        tail_headers.last().unwrap().hash(),
                        work_of_chain(network, &tail_headers),
                    )
                    .unwrap();
            }
            assert_eq!(store.sequence.get() % 2 == 1, extra_commit);
            drop(store);
            let mut disk = shared.disk().reboot();
            super::test_support::downgrade_sim_disk_to_v4(&mut disk, network);
            run_crash_matrix(
                disk,
                &tail_headers,
                0,
                0,
                &super::UtxoCheckpoint::EMPTY,
                false,
            );
        }

        let full_count = 2 * super::HEADERS_PER_SECTOR + 5;
        let full_headers = regtest_chain_headers(full_count);
        let blocks_count = 2 * super::BLOCK_METAS_PER_SECTOR + 4;
        let filters_count = 2 * super::FILTER_METAS_PER_SECTOR + 3;
        let expected_utxo = super::UtxoCheckpoint {
            coins_count: 10,
            grid: Some(make_grid_checkpoint()),
        };
        for extra_commit in [false, true] {
            let shared =
                super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
            let (mut store, _) =
                super::HeaderStore::open(Box::new(shared.clone()), network).unwrap();
            if extra_commit {
                store
                    .commit(
                        0,
                        &[],
                        &genesis,
                        &full_headers[1..10],
                        full_headers[9].hash(),
                        work_of_chain(network, &full_headers[..10]),
                    )
                    .unwrap();
                store
                    .commit(
                        9,
                        &full_headers[..9],
                        &full_headers[9],
                        &full_headers[10..],
                        full_headers.last().unwrap().hash(),
                        work_of_chain(network, &full_headers),
                    )
                    .unwrap();
            } else {
                store
                    .commit(
                        0,
                        &[],
                        &genesis,
                        &full_headers[1..],
                        full_headers.last().unwrap().hash(),
                        work_of_chain(network, &full_headers),
                    )
                    .unwrap();
            }
            let raw_block = vec![0xaa_u8; 128];
            let raw_undo = vec![0xbb_u8; 64];
            let records: Vec<super::BlockRecord<'_>> = (0..blocks_count)
                .map(|_| super::BlockRecord {
                    raw_block: &raw_block,
                    raw_undo: &raw_undo,
                    tx_count: 1,
                    out_count: 2,
                })
                .collect();
            store.stage_blocks(&records).unwrap();
            let prepared = store.prepare_staged_blocks_for_commit().unwrap();
            store
                .commit_prepared_blocks_and_utxo(prepared, expected_utxo.clone())
                .unwrap();
            let mut prev_filter_header = bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]);
            let mut filter_payloads = Vec::with_capacity(filters_count);
            let mut filter_hashes = Vec::with_capacity(filters_count);
            let mut filter_headers = Vec::with_capacity(filters_count);
            for height in 0..filters_count {
                let payload = vec![(height as u8).wrapping_add(1); 16];
                let filter_hash = bitcoin_hashes::sha256d::Hash::hash(&payload);
                let filter_header =
                    crate::blockfilter::filter_header(filter_hash, prev_filter_header);
                prev_filter_header = filter_header;
                filter_payloads.push(payload);
                filter_hashes.push(*filter_hash.as_byte_array());
                filter_headers.push(*filter_header.as_byte_array());
            }
            let filter_records: Vec<super::FilterRecord<'_>> = (0..filters_count)
                .map(|height| super::FilterRecord {
                    block_hash: *full_headers[height].hash().as_byte_array(),
                    filter_hash: filter_hashes[height],
                    filter_header: filter_headers[height],
                    raw_filter: &filter_payloads[height],
                })
                .collect();
            store.append_filters(&filter_records).unwrap();
            store.flush_filters().unwrap();
            assert_eq!(store.sequence.get() % 2 == 1, extra_commit);
            drop(store);
            let mut disk = shared.disk().reboot();
            super::test_support::downgrade_sim_disk_to_v4(&mut disk, network);
            run_crash_matrix(
                disk,
                &full_headers,
                blocks_count,
                filters_count,
                &expected_utxo,
                true,
            );
        }
    }

    #[test]
    fn migrate_v4_pending_reorg_pending_migration_and_mixed_superblock_conflicts() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let (genesis_hash, genesis_work) = crate::pow::proven(&genesis, network).unwrap();
        let old_headers = regtest_chain_headers(super::HEADERS_PER_SECTOR + 5);
        let mut alt_headers = vec![genesis];
        let mut alt_prev = genesis;
        for step in 1..=(super::HEADERS_PER_SECTOR + 7) {
            let next = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: alt_prev.hash(),
                merkle_root: [step as u8; 32],
                time: alt_prev.time + 2,
                bits: genesis.bits,
                nonce: 0,
            });
            alt_headers.push(next);
            alt_prev = next;
        }
        let encode_header_sector_v =
            |version: super::FormatVersion, headers: &[crate::block::BlockHeader]| {
                super::encode_chained_sector_versioned(
                    version,
                    super::HEADER_SECTOR_LAYOUT,
                    network,
                    0,
                    [0; super::DIGEST_SIZE],
                    |payload| {
                        let mut encoded = Vec::with_capacity(crate::block::BLOCK_HEADER_SIZE);
                        for (index, header) in
                            headers[..super::HEADERS_PER_SECTOR].iter().enumerate()
                        {
                            encoded.clear();
                            crate::serialize::Encode::encode(header, &mut encoded);
                            let start = index * crate::block::BLOCK_HEADER_SIZE;
                            payload[start..start + crate::block::BLOCK_HEADER_SIZE]
                                .copy_from_slice(&encoded);
                        }
                    },
                )
            };
        let old_sector_v4 = encode_header_sector_v(super::FormatVersion::V4, &old_headers);
        let new_sector_v4 = encode_header_sector_v(super::FormatVersion::V4, &alt_headers);

        let mut pending_reorg_disk = super::test_support::SimDisk::new();
        pending_reorg_disk
            .durable_bytes_mut(super::FileId::Headers)
            .extend_from_slice(old_sector_v4.0.as_bytes());
        pending_reorg_disk
            .durable_bytes_mut(super::FileId::Reorg)
            .extend_from_slice(new_sector_v4.0.as_bytes());
        let pending_reorg_v4 = super::Superblock {
            state: super::SuperblockState::Pending(super::PendingReorg {
                sequence: super::PendingSuperblockSequence::new(2).unwrap(),
                start_sector: 0,
                sector_count: 1,
                staging_digest: new_sector_v4.1,
            }),
            header_count: alt_headers.len() as u64,
            full_sectors: 1,
            last_sector_digest: new_sector_v4.1,
            tip_hash: *alt_headers.last().unwrap().hash().as_byte_array(),
            tip_work: work_of_chain(network, &alt_headers),
            tail: alt_headers[super::HEADERS_PER_SECTOR..].to_vec(),
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let write_legacy_copies = |disk: &mut super::test_support::SimDisk,
                                   version: super::FormatVersion,
                                   copies: &[u32],
                                   sb: &super::Superblock| {
            let copy_bytes = (version.copy_sectors() as usize) * super::SECTOR_SIZE;
            let sb_bytes = disk.durable_bytes_mut(super::FileId::Superblock);
            let min_total = super::SUPERBLOCK_COPIES_COUNT * copy_bytes;
            if sb_bytes.len() < min_total {
                sb_bytes.resize(min_total, 0);
            }
            for &copy in copies {
                let base = (copy as usize) * copy_bytes;
                match version {
                    super::FormatVersion::V3 => {
                        let encoded = super::encode_legacy_v3_superblock(network, copy, sb);
                        for (slot, sector) in encoded.iter().enumerate() {
                            let off = base + slot * super::SECTOR_SIZE;
                            sb_bytes[off..off + super::SECTOR_SIZE]
                                .copy_from_slice(sector.as_bytes());
                        }
                    }
                    super::FormatVersion::V4 => {
                        let encoded = super::encode_legacy_v4_superblock(network, copy, sb);
                        for (slot, sector) in encoded.iter().enumerate() {
                            let off = base + slot * super::SECTOR_SIZE;
                            sb_bytes[off..off + super::SECTOR_SIZE]
                                .copy_from_slice(sector.as_bytes());
                        }
                    }
                    super::FormatVersion::V5 => {
                        let encoded = super::encode_superblock(network, copy, sb);
                        for (slot, sector) in encoded.iter().enumerate() {
                            let off = base + slot * super::SECTOR_SIZE;
                            sb_bytes[off..off + super::SECTOR_SIZE]
                                .copy_from_slice(sector.as_bytes());
                        }
                    }
                }
            }
        };
        write_legacy_copies(
            &mut pending_reorg_disk,
            super::FormatVersion::V4,
            &[0, 1],
            &pending_reorg_v4,
        );
        let replayed_shared =
            super::test_support::SharedSimStorage::new(pending_reorg_disk.clone());
        match super::HeaderStore::open_or_migrate(Box::new(replayed_shared.clone()), network)
            .unwrap()
        {
            super::OpenedStore::LegacyV4 { loaded, .. } => {
                assert_eq!(loaded.headers, alt_headers);
            }
            super::OpenedStore::Ready { .. } | super::OpenedStore::LegacyV3 { .. } => {
                panic!("must stay v4 before finish_migration")
            }
        }
        let post_reorg_v4 = replayed_shared.disk().reboot();
        match super::HeaderStore::open_or_migrate(
            Box::new(super::test_support::SharedSimStorage::new(post_reorg_v4)),
            network,
        )
        .unwrap()
        {
            super::OpenedStore::LegacyV4 { loaded, .. } => {
                assert_eq!(loaded.headers, alt_headers);
            }
            super::OpenedStore::Ready { .. } | super::OpenedStore::LegacyV3 { .. } => {
                panic!("must remain readable v4 after replay")
            }
        }
        let shared = super::test_support::SharedSimStorage::new(pending_reorg_disk);
        let (store, loaded) = super::HeaderStore::open(Box::new(shared.clone()), network).unwrap();
        assert_eq!(loaded.headers, alt_headers);
        drop(store);
        match super::HeaderStore::open_or_migrate(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
        )
        .unwrap()
        {
            super::OpenedStore::Ready {
                loaded: reloaded,
                recovered_migration,
                ..
            } => {
                assert!(recovered_migration.is_none());
                assert_eq!(reloaded.headers, alt_headers);
            }
            super::OpenedStore::LegacyV3 { .. } | super::OpenedStore::LegacyV4 { .. } => {
                panic!("must be v5")
            }
        }

        let old_sector_v3 = encode_header_sector_v(super::FormatVersion::V3, &alt_headers);
        let mut pm_v4_disk = super::test_support::SimDisk::new();
        pm_v4_disk
            .durable_bytes_mut(super::FileId::Headers)
            .extend_from_slice(old_sector_v3.0.as_bytes());
        pm_v4_disk
            .durable_bytes_mut(super::FileId::Reorg)
            .extend_from_slice(new_sector_v4.0.as_bytes());
        let pm_v4_sb = super::Superblock {
            state: super::SuperblockState::PendingMigration {
                sequence: super::PendingSuperblockSequence::new(4).unwrap(),
                from: super::LegacyFormatVersion::V3,
            },
            header_count: alt_headers.len() as u64,
            full_sectors: 1,
            last_sector_digest: new_sector_v4.1,
            tip_hash: *alt_headers.last().unwrap().hash().as_byte_array(),
            tip_work: work_of_chain(network, &alt_headers),
            tail: alt_headers[super::HEADERS_PER_SECTOR..].to_vec(),
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        write_legacy_copies(
            &mut pm_v4_disk,
            super::FormatVersion::V4,
            &[0, 1],
            &pm_v4_sb,
        );

        let mut bad_pm_v4 = pm_v4_disk.clone();
        bad_pm_v4.corrupt_bit(super::FileId::Reorg, 100, 0);
        let bad_pm_v4_shared = super::test_support::SharedSimStorage::new(bad_pm_v4);
        assert_eq!(
            super::HeaderStore::open_or_migrate(Box::new(bad_pm_v4_shared.clone()), network)
                .unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
        );
        assert_eq!(
            bad_pm_v4_shared
                .disk()
                .reboot()
                .durable_bytes(super::FileId::Headers),
            old_sector_v3.0.as_bytes()
        );

        let pm_v4_shared = super::test_support::SharedSimStorage::new(pm_v4_disk);
        let super::OpenedStore::LegacyV4 {
            store: v4_after_pm,
            loaded: v4_loaded,
        } = super::HeaderStore::open_or_migrate(Box::new(pm_v4_shared.clone()), network).unwrap()
        else {
            panic!("expected LegacyV4 after replaying v4 PendingMigration");
        };
        assert_eq!(v4_loaded.headers, alt_headers);
        let migrated_from_pm_v4 = v4_after_pm.finish_migration().unwrap();
        assert_eq!(migrated_from_pm_v4.header_count, alt_headers.len() as u64);
        drop(migrated_from_pm_v4);
        assert!(matches!(
            super::HeaderStore::open_or_migrate(
                Box::new(super::test_support::SharedSimStorage::new(
                    pm_v4_shared.disk().reboot()
                )),
                network,
            )
            .unwrap(),
            super::OpenedStore::Ready {
                recovered_migration: None,
                ..
            }
        ));

        let make_clean = |seq: u64| super::Superblock {
            state: super::SuperblockState::Clean {
                sequence: super::SuperblockSequence::new(seq).unwrap(),
            },
            header_count: 1,
            full_sectors: 0,
            last_sector_digest: [0; super::DIGEST_SIZE],
            tip_hash: *genesis_hash.as_byte_array(),
            tip_work: genesis_work,
            tail: vec![genesis],
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };

        let mut overflow_v4 = super::test_support::SimDisk::new();
        write_legacy_copies(
            &mut overflow_v4,
            super::FormatVersion::V4,
            &[2, 3],
            &make_clean(u64::MAX),
        );
        assert!(matches!(
            super::HeaderStore::open(
                Box::new(super::test_support::SharedSimStorage::new(overflow_v4)),
                network,
            ),
            Err(super::OpenError::Io(err)) if err.kind() == std::io::ErrorKind::InvalidData
        ));

        let mut v5_v4_conflict = super::test_support::SimDisk::new();
        write_legacy_copies(
            &mut v5_v4_conflict,
            super::FormatVersion::V5,
            &[0],
            &make_clean(4),
        );
        write_legacy_copies(
            &mut v5_v4_conflict,
            super::FormatVersion::V4,
            &[2],
            &make_clean(4),
        );
        let v5_v4_before = v5_v4_conflict
            .durable_bytes(super::FileId::Superblock)
            .to_vec();
        let v5_v4_shared = super::test_support::SharedSimStorage::new(v5_v4_conflict);
        assert_eq!(
            super::HeaderStore::open_or_migrate(Box::new(v5_v4_shared.clone()), network)
                .unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::Superblock)
        );
        assert_eq!(
            v5_v4_shared
                .disk()
                .reboot()
                .durable_bytes(super::FileId::Superblock),
            v5_v4_before.as_slice()
        );

        let mut v4_v3_conflict = super::test_support::SimDisk::new();
        write_legacy_copies(
            &mut v4_v3_conflict,
            super::FormatVersion::V4,
            &[0, 1],
            &make_clean(4),
        );
        write_legacy_copies(
            &mut v4_v3_conflict,
            super::FormatVersion::V3,
            &[2, 3],
            &make_clean(5),
        );
        let v4_v3_before = v4_v3_conflict
            .durable_bytes(super::FileId::Superblock)
            .to_vec();
        let v4_v3_shared = super::test_support::SharedSimStorage::new(v4_v3_conflict);
        assert_eq!(
            super::HeaderStore::open_or_migrate(Box::new(v4_v3_shared.clone()), network)
                .unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::Superblock)
        );
        assert_eq!(
            v4_v3_shared
                .disk()
                .reboot()
                .durable_bytes(super::FileId::Superblock),
            v4_v3_before.as_slice()
        );

        let mut v5_wins_over_older_v4 = super::test_support::SimDisk::new();
        write_legacy_copies(
            &mut v5_wins_over_older_v4,
            super::FormatVersion::V5,
            &[0],
            &make_clean(4),
        );
        write_legacy_copies(
            &mut v5_wins_over_older_v4,
            super::FormatVersion::V4,
            &[2, 3],
            &make_clean(3),
        );
        let wins_shared = super::test_support::SharedSimStorage::new(v5_wins_over_older_v4);
        match super::HeaderStore::open_or_migrate(Box::new(wins_shared.clone()), network).unwrap() {
            super::OpenedStore::Ready {
                store,
                recovered_migration,
                ..
            } => {
                assert!(recovered_migration.is_none());
                assert_eq!(store.sequence.get(), 4);
            }
            super::OpenedStore::LegacyV3 { .. } | super::OpenedStore::LegacyV4 { .. } => {
                panic!("v5 seq 4 must win over older v4 seq 3")
            }
        }
    }

    #[test]
    fn txpos_multi_sector_flush_read_rewind_and_corruption_detection() {
        let network = crate::chainparams::Network::Regtest;
        let block_count: usize = 260;
        let headers = regtest_chain_headers(block_count);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(shared.clone()), network, 64)
                .unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let dummy_block = synthetic_payload(1, 200);
        let dummy_undo = synthetic_payload(2, 64);
        let block_records: Vec<_> = (1..=block_count)
            .map(|height| super::BlockRecord {
                raw_block: &dummy_block,
                raw_undo: &dummy_undo,
                tx_count: if height == block_count { 17 } else { 128 },
                out_count: 1,
            })
            .collect();
        store.append_blocks(&block_records).unwrap();

        assert_eq!(store.txpos_count(), 0);
        assert_eq!(store.txpos_tip(), None);

        let mut expected_positions = Vec::new();
        let mut tx_num = 0_u64;
        let mut block_hashes = Vec::with_capacity(block_count + 1);
        let mut end_tx_nums = Vec::with_capacity(block_count + 1);

        for (height, header) in headers.iter().enumerate().take(block_count) {
            let hash = header.hash().to_byte_array();
            let count = if height == 0 { 1 } else { 128 };
            let mut entries = Vec::with_capacity(count);
            let mut offset = 82_u32;
            for tx_idx in 0..count {
                let len = 100_u32 + ((height * 7 + tx_idx * 13) % 400) as u32;
                let pos = crate::txindex::TxPos {
                    block_height: height as u32,
                    offset,
                    len,
                };
                entries.push(pos);
                expected_positions.push(pos);
                offset += len;
                tx_num += 1;
            }
            store
                .append_txpos(&[super::TxposBlockRecord {
                    block_hash: hash,
                    positions: &entries,
                }])
                .unwrap();
            block_hashes.push(hash);
            end_tx_nums.push(tx_num);
        }

        let partial_height = block_count;
        let partial_hash = headers[partial_height].hash().to_byte_array();
        let mut partial_entries = Vec::new();
        let mut offset = 82_u32;
        for tx_idx in 0..17_usize {
            let len = 120_u32 + (tx_idx as u32) * 11;
            let pos = crate::txindex::TxPos {
                block_height: partial_height as u32,
                offset,
                len,
            };
            partial_entries.push(pos);
            expected_positions.push(pos);
            offset += len;
            tx_num += 1;
        }
        store
            .append_txpos(&[super::TxposBlockRecord {
                block_hash: partial_hash,
                positions: &partial_entries,
            }])
            .unwrap();
        store.flush_txpos().unwrap();
        block_hashes.push(partial_hash);
        end_tx_nums.push(tx_num);

        assert_eq!(store.txpos_count(), block_count + 1);
        assert_eq!(
            store.txpos_tip(),
            Some(super::TxIndexTip {
                height: partial_height,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(partial_hash),
                tx_count: tx_num,
            })
        );
        assert!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxposMeta).unwrap()
                >= 2 * super::SECTOR_SIZE as u64
        );
        assert!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxposDir).unwrap()
                >= super::SECTOR_SIZE as u64
        );
        assert!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxposData).unwrap()
                >= 2 * super::SECTOR_SIZE as u64
        );

        let (reopened, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(reopened.txpos_count(), block_count + 1);
        assert_eq!(reopened.txpos_tip(), store.txpos_tip());
        for height in [0, 1, 99, 100, 199, 200, 250, 259, partial_height] {
            let meta = reopened.txpos_meta(height).unwrap();
            assert_eq!(meta.block_hash, block_hashes[height]);
            assert_eq!(meta.end_tx_num, end_tx_nums[height]);
        }
        let before_partial_end = end_tx_nums[block_count - 1] as usize;
        for sample in [
            0_usize,
            1,
            63,
            64,
            127,
            1024,
            15999,
            16000,
            before_partial_end - 1,
            before_partial_end,
            expected_positions.len() - 1,
        ] {
            assert_eq!(
                reopened.read_tx_pos(sample as u64).unwrap(),
                expected_positions[sample],
                "tx_num {sample}"
            );
        }

        let mut bad_dir_disk = shared.disk().reboot();
        bad_dir_disk.corrupt_bit(super::FileId::TxposDir, 10, 0);
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(bad_dir_disk)),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(
                super::CorruptReason::TxposDirSector
            ))
        ));

        let mut trunc_dir_disk = shared.disk().reboot();
        trunc_dir_disk
            .durable_bytes_mut(super::FileId::TxposDir)
            .clear();
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(trunc_dir_disk)),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(
                super::CorruptReason::TxposDirTruncated
            ))
        ));

        let mut bad_meta_disk = shared.disk().reboot();
        bad_meta_disk.corrupt_bit(super::FileId::TxposMeta, 10, 0);
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(bad_meta_disk)),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(
                super::CorruptReason::TxposMetaSector
            ))
        ));

        let mut trunc_meta_disk = shared.disk().reboot();
        trunc_meta_disk
            .durable_bytes_mut(super::FileId::TxposMeta)
            .clear();
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(trunc_meta_disk)),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(
                super::CorruptReason::TxposMetaTruncated
            ))
        ));

        let mut bad_data_disk = shared.disk().reboot();
        bad_data_disk.corrupt_bit(super::FileId::TxposData, 10, 0);
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(bad_data_disk)),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(
                super::CorruptReason::TxposDataSector
            ))
        ));

        let live_corrupt = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let (mut live_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(live_corrupt.clone()),
            network,
            64,
        )
        .unwrap();
        live_store.txpos_data_tail.partial_txs[0].block_height =
            u32::try_from(live_store.txpos_count()).unwrap();
        assert!(matches!(
            live_store.read_tx_pos(
                (live_store.txpos.tx_count() / crate::txindex::TXPOS_CHUNK_TXS as u64)
                    * crate::txindex::TXPOS_CHUNK_TXS as u64
            ),
            Err(super::ReadBlockError::Corrupt)
        ));
        live_corrupt
            .disk()
            .corrupt_bit(super::FileId::TxposMeta, 10, 0);
        assert!(matches!(
            live_store.txpos_meta(0),
            Err(super::ReadBlockError::Corrupt)
        ));
        live_corrupt
            .disk()
            .corrupt_bit(super::FileId::TxposDir, 10, 0);
        assert!(matches!(
            live_store.read_tx_pos(0),
            Err(super::ReadBlockError::Corrupt)
        ));
        live_corrupt
            .disk()
            .corrupt_bit(super::FileId::TxposDir, 10, 0);
        live_corrupt
            .disk()
            .corrupt_bit(super::FileId::TxposData, 10, 0);
        assert!(matches!(
            live_store.read_tx_pos(0),
            Err(super::ReadBlockError::Corrupt)
        ));

        let mut trunc_data_disk = shared.disk().reboot();
        trunc_data_disk
            .durable_bytes_mut(super::FileId::TxposData)
            .clear();
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(trunc_data_disk)),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(
                super::CorruptReason::TxposDataTruncated
            ))
        ));

        store.truncate_txpos_to(block_count).unwrap();
        assert_eq!(store.txpos_count(), block_count);
        assert_eq!(
            store.read_tx_pos((before_partial_end - 1) as u64).unwrap(),
            expected_positions[before_partial_end - 1]
        );

        let extra_pos = crate::txindex::TxPos {
            block_height: block_count as u32,
            offset: 82,
            len: 210,
        };
        store
            .append_txpos(&[super::TxposBlockRecord {
                block_hash: partial_hash,
                positions: &[extra_pos],
            }])
            .unwrap();
        assert_eq!(
            store.read_tx_pos(before_partial_end as u64).unwrap(),
            extra_pos
        );

        store.truncate_txpos_to(120).unwrap();
        assert_eq!(store.txpos_count(), 120);
        assert_eq!(
            store.txpos_tip(),
            Some(super::TxIndexTip {
                height: 119,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(block_hashes[119]),
                tx_count: end_tx_nums[119],
            })
        );
        let (after_rewind, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        let rewind_last = (end_tx_nums[119] - 1) as usize;
        for sample in [0_usize, 1, 63, 64, rewind_last] {
            assert_eq!(
                after_rewind.read_tx_pos(sample as u64).unwrap(),
                expected_positions[sample]
            );
        }

        store.truncate_txpos_to(0).unwrap();
        assert_eq!(store.txpos_count(), 0);
        assert_eq!(store.txpos_tip(), None);
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxposMeta).unwrap(),
            0
        );
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxposDir).unwrap(),
            0
        );
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxposData).unwrap(),
            0
        );
    }

    #[test]
    fn txid_multi_sector_meta_rewind_and_corruption_detection() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(204);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(shared.clone()), network, 64)
                .unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let dummy_block = synthetic_payload(3, 180);
        let dummy_undo = synthetic_payload(4, 64);
        let block_records: Vec<_> = (1..=204)
            .map(|_| super::BlockRecord {
                raw_block: &dummy_block,
                raw_undo: &dummy_undo,
                tx_count: 1,
                out_count: 1,
            })
            .collect();
        store.append_blocks(&block_records).unwrap();

        assert_eq!(store.txid_count(), 0);
        assert_eq!(store.txid_tip(), None);

        let mut txids = Vec::new();
        let mut hashes = Vec::new();
        let mut key_storage = Vec::new();
        for (height, header) in headers.iter().enumerate().take(205_usize) {
            let hash = header.hash().to_byte_array();
            let mut txid = [0_u8; 32];
            txid[0..8].copy_from_slice(&(height as u64 + 1).to_le_bytes());
            txid[8..16].copy_from_slice(&0x1234_5678_9abc_def0_u64.to_le_bytes());
            let key = crate::txindex::TxidKey::new(
                txid[..8].try_into().unwrap(),
                crate::txindex::TxNum::new(height as u64).unwrap(),
            );
            hashes.push(hash);
            txids.push(txid);
            key_storage.push([key]);
        }
        let initial_batch: Vec<_> = (0..204)
            .map(|height| super::TxidBlockRecord {
                block_hash: hashes[height],
                keys: &key_storage[height],
            })
            .collect();
        store.append_txid(&initial_batch).unwrap();
        store
            .append_txid(&[super::TxidBlockRecord {
                block_hash: hashes[204],
                keys: &key_storage[204],
            }])
            .unwrap();
        store.flush_txid().unwrap();
        assert_eq!(store.txid_count(), 205);
        assert!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxidMeta).unwrap()
                >= 2 * super::SECTOR_SIZE as u64
        );
        assert!(super::Storage::file_bytes(store.storage(), super::FileId::TxidGrid).unwrap() > 0);

        let (reopened, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(reopened.txid_count(), 205);
        for height in [0_usize, 50, 99, 100, 199, 200, 204] {
            assert_eq!(
                reopened.txid_meta(height).unwrap().block_hash,
                hashes[height]
            );
            let prefix: [u8; 8] = txids[height][..8].try_into().unwrap();
            let found = reopened.find_txid_candidates(prefix).unwrap();
            assert_eq!(
                found,
                vec![crate::txindex::TxNum::new(height as u64).unwrap()]
            );
        }

        let mut saw_txid_grid_open_io = false;
        for op_index in 0..80 {
            let io_shared = super::test_support::SharedSimStorage::new(shared.disk().reboot());
            io_shared
                .disk()
                .set_fail_at(op_index, std::io::ErrorKind::Other);
            match super::HeaderStore::open_with_segment_limit(Box::new(io_shared), network, 64) {
                Err(super::OpenError::Io(err)) if err.file == super::FileId::TxidGrid => {
                    saw_txid_grid_open_io = true;
                    break;
                }
                Err(super::OpenError::Io(_)) => {}
                Ok(_) => break,
                Err(other) => panic!("unexpected open error: {other:?}"),
            }
        }
        assert!(saw_txid_grid_open_io);

        let live_txid = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let (live_txid_store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(live_txid.clone()), network, 64)
                .unwrap();
        let prefix0: [u8; 8] = txids[0][..8].try_into().unwrap();
        live_txid.disk().set_fail_at(0, std::io::ErrorKind::Other);
        assert!(matches!(
            live_txid_store.find_txid_candidates(prefix0),
            Err(super::ReadBlockError::Io(_))
        ));
        live_txid.disk().clear_fail();

        live_txid
            .disk()
            .set_fail_at(0, std::io::ErrorKind::UnexpectedEof);
        assert_eq!(
            live_txid_store.txid_meta(0),
            Err(super::ReadBlockError::Corrupt)
        );
        live_txid.disk().set_fail_at(0, std::io::ErrorKind::Other);
        assert!(matches!(
            live_txid_store.txid_meta(0),
            Err(super::ReadBlockError::Io(_))
        ));
        live_txid.disk().clear_fail();

        let mut bad_txid_meta_disk = shared.disk().reboot();
        bad_txid_meta_disk.corrupt_bit(super::FileId::TxidMeta, 10, 0);
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(
                    bad_txid_meta_disk
                )),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(
                super::CorruptReason::TxidMetaSector
            ))
        ));

        live_txid.disk().corrupt_bit(super::FileId::TxidMeta, 10, 0);
        assert!(matches!(
            live_txid_store.txid_meta(0),
            Err(super::ReadBlockError::Corrupt)
        ));

        let mut trunc_txid_meta_disk = shared.disk().reboot();
        trunc_txid_meta_disk
            .durable_bytes_mut(super::FileId::TxidMeta)
            .clear();
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(
                    trunc_txid_meta_disk
                )),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(
                super::CorruptReason::TxidMetaTruncated
            ))
        ));

        let mut bad_txid_grid_disk = shared.disk().reboot();
        let grid_len = bad_txid_grid_disk
            .durable_bytes(super::FileId::TxidGrid)
            .len();
        for offset in (16..grid_len).step_by(crate::grid::BLOCK_SIZE) {
            bad_txid_grid_disk.corrupt_bit(super::FileId::TxidGrid, offset, 0);
        }
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(
                    bad_txid_grid_disk
                )),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(super::CorruptReason::TxidGrid))
        ));

        store.truncate_txid_to(150).unwrap();
        assert_eq!(store.txid_count(), 150);
        let (reopened_150, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(reopened_150.txid_count(), 150);
        assert_eq!(reopened_150.txid_meta(149).unwrap().block_hash, hashes[149]);

        shared.disk().clear_trace();
        store.truncate_txid_to(149).unwrap();
        assert!(!shared.disk().ops().iter().any(|op| matches!(
            op,
            super::test_support::RecordedOp::Truncate {
                file: super::FileId::TxidMeta,
                ..
            }
        )));

        store.set_txid_buffer_keys_budget(1);
        shared.disk().set_fail_at(0, std::io::ErrorKind::Other);
        assert!(
            store
                .append_txid(&[super::TxidBlockRecord {
                    block_hash: hashes[149],
                    keys: &key_storage[149],
                }])
                .is_err()
        );
        shared.disk().clear_fail();
        assert_eq!(store.txid_count(), 149);
        assert_eq!(
            store.find_txid_candidates(prefix0).unwrap(),
            vec![crate::txindex::TxNum::new(0).unwrap()]
        );

        let err_meta_shared = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let (mut err_meta_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(err_meta_shared.clone()),
            network,
            64,
        )
        .unwrap();
        err_meta_store.truncate_txid_to(99).unwrap();
        let probe_meta =
            super::test_support::SharedSimStorage::new(err_meta_shared.disk().reboot());
        let (mut probe_meta_store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(probe_meta.clone()), network, 64)
                .unwrap();
        probe_meta_store.set_txid_buffer_keys_budget(1);
        probe_meta.disk().clear_trace();
        probe_meta_store
            .append_txid(&[super::TxidBlockRecord {
                block_hash: hashes[99],
                keys: &key_storage[99],
            }])
            .unwrap();
        let txid_meta_write_op = probe_meta
            .disk()
            .ops()
            .iter()
            .position(|op| {
                matches!(
                    op,
                    super::test_support::RecordedOp::Write {
                        file: super::FileId::TxidMeta,
                        ..
                    }
                )
            })
            .unwrap();
        let mut meta_fail_op = None;
        for op_index in 0..txid_meta_write_op + 20 {
            let try_shared =
                super::test_support::SharedSimStorage::new(err_meta_shared.disk().reboot());
            let (mut try_store, _) = super::HeaderStore::open_with_segment_limit(
                Box::new(try_shared.clone()),
                network,
                64,
            )
            .unwrap();
            try_store.set_txid_buffer_keys_budget(1);
            try_shared
                .disk()
                .set_fail_at(op_index, std::io::ErrorKind::Other);
            match try_store.append_txid(&[super::TxidBlockRecord {
                block_hash: hashes[99],
                keys: &key_storage[99],
            }]) {
                Err(err) if err.file == super::FileId::TxidMeta => {
                    try_shared.disk().clear_fail();
                    assert_eq!(
                        try_store.find_txid_candidates(prefix0).unwrap(),
                        vec![crate::txindex::TxNum::new(0).unwrap()]
                    );
                    meta_fail_op = Some(op_index);
                    break;
                }
                Err(_) => {}
                Ok(()) => break,
            }
        }
        assert!(meta_fail_op.is_some());

        store.truncate_txid_to(50).unwrap();
        assert_eq!(store.txid_count(), 50);
        assert_eq!(
            store.txid_tip(),
            Some(super::TxIndexTip {
                height: 49,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(hashes[49]),
                tx_count: 50,
            })
        );
        let kept_prefix: [u8; 8] = txids[49][..8].try_into().unwrap();
        assert_eq!(
            store.find_txid_candidates(kept_prefix).unwrap(),
            vec![crate::txindex::TxNum::new(49).unwrap()]
        );
        let dropped_prefix: [u8; 8] = txids[50][..8].try_into().unwrap();
        assert!(
            store
                .find_txid_candidates(dropped_prefix)
                .unwrap()
                .is_empty()
        );

        store.truncate_txid_to(0).unwrap();
        assert_eq!(store.txid_count(), 0);
        assert_eq!(store.txid_tip(), None);
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxidMeta).unwrap(),
            0
        );
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxidGrid).unwrap(),
            0
        );

        for reason in [
            super::CorruptReason::TxposMetaSector,
            super::CorruptReason::TxposMetaTruncated,
            super::CorruptReason::TxposDirSector,
            super::CorruptReason::TxposDirTruncated,
            super::CorruptReason::TxposDataSector,
            super::CorruptReason::TxposDataTruncated,
            super::CorruptReason::TxidMetaSector,
            super::CorruptReason::TxidMetaTruncated,
            super::CorruptReason::TxidGrid,
        ] {
            assert!(!reason.to_string().is_empty());
        }
    }

    #[test]
    fn posix_storage_caches_non_active_read_handle_and_invalidates_on_truncate_and_remove() {
        let dir = std::env::temp_dir().join(format!("elo-posix-read-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut posix = super::PosixStorage::open(&dir).unwrap();

        let mut s0 = super::Sector::ZERO;
        s0.as_bytes_mut().fill(0x11);
        let mut s1a = super::Sector::ZERO;
        s1a.as_bytes_mut().fill(0x22);
        let mut s1b = super::Sector::ZERO;
        s1b.as_bytes_mut().fill(0x33);
        let mut s2 = super::Sector::ZERO;
        s2.as_bytes_mut().fill(0x44);

        let mut u0 = super::Sector::ZERO;
        u0.as_bytes_mut().fill(0x55);
        let mut u1 = super::Sector::ZERO;
        u1.as_bytes_mut().fill(0x66);
        let mut f0 = super::Sector::ZERO;
        f0.as_bytes_mut().fill(0x77);
        let mut f1 = super::Sector::ZERO;
        f1.as_bytes_mut().fill(0x88);

        super::Storage::write_sectors(&mut posix, super::FileId::BlockSegment(0), 0, &[s0])
            .unwrap();
        super::Storage::write_sectors(&mut posix, super::FileId::BlockSegment(1), 0, &[s1a, s1b])
            .unwrap();
        super::Storage::write_sectors(&mut posix, super::FileId::BlockSegment(2), 0, &[s2])
            .unwrap();
        super::Storage::write_sectors(&mut posix, super::FileId::UndoSegment(0), 0, &[u0]).unwrap();
        super::Storage::write_sectors(&mut posix, super::FileId::UndoSegment(1), 0, &[u1]).unwrap();
        super::Storage::write_sectors(&mut posix, super::FileId::FilterSegment(0), 0, &[f0])
            .unwrap();
        super::Storage::write_sectors(&mut posix, super::FileId::FilterSegment(1), 0, &[f1])
            .unwrap();

        let mut buf = [super::Sector::ZERO; 1];
        super::Storage::read_sectors(&posix, super::FileId::BlockSegment(0), 0, &mut buf).unwrap();
        assert_eq!(buf[0], s0);
        super::Storage::read_sectors(&posix, super::FileId::UndoSegment(0), 0, &mut buf).unwrap();
        assert_eq!(buf[0], u0);
        super::Storage::read_sectors(&posix, super::FileId::FilterSegment(0), 0, &mut buf).unwrap();
        assert_eq!(buf[0], f0);
        {
            let cache = posix.lock_cached_read_segments();
            assert_eq!(
                cache[super::SegmentKind::Block.index()]
                    .as_ref()
                    .map(|entry| entry.segment),
                Some(0)
            );
            assert_eq!(
                cache[super::SegmentKind::Undo.index()]
                    .as_ref()
                    .map(|entry| entry.segment),
                Some(0)
            );
            assert_eq!(
                cache[super::SegmentKind::Filter.index()]
                    .as_ref()
                    .map(|entry| entry.segment),
                Some(0)
            );
        }

        std::fs::remove_file(posix.segment_path(super::SegmentKind::Block, 0)).unwrap();
        buf[0] = super::Sector::ZERO;
        super::Storage::read_sectors(&posix, super::FileId::BlockSegment(0), 0, &mut buf).unwrap();
        assert_eq!(buf[0], s0);

        super::Storage::write_sectors(&mut posix, super::FileId::BlockSegment(2), 0, &[s2])
            .unwrap();
        {
            let cache = posix.lock_cached_read_segments();
            assert_eq!(
                cache[super::SegmentKind::Block.index()]
                    .as_ref()
                    .map(|entry| entry.segment),
                Some(0)
            );
        }

        super::Storage::read_sectors(&posix, super::FileId::BlockSegment(1), 1, &mut buf).unwrap();
        assert_eq!(buf[0], s1b);
        {
            let cache = posix.lock_cached_read_segments();
            assert_eq!(
                cache[super::SegmentKind::Block.index()]
                    .as_ref()
                    .map(|entry| entry.segment),
                Some(1)
            );
        }

        super::Storage::remove_segments_above(&mut posix, super::SegmentKind::Block, 2).unwrap();
        {
            let cache = posix.lock_cached_read_segments();
            assert_eq!(
                cache[super::SegmentKind::Block.index()]
                    .as_ref()
                    .map(|entry| entry.segment),
                Some(1)
            );
        }

        super::Storage::truncate_sectors(&mut posix, super::FileId::BlockSegment(1), 1).unwrap();
        {
            let cache = posix.lock_cached_read_segments();
            assert!(cache[super::SegmentKind::Block.index()].is_none());
        }
        let trunc_err =
            super::Storage::read_sectors(&posix, super::FileId::BlockSegment(1), 1, &mut buf)
                .unwrap_err();
        assert_eq!(trunc_err.kind(), std::io::ErrorKind::UnexpectedEof);

        super::Storage::read_sectors(&posix, super::FileId::BlockSegment(2), 0, &mut buf).unwrap();
        assert_eq!(buf[0], s2);
        {
            let cache = posix.lock_cached_read_segments();
            assert_eq!(
                cache[super::SegmentKind::Block.index()]
                    .as_ref()
                    .map(|entry| entry.segment),
                Some(2)
            );
        }

        super::Storage::remove_segments_above(&mut posix, super::SegmentKind::Block, 1).unwrap();
        {
            let cache = posix.lock_cached_read_segments();
            assert!(cache[super::SegmentKind::Block.index()].is_none());
        }
        let removed_err =
            super::Storage::read_sectors(&posix, super::FileId::BlockSegment(2), 0, &mut buf)
                .unwrap_err();
        assert_eq!(removed_err.kind(), std::io::ErrorKind::UnexpectedEof);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn posix_storage_lazy_txindex_files() {
        let dir =
            std::env::temp_dir().join(format!("elo-posix-lazy-txindex-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut posix = super::PosixStorage::open(&dir).unwrap();
        let lazy_files = [
            (super::FileId::TxposMeta, "txpos_meta"),
            (super::FileId::TxposDir, "txpos_dir"),
            (super::FileId::TxposData, "txpos_data"),
            (super::FileId::TxidMeta, "txid_meta"),
            (super::FileId::TxidGrid, "txid_grid"),
        ];
        for (file, name) in lazy_files {
            assert!(!dir.join(name).exists());
            assert!(posix.lazy_file(file).is_none());
            assert_eq!(super::Storage::file_bytes(&posix, file).unwrap(), 0);
            super::Storage::truncate_sectors(&mut posix, file, 0).unwrap();
            super::Storage::sync(&mut posix, file).unwrap();
            assert!(!dir.join(name).exists());

            super::Storage::truncate_sectors(&mut posix, file, 1).unwrap();
            assert!(dir.join(name).exists());
            assert!(posix.lazy_file(file).is_some());
            assert_eq!(
                super::Storage::file_bytes(&posix, file).unwrap(),
                super::SECTOR_SIZE as u64
            );

            let mut sector = super::Sector::ZERO;
            sector.as_bytes_mut()[0] = 0x5a;
            super::Storage::write_sectors(&mut posix, file, 0, &[sector]).unwrap();
            std::fs::remove_file(dir.join(name)).unwrap();
            assert_eq!(
                super::Storage::file_bytes(&posix, file).unwrap(),
                super::SECTOR_SIZE as u64
            );
            let mut out = [super::Sector::ZERO];
            super::Storage::read_sectors(&posix, file, 0, &mut out).unwrap();
            assert_eq!(out[0].as_bytes()[0], 0x5a);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn superblock_txpos_txid_and_sector_codec_corruption_rejection() {
        let network = crate::chainparams::Network::Regtest;
        let sample_pos = |i: u32| crate::txindex::TxPos {
            block_height: i,
            offset: 82,
            len: 100 + i,
        };
        let chunk_64: Vec<crate::txindex::TxPos> = (0..64u32).map(sample_pos).collect();
        let encoded_chunk_64 = crate::txindex::encode_txpos_chunk(&chunk_64);
        let chunk_1 = vec![sample_pos(0)];
        let encoded_chunk_1 = crate::txindex::encode_txpos_chunk(&chunk_1);

        let mut meta_tail_sec =
            super::encode_tx_index_height_meta_tail_sector(&[super::TxIndexHeightMeta {
                block_hash: [0x11; 32],
                end_tx_num: crate::txindex::TX_NUM_COUNT_MAX,
            }]);
        assert!(super::decode_tx_index_height_meta_tail_sector(&meta_tail_sec, 1).is_some());
        let mut bad_meta_pad = meta_tail_sec;
        bad_meta_pad.0[super::TX_INDEX_HEIGHT_META_ROW_SIZE] = 1;
        assert!(super::decode_tx_index_height_meta_tail_sector(&bad_meta_pad, 1).is_none());
        meta_tail_sec.0[32..40].copy_from_slice(&0u64.to_le_bytes());
        assert!(super::decode_tx_index_height_meta_tail_sector(&meta_tail_sec, 1).is_none());
        meta_tail_sec.0[32..40]
            .copy_from_slice(&(crate::txindex::TX_NUM_COUNT_MAX + 1).to_le_bytes());
        assert!(super::decode_tx_index_height_meta_tail_sector(&meta_tail_sec, 1).is_none());

        let mut dir_tail_sec = super::encode_txpos_dir_tail_sector(&[super::TxposDirEntry {
            data_sector: 0,
            offset: (super::TXPOS_DATA_PAYLOAD_MAX - crate::txindex::TXPOS_CHUNK_BYTES_MAX) as u16,
            len: crate::txindex::TXPOS_CHUNK_BYTES_MAX as u16,
        }]);
        assert!(super::decode_txpos_dir_tail_sector(&dir_tail_sec, 1).is_some());
        let mut bad_dir_len = dir_tail_sec;
        bad_dir_len.0[4..6].copy_from_slice(&0u16.to_le_bytes());
        bad_dir_len.0[6..8]
            .copy_from_slice(&((crate::txindex::TXPOS_CHUNK_BYTES_MAX as u16) + 2).to_le_bytes());
        assert!(super::decode_txpos_dir_tail_sector(&bad_dir_len, 1).is_none());
        let mut bad_dir_pad = dir_tail_sec;
        bad_dir_pad.0[super::TXPOS_DIR_ROW_SIZE] = 1;
        assert!(super::decode_txpos_dir_tail_sector(&bad_dir_pad, 1).is_none());
        dir_tail_sec.0[6..8].copy_from_slice(&0u16.to_le_bytes());
        assert!(super::decode_txpos_dir_tail_sector(&dir_tail_sec, 1).is_none());
        dir_tail_sec.0[4..6].copy_from_slice(&(super::TXPOS_DATA_PAYLOAD_MAX as u16).to_le_bytes());
        dir_tail_sec.0[6..8].copy_from_slice(&1u16.to_le_bytes());
        assert!(super::decode_txpos_dir_tail_sector(&dir_tail_sec, 1).is_none());

        let mut chunk_184 = Vec::with_capacity(64);
        let mut off_184 = 82u32;
        for i in 0..64u32 {
            let len = if i < 48 { 128 } else { 100 };
            chunk_184.push(crate::txindex::TxPos {
                block_height: 0,
                offset: off_184,
                len,
            });
            off_184 += len;
        }
        let encoded_chunk_184 = crate::txindex::encode_txpos_chunk(&chunk_184);
        assert_eq!(encoded_chunk_184.len(), 184);
        let exact_max_tail = super::TxposDataTail {
            packed_chunks: vec![encoded_chunk_184.clone(); 16],
            partial_txs: Vec::new(),
        };
        assert_eq!(
            exact_max_tail.packed_bytes_len(),
            super::TXPOS_DATA_PACK_MAX
        );
        let exact_max_tail_sec = super::encode_txpos_data_tail_sector(&exact_max_tail);
        assert_eq!(
            super::decode_txpos_data_tail_sector(&exact_max_tail_sec),
            Some(exact_max_tail)
        );
        let mut over_max_tail_sec = super::Sector::ZERO;
        let over_packed_bytes = 17 * (2 + encoded_chunk_184.len());
        over_max_tail_sec.0[0..4].copy_from_slice(&(over_packed_bytes as u32).to_le_bytes());
        over_max_tail_sec.0[4..8].copy_from_slice(&17u32.to_le_bytes());
        let mut over_cursor = super::TXPOS_DATA_TAIL_HEADER_SIZE;
        for _ in 0..17 {
            over_max_tail_sec.0[over_cursor..over_cursor + 2]
                .copy_from_slice(&(encoded_chunk_184.len() as u16).to_le_bytes());
            over_cursor += 2;
            over_max_tail_sec.0[over_cursor..over_cursor + encoded_chunk_184.len()]
                .copy_from_slice(&encoded_chunk_184);
            over_cursor += encoded_chunk_184.len();
        }
        assert!(super::decode_txpos_data_tail_sector(&over_max_tail_sec).is_none());
        let mut partial_full_chunk_tail = super::Sector::ZERO;
        partial_full_chunk_tail.0[8..12]
            .copy_from_slice(&(encoded_chunk_64.len() as u32).to_le_bytes());
        partial_full_chunk_tail.0[12..16]
            .copy_from_slice(&(crate::txindex::TXPOS_CHUNK_TXS as u32).to_le_bytes());
        partial_full_chunk_tail.0[super::TXPOS_DATA_TAIL_HEADER_SIZE
            ..super::TXPOS_DATA_TAIL_HEADER_SIZE + encoded_chunk_64.len()]
            .copy_from_slice(&encoded_chunk_64);
        assert!(super::decode_txpos_data_tail_sector(&partial_full_chunk_tail).is_none());

        let valid_tail = super::TxposDataTail {
            packed_chunks: vec![encoded_chunk_64.clone()],
            partial_txs: chunk_1.clone(),
        };
        let tail_sec = super::encode_txpos_data_tail_sector(&valid_tail);
        assert_eq!(
            super::decode_txpos_data_tail_sector(&tail_sec),
            Some(valid_tail)
        );
        type SectorMutator<'a> = Box<dyn Fn(&mut super::Sector) + 'a>;
        type SuperblockMutator<'a> = Box<dyn Fn(&mut [super::Sector; 8]) + 'a>;
        let tail_mutators: Vec<SectorMutator<'_>> = vec![
            Box::new(|s| {
                s.0[0..4].copy_from_slice(&((super::TXPOS_DATA_PACK_MAX as u32) + 1).to_le_bytes())
            }),
            Box::new(|s| {
                s.0[8..12].copy_from_slice(
                    &((crate::txindex::TXPOS_CHUNK_BYTES_MAX as u32) + 1).to_le_bytes(),
                )
            }),
            Box::new(|s| {
                s.0[12..16].copy_from_slice(&(crate::txindex::TXPOS_CHUNK_TXS as u32).to_le_bytes())
            }),
            Box::new(|s| s.0[12..16].copy_from_slice(&0u32.to_le_bytes())),
            Box::new(|s| s.0[super::SECTOR_SIZE - 1] = 1),
            Box::new(|s| s.0[4..8].copy_from_slice(&2u32.to_le_bytes())),
            Box::new(|s| s.0[16..18].copy_from_slice(&0u16.to_le_bytes())),
            Box::new(|s| {
                s.0[16..18].copy_from_slice(
                    &((crate::txindex::TXPOS_CHUNK_BYTES_MAX as u16) + 1).to_le_bytes(),
                )
            }),
            Box::new(|s| {
                s.0[16..18].copy_from_slice(&((encoded_chunk_64.len() as u16) + 1).to_le_bytes())
            }),
            Box::new(|s| {
                s.0[18] = 63;
            }),
            Box::new(|s| {
                s.0[4..8].copy_from_slice(&0u32.to_le_bytes());
            }),
            Box::new(|s| {
                s.0[12..16].copy_from_slice(&2u32.to_le_bytes());
            }),
        ];
        for (idx, mutate) in tail_mutators.iter().enumerate() {
            let mut bad = tail_sec;
            mutate(&mut bad);
            assert!(
                super::decode_txpos_data_tail_sector(&bad).is_none(),
                "tail_mutators[{idx}]"
            );
        }
        let mut wrong_count_packed = super::Sector::ZERO;
        let packed_len = 2 + encoded_chunk_1.len();
        wrong_count_packed.0[0..4].copy_from_slice(&(packed_len as u32).to_le_bytes());
        wrong_count_packed.0[4..8].copy_from_slice(&1u32.to_le_bytes());
        wrong_count_packed.0[16..18].copy_from_slice(&(encoded_chunk_1.len() as u16).to_le_bytes());
        wrong_count_packed.0[18..18 + encoded_chunk_1.len()].copy_from_slice(&encoded_chunk_1);
        assert!(super::decode_txpos_data_tail_sector(&wrong_count_packed).is_none());

        let (data_sec, data_digest, _) = super::encode_txpos_data_sector(
            network,
            0,
            [0; super::DIGEST_SIZE],
            0,
            std::slice::from_ref(&encoded_chunk_64),
        );
        assert_eq!(
            super::decode_txpos_data_sector_chunks(network, 0, [0; super::DIGEST_SIZE], &data_sec),
            Some((0, vec![encoded_chunk_64.clone()], data_digest))
        );
        let reseal_data = |mut s: super::Sector| {
            let body_end = super::SECTOR_SIZE - super::DIGEST_SIZE;
            let d = super::sha256_bytes(&s.0[..body_end]);
            s.0[body_end..].copy_from_slice(&d);
            s
        };
        let (exact_pack_data_sec, exact_pack_digest, _) = super::encode_txpos_data_sector(
            network,
            0,
            [0; super::DIGEST_SIZE],
            0,
            &[vec![0x11; 990], vec![0x22; 990], vec![0x33; 990]],
        );
        assert_eq!(
            super::decode_txpos_data_sector_chunks(
                network,
                0,
                [0; super::DIGEST_SIZE],
                &exact_pack_data_sec,
            ),
            Some((
                0,
                vec![vec![0x11; 990], vec![0x22; 990], vec![0x33; 990]],
                exact_pack_digest,
            ))
        );
        let (exact_chunk_data_sec, exact_chunk_digest, _) = super::encode_txpos_data_sector(
            network,
            0,
            [0; super::DIGEST_SIZE],
            0,
            &[vec![0x44; crate::txindex::TXPOS_CHUNK_BYTES_MAX]],
        );
        assert_eq!(
            super::decode_txpos_data_sector_chunks(
                network,
                0,
                [0; super::DIGEST_SIZE],
                &exact_chunk_data_sec,
            ),
            Some((
                0,
                vec![vec![0x44; crate::txindex::TXPOS_CHUNK_BYTES_MAX]],
                exact_chunk_digest,
            ))
        );
        let mut over_pack_data_sec = exact_pack_data_sec;
        over_pack_data_sec.0[12..16].copy_from_slice(&4u32.to_le_bytes());
        over_pack_data_sec.0[56..60].copy_from_slice(&(4u32 * 902).to_le_bytes());
        over_pack_data_sec.0
            [super::TXPOS_DATA_HEADER_SIZE..super::SECTOR_SIZE - super::DIGEST_SIZE]
            .fill(0);
        let mut dcur = super::TXPOS_DATA_HEADER_SIZE;
        for _ in 0..4 {
            over_pack_data_sec.0[dcur..dcur + 2].copy_from_slice(&900u16.to_le_bytes());
            dcur += 2 + 900;
        }
        let over_pack_data_sec = reseal_data(over_pack_data_sec);
        assert!(
            super::decode_txpos_data_sector_chunks(
                network,
                0,
                [0; super::DIGEST_SIZE],
                &over_pack_data_sec,
            )
            .is_none()
        );
        let mut over_chunk_data_sec = exact_chunk_data_sec;
        let bad_chunk_len = crate::txindex::TXPOS_CHUNK_BYTES_MAX + 2;
        over_chunk_data_sec.0[56..60].copy_from_slice(&((bad_chunk_len + 2) as u32).to_le_bytes());
        over_chunk_data_sec.0[super::TXPOS_DATA_HEADER_SIZE..super::TXPOS_DATA_HEADER_SIZE + 2]
            .copy_from_slice(&(bad_chunk_len as u16).to_le_bytes());
        let over_chunk_data_sec = reseal_data(over_chunk_data_sec);
        assert!(
            super::decode_txpos_data_sector_chunks(
                network,
                0,
                [0; super::DIGEST_SIZE],
                &over_chunk_data_sec,
            )
            .is_none()
        );
        let data_mutators: Vec<SectorMutator<'_>> = vec![
            Box::new(|s| s.0[0] ^= 1),
            Box::new(|s| s.0[4] ^= 1),
            Box::new(|s| s.0[8] ^= 1),
            Box::new(|s| s.0[12..16].copy_from_slice(&0u32.to_le_bytes())),
            Box::new(|s| s.0[16..24].copy_from_slice(&1u64.to_le_bytes())),
            Box::new(|s| s.0[24] ^= 1),
            Box::new(|s| s.0[60] = 1),
            Box::new(|s| s.0[56..60].copy_from_slice(&0u32.to_le_bytes())),
            Box::new(|s| {
                s.0[56..60]
                    .copy_from_slice(&((super::TXPOS_DATA_PACK_MAX as u32) + 1).to_le_bytes())
            }),
            Box::new(|s| s.0[super::SECTOR_SIZE - super::DIGEST_SIZE - 1] = 1),
            Box::new(|s| s.0[12..16].copy_from_slice(&2u32.to_le_bytes())),
            Box::new(|s| {
                s.0[super::TXPOS_DATA_HEADER_SIZE..super::TXPOS_DATA_HEADER_SIZE + 2]
                    .copy_from_slice(&0u16.to_le_bytes())
            }),
            Box::new(|s| {
                s.0[super::TXPOS_DATA_HEADER_SIZE..super::TXPOS_DATA_HEADER_SIZE + 2]
                    .copy_from_slice(
                        &((crate::txindex::TXPOS_CHUNK_BYTES_MAX as u16) + 1).to_le_bytes(),
                    )
            }),
            Box::new(|s| {
                let len = (encoded_chunk_64.len() as u16) + 1;
                s.0[super::TXPOS_DATA_HEADER_SIZE..super::TXPOS_DATA_HEADER_SIZE + 2]
                    .copy_from_slice(&len.to_le_bytes());
            }),
            Box::new(|s| {
                let used = (2 + encoded_chunk_64.len() + 1) as u32;
                s.0[56..60].copy_from_slice(&used.to_le_bytes());
            }),
        ];
        for (idx, mutate) in data_mutators.iter().enumerate() {
            let mut bad = data_sec;
            mutate(&mut bad);
            let bad = reseal_data(bad);
            assert!(
                super::decode_txpos_data_sector_chunks(network, 0, [0; super::DIGEST_SIZE], &bad)
                    .is_none(),
                "data_mutators[{idx}]"
            );
        }
        let mut bad_digest_data = data_sec;
        bad_digest_data.0[super::SECTOR_SIZE - 1] ^= 1;
        assert!(
            super::decode_txpos_data_sector_chunks(
                network,
                0,
                [0; super::DIGEST_SIZE],
                &bad_digest_data
            )
            .is_none()
        );

        let reseal_sb = |mut sectors: [super::Sector; 8],
                         mutate: &dyn Fn(&mut [super::Sector; 8])| {
            mutate(&mut sectors);
            let body_end = super::SECTOR_SIZE - super::DIGEST_SIZE;
            let digest = super::sha256_bytes(&sectors[0].0[..body_end]);
            sectors[0].0[body_end..].copy_from_slice(&digest);
            sectors
        };
        let ptr = |addr: u64, tag: u8| crate::grid::BlockPointer {
            address: crate::grid::BlockAddress::new(addr).unwrap(),
            checksum: [tag; 32],
        };

        let empty_sb = super::Superblock {
            state: super::SuperblockState::Clean {
                sequence: super::SuperblockSequence::INITIAL,
            },
            header_count: 1,
            full_sectors: 0,
            last_sector_digest: [0; super::DIGEST_SIZE],
            tip_hash: network.genesis().hash().to_byte_array(),
            tip_work: crate::pow::Work::ZERO,
            tail: vec![network.genesis()],
            blocks: super::BlockCursor::EMPTY,
            block_meta_tail: Vec::new(),
            utxo: super::UtxoCheckpoint::EMPTY,
            filters: super::FilterCursor::Empty,
            filter_meta_tail: Vec::new(),
            txpos: super::TxposCursor::Empty,
            txpos_meta_tail: Vec::new(),
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Empty,
            txid_meta_tail: Vec::new(),
        };
        let encoded_empty = super::encode_superblock(network, 0, &empty_sb);
        assert!(matches!(
            super::decode_superblock(network, 0, &encoded_empty),
            super::DecodedSuperblock::Valid(_)
        ));

        let p = super::SUPERBLOCK_TXPOS_OFFSET;
        let q = super::SUPERBLOCK_TXID_OFFSET;
        let fs = super::SUPERBLOCK_TXID_FREE_SET_OFFSET;
        let chunk_1_for_empty = chunk_1.clone();
        let empty_corrupt: Vec<SuperblockMutator<'_>> = vec![
            Box::new(move |s| {
                s[0].0[p..p + 8].copy_from_slice(&(super::HEADER_COUNT_MAX + 1).to_le_bytes())
            }),
            Box::new(move |s| {
                s[0].0[p + 8..p + 16]
                    .copy_from_slice(&(crate::txindex::TX_NUM_COUNT_MAX + 1).to_le_bytes())
            }),
            Box::new(move |s| s[0].0[p + 40..p + 48].copy_from_slice(&1u64.to_le_bytes())),
            Box::new(move |s| s[0].0[p + 48..p + 52].copy_from_slice(&1u32.to_le_bytes())),
            Box::new(move |s| s[0].0[p + 32..p + 40].copy_from_slice(&1u64.to_le_bytes())),
            Box::new(move |s| s[0].0[p + 52..p + 56].copy_from_slice(&1u32.to_le_bytes())),
            Box::new(move |s| s[0].0[p + 24..p + 32].copy_from_slice(&1u64.to_le_bytes())),
            Box::new(move |s| s[0].0[p + 56] = 1),
            Box::new(move |s| s[0].0[p + 88] = 1),
            Box::new(move |s| s[0].0[p + 120] = 1),
            Box::new(move |s| s[4].0[0] = 1),
            Box::new(move |s| s[5].0[0] = 1),
            Box::new(move |s| s[6].0[0] = 1),
            Box::new(move |s| s[0].0[p + 248] = 1),
            Box::new(move |s| {
                s[0].0[p + 8..p + 16].copy_from_slice(&1u64.to_le_bytes());
                let t = super::encode_txpos_data_tail_sector(&super::TxposDataTail {
                    packed_chunks: Vec::new(),
                    partial_txs: chunk_1_for_empty.clone(),
                });
                let d = super::sha256_bytes(t.as_bytes());
                s[6] = t;
                s[0].0[p + 216..p + 248].copy_from_slice(&d);
            }),
            Box::new(move |s| {
                s[0].0[q..q + 8].copy_from_slice(&(super::HEADER_COUNT_MAX + 1).to_le_bytes())
            }),
            Box::new(move |s| {
                s[0].0[q + 8..q + 16]
                    .copy_from_slice(&(crate::txindex::TX_NUM_COUNT_MAX + 1).to_le_bytes())
            }),
            Box::new(move |s| s[0].0[q + 16..q + 24].copy_from_slice(&1u64.to_le_bytes())),
            Box::new(move |s| s[0].0[q + 24..q + 28].copy_from_slice(&1u32.to_le_bytes())),
            Box::new(move |s| s[0].0[q + 32] = 1),
            Box::new(move |s| s[7].0[0] = 1),
            Box::new(move |s| s[0].0[q + 8..q + 16].copy_from_slice(&1u64.to_le_bytes())),
            Box::new(move |s| s[0].0[q + 96] = 1),
            Box::new(move |s| s[0].0[q + 128..q + 136].copy_from_slice(&1u64.to_le_bytes())),
            Box::new(move |s| s[0].0[q + 136..q + 144].copy_from_slice(&1u64.to_le_bytes())),
            Box::new(move |s| s[0].0[q + 144..q + 152].copy_from_slice(&1u64.to_le_bytes())),
            Box::new(move |s| s[0].0[q + 152] = 1),
            Box::new(move |s| s[0].0[q + 184..q + 188].copy_from_slice(&1u32.to_le_bytes())),
            Box::new(move |s| s[0].0[q + 188] = 1),
            Box::new(move |s| s[0].0[super::SUPERBLOCK_UTXO_OFFSET + 64] = 1),
            Box::new(move |s| s[0].0[super::SUPERBLOCK_FREE_SET_OFFSET] = 1),
            Box::new(move |s| s[0].0[p + 152] ^= 1),
            Box::new(move |s| s[0].0[p + 184] ^= 1),
            Box::new(move |s| s[0].0[p + 216] ^= 1),
            Box::new(move |s| s[0].0[fs] = 1),
        ];
        for (idx, mutate) in empty_corrupt.iter().enumerate() {
            let bad = reseal_sb(encoded_empty, mutate.as_ref());
            assert!(
                matches!(
                    super::decode_superblock(network, 0, &bad),
                    super::DecodedSuperblock::Corrupt
                ),
                "empty_corrupt[{idx}]"
            );
        }

        let two_chunk_blocks = crate::grid::FREE_SET_CHUNK_BITS_MAX + 1;
        let pop_sb = super::Superblock {
            txpos: super::TxposCursor::Populated(super::NonEmptyTxposCursor {
                height_count: std::num::NonZeroU64::new(2).unwrap(),
                tx_count: std::num::NonZeroU64::new(65).unwrap(),
                flushed_chunk_count: 1,
                data_full_sectors: 1,
                dir_full_sectors: 0,
                meta_full_sectors: 0,
                data_last_digest: [0x21; super::DIGEST_SIZE],
                dir_last_digest: [0; super::DIGEST_SIZE],
                meta_last_digest: [0; super::DIGEST_SIZE],
                tip_block_hash: [0x33; 32],
            }),
            txpos_meta_tail: vec![
                super::TxIndexHeightMeta {
                    block_hash: [0x22; 32],
                    end_tx_num: 1,
                },
                super::TxIndexHeightMeta {
                    block_hash: [0x33; 32],
                    end_tx_num: 65,
                },
            ],
            txpos_dir_tail: vec![super::TxposDirEntry {
                data_sector: 0,
                offset: 2,
                len: encoded_chunk_64.len() as u16,
            }],
            txpos_data_tail: super::TxposDataTail {
                packed_chunks: Vec::new(),
                partial_txs: chunk_1.clone(),
            },
            txid: super::TxidCursor::Populated(super::NonEmptyTxidCursor {
                height_count: std::num::NonZeroU64::new(2).unwrap(),
                tx_count: std::num::NonZeroU64::new(65).unwrap(),
                meta_full_sectors: 0,
                meta_last_digest: [0; super::DIGEST_SIZE],
                tip_block_hash: [0x33; 32],
                grid: crate::grid::GridCheckpoint {
                    block_count_max: two_chunk_blocks,
                    allocated_count: 3,
                    user_root: Some(ptr(3, 0xaa)),
                    free_set_pointers: vec![ptr(1, 0xbb), ptr(2, 0xcc)],
                },
            }),
            txid_meta_tail: vec![
                super::TxIndexHeightMeta {
                    block_hash: [0x22; 32],
                    end_tx_num: 1,
                },
                super::TxIndexHeightMeta {
                    block_hash: [0x33; 32],
                    end_tx_num: 65,
                },
            ],
            ..empty_sb
        };
        let encoded_pop = super::encode_superblock(network, 0, &pop_sb);
        assert!(matches!(
            super::decode_superblock(network, 0, &encoded_pop),
            super::DecodedSuperblock::Valid(_)
        ));

        let pop_corrupt: Vec<SuperblockMutator<'_>> = vec![
            Box::new(move |s| {
                s[0].0[p + 8..p + 16].copy_from_slice(&66u64.to_le_bytes());
            }),
            Box::new(move |s| {
                s[0].0[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes());
                s[0].0[p + 16..p + 24].copy_from_slice(&0u64.to_le_bytes());
                s[0].0[p + 24..p + 32].copy_from_slice(&0u64.to_le_bytes());
                s[0].0[p + 52..p + 56].copy_from_slice(&0u32.to_le_bytes());
                s[0].0[p + 56..p + 88].fill(0);
                s[5] = super::Sector::ZERO;
                s[6] = super::Sector::ZERO;
                let zd = super::sha256_bytes(super::Sector::ZERO.as_bytes());
                s[0].0[p + 184..p + 216].copy_from_slice(&zd);
                s[0].0[p + 216..p + 248].copy_from_slice(&zd);
            }),
            Box::new(move |s| {
                s[0].0[p + 8..p + 16].copy_from_slice(&1u64.to_le_bytes());
                s[0].0[p + 16..p + 24].copy_from_slice(&0u64.to_le_bytes());
                s[0].0[p + 24..p + 32].copy_from_slice(&0u64.to_le_bytes());
                s[0].0[p + 52..p + 56].copy_from_slice(&0u32.to_le_bytes());
                s[0].0[p + 56..p + 88].fill(0);
                s[5] = super::Sector::ZERO;
                let zd = super::sha256_bytes(super::Sector::ZERO.as_bytes());
                s[0].0[p + 184..p + 216].copy_from_slice(&zd);
            }),
            Box::new(move |s| {
                s[0].0[p + 248] ^= 1;
            }),
            Box::new(move |s| {
                s[4].0[super::TX_INDEX_HEIGHT_META_ROW_SIZE + 32
                    ..super::TX_INDEX_HEIGHT_META_ROW_SIZE + 40]
                    .copy_from_slice(&64u64.to_le_bytes());
                let d = super::sha256_bytes(s[4].as_bytes());
                s[0].0[p + 152..p + 184].copy_from_slice(&d);
            }),
            Box::new(move |s| {
                s[5].0[super::TXPOS_DIR_ROW_SIZE] = 1;
                let d = super::sha256_bytes(s[5].as_bytes());
                s[0].0[p + 184..p + 216].copy_from_slice(&d);
            }),
            Box::new(move |s| {
                s[6].0[super::SECTOR_SIZE - 1] = 1;
                let d = super::sha256_bytes(s[6].as_bytes());
                s[0].0[p + 216..p + 248].copy_from_slice(&d);
            }),
            Box::new(move |s| s[0].0[q + 8..q + 16].copy_from_slice(&0u64.to_le_bytes())),
            Box::new(move |s| s[0].0[q + 8..q + 16].copy_from_slice(&1u64.to_le_bytes())),
            Box::new(move |s| {
                s[0].0[q + 128..q + 136]
                    .copy_from_slice(&(crate::grid::GRID_BLOCKS_MIN - 1).to_le_bytes())
            }),
            Box::new(move |s| {
                let too_many = (crate::txindex::TXID_GRID_FREE_SET_POINTERS_MAX as u64)
                    * crate::grid::FREE_SET_CHUNK_BITS_MAX
                    + 1;
                s[0].0[q + 128..q + 136].copy_from_slice(&too_many.to_le_bytes());
            }),
            Box::new(move |s| s[0].0[q + 184..q + 188].copy_from_slice(&1u32.to_le_bytes())),
            Box::new(move |s| s[0].0[q + 144..q + 152].copy_from_slice(&0u64.to_le_bytes())),
            Box::new(move |s| s[0].0[q + 144..q + 184].fill(0)),
            Box::new(move |s| {
                s[0].0[q + 144..q + 152].copy_from_slice(&(two_chunk_blocks + 1).to_le_bytes())
            }),
            Box::new(move |s| s[0].0[q + 136..q + 144].copy_from_slice(&2u64.to_le_bytes())),
            Box::new(move |s| {
                s[0].0[q + 136..q + 144].copy_from_slice(&(two_chunk_blocks - 1).to_le_bytes())
            }),
            Box::new(move |s| s[0].0[fs..fs + 8].copy_from_slice(&0u64.to_le_bytes())),
            Box::new(move |s| {
                s[0].0[fs..fs + 8].copy_from_slice(&(two_chunk_blocks + 1).to_le_bytes())
            }),
            Box::new(move |s| s[0].0[fs..fs + 8].copy_from_slice(&3u64.to_le_bytes())),
            Box::new(move |s| {
                let second = fs + crate::grid::BLOCK_POINTER_SIZE;
                s[0].0[second..second + 8].copy_from_slice(&1u64.to_le_bytes());
            }),
            Box::new(move |s| {
                s[0].0[fs + 2 * crate::grid::BLOCK_POINTER_SIZE] = 1;
            }),
            Box::new(move |s| {
                s[0].0[q + 96] ^= 1;
            }),
            Box::new(move |s| {
                s[7].0[super::TX_INDEX_HEIGHT_META_ROW_SIZE + 32
                    ..super::TX_INDEX_HEIGHT_META_ROW_SIZE + 40]
                    .copy_from_slice(&64u64.to_le_bytes());
                let d = super::sha256_bytes(s[7].as_bytes());
                s[0].0[q + 64..q + 96].copy_from_slice(&d);
            }),
            Box::new(move |s| {
                s[0].0[p + 24..p + 32].copy_from_slice(&2u64.to_le_bytes());
            }),
            Box::new(move |s| {
                s[0].0[p + 24..p + 32].copy_from_slice(&u64::MAX.to_le_bytes());
            }),
            Box::new(move |s| {
                s[5].0[0..4].copy_from_slice(&1u32.to_le_bytes());
                let d = super::sha256_bytes(s[5].as_bytes());
                s[0].0[p + 184..p + 216].copy_from_slice(&d);
            }),
            Box::new(move |s| {
                s[7].0[2 * super::TX_INDEX_HEIGHT_META_ROW_SIZE] = 1;
                let d = super::sha256_bytes(s[7].as_bytes());
                s[0].0[q + 64..q + 96].copy_from_slice(&d);
            }),
        ];
        for (idx, mutate) in pop_corrupt.iter().enumerate() {
            let bad = reseal_sb(encoded_pop, mutate.as_ref());
            assert!(
                matches!(
                    super::decode_superblock(network, 0, &bad),
                    super::DecodedSuperblock::Corrupt
                ),
                "pop_corrupt[{idx}]"
            );
        }

        let (valid_data_sector, _, _) = super::encode_txpos_data_sector(
            network,
            0,
            [0; super::DIGEST_SIZE],
            0,
            &[vec![1u8, 2u8, 3u8]],
        );
        let mut oversized_idx_sector = valid_data_sector;
        let big_sector_index = u64::from(u32::MAX) + 1;
        oversized_idx_sector.0[16..24].copy_from_slice(&big_sector_index.to_le_bytes());
        oversized_idx_sector.0[24..56].fill(0x11);
        let body_end = super::SECTOR_SIZE - super::DIGEST_SIZE;
        let digest = super::sha256_bytes(&oversized_idx_sector.0[..body_end]);
        oversized_idx_sector.0[body_end..].copy_from_slice(&digest);
        assert!(
            super::decode_txpos_data_sector_chunks(
                network,
                big_sector_index,
                [0x11; super::DIGEST_SIZE],
                &oversized_idx_sector,
            )
            .is_none()
        );

        let build_meta_tail =
            |count: usize, end_tx: u64, tip: [u8; 32]| -> Vec<super::TxIndexHeightMeta> {
                (0..count)
                    .map(|i| super::TxIndexHeightMeta {
                        block_hash: if i + 1 == count { tip } else { [0x22; 32] },
                        end_tx_num: if i + 1 == count {
                            end_tx
                        } else {
                            (i as u64) + 1
                        },
                    })
                    .collect()
            };
        let build_dir_tail = |count: usize| -> Vec<super::TxposDirEntry> {
            vec![
                super::TxposDirEntry {
                    data_sector: 0,
                    offset: 2,
                    len: encoded_chunk_64.len() as u16,
                };
                count
            ]
        };
        let txpos_max_height_txs = (super::HEADER_COUNT_MAX + 1000).div_ceil(64) * 64;
        let txpos_max_height_chunks = txpos_max_height_txs / 64;
        let txpos_max_height_sb = super::Superblock {
            txpos: super::TxposCursor::Populated(super::NonEmptyTxposCursor {
                height_count: std::num::NonZeroU64::new(super::HEADER_COUNT_MAX).unwrap(),
                tx_count: std::num::NonZeroU64::new(txpos_max_height_txs).unwrap(),
                flushed_chunk_count: txpos_max_height_chunks,
                data_full_sectors: 1,
                dir_full_sectors: txpos_max_height_chunks / (super::TXPOS_DIR_PER_SECTOR as u64),
                meta_full_sectors: super::HEADER_COUNT_MAX
                    / (super::TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64),
                data_last_digest: [0x21; super::DIGEST_SIZE],
                dir_last_digest: [0x22; super::DIGEST_SIZE],
                meta_last_digest: [0x23; super::DIGEST_SIZE],
                tip_block_hash: [0x33; 32],
            }),
            txpos_meta_tail: build_meta_tail(
                (super::HEADER_COUNT_MAX % (super::TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64))
                    as usize,
                txpos_max_height_txs,
                [0x33; 32],
            ),
            txpos_dir_tail: build_dir_tail(
                (txpos_max_height_chunks % (super::TXPOS_DIR_PER_SECTOR as u64)) as usize,
            ),
            txpos_data_tail: super::TxposDataTail::empty(),
            txid: super::TxidCursor::Populated(super::NonEmptyTxidCursor {
                height_count: std::num::NonZeroU64::new(super::HEADER_COUNT_MAX).unwrap(),
                tx_count: std::num::NonZeroU64::new(crate::txindex::TX_NUM_COUNT_MAX).unwrap(),
                meta_full_sectors: super::HEADER_COUNT_MAX
                    / (super::TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64),
                meta_last_digest: [0x24; super::DIGEST_SIZE],
                tip_block_hash: [0x33; 32],
                grid: crate::grid::GridCheckpoint {
                    block_count_max: two_chunk_blocks,
                    allocated_count: two_chunk_blocks - 2,
                    user_root: Some(ptr(two_chunk_blocks, 0xaa)),
                    free_set_pointers: vec![ptr(1, 0xbb), ptr(two_chunk_blocks - 1, 0xcc)],
                },
            }),
            txid_meta_tail: build_meta_tail(
                (super::HEADER_COUNT_MAX % (super::TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64))
                    as usize,
                crate::txindex::TX_NUM_COUNT_MAX,
                [0x33; 32],
            ),
            ..pop_sb.clone()
        };
        let encoded_max_height = super::encode_superblock(network, 0, &txpos_max_height_sb);
        assert!(matches!(
            super::decode_superblock(network, 0, &encoded_max_height),
            super::DecodedSuperblock::Valid(_)
        ));
        let over_txpos_height = reseal_sb(encoded_max_height, &|s| {
            let h = super::HEADER_COUNT_MAX + (super::TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64);
            s[0].0[p..p + 8].copy_from_slice(&h.to_le_bytes());
            s[0].0[p + 40..p + 48].copy_from_slice(
                &(h / (super::TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64)).to_le_bytes(),
            );
        });
        assert!(matches!(
            super::decode_superblock(network, 0, &over_txpos_height),
            super::DecodedSuperblock::Corrupt
        ));
        let over_txid_height = reseal_sb(encoded_max_height, &|s| {
            let h = super::HEADER_COUNT_MAX + (super::TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64);
            s[0].0[q..q + 8].copy_from_slice(&h.to_le_bytes());
            s[0].0[q + 16..q + 24].copy_from_slice(
                &(h / (super::TX_INDEX_HEIGHT_METAS_PER_SECTOR as u64)).to_le_bytes(),
            );
        });
        assert!(matches!(
            super::decode_superblock(network, 0, &over_txid_height),
            super::DecodedSuperblock::Corrupt
        ));
        let over_txid_tx_count = reseal_sb(encoded_max_height, &|s| {
            let t = crate::txindex::TX_NUM_COUNT_MAX + 2;
            s[0].0[q + 8..q + 16].copy_from_slice(&t.to_le_bytes());
        });
        assert!(matches!(
            super::decode_superblock(network, 0, &over_txid_tx_count),
            super::DecodedSuperblock::Corrupt
        ));

        let pointer_count = crate::txindex::TXID_GRID_FREE_SET_POINTERS_MAX as u64;
        let max_address = pointer_count * crate::grid::FREE_SET_CHUNK_BITS_MAX;
        let free_set_max_addr_sb = super::Superblock {
            txid: super::TxidCursor::Populated(super::NonEmptyTxidCursor {
                height_count: std::num::NonZeroU64::new(2).unwrap(),
                tx_count: std::num::NonZeroU64::new(65).unwrap(),
                meta_full_sectors: 0,
                meta_last_digest: [0; super::DIGEST_SIZE],
                tip_block_hash: [0x33; 32],
                grid: crate::grid::GridCheckpoint {
                    block_count_max: max_address,
                    allocated_count: pointer_count + 1,
                    user_root: Some(ptr(1, 0xaa)),
                    free_set_pointers: (1..=pointer_count)
                        .map(|chunk| ptr(chunk * crate::grid::FREE_SET_CHUNK_BITS_MAX, 0xcc))
                        .collect(),
                },
            }),
            ..pop_sb.clone()
        };
        let encoded_fs_max = super::encode_superblock(network, 0, &free_set_max_addr_sb);
        assert!(matches!(
            super::decode_superblock(network, 0, &encoded_fs_max),
            super::DecodedSuperblock::Valid(decoded) if *decoded == free_set_max_addr_sb
        ));

        let max_txpos_data_sectors = 1u64 << 32;
        let max_txpos_tx_chunks = crate::txindex::TX_NUM_COUNT_MAX / 64;
        let max_txpos_tx_sb = super::Superblock {
            txpos: super::TxposCursor::Populated(super::NonEmptyTxposCursor {
                height_count: std::num::NonZeroU64::new(1).unwrap(),
                tx_count: std::num::NonZeroU64::new(crate::txindex::TX_NUM_COUNT_MAX).unwrap(),
                flushed_chunk_count: max_txpos_tx_chunks,
                data_full_sectors: max_txpos_data_sectors,
                dir_full_sectors: max_txpos_tx_chunks / (super::TXPOS_DIR_PER_SECTOR as u64),
                meta_full_sectors: 0,
                data_last_digest: [0x21; super::DIGEST_SIZE],
                dir_last_digest: [0x22; super::DIGEST_SIZE],
                meta_last_digest: [0; super::DIGEST_SIZE],
                tip_block_hash: [0x33; 32],
            }),
            txpos_meta_tail: vec![super::TxIndexHeightMeta {
                block_hash: [0x33; 32],
                end_tx_num: crate::txindex::TX_NUM_COUNT_MAX,
            }],
            txpos_dir_tail: build_dir_tail(
                (max_txpos_tx_chunks % (super::TXPOS_DIR_PER_SECTOR as u64)) as usize,
            ),
            txpos_data_tail: super::TxposDataTail::empty(),
            ..pop_sb.clone()
        };
        let encoded_max_txpos_tx = super::encode_superblock(network, 0, &max_txpos_tx_sb);
        assert!(matches!(
            super::decode_superblock(network, 0, &encoded_max_txpos_tx),
            super::DecodedSuperblock::Valid(_)
        ));
        let over_txpos_tx = reseal_sb(encoded_max_txpos_tx, &|s| {
            let over_chunks = max_txpos_tx_chunks + (super::TXPOS_DIR_PER_SECTOR as u64);
            let over_txs = over_chunks * 64;
            s[0].0[p + 8..p + 16].copy_from_slice(&over_txs.to_le_bytes());
            s[0].0[p + 16..p + 24].copy_from_slice(&over_chunks.to_le_bytes());
            s[0].0[p + 32..p + 40].copy_from_slice(
                &(over_chunks / (super::TXPOS_DIR_PER_SECTOR as u64)).to_le_bytes(),
            );
        });
        assert!(matches!(
            super::decode_superblock(network, 0, &over_txpos_tx),
            super::DecodedSuperblock::Corrupt
        ));
        let over_txpos_data_sectors = reseal_sb(encoded_max_txpos_tx, &|s| {
            s[0].0[p + 24..p + 32].copy_from_slice(&(max_txpos_data_sectors + 1).to_le_bytes());
        });
        assert!(matches!(
            super::decode_superblock(network, 0, &over_txpos_data_sectors),
            super::DecodedSuperblock::Corrupt
        ));

        let full_dir_zero_data_sb = super::Superblock {
            txpos: super::TxposCursor::Populated(super::NonEmptyTxposCursor {
                height_count: std::num::NonZeroU64::new(1).unwrap(),
                tx_count: std::num::NonZeroU64::new((super::TXPOS_DIR_PER_SECTOR as u64) * 64)
                    .unwrap(),
                flushed_chunk_count: super::TXPOS_DIR_PER_SECTOR as u64,
                data_full_sectors: 1,
                dir_full_sectors: 1,
                meta_full_sectors: 0,
                data_last_digest: [0x21; super::DIGEST_SIZE],
                dir_last_digest: [0x22; super::DIGEST_SIZE],
                meta_last_digest: [0; super::DIGEST_SIZE],
                tip_block_hash: [0x33; 32],
            }),
            txpos_meta_tail: vec![super::TxIndexHeightMeta {
                block_hash: [0x33; 32],
                end_tx_num: (super::TXPOS_DIR_PER_SECTOR as u64) * 64,
            }],
            txpos_dir_tail: Vec::new(),
            txpos_data_tail: super::TxposDataTail::empty(),
            ..pop_sb
        };
        let encoded_full_dir = super::encode_superblock(network, 0, &full_dir_zero_data_sb);
        assert!(matches!(
            super::decode_superblock(network, 0, &encoded_full_dir),
            super::DecodedSuperblock::Valid(_)
        ));
        let zero_data_with_flushed_chunks = reseal_sb(encoded_full_dir, &|s| {
            s[0].0[p + 24..p + 32].copy_from_slice(&0u64.to_le_bytes());
            s[0].0[p + 56..p + 88].fill(0);
        });
        assert!(matches!(
            super::decode_superblock(network, 0, &zero_data_with_flushed_chunks),
            super::DecodedSuperblock::Corrupt
        ));

        let io_err = super::StorageError::from_io(
            super::FileId::TxidGrid,
            super::Operation::Read,
            &std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        );
        assert_eq!(
            super::txid_error_to_storage(crate::txindex::TxidError::Grid(
                crate::grid::GridError::Io(io_err),
            )),
            io_err
        );
        assert_eq!(
            super::txid_error_to_storage(crate::txindex::TxidError::GridWrite(
                crate::grid::GridWriteError::NoSpace,
            ))
            .kind(),
            std::io::ErrorKind::StorageFull
        );
        assert_eq!(
            super::txid_error_to_storage(crate::txindex::TxidError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            )),
            super::StorageError::needs_recovery()
        );
        assert_eq!(
            super::txid_error_to_storage(crate::txindex::TxidError::ManifestTooLarge).kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn txpos_and_txid_truncate_cleanup_failure_marks_needs_recovery_and_open_checks_bounds() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(105);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(shared.clone()), network, 64)
                .unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let dummy_block = synthetic_payload(3, 180);
        let dummy_undo = synthetic_payload(4, 64);
        let block_records: Vec<_> = (1..=105)
            .map(|_| super::BlockRecord {
                raw_block: &dummy_block,
                raw_undo: &dummy_undo,
                tx_count: 1,
                out_count: 1,
            })
            .collect();
        store.append_blocks(&block_records).unwrap();

        let mut txpos_positions = Vec::new();
        let mut txid_keys = Vec::new();
        let mut hashes = Vec::new();
        for (height, header) in headers.iter().enumerate() {
            let hash = header.hash().to_byte_array();
            hashes.push(hash);
            txpos_positions.push([crate::txindex::TxPos {
                block_height: height as u32,
                offset: 82,
                len: 100,
            }]);
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&(height as u64 + 1).to_le_bytes());
            txid_keys.push([crate::txindex::TxidKey::new(
                prefix,
                crate::txindex::TxNum::new(height as u64).unwrap(),
            )]);
        }
        let txpos_records: Vec<_> = hashes
            .iter()
            .enumerate()
            .map(|(height, &block_hash)| super::TxposBlockRecord {
                block_hash,
                positions: &txpos_positions[height],
            })
            .collect();
        store.append_txpos(&txpos_records).unwrap();
        store.flush_txpos().unwrap();
        let txid_records: Vec<_> = hashes
            .iter()
            .enumerate()
            .map(|(height, &block_hash)| super::TxidBlockRecord {
                block_hash,
                keys: &txid_keys[height],
            })
            .collect();
        store.append_txid(&txid_records).unwrap();
        store.flush_txid().unwrap();

        let probe_txpos = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let (mut probe_txpos_store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(probe_txpos.clone()), network, 64)
                .unwrap();
        probe_txpos.disk().clear_trace();
        probe_txpos_store.truncate_txpos_to(10).unwrap();
        let txpos_trunc_op = probe_txpos
            .disk()
            .ops()
            .iter()
            .position(|op| {
                matches!(
                    op,
                    super::test_support::RecordedOp::Truncate {
                        file: super::FileId::TxposMeta,
                        ..
                    }
                )
            })
            .unwrap();

        let shared_txpos = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let (mut txpos_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(shared_txpos.clone()),
            network,
            64,
        )
        .unwrap();
        shared_txpos
            .disk()
            .set_fail_at(txpos_trunc_op, std::io::ErrorKind::Other);
        assert!(txpos_store.truncate_txpos_to(10).is_err());
        assert!(txpos_store.needs_recovery());
        assert_eq!(
            txpos_store.find_txid_candidates(1u64.to_le_bytes()),
            Err(super::ReadBlockError::Io(
                super::StorageError::needs_recovery()
            ))
        );

        let probe_txid = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let (mut probe_txid_store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(probe_txid.clone()), network, 64)
                .unwrap();
        probe_txid.disk().clear_trace();
        probe_txid_store.truncate_txid_to(10).unwrap();
        let txid_trunc_op = probe_txid
            .disk()
            .ops()
            .iter()
            .position(|op| {
                matches!(
                    op,
                    super::test_support::RecordedOp::Truncate {
                        file: super::FileId::TxidMeta,
                        ..
                    }
                )
            })
            .unwrap();

        let shared_txid = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let (mut txid_store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(shared_txid.clone()), network, 64)
                .unwrap();
        shared_txid
            .disk()
            .set_fail_at(txid_trunc_op, std::io::ErrorKind::Other);
        assert!(txid_store.truncate_txid_to(10).is_err());
        assert!(txid_store.needs_recovery());
        assert_eq!(
            txid_store.find_txid_candidates(1u64.to_le_bytes()),
            Err(super::ReadBlockError::Io(
                super::StorageError::needs_recovery()
            ))
        );

        let mut mismatch_storage =
            super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let mut stale_lsm = crate::txindex::TxidLsm::new_empty(
            super::FileId::TxidGrid,
            crate::txindex::TXID_GRID_BLOCKS_MAX,
            crate::txindex::TxidLsmConfig::DEFAULT,
        );
        let prep = stale_lsm
            .prepare_append(
                &mut mismatch_storage,
                vec![crate::txindex::TxidKey::new(
                    1u64.to_le_bytes(),
                    crate::txindex::TxNum::new(1).unwrap(),
                )],
            )
            .unwrap();
        let bad_cp = prep.grid_checkpoint().clone();
        stale_lsm.finish_update(prep);
        let mut sb = (0..super::SUPERBLOCK_COPIES_COUNT as u32)
            .filter_map(|copy| {
                match super::read_superblock_copy(&mismatch_storage, network, copy).ok()? {
                    super::DecodedSuperblock::Valid(sb) => Some(*sb),
                    _ => None,
                }
            })
            .max_by_key(super::Superblock::sequence)
            .unwrap();
        if let super::TxidCursor::Populated(ref mut cursor) = sb.txid {
            cursor.grid = bad_cp;
        }
        sb.state = super::SuperblockState::Clean {
            sequence: sb.sequence().next().unwrap(),
        };
        super::write_superblock_slot(&mut mismatch_storage, network, &sb).unwrap();
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(
                    mismatch_storage.disk().reboot()
                )),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(super::CorruptReason::TxidGrid))
        ));
    }

    #[test]
    fn txpos_multi_dir_pack_boundaries_orphan_files_and_recovery() {
        let network = crate::chainparams::Network::Regtest;
        for orphan_file in [
            super::FileId::TxposMeta,
            super::FileId::TxposDir,
            super::FileId::TxposData,
            super::FileId::TxidMeta,
            super::FileId::TxidGrid,
        ] {
            let mut disk = super::test_support::SimDisk::new();
            disk.durable_bytes_mut(orphan_file)
                .resize(super::SECTOR_SIZE, 0xaa);
            assert!(matches!(
                super::HeaderStore::open_with_segment_limit(
                    Box::new(super::test_support::SharedSimStorage::new(disk)),
                    network,
                    64,
                ),
                Err(super::OpenError::Corrupt(super::CorruptReason::Superblock))
            ));
        }

        let headers = regtest_chain_headers(210);
        let dummy_block = synthetic_payload(3, 180);
        let dummy_undo = synthetic_payload(4, 64);
        let open_with_blocks = |count: usize| {
            let shared =
                super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
            let (mut store, _) =
                super::HeaderStore::open_with_segment_limit(Box::new(shared.clone()), network, 64)
                    .unwrap();
            store
                .commit(
                    0,
                    &[],
                    &headers[0],
                    &headers[1..=count],
                    headers[count].hash(),
                    work_of_chain(network, &headers[..=count]),
                )
                .unwrap();
            let block_records: Vec<_> = (1..=count)
                .map(|_| super::BlockRecord {
                    raw_block: &dummy_block,
                    raw_undo: &dummy_undo,
                    tx_count: 1,
                    out_count: 1,
                })
                .collect();
            store.append_blocks(&block_records).unwrap();
            (store, shared)
        };

        let append_184_chunk =
            |out: &mut Vec<crate::txindex::TxPos>, block_height: u32, offset: &mut u32| {
                for i in 0..64u32 {
                    let len = if i < 48 { 128 } else { 100 };
                    out.push(crate::txindex::TxPos {
                        block_height,
                        offset: *offset,
                        len,
                    });
                    *offset += len;
                }
            };
        {
            let genesis_pos = [crate::txindex::TxPos {
                block_height: 0,
                offset: 82,
                len: 100,
            }];
            let mut b1_offset = 82u32;
            let mut chunk0_rest = Vec::with_capacity(63);
            for i in 0..63u32 {
                let len = if i < 47 { 128 } else { 100 };
                chunk0_rest.push(crate::txindex::TxPos {
                    block_height: 1,
                    offset: b1_offset,
                    len,
                });
                b1_offset += len;
            }
            let mut full_chunk0 = Vec::with_capacity(64);
            full_chunk0.push(genesis_pos[0]);
            full_chunk0.extend_from_slice(&chunk0_rest);
            assert_eq!(crate::txindex::encode_txpos_chunk(&full_chunk0).len(), 184);

            let (mut pack_store, _) = open_with_blocks(2);
            let mut b1_16_chunks = Vec::with_capacity(16 * 64 - 1);
            b1_16_chunks.append(&mut chunk0_rest);
            for _ in 1..16 {
                append_184_chunk(&mut b1_16_chunks, 1, &mut b1_offset);
            }
            pack_store
                .append_txpos(&[
                    super::TxposBlockRecord {
                        block_hash: headers[0].hash().to_byte_array(),
                        positions: &genesis_pos,
                    },
                    super::TxposBlockRecord {
                        block_hash: headers[1].hash().to_byte_array(),
                        positions: &b1_16_chunks,
                    },
                ])
                .unwrap();
            assert_eq!(
                super::Storage::file_bytes(pack_store.storage(), super::FileId::TxposData).unwrap(),
                0
            );
            let mut b2_offset = 82u32;
            let mut b2_two_chunks = Vec::with_capacity(129);
            append_184_chunk(&mut b2_two_chunks, 2, &mut b2_offset);
            append_184_chunk(&mut b2_two_chunks, 2, &mut b2_offset);
            b2_two_chunks.push(crate::txindex::TxPos {
                block_height: 2,
                offset: b2_offset,
                len: 100,
            });
            pack_store
                .append_txpos(&[super::TxposBlockRecord {
                    block_hash: headers[2].hash().to_byte_array(),
                    positions: &b2_two_chunks,
                }])
                .unwrap();
            pack_store.flush_txpos().unwrap();
            assert_eq!(
                super::Storage::file_bytes(pack_store.storage(), super::FileId::TxposData).unwrap(),
                super::SECTOR_SIZE as u64
            );
            assert_eq!(pack_store.read_tx_pos(16 * 64).unwrap(), b2_two_chunks[0]);

            let (mut pack_flush_one_call, _) = open_with_blocks(1);
            let mut b1_17_chunks = b1_16_chunks;
            append_184_chunk(&mut b1_17_chunks, 1, &mut b1_offset);
            pack_flush_one_call
                .append_txpos(&[
                    super::TxposBlockRecord {
                        block_hash: headers[0].hash().to_byte_array(),
                        positions: &genesis_pos,
                    },
                    super::TxposBlockRecord {
                        block_hash: headers[1].hash().to_byte_array(),
                        positions: &b1_17_chunks,
                    },
                ])
                .unwrap();
            pack_flush_one_call.flush_txpos().unwrap();
            assert_eq!(
                super::Storage::file_bytes(
                    pack_flush_one_call.storage(),
                    super::FileId::TxposData,
                )
                .unwrap(),
                super::SECTOR_SIZE as u64
            );

            let (mut trunc_tail_store, _) = open_with_blocks(2);
            let b1_20: Vec<_> = (0..20u32)
                .map(|i| crate::txindex::TxPos {
                    block_height: 1,
                    offset: 82 + i * 100,
                    len: 100,
                })
                .collect();
            let b2_49: Vec<_> = (0..49u32)
                .map(|i| crate::txindex::TxPos {
                    block_height: 2,
                    offset: 82 + i * 100,
                    len: 100,
                })
                .collect();
            trunc_tail_store
                .append_txpos(&[
                    super::TxposBlockRecord {
                        block_hash: headers[0].hash().to_byte_array(),
                        positions: &genesis_pos,
                    },
                    super::TxposBlockRecord {
                        block_hash: headers[1].hash().to_byte_array(),
                        positions: &b1_20,
                    },
                    super::TxposBlockRecord {
                        block_hash: headers[2].hash().to_byte_array(),
                        positions: &b2_49,
                    },
                ])
                .unwrap();
            trunc_tail_store.truncate_txpos_to(2).unwrap();
            assert_eq!(trunc_tail_store.txpos_count(), 2);
            assert_eq!(trunc_tail_store.read_tx_pos(20).unwrap(), b1_20[19]);
        }

        let (mut store, shared) = open_with_blocks(206);
        let mut batch_positions: Vec<Vec<crate::txindex::TxPos>> = Vec::with_capacity(206);
        batch_positions.push(vec![crate::txindex::TxPos {
            block_height: 0,
            offset: 82,
            len: 100,
        }]);
        for height in 1..=204u32 {
            let positions = (0..330u32)
                .map(|i| crate::txindex::TxPos {
                    block_height: height,
                    offset: 82 + i * 100,
                    len: 100,
                })
                .collect();
            batch_positions.push(positions);
        }
        let batch_records: Vec<_> = (0..205)
            .map(|height| super::TxposBlockRecord {
                block_hash: headers[height].hash().to_byte_array(),
                positions: &batch_positions[height],
            })
            .collect();
        store.append_txpos(&batch_records).unwrap();
        store.flush_txpos().unwrap();
        assert!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxposDir).unwrap()
                >= 2 * super::SECTOR_SIZE as u64
        );
        assert!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxposMeta).unwrap()
                >= 2 * super::SECTOR_SIZE as u64
        );

        let b205_positions: Vec<_> = (0..35_000u32)
            .map(|i| crate::txindex::TxPos {
                block_height: 205,
                offset: 82 + i * 100,
                len: 100,
            })
            .collect();
        store
            .append_txpos(&[super::TxposBlockRecord {
                block_hash: headers[205].hash().to_byte_array(),
                positions: &b205_positions,
            }])
            .unwrap();
        store.flush_txpos().unwrap();
        assert!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxposDir).unwrap()
                >= 3 * super::SECTOR_SIZE as u64
        );
        assert!(store.txpos.flushed_chunk_count() > 3 * (super::TXPOS_DIR_PER_SECTOR as u64));
        assert_eq!(store.read_tx_pos(0).unwrap(), batch_positions[0][0]);
        let dir1_tx = (super::TXPOS_DIR_PER_SECTOR as u64) * 64;
        let dir2_tx = (2 * super::TXPOS_DIR_PER_SECTOR as u64) * 64;
        let dir_tail_tx = (3 * super::TXPOS_DIR_PER_SECTOR as u64) * 64;
        assert!(store.read_tx_pos(dir1_tx).unwrap().block_height > 0);
        assert!(store.read_tx_pos(dir2_tx).unwrap().block_height > 0);
        assert_eq!(store.read_tx_pos(dir_tail_tx).unwrap().block_height, 205);

        let txid_keys_205: Vec<[crate::txindex::TxidKey; 1]> = (0..205u64)
            .map(|h| {
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&(h + 1).to_le_bytes());
                [crate::txindex::TxidKey::new(
                    prefix,
                    crate::txindex::TxNum::new(h).unwrap(),
                )]
            })
            .collect();
        let txid_records_205: Vec<_> = (0..205)
            .map(|h| super::TxidBlockRecord {
                block_hash: headers[h].hash().to_byte_array(),
                keys: &txid_keys_205[h],
            })
            .collect();
        store.append_txid(&txid_records_205).unwrap();
        store.flush_txid().unwrap();

        let mut extra_disk = shared.disk().reboot();
        let req_txpos_data = extra_disk.durable_bytes(super::FileId::TxposData).len();
        let req_txpos_dir = extra_disk.durable_bytes(super::FileId::TxposDir).len();
        let req_txpos_meta = extra_disk.durable_bytes(super::FileId::TxposMeta).len();
        let req_txid_meta = extra_disk.durable_bytes(super::FileId::TxidMeta).len();
        for file in [
            super::FileId::TxposData,
            super::FileId::TxposDir,
            super::FileId::TxposMeta,
            super::FileId::TxidMeta,
        ] {
            let bytes = extra_disk.durable_bytes_mut(file);
            bytes.resize(bytes.len() + super::SECTOR_SIZE, 0xee);
        }
        let extra_shared = super::test_support::SharedSimStorage::new(extra_disk);
        let (reopened_extra, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(extra_shared.clone()),
            network,
            64,
        )
        .unwrap();
        assert_eq!(
            super::Storage::file_bytes(reopened_extra.storage(), super::FileId::TxposData).unwrap()
                as usize,
            req_txpos_data
        );
        assert_eq!(
            super::Storage::file_bytes(reopened_extra.storage(), super::FileId::TxposDir).unwrap()
                as usize,
            req_txpos_dir
        );
        assert_eq!(
            super::Storage::file_bytes(reopened_extra.storage(), super::FileId::TxposMeta).unwrap()
                as usize,
            req_txpos_meta
        );
        assert_eq!(
            super::Storage::file_bytes(reopened_extra.storage(), super::FileId::TxidMeta).unwrap()
                as usize,
            req_txid_meta
        );

        let mut bad_data_digest_storage =
            super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let mut active_sb = (0..super::SUPERBLOCK_COPIES_COUNT as u32)
            .filter_map(|copy| {
                match super::read_superblock_copy(&bad_data_digest_storage, network, copy).ok()? {
                    super::DecodedSuperblock::Valid(sb) => Some(*sb),
                    _ => None,
                }
            })
            .max_by_key(super::Superblock::sequence)
            .unwrap();
        if let super::TxposCursor::Populated(ref mut cursor) = active_sb.txpos {
            cursor.data_last_digest[0] ^= 1;
        }
        active_sb.state = super::SuperblockState::Clean {
            sequence: active_sb.sequence().next().unwrap(),
        };
        super::write_superblock_slot(&mut bad_data_digest_storage, network, &active_sb).unwrap();
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(
                    bad_data_digest_storage.disk().reboot(),
                )),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(
                super::CorruptReason::TxposDataSector
            ))
        ));

        let (mut exact_100_store, exact_100_shared) = open_with_blocks(100);
        let pos_100: Vec<[crate::txindex::TxPos; 1]> = (0..100u32)
            .map(|h| {
                [crate::txindex::TxPos {
                    block_height: h,
                    offset: 82,
                    len: 100,
                }]
            })
            .collect();
        let txpos_100_recs: Vec<_> = (0..100)
            .map(|h| super::TxposBlockRecord {
                block_hash: headers[h].hash().to_byte_array(),
                positions: &pos_100[h],
            })
            .collect();
        exact_100_store.append_txpos(&txpos_100_recs).unwrap();
        exact_100_store.flush_txpos().unwrap();
        exact_100_store
            .append_txid(&txid_records_205[..100])
            .unwrap();
        exact_100_store.flush_txid().unwrap();

        let mut bad_tip_storage =
            super::test_support::SharedSimStorage::new(exact_100_shared.disk().reboot());
        let mut sb_100 = (0..super::SUPERBLOCK_COPIES_COUNT as u32)
            .filter_map(|copy| {
                match super::read_superblock_copy(&bad_tip_storage, network, copy).ok()? {
                    super::DecodedSuperblock::Valid(sb) => Some(*sb),
                    _ => None,
                }
            })
            .max_by_key(super::Superblock::sequence)
            .unwrap();
        if let super::TxposCursor::Populated(ref mut cursor) = sb_100.txpos {
            cursor.tip_block_hash[0] ^= 1;
        }
        sb_100.state = super::SuperblockState::Clean {
            sequence: sb_100.sequence().next().unwrap(),
        };
        super::write_superblock_slot(&mut bad_tip_storage, network, &sb_100).unwrap();
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(
                    bad_tip_storage.disk().reboot(),
                )),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(
                super::CorruptReason::TxposMetaSector
            ))
        ));

        let mut bad_tx_count_storage =
            super::test_support::SharedSimStorage::new(exact_100_shared.disk().reboot());
        let mut sb_100_tx = (0..super::SUPERBLOCK_COPIES_COUNT as u32)
            .filter_map(|copy| {
                match super::read_superblock_copy(&bad_tx_count_storage, network, copy).ok()? {
                    super::DecodedSuperblock::Valid(sb) => Some(*sb),
                    _ => None,
                }
            })
            .max_by_key(super::Superblock::sequence)
            .unwrap();
        if let super::TxidCursor::Populated(ref mut cursor) = sb_100_tx.txid {
            cursor.tx_count = std::num::NonZeroU64::new(101).unwrap();
        }
        sb_100_tx.state = super::SuperblockState::Clean {
            sequence: sb_100_tx.sequence().next().unwrap(),
        };
        super::write_superblock_slot(&mut bad_tx_count_storage, network, &sb_100_tx).unwrap();
        assert!(matches!(
            super::HeaderStore::open_with_segment_limit(
                Box::new(super::test_support::SharedSimStorage::new(
                    bad_tx_count_storage.disk().reboot(),
                )),
                network,
                64,
            ),
            Err(super::OpenError::Corrupt(
                super::CorruptReason::TxidMetaSector
            ))
        ));

        store
            .append_txpos(&[super::TxposBlockRecord {
                block_hash: headers[206].hash().to_byte_array(),
                positions: &[crate::txindex::TxPos {
                    block_height: 206,
                    offset: 82,
                    len: 100,
                }],
            }])
            .unwrap();
        shared.disk().clear_trace();
        store.truncate_txpos_to(206).unwrap();
        assert!(!shared.disk().ops().iter().any(|op| matches!(
            op,
            super::test_support::RecordedOp::Truncate {
                file: super::FileId::TxposMeta | super::FileId::TxposDir | super::FileId::TxposData,
                ..
            }
        )));

        store.truncate_txpos_to(110).unwrap();
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxposDir).unwrap(),
            super::SECTOR_SIZE as u64
        );
        let (reopened_110, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(reopened_110.txpos_count(), 110);

        store.truncate_txpos_to(0).unwrap();
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxposDir).unwrap(),
            0
        );
    }

    #[test]
    fn block_read_plan_defers_metadata_io_and_rejects_reused_sectors() {
        let network = crate::chainparams::Network::Regtest;
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        let headers = regtest_chain_headers(super::BLOCK_METAS_PER_SECTOR + 1);
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let mut records = [super::BlockRecord {
            raw_block: &[0x11; 128],
            raw_undo: &[0x33; 64],
            tx_count: 1,
            out_count: 1,
        }; super::BLOCK_METAS_PER_SECTOR + 1];
        store.append_blocks(&records).unwrap();

        let first = std::num::NonZeroUsize::MIN;
        let last = std::num::NonZeroUsize::new(records.len()).unwrap();
        shared
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::PermissionDenied);
        let full = store.block_read_plan(first);
        let tail = store.block_read_plan(last);
        let super::ReadBlockError::Io(error) = full.read().unwrap_err() else {
            panic!("expected metadata read error");
        };
        assert_eq!(error.file, super::FileId::BlockMeta);
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        shared
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::UnexpectedEof);
        assert_eq!(full.read(), Err(super::ReadBlockError::Corrupt));
        assert_eq!(full.read().unwrap(), records[0].raw_block);
        assert_eq!(tail.read().unwrap(), records[0].raw_block);

        store.truncate_blocks_to(0).unwrap();
        records[0].raw_block = &[0x22; 128];
        records[last.get() - 1].raw_block = &[0x44; 128];
        store.append_blocks(&records).unwrap();
        assert_eq!(full.read(), Err(super::ReadBlockError::Corrupt));
        assert_eq!(tail.read(), Err(super::ReadBlockError::Corrupt));
        assert_eq!(
            store.block_read_plan(first).read().unwrap(),
            records[0].raw_block
        );
        assert_eq!(
            store.block_read_plan(last).read().unwrap(),
            records[last.get() - 1].raw_block
        );
    }

    #[test]
    fn posix_sector_reader_and_stored_block_read_plan_cover_all_sources_and_errors() {
        let network = crate::chainparams::Network::Regtest;
        let dir = std::env::temp_dir().join(format!(
            "elo-sector-reader-plan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let storage = super::PosixStorage::open(&dir).unwrap();
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(storage), network, 128).unwrap();

        let total_blocks = super::BLOCK_METAS_PER_SECTOR * 2 + 4;
        let headers = regtest_chain_headers(total_blocks);
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();

        let mut expected_blocks = Vec::with_capacity(total_blocks);
        for (height, header) in headers.iter().enumerate().skip(1) {
            let mut raw = header.to_bytes().to_vec();
            raw.extend_from_slice(&u32::try_from(height).unwrap().to_le_bytes());
            if height == total_blocks {
                raw.resize(super::IO_CHUNK_SECTORS_MAX * super::SECTOR_SIZE + 17, 0xa5);
            }
            expected_blocks.push(raw);
        }
        let undo = vec![0x42_u8; 90];
        let committed_records: Vec<super::BlockRecord<'_>> = expected_blocks[..total_blocks - 1]
            .iter()
            .map(|raw| super::BlockRecord {
                raw_block: raw,
                raw_undo: &undo,
                tx_count: 1,
                out_count: 1,
            })
            .collect();
        store.append_blocks(&committed_records).unwrap();
        store
            .stage_blocks(&[super::BlockRecord {
                raw_block: &expected_blocks[total_blocks - 1],
                raw_undo: &undo,
                tx_count: 1,
                out_count: 1,
            }])
            .unwrap();

        for height in [
            1,
            super::BLOCK_METAS_PER_SECTOR,
            super::BLOCK_METAS_PER_SECTOR + 1,
            super::BLOCK_METAS_PER_SECTOR * 2,
            super::BLOCK_METAS_PER_SECTOR * 2 + 1,
            total_blocks - 1,
            total_blocks,
        ] {
            let nz = std::num::NonZeroUsize::new(height).unwrap();
            let plan = store.block_read_plan(nz);
            assert_eq!(plan.read().unwrap(), expected_blocks[height - 1]);
            assert_eq!(store.read_block(nz).unwrap(), expected_blocks[height - 1]);
        }

        let reader = store.storage().block_sector_reader();
        let mut meta = store.block_meta(std::num::NonZeroUsize::MIN).unwrap();
        meta.blk_segment = 99;
        assert!(matches!(
            reader.read_block_payload(&meta),
            Err(super::ReadBlockError::Corrupt)
        ));

        let loop_path = dir
            .join(super::SegmentKind::Block.dir_name())
            .join(super::SegmentKind::Block.file_name(98));
        std::os::unix::fs::symlink(loop_path.file_name().unwrap(), &loop_path).unwrap();
        meta.blk_segment = 98;
        assert!(matches!(
            reader.read_block_payload(&meta),
            Err(super::ReadBlockError::Io(_))
        ));

        let sector_0_plan = store.block_read_plan(std::num::NonZeroUsize::new(1).unwrap());
        let sector_1_plan = store.block_read_plan(
            std::num::NonZeroUsize::new(super::BLOCK_METAS_PER_SECTOR + 1).unwrap(),
        );
        let tail_plan = store.block_read_plan(
            std::num::NonZeroUsize::new(super::BLOCK_METAS_PER_SECTOR * 2 + 1).unwrap(),
        );

        let mut corrupt_meta = [super::Sector::ZERO; 1];
        store
            .storage()
            .read_sectors(super::FileId::BlockMeta, 0, &mut corrupt_meta)
            .unwrap();
        corrupt_meta[0].0[0] ^= 0xff;
        store
            .storage_mut()
            .write_sectors(super::FileId::BlockMeta, 0, &corrupt_meta)
            .unwrap();
        assert!(matches!(
            sector_0_plan.read(),
            Err(super::ReadBlockError::Corrupt)
        ));
        assert_eq!(
            sector_1_plan.read().unwrap(),
            expected_blocks[super::BLOCK_METAS_PER_SECTOR]
        );

        corrupt_meta[0].0[0] ^= 0xff;
        store
            .storage_mut()
            .write_sectors(super::FileId::BlockMeta, 0, &corrupt_meta)
            .unwrap();
        assert_eq!(sector_0_plan.read().unwrap(), expected_blocks[0]);

        let mut corrupt_blk = [super::Sector::ZERO; 1];
        store
            .storage()
            .read_sectors(super::FileId::BlockSegment(0), 0, &mut corrupt_blk)
            .unwrap();
        corrupt_blk[0].0[0] ^= 0xff;
        store
            .storage_mut()
            .write_sectors(super::FileId::BlockSegment(0), 0, &corrupt_blk)
            .unwrap();
        assert!(matches!(
            sector_0_plan.read(),
            Err(super::ReadBlockError::Corrupt)
        ));
        assert_eq!(
            tail_plan.read().unwrap(),
            expected_blocks[super::BLOCK_METAS_PER_SECTOR * 2]
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn discard_staged_blocks_to_increments_reorg_epoch_only_when_shrinking() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(4);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(shared), network, 2).unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();

        let (b1, u1) = (synthetic_payload(1, 300), synthetic_payload(51, 90));
        let (b2, u2) = (synthetic_payload(2, 300), synthetic_payload(52, 90));
        store
            .stage_blocks(&[
                super::BlockRecord {
                    raw_block: &b1,
                    raw_undo: &u1,
                    tx_count: 1,
                    out_count: 1,
                },
                super::BlockRecord {
                    raw_block: &b2,
                    raw_undo: &u2,
                    tx_count: 1,
                    out_count: 1,
                },
            ])
            .unwrap();
        assert_eq!(store.staged_blocks_height(), 2);

        let epoch0 = store.reorg_epoch();
        store.discard_staged_blocks_to(2);
        assert_eq!(store.reorg_epoch(), epoch0);
        assert_eq!(store.staged_blocks_height(), 2);

        store.discard_staged_blocks_to(1);
        assert_eq!(store.reorg_epoch(), epoch0.wrapping_add(1));
        assert_eq!(store.staged_blocks_height(), 1);
    }

    #[test]
    fn txid_write_buffer_defers_disk_writes_and_handles_reorgs_budget_and_rollback() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(39);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(shared.clone()), network, 64)
                .unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let dummy_block = synthetic_payload(9, 180);
        let dummy_undo = synthetic_payload(10, 64);
        let block_records: Vec<_> = (1..=39)
            .map(|_| super::BlockRecord {
                raw_block: &dummy_block,
                raw_undo: &dummy_undo,
                tx_count: 2,
                out_count: 1,
            })
            .collect();
        store.append_blocks(&block_records).unwrap();

        let mut next_tx_num = 0u64;
        let mut hashes = Vec::new();
        let mut key_storage: Vec<Vec<crate::txindex::TxidKey>> = Vec::new();
        for (height, header) in headers.iter().enumerate().take(40) {
            hashes.push(header.hash().to_byte_array());
            let count = if height == 0 { 1 } else { 2 };
            let mut keys = Vec::with_capacity(count);
            for slot in 0..count {
                let mut prefix = [0u8; crate::txindex::TXID_PREFIX_BYTES];
                prefix.copy_from_slice(&((height as u64 + 1) * 100 + slot as u64).to_le_bytes());
                keys.push(crate::txindex::TxidKey::new(
                    prefix,
                    crate::txindex::TxNum::new(next_tx_num).unwrap(),
                ));
                next_tx_num += 1;
            }
            key_storage.push(keys);
        }

        store.set_txid_buffer_keys_budget(20);
        shared.disk().clear_trace();

        for height in 0..8 {
            store
                .append_txid(&[super::TxidBlockRecord {
                    block_hash: hashes[height],
                    keys: &key_storage[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxidGrid).unwrap(),
            0
        );
        assert_eq!(
            super::Storage::file_bytes(store.storage(), super::FileId::TxidMeta).unwrap(),
            0
        );
        assert_eq!(store.txid_count(), 8);
        assert_eq!(
            store.txid_tip(),
            Some(super::TxIndexTip {
                height: 7,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(hashes[7]),
                tx_count: 15,
            })
        );
        for height in 0..8 {
            assert_eq!(store.txid_meta(height).unwrap().block_hash, hashes[height]);
            for key in &key_storage[height] {
                assert_eq!(
                    store.find_txid_candidates(key.prefix()).unwrap(),
                    vec![key.tx_num()]
                );
            }
        }

        store.truncate_txid_to(5).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txid_count(), 5);
        assert_eq!(
            store.txid_tip(),
            Some(super::TxIndexTip {
                height: 4,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(hashes[4]),
                tx_count: 9,
            })
        );
        assert!(
            store
                .find_txid_candidates(key_storage[5][0].prefix())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .find_txid_candidates(key_storage[4][1].prefix())
                .unwrap(),
            vec![key_storage[4][1].tx_num()]
        );

        store.truncate_txid_to(0).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txid_count(), 0);
        assert_eq!(store.txid_tip(), None);

        for height in 0..10 {
            store
                .append_txid(&[super::TxidBlockRecord {
                    block_hash: hashes[height],
                    keys: &key_storage[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txid_count(), 10);

        store
            .append_txid(&[super::TxidBlockRecord {
                block_hash: hashes[10],
                keys: &key_storage[10],
            }])
            .unwrap();
        assert!(!shared.disk().ops().is_empty());
        assert!(super::Storage::file_bytes(store.storage(), super::FileId::TxidGrid).unwrap() > 0);
        assert_eq!(store.txid_count(), 11);

        let (reopened_11, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(reopened_11.txid_count(), 11);
        for height in 0..11 {
            assert_eq!(
                reopened_11.txid_meta(height).unwrap().block_hash,
                hashes[height]
            );
            for key in &key_storage[height] {
                assert_eq!(
                    reopened_11.find_txid_candidates(key.prefix()).unwrap(),
                    vec![key.tx_num()]
                );
            }
        }

        shared.disk().clear_trace();
        for height in 11..15 {
            store
                .append_txid(&[super::TxidBlockRecord {
                    block_hash: hashes[height],
                    keys: &key_storage[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txid_count(), 15);
        assert_eq!(
            store
                .find_txid_candidates(key_storage[14][1].prefix())
                .unwrap(),
            vec![key_storage[14][1].tx_num()]
        );

        store.truncate_txid_to(13).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txid_count(), 13);
        assert!(
            store
                .find_txid_candidates(key_storage[13][0].prefix())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .find_txid_candidates(key_storage[12][1].prefix())
                .unwrap(),
            vec![key_storage[12][1].tx_num()]
        );

        store.truncate_txid_to(11).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txid_count(), 11);

        for height in 11..14 {
            store
                .append_txid(&[super::TxidBlockRecord {
                    block_hash: hashes[height],
                    keys: &key_storage[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txid_count(), 14);

        shared.disk().set_fail_at(0, std::io::ErrorKind::Other);
        assert!(store.flush_txid().is_err());
        shared.disk().clear_fail();
        assert!(!store.needs_recovery());
        assert_eq!(store.txid_count(), 14);
        assert_eq!(
            store
                .find_txid_candidates(key_storage[13][1].prefix())
                .unwrap(),
            vec![key_storage[13][1].tx_num()]
        );

        shared.disk().set_fail_at(0, std::io::ErrorKind::Other);
        assert!(store.truncate_txid_to(8).is_err());
        shared.disk().clear_fail();
        assert!(!store.needs_recovery());
        assert_eq!(store.txid_count(), 14);
        assert_eq!(
            store
                .find_txid_candidates(key_storage[13][1].prefix())
                .unwrap(),
            vec![key_storage[13][1].tx_num()]
        );

        store.truncate_txid_to(8).unwrap();
        assert_eq!(store.txid_count(), 8);
        assert!(
            store
                .find_txid_candidates(key_storage[8][0].prefix())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .find_txid_candidates(key_storage[7][1].prefix())
                .unwrap(),
            vec![key_storage[7][1].tx_num()]
        );

        for height in 8..11 {
            store
                .append_txid(&[super::TxidBlockRecord {
                    block_hash: hashes[height],
                    keys: &key_storage[height],
                }])
                .unwrap();
        }
        let probe_shared = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let (mut probe_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(probe_shared.clone()),
            network,
            64,
        )
        .unwrap();
        for height in 8..11 {
            probe_store
                .append_txid(&[super::TxidBlockRecord {
                    block_hash: hashes[height],
                    keys: &key_storage[height],
                }])
                .unwrap();
        }
        probe_shared.disk().clear_trace();
        probe_store.flush_txid().unwrap();
        let sb_write_op = probe_shared
            .disk()
            .ops()
            .iter()
            .position(|op| {
                matches!(
                    op,
                    super::test_support::RecordedOp::Write {
                        file: super::FileId::Superblock,
                        ..
                    }
                )
            })
            .unwrap();
        shared.disk().clear_trace();
        shared
            .disk()
            .set_fail_at(sb_write_op, std::io::ErrorKind::Other);
        assert!(store.flush_txid().is_err());
        assert!(store.needs_recovery());
        assert_eq!(
            store.find_txid_candidates(key_storage[0][0].prefix()),
            Err(super::ReadBlockError::Io(
                super::StorageError::needs_recovery()
            ))
        );

        let append_sb_shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut append_sb_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(append_sb_shared.clone()),
            network,
            64,
        )
        .unwrap();
        append_sb_store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        append_sb_store.append_blocks(&block_records).unwrap();
        append_sb_store.set_txid_buffer_keys_budget(3);
        append_sb_store
            .append_txid(&[super::TxidBlockRecord {
                block_hash: hashes[0],
                keys: &key_storage[0],
            }])
            .unwrap();
        let expected_tip_before_fail = append_sb_store.txid_tip();
        assert_eq!(append_sb_store.txid_count(), 1);

        let append_probe_shared =
            super::test_support::SharedSimStorage::new(append_sb_shared.disk().reboot());
        let (mut append_probe_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(append_probe_shared.clone()),
            network,
            64,
        )
        .unwrap();
        append_probe_store.set_txid_buffer_keys_budget(3);
        append_probe_store
            .append_txid(&[super::TxidBlockRecord {
                block_hash: hashes[0],
                keys: &key_storage[0],
            }])
            .unwrap();
        append_probe_shared.disk().clear_trace();
        append_probe_store
            .append_txid(&[super::TxidBlockRecord {
                block_hash: hashes[1],
                keys: &key_storage[1],
            }])
            .unwrap();
        let append_sb_write_op = append_probe_shared
            .disk()
            .ops()
            .iter()
            .position(|op| {
                matches!(
                    op,
                    super::test_support::RecordedOp::Write {
                        file: super::FileId::Superblock,
                        ..
                    }
                )
            })
            .unwrap();
        append_sb_shared.disk().clear_trace();
        append_sb_shared
            .disk()
            .set_fail_at(append_sb_write_op, std::io::ErrorKind::Other);
        assert!(
            append_sb_store
                .append_txid(&[super::TxidBlockRecord {
                    block_hash: hashes[1],
                    keys: &key_storage[1],
                }])
                .is_err()
        );
        assert!(append_sb_store.needs_recovery());
        assert_eq!(append_sb_store.txid_count(), 1);
        assert_eq!(append_sb_store.txid_tip(), expected_tip_before_fail);

        let collision_shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut collision_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(collision_shared.clone()),
            network,
            64,
        )
        .unwrap();
        collision_store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        collision_store.append_blocks(&block_records).unwrap();
        let shared_prefix = [0x42; crate::txindex::TXID_PREFIX_BYTES];
        let lower_prefix = [0x41; crate::txindex::TXID_PREFIX_BYTES];
        let higher_prefix = [0x43; crate::txindex::TXID_PREFIX_BYTES];
        let b0 = [crate::txindex::TxidKey::new(
            shared_prefix,
            crate::txindex::TxNum::new(0).unwrap(),
        )];
        let b1 = [
            crate::txindex::TxidKey::new(lower_prefix, crate::txindex::TxNum::new(1).unwrap()),
            crate::txindex::TxidKey::new(shared_prefix, crate::txindex::TxNum::new(2).unwrap()),
        ];
        let b2 = [
            crate::txindex::TxidKey::new(higher_prefix, crate::txindex::TxNum::new(3).unwrap()),
            crate::txindex::TxidKey::new(shared_prefix, crate::txindex::TxNum::new(4).unwrap()),
        ];
        collision_store
            .append_txid(&[super::TxidBlockRecord {
                block_hash: hashes[0],
                keys: &b0,
            }])
            .unwrap();
        collision_store.flush_txid().unwrap();
        collision_store
            .append_txid(&[
                super::TxidBlockRecord {
                    block_hash: hashes[1],
                    keys: &b1,
                },
                super::TxidBlockRecord {
                    block_hash: hashes[2],
                    keys: &b2,
                },
            ])
            .unwrap();
        assert_eq!(
            collision_store.find_txid_candidates(shared_prefix).unwrap(),
            vec![
                crate::txindex::TxNum::new(0).unwrap(),
                crate::txindex::TxNum::new(2).unwrap(),
                crate::txindex::TxNum::new(4).unwrap(),
            ]
        );
        assert_eq!(
            collision_store.find_txid_candidates(lower_prefix).unwrap(),
            vec![crate::txindex::TxNum::new(1).unwrap()]
        );
        assert_eq!(
            collision_store.find_txid_candidates(higher_prefix).unwrap(),
            vec![crate::txindex::TxNum::new(3).unwrap()]
        );
        collision_store.truncate_txid_to(2).unwrap();
        assert_eq!(
            collision_store.find_txid_candidates(shared_prefix).unwrap(),
            vec![
                crate::txindex::TxNum::new(0).unwrap(),
                crate::txindex::TxNum::new(2).unwrap(),
            ]
        );
        assert!(
            collision_store
                .find_txid_candidates(higher_prefix)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn txid_write_buffer_tip_benchmark_reduces_write_amplification_and_fsyncs() {
        let network = crate::chainparams::Network::Regtest;
        let l1_seed_blocks = 20usize;
        let tip_blocks = 200usize;
        let total_blocks = l1_seed_blocks + tip_blocks;
        let txs_per_block = 50usize;
        let headers = regtest_chain_headers(total_blocks - 1);
        let seed_shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut seed_store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(seed_shared.clone()), network, 64)
                .unwrap();
        seed_store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let dummy_block = synthetic_payload(11, 180);
        let dummy_undo = synthetic_payload(12, 64);
        let block_records: Vec<_> = (1..total_blocks)
            .map(|_| super::BlockRecord {
                raw_block: &dummy_block,
                raw_undo: &dummy_undo,
                tx_count: txs_per_block as u32,
                out_count: 1,
            })
            .collect();
        seed_store.append_blocks(&block_records).unwrap();

        let mut next_tx_num = 0u64;
        let mut hashes = Vec::with_capacity(total_blocks);
        let mut key_storage: Vec<Vec<crate::txindex::TxidKey>> = Vec::with_capacity(total_blocks);
        for (height, header) in headers.iter().enumerate() {
            hashes.push(header.hash().to_byte_array());
            let count = if height == 0 { 1 } else { txs_per_block };
            let mut keys = Vec::with_capacity(count);
            for slot in 0..count {
                let mixed = ((height as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
                    ^ ((slot as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9))
                    ^ 0x94d0_49bb_1331_11eb;
                keys.push(crate::txindex::TxidKey::new(
                    mixed.to_le_bytes(),
                    crate::txindex::TxNum::new(next_tx_num).unwrap(),
                ));
                next_tx_num += 1;
            }
            key_storage.push(keys);
        }

        for chunk in (0..l1_seed_blocks).collect::<Vec<_>>().chunks(5) {
            let batch: Vec<_> = chunk
                .iter()
                .map(|&height| super::TxidBlockRecord {
                    block_hash: hashes[height],
                    keys: &key_storage[height],
                })
                .collect();
            seed_store.append_txid(&batch).unwrap();
            seed_store.flush_txid().unwrap();
        }
        assert_eq!(seed_store.txid_count(), l1_seed_blocks);

        let measure_ops = |ops: &[super::test_support::RecordedOp]| -> (u64, u64, usize, usize) {
            let mut grid_bytes = 0u64;
            let mut total_bytes = 0u64;
            let mut superblock_syncs = 0usize;
            let mut total_syncs = 0usize;
            for op in ops {
                match op {
                    super::test_support::RecordedOp::Write { file, data, .. } => {
                        let bytes = (data.len() * super::SECTOR_SIZE) as u64;
                        total_bytes += bytes;
                        if *file == super::FileId::TxidGrid {
                            grid_bytes += bytes;
                        }
                    }
                    super::test_support::RecordedOp::Sync { file } => {
                        total_syncs += 1;
                        if *file == super::FileId::Superblock {
                            superblock_syncs += 1;
                        }
                    }
                    _ => {}
                }
            }
            (grid_bytes, total_bytes, superblock_syncs, total_syncs)
        };

        let baseline_shared =
            super::test_support::SharedSimStorage::new(seed_shared.disk().reboot());
        let (mut baseline_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(baseline_shared.clone()),
            network,
            64,
        )
        .unwrap();
        baseline_store.set_txid_buffer_keys_budget(1);
        baseline_shared.disk().clear_trace();
        for height in l1_seed_blocks..total_blocks {
            baseline_store
                .append_txid(&[super::TxidBlockRecord {
                    block_hash: hashes[height],
                    keys: &key_storage[height],
                }])
                .unwrap();
        }
        let (baseline_grid_bytes, baseline_total_bytes, baseline_sb_syncs, baseline_total_syncs) =
            measure_ops(baseline_shared.disk().ops());

        let buffered_shared =
            super::test_support::SharedSimStorage::new(seed_shared.disk().reboot());
        let (mut buffered_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(buffered_shared.clone()),
            network,
            64,
        )
        .unwrap();
        buffered_shared.disk().clear_trace();
        for height in l1_seed_blocks..total_blocks {
            buffered_store
                .append_txid(&[super::TxidBlockRecord {
                    block_hash: hashes[height],
                    keys: &key_storage[height],
                }])
                .unwrap();
        }
        assert!(buffered_shared.disk().ops().is_empty());
        buffered_store.flush_txid().unwrap();
        let (buffered_grid_bytes, buffered_total_bytes, buffered_sb_syncs, buffered_total_syncs) =
            measure_ops(buffered_shared.disk().ops());

        assert!(baseline_grid_bytes > 0);
        assert!(buffered_grid_bytes > 0);
        assert!(buffered_grid_bytes * 10 <= baseline_grid_bytes);
        assert!(buffered_total_bytes * 10 <= baseline_total_bytes);
        assert!(buffered_sb_syncs * 10 <= baseline_sb_syncs);
        assert!(buffered_total_syncs * 10 <= baseline_total_syncs);

        let (reopened, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                buffered_shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(reopened.txid_count(), total_blocks);
        for height in [l1_seed_blocks, total_blocks - 1] {
            let key = key_storage[height][0];
            assert!(
                reopened
                    .find_txid_candidates(key.prefix())
                    .unwrap()
                    .contains(&key.tx_num())
            );
        }
    }

    #[test]
    fn filter_write_buffer_defers_disk_writes_and_handles_reorgs_budget_and_rollback() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(39);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(shared.clone()), network, 64)
                .unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let dummy_block = synthetic_payload(13, 180);
        let dummy_undo = synthetic_payload(14, 64);
        let block_records: Vec<_> = (1..=39)
            .map(|_| super::BlockRecord {
                raw_block: &dummy_block,
                raw_undo: &dummy_undo,
                tx_count: 1,
                out_count: 1,
            })
            .collect();
        store.append_blocks(&block_records).unwrap();

        let mut hashes = Vec::with_capacity(40);
        let mut raw_filters = Vec::with_capacity(40);
        let mut filter_hashes = Vec::with_capacity(40);
        let mut filter_headers = Vec::with_capacity(40);
        let mut prev_fhdr = bitcoin_hashes::sha256d::Hash::from_byte_array([0u8; 32]);
        for (height, header) in headers.iter().enumerate().take(40) {
            hashes.push(header.hash().to_byte_array());
            let raw = synthetic_payload((height as u8).wrapping_add(1), 64);
            let fhash = bitcoin_hashes::sha256d::Hash::hash(&raw);
            let fhdr = crate::blockfilter::filter_header(fhash, prev_fhdr);
            prev_fhdr = fhdr;
            raw_filters.push(raw);
            filter_hashes.push(*fhash.as_byte_array());
            filter_headers.push(*fhdr.as_byte_array());
        }

        store.set_filter_buffer_budget(64 * 10, 100);
        shared.disk().clear_trace();

        for height in 0..8 {
            store
                .append_filters(&[super::FilterRecord {
                    block_hash: hashes[height],
                    filter_hash: filter_hashes[height],
                    filter_header: filter_headers[height],
                    raw_filter: &raw_filters[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert!(!store.filter_buffer_is_empty());
        assert_eq!(store.filter_count(), 8);
        assert_eq!(
            store.filter_tip(),
            Some(super::FilterTip {
                height: 7,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(hashes[7]),
                filter_header: bitcoin_hashes::sha256d::Hash::from_byte_array(filter_headers[7]),
            })
        );
        for height in 0..8 {
            let meta = store.filter_meta(height).unwrap();
            assert_eq!(meta.block_hash, hashes[height]);
            assert_eq!(meta.filter_hash, filter_hashes[height]);
            assert_eq!(meta.filter_header, filter_headers[height]);
            let (read_meta, read_bytes) = store.read_filter(height).unwrap();
            assert_eq!(read_meta, meta);
            assert_eq!(read_bytes, raw_filters[height]);
        }

        store.truncate_filters_to(5).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.filter_count(), 5);
        assert_eq!(
            store.filter_tip(),
            Some(super::FilterTip {
                height: 4,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(hashes[4]),
                filter_header: bitcoin_hashes::sha256d::Hash::from_byte_array(filter_headers[4]),
            })
        );
        assert_eq!(store.read_filter(4).unwrap().1, raw_filters[4]);

        store.truncate_filters_to(0).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert!(store.filter_buffer_is_empty());
        assert_eq!(store.filter_count(), 0);
        assert_eq!(store.filter_tip(), None);

        for height in 0..9 {
            store
                .append_filters(&[super::FilterRecord {
                    block_hash: hashes[height],
                    filter_hash: filter_hashes[height],
                    filter_header: filter_headers[height],
                    raw_filter: &raw_filters[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.filter_count(), 9);

        store
            .append_filters(&[super::FilterRecord {
                block_hash: hashes[9],
                filter_hash: filter_hashes[9],
                filter_header: filter_headers[9],
                raw_filter: &raw_filters[9],
            }])
            .unwrap();
        assert!(store.filter_buffer_is_empty());
        assert_eq!(store.filter_count(), 10);
        let sb_syncs = shared
            .disk()
            .ops()
            .iter()
            .filter(|op| {
                matches!(
                    op,
                    super::test_support::RecordedOp::Sync {
                        file: super::FileId::Superblock
                    }
                )
            })
            .count();
        assert_eq!(sb_syncs, super::SUPERBLOCK_MIRRORS_COUNT);

        let (reopened_10, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(reopened_10.filter_count(), 10);
        for height in 0..10 {
            let (meta, bytes) = reopened_10.read_filter(height).unwrap();
            assert_eq!(meta.block_hash, hashes[height]);
            assert_eq!(meta.filter_header, filter_headers[height]);
            assert_eq!(bytes, raw_filters[height]);
        }

        shared.disk().clear_trace();
        for height in 10..15 {
            store
                .append_filters(&[super::FilterRecord {
                    block_hash: hashes[height],
                    filter_hash: filter_hashes[height],
                    filter_header: filter_headers[height],
                    raw_filter: &raw_filters[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.filter_count(), 15);
        assert_eq!(store.read_filter(14).unwrap().1, raw_filters[14]);

        let (crashed_10, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(crashed_10.filter_count(), 10);

        store.truncate_filters_to(12).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.filter_count(), 12);
        assert_eq!(store.read_filter(11).unwrap().1, raw_filters[11]);

        store.truncate_filters_to(10).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert!(store.filter_buffer_is_empty());
        assert_eq!(store.filter_count(), 10);

        for height in 10..14 {
            store
                .append_filters(&[super::FilterRecord {
                    block_hash: hashes[height],
                    filter_hash: filter_hashes[height],
                    filter_header: filter_headers[height],
                    raw_filter: &raw_filters[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.filter_count(), 14);

        store.set_filter_buffer_budget(64 * 100, 5);
        shared.disk().set_fail_at(0, std::io::ErrorKind::Other);
        assert!(
            store
                .append_filters(&[super::FilterRecord {
                    block_hash: hashes[14],
                    filter_hash: filter_hashes[14],
                    filter_header: filter_headers[14],
                    raw_filter: &raw_filters[14],
                }])
                .is_err()
        );
        shared.disk().clear_fail();
        assert!(!store.needs_recovery());
        assert_eq!(store.filter_count(), 14);
        assert_eq!(store.read_filter(13).unwrap().1, raw_filters[13]);

        store.truncate_filters_to(6).unwrap();
        assert!(store.filter_buffer_is_empty());
        assert_eq!(store.filter_count(), 6);
        let (reopened_6, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(reopened_6.filter_count(), 6);
        assert_eq!(reopened_6.read_filter(5).unwrap().1, raw_filters[5]);

        let probe_shared = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let (mut probe_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(probe_shared.clone()),
            network,
            64,
        )
        .unwrap();
        probe_store.set_filter_buffer_budget(64 * 100, 2);
        probe_store
            .append_filters(&[super::FilterRecord {
                block_hash: hashes[6],
                filter_hash: filter_hashes[6],
                filter_header: filter_headers[6],
                raw_filter: &raw_filters[6],
            }])
            .unwrap();
        probe_shared.disk().clear_trace();
        probe_store
            .append_filters(&[super::FilterRecord {
                block_hash: hashes[7],
                filter_hash: filter_hashes[7],
                filter_header: filter_headers[7],
                raw_filter: &raw_filters[7],
            }])
            .unwrap();
        let sb_write_op = probe_shared
            .disk()
            .ops()
            .iter()
            .position(|op| {
                matches!(
                    op,
                    super::test_support::RecordedOp::Write {
                        file: super::FileId::Superblock,
                        ..
                    }
                )
            })
            .unwrap();

        store.set_filter_buffer_budget(64 * 100, 2);
        store
            .append_filters(&[super::FilterRecord {
                block_hash: hashes[6],
                filter_hash: filter_hashes[6],
                filter_header: filter_headers[6],
                raw_filter: &raw_filters[6],
            }])
            .unwrap();
        shared.disk().clear_trace();
        shared
            .disk()
            .set_fail_at(sb_write_op, std::io::ErrorKind::Other);
        assert!(
            store
                .append_filters(&[super::FilterRecord {
                    block_hash: hashes[7],
                    filter_hash: filter_hashes[7],
                    filter_header: filter_headers[7],
                    raw_filter: &raw_filters[7],
                }])
                .is_err()
        );
        shared.disk().clear_fail();
        assert!(store.needs_recovery());
        assert_eq!(store.filter_count(), 7);
    }

    #[test]
    fn txpos_write_buffer_defers_disk_writes_and_handles_reorgs_budget_and_rollback() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(120);
        let shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut store, _) =
            super::HeaderStore::open_with_segment_limit(Box::new(shared.clone()), network, 64)
                .unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let dummy_block = synthetic_payload(15, 180);
        let dummy_undo = synthetic_payload(16, 64);
        let block_records: Vec<_> = (1..=120)
            .map(|_| super::BlockRecord {
                raw_block: &dummy_block,
                raw_undo: &dummy_undo,
                tx_count: 2,
                out_count: 1,
            })
            .collect();
        store.append_blocks(&block_records).unwrap();

        let mut hashes = Vec::with_capacity(121);
        let mut pos_storage: Vec<Vec<crate::txindex::TxPos>> = Vec::with_capacity(121);
        for (height, header) in headers.iter().enumerate().take(121) {
            hashes.push(header.hash().to_byte_array());
            let count = if height == 0 { 1 } else { 2 };
            let mut positions = Vec::with_capacity(count);
            let mut offset = 82u32;
            for slot in 0..count {
                let len = 100 + (slot as u32) * 10;
                positions.push(crate::txindex::TxPos {
                    block_height: height as u32,
                    offset,
                    len,
                });
                offset += len;
            }
            pos_storage.push(positions);
        }

        store.set_txpos_buffer_entries_budget(20);
        shared.disk().clear_trace();

        for height in 0..8 {
            store
                .append_txpos(&[super::TxposBlockRecord {
                    block_hash: hashes[height],
                    positions: &pos_storage[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert!(!store.txpos_buffer_is_empty());
        assert_eq!(store.txpos_count(), 8);
        assert_eq!(
            store.txpos_tip(),
            Some(super::TxIndexTip {
                height: 7,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(hashes[7]),
                tx_count: 15,
            })
        );
        let mut expected_tx_num = 0u64;
        for height in 0..8 {
            let meta = store.txpos_meta(height).unwrap();
            assert_eq!(meta.block_hash, hashes[height]);
            for &pos in &pos_storage[height] {
                assert_eq!(store.read_tx_pos(expected_tx_num).unwrap(), pos);
                expected_tx_num += 1;
            }
            assert_eq!(meta.end_tx_num, expected_tx_num);
        }

        store.truncate_txpos_to(5).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txpos_count(), 5);
        assert_eq!(
            store.txpos_tip(),
            Some(super::TxIndexTip {
                height: 4,
                block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(hashes[4]),
                tx_count: 9,
            })
        );
        assert_eq!(store.read_tx_pos(8).unwrap(), pos_storage[4][1]);

        store.truncate_txpos_to(0).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert!(store.txpos_buffer_is_empty());
        assert_eq!(store.txpos_count(), 0);
        assert_eq!(store.txpos_tip(), None);

        for height in 0..10 {
            store
                .append_txpos(&[super::TxposBlockRecord {
                    block_hash: hashes[height],
                    positions: &pos_storage[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txpos_count(), 10);

        store
            .append_txpos(&[super::TxposBlockRecord {
                block_hash: hashes[10],
                positions: &pos_storage[10],
            }])
            .unwrap();
        assert!(store.txpos_buffer_is_empty());
        assert_eq!(store.txpos_count(), 11);
        let sb_syncs = shared
            .disk()
            .ops()
            .iter()
            .filter(|op| {
                matches!(
                    op,
                    super::test_support::RecordedOp::Sync {
                        file: super::FileId::Superblock
                    }
                )
            })
            .count();
        assert_eq!(sb_syncs, super::SUPERBLOCK_MIRRORS_COUNT);

        let (reopened_11, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(reopened_11.txpos_count(), 11);
        let mut check_tx = 0u64;
        for height in 0..11 {
            assert_eq!(
                reopened_11.txpos_meta(height).unwrap().block_hash,
                hashes[height]
            );
            for &pos in &pos_storage[height] {
                assert_eq!(reopened_11.read_tx_pos(check_tx).unwrap(), pos);
                check_tx += 1;
            }
        }

        shared.disk().clear_trace();
        for height in 11..15 {
            store
                .append_txpos(&[super::TxposBlockRecord {
                    block_hash: hashes[height],
                    positions: &pos_storage[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txpos_count(), 15);
        assert_eq!(store.read_tx_pos(28).unwrap(), pos_storage[14][1]);

        let (crashed_11, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(crashed_11.txpos_count(), 11);

        store.truncate_txpos_to(13).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txpos_count(), 13);
        assert_eq!(store.read_tx_pos(24).unwrap(), pos_storage[12][1]);

        store.truncate_txpos_to(11).unwrap();
        assert!(shared.disk().ops().is_empty());
        assert!(store.txpos_buffer_is_empty());
        assert_eq!(store.txpos_count(), 11);

        store.set_txpos_buffer_entries_budget(250);
        for height in 11..105 {
            store
                .append_txpos(&[super::TxposBlockRecord {
                    block_hash: hashes[height],
                    positions: &pos_storage[height],
                }])
                .unwrap();
        }
        assert!(shared.disk().ops().is_empty());
        assert_eq!(store.txpos_count(), 105);

        store.set_txpos_buffer_entries_budget(190);
        shared.disk().set_fail_at(0, std::io::ErrorKind::Other);
        assert!(
            store
                .append_txpos(&[super::TxposBlockRecord {
                    block_hash: hashes[105],
                    positions: &pos_storage[105],
                }])
                .is_err()
        );
        shared.disk().clear_fail();
        assert!(!store.needs_recovery());
        assert_eq!(store.txpos_count(), 105);
        assert_eq!(store.read_tx_pos(208).unwrap(), pos_storage[104][1]);

        store.truncate_txpos_to(8).unwrap();
        assert!(store.txpos_buffer_is_empty());
        assert_eq!(store.txpos_count(), 8);
        let (reopened_8, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            network,
            64,
        )
        .unwrap();
        assert_eq!(reopened_8.txpos_count(), 8);
        assert_eq!(reopened_8.read_tx_pos(14).unwrap(), pos_storage[7][1]);

        let probe_shared = super::test_support::SharedSimStorage::new(shared.disk().reboot());
        let (mut probe_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(probe_shared.clone()),
            network,
            64,
        )
        .unwrap();
        probe_store.set_txpos_buffer_entries_budget(4);
        probe_store
            .append_txpos(&[super::TxposBlockRecord {
                block_hash: hashes[8],
                positions: &pos_storage[8],
            }])
            .unwrap();
        probe_shared.disk().clear_trace();
        probe_store
            .append_txpos(&[super::TxposBlockRecord {
                block_hash: hashes[9],
                positions: &pos_storage[9],
            }])
            .unwrap();
        let sb_write_op = probe_shared
            .disk()
            .ops()
            .iter()
            .position(|op| {
                matches!(
                    op,
                    super::test_support::RecordedOp::Write {
                        file: super::FileId::Superblock,
                        ..
                    }
                )
            })
            .unwrap();

        store.set_txpos_buffer_entries_budget(4);
        store
            .append_txpos(&[super::TxposBlockRecord {
                block_hash: hashes[8],
                positions: &pos_storage[8],
            }])
            .unwrap();
        shared.disk().clear_trace();
        shared
            .disk()
            .set_fail_at(sb_write_op, std::io::ErrorKind::Other);
        assert!(
            store
                .append_txpos(&[super::TxposBlockRecord {
                    block_hash: hashes[9],
                    positions: &pos_storage[9],
                }])
                .is_err()
        );
        shared.disk().clear_fail();
        assert!(store.needs_recovery());
        assert_eq!(store.txpos_count(), 9);
    }

    #[test]
    fn filter_and_txpos_write_buffer_catchup_benchmark_reduces_sync_barriers() {
        let network = crate::chainparams::Network::Regtest;
        let total_blocks = 4_096usize;
        let batch_size = 64usize;
        let txs_per_block = 4usize;
        let headers = regtest_chain_headers(total_blocks - 1);

        let seed_shared =
            super::test_support::SharedSimStorage::new(super::test_support::SimDisk::new());
        let (mut seed_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(seed_shared.clone()),
            network,
            64 * 1024,
        )
        .unwrap();
        seed_store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();
        let dummy_block = synthetic_payload(17, 180);
        let dummy_undo = synthetic_payload(18, 64);
        for chunk in (1..total_blocks).collect::<Vec<_>>().chunks(512) {
            let records: Vec<_> = chunk
                .iter()
                .map(|_| super::BlockRecord {
                    raw_block: &dummy_block,
                    raw_undo: &dummy_undo,
                    tx_count: txs_per_block as u32,
                    out_count: 1,
                })
                .collect();
            seed_store.append_blocks(&records).unwrap();
        }

        let mut hashes = Vec::with_capacity(total_blocks);
        let mut raw_filters = Vec::with_capacity(total_blocks);
        let mut filter_hashes = Vec::with_capacity(total_blocks);
        let mut filter_headers = Vec::with_capacity(total_blocks);
        let mut pos_storage = Vec::with_capacity(total_blocks);
        let mut prev_fhdr = bitcoin_hashes::sha256d::Hash::from_byte_array([0u8; 32]);
        for (height, header) in headers.iter().enumerate() {
            hashes.push(header.hash().to_byte_array());
            let raw = synthetic_payload((height as u8).wrapping_add(1), 96);
            let fhash = bitcoin_hashes::sha256d::Hash::hash(&raw);
            let fhdr = crate::blockfilter::filter_header(fhash, prev_fhdr);
            prev_fhdr = fhdr;
            raw_filters.push(raw);
            filter_hashes.push(*fhash.as_byte_array());
            filter_headers.push(*fhdr.as_byte_array());

            let count = if height == 0 { 1 } else { txs_per_block };
            let mut positions = Vec::with_capacity(count);
            let mut offset = 82u32;
            for slot in 0..count {
                let len = 120 + (slot as u32) * 8;
                positions.push(crate::txindex::TxPos {
                    block_height: height as u32,
                    offset,
                    len,
                });
                offset += len;
            }
            pos_storage.push(positions);
        }

        let count_syncs = |ops: &[super::test_support::RecordedOp]| -> usize {
            ops.iter()
                .filter(|op| matches!(op, super::test_support::RecordedOp::Sync { .. }))
                .count()
        };

        let baseline_shared =
            super::test_support::SharedSimStorage::new(seed_shared.disk().reboot());
        let (mut baseline_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(baseline_shared.clone()),
            network,
            64 * 1024,
        )
        .unwrap();
        baseline_store.set_filter_buffer_budget(1, 1);
        baseline_store.set_txpos_buffer_entries_budget(1);

        baseline_shared.disk().clear_trace();
        for start in (0..total_blocks).step_by(batch_size) {
            let end = (start + batch_size).min(total_blocks);
            let batch: Vec<_> = (start..end)
                .map(|h| super::FilterRecord {
                    block_hash: hashes[h],
                    filter_hash: filter_hashes[h],
                    filter_header: filter_headers[h],
                    raw_filter: &raw_filters[h],
                })
                .collect();
            baseline_store.append_filters(&batch).unwrap();
        }
        let baseline_filter_syncs = count_syncs(baseline_shared.disk().ops());

        baseline_shared.disk().clear_trace();
        for start in (0..total_blocks).step_by(batch_size) {
            let end = (start + batch_size).min(total_blocks);
            let batch: Vec<_> = (start..end)
                .map(|h| super::TxposBlockRecord {
                    block_hash: hashes[h],
                    positions: &pos_storage[h],
                })
                .collect();
            baseline_store.append_txpos(&batch).unwrap();
        }
        let baseline_txpos_syncs = count_syncs(baseline_shared.disk().ops());

        let buffered_shared =
            super::test_support::SharedSimStorage::new(seed_shared.disk().reboot());
        let (mut buffered_store, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(buffered_shared.clone()),
            network,
            64 * 1024,
        )
        .unwrap();

        buffered_shared.disk().clear_trace();
        for start in (0..total_blocks).step_by(batch_size) {
            let end = (start + batch_size).min(total_blocks);
            let batch: Vec<_> = (start..end)
                .map(|h| super::FilterRecord {
                    block_hash: hashes[h],
                    filter_hash: filter_hashes[h],
                    filter_header: filter_headers[h],
                    raw_filter: &raw_filters[h],
                })
                .collect();
            buffered_store.append_filters(&batch).unwrap();
        }
        assert!(buffered_shared.disk().ops().is_empty());
        buffered_store.flush_filters().unwrap();
        let buffered_filter_syncs = count_syncs(buffered_shared.disk().ops());

        buffered_shared.disk().clear_trace();
        for start in (0..total_blocks).step_by(batch_size) {
            let end = (start + batch_size).min(total_blocks);
            let batch: Vec<_> = (start..end)
                .map(|h| super::TxposBlockRecord {
                    block_hash: hashes[h],
                    positions: &pos_storage[h],
                })
                .collect();
            buffered_store.append_txpos(&batch).unwrap();
        }
        assert!(buffered_shared.disk().ops().is_empty());
        buffered_store.flush_txpos().unwrap();
        let buffered_txpos_syncs = count_syncs(buffered_shared.disk().ops());

        assert!(buffered_filter_syncs > 0);
        assert!(buffered_txpos_syncs > 0);
        assert!(buffered_filter_syncs * 10 <= baseline_filter_syncs);
        assert!(buffered_txpos_syncs * 10 <= baseline_txpos_syncs);

        let (reopened_baseline, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                baseline_shared.disk().reboot(),
            )),
            network,
            64 * 1024,
        )
        .unwrap();
        let (reopened_buffered, _) = super::HeaderStore::open_with_segment_limit(
            Box::new(super::test_support::SharedSimStorage::new(
                buffered_shared.disk().reboot(),
            )),
            network,
            64 * 1024,
        )
        .unwrap();
        assert_eq!(
            reopened_buffered.filter_tip(),
            reopened_baseline.filter_tip()
        );
        assert_eq!(reopened_buffered.txpos_tip(), reopened_baseline.txpos_tip());
        for height in [0, 63, 64, 1024, total_blocks - 1] {
            assert_eq!(
                reopened_buffered.filter_meta(height).unwrap().filter_header,
                reopened_baseline.filter_meta(height).unwrap().filter_header
            );
            assert_eq!(
                reopened_buffered.read_filter(height).unwrap().1,
                reopened_baseline.read_filter(height).unwrap().1
            );
            assert_eq!(
                reopened_buffered.txpos_meta(height).unwrap(),
                reopened_baseline.txpos_meta(height).unwrap()
            );
        }
        let total_txs = reopened_buffered.txpos_tip().unwrap().tx_count;
        for tx_num in [0, 1, 63, 64, total_txs / 2, total_txs - 1] {
            assert_eq!(
                reopened_buffered.read_tx_pos(tx_num).unwrap(),
                reopened_baseline.read_tx_pos(tx_num).unwrap()
            );
        }
    }
}

#[cfg(test)]
use crate::serialize::write_compact_u64;
use crate::serialize::{Decode, Encode, read_compact_u64};
use bitcoin_hashes::HashEngine;

const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);

const RUN_MAGIC: [u8; 4] = *b"ELOR";
const RUN_VERSION: u32 = 1;
const RUN_HEADER_SIZE: usize = 60;
const RUN_WRITE_CHUNK_SECTORS: usize = 16;
const RUN_WRITE_CHUNK_BYTES: usize = RUN_WRITE_CHUNK_SECTORS * crate::storage::SECTOR_SIZE;
const RUN_READ_CHUNK_SECTORS_MAX: usize = 16;
const MERGE_FAN_IN_MAX: usize = 64;
const SECTOR_SIZE_U64: u64 = crate::storage::SECTOR_SIZE as u64;
const SCRIPT_SIZE_MAX_U64: u64 = crate::script::SCRIPT_SIZE_MAX as u64;

pub(crate) const SWIFTSYNC_RUN_MEMORY_BUDGET_MIN: usize = 16 * 1024;
pub(crate) const SWIFTSYNC_RUN_MEMORY_BUDGET_DEFAULT: usize = 64 * 1024 * 1024;
pub(crate) const OUT_NUM_CACHE_TXS_DEFAULT: usize = 2_000_000;
const OUTPUT_COMMITMENT_BYTES: usize = 16;
pub(crate) const OUT_NUM_CACHE_OUTPUTS_MAX: usize = 4_000_000;
const STAGE_BATCH_BYTES_MAX: usize = 4 * 1024 * 1024;
const OUTPOINT_MEM_BYTES: usize = 36;
const COIN_ENCODED_MAX_BYTES: usize = 32
    + size_of::<u32>()
    + crate::coin_compression::VARINT_BYTES_MAX
    + crate::utxo_forest::OUT_NUM_BYTES
    + crate::coin_compression::VARINT_BYTES_MAX
    + crate::coin_compression::VARINT_BYTES_MAX
    + crate::script::SCRIPT_SIZE_MAX;

const LOCAL_BLOCKS_MAGIC: [u8; 4] = *b"ELSB";
const LOCAL_SPENT_MAGIC: [u8; 4] = *b"ELSS";
const LOCAL_FILE_VERSION: u8 = 1;
const LOCAL_FILE_HEADER_SIZE: usize = 9;
const LOCAL_FILE_IO_BUFFER_BYTES: usize = 64 * 1024;

const _: () = assert!(
    RUN_HEADER_SIZE
        == RUN_MAGIC.len()
            + size_of::<u32>()
            + size_of::<u32>()
            + size_of::<u64>()
            + size_of::<u64>()
            + 32
);
const _: () = assert!(RUN_HEADER_SIZE <= crate::storage::SECTOR_SIZE);
const _: () = assert!(SWIFTSYNC_RUN_MEMORY_BUDGET_MIN >= 4 * crate::storage::SECTOR_SIZE);
const _: () = assert!(SWIFTSYNC_RUN_MEMORY_BUDGET_DEFAULT >= SWIFTSYNC_RUN_MEMORY_BUDGET_MIN);
const _: () = assert!(MERGE_FAN_IN_MAX >= 2);
const _: () = assert!(LOCAL_FILE_HEADER_SIZE == LOCAL_BLOCKS_MAGIC.len() + 1 + size_of::<u32>());
const _: () = assert!(LOCAL_FILE_HEADER_SIZE == LOCAL_SPENT_MAGIC.len() + 1 + size_of::<u32>());
const _: () = assert!(OUTPUT_COMMITMENT_BYTES >= 16);
const _: () = assert!(OUTPUT_COMMITMENT_BYTES <= 32);
const _: () = assert!(OUT_NUM_CACHE_OUTPUTS_MAX >= crate::transaction::TX_OUTPUTS_COUNT_MAX);
const _: () = assert!(OUT_NUM_CACHE_OUTPUTS_MAX >= OUT_NUM_CACHE_TXS_DEFAULT);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwiftSyncRecoveryMode {
    RestartFromScratch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwiftSyncIngestConfig {
    pub run_memory_budget: usize,
    pub out_num_cache_txs_max: usize,
    pub recovery_mode: SwiftSyncRecoveryMode,
    #[cfg(any(test, fuzzing))]
    pub(crate) salt_override: Option<crate::swiftsync::SwiftSyncSalt>,
}

impl Default for SwiftSyncIngestConfig {
    fn default() -> SwiftSyncIngestConfig {
        SwiftSyncIngestConfig {
            run_memory_budget: SWIFTSYNC_RUN_MEMORY_BUDGET_DEFAULT,
            out_num_cache_txs_max: OUT_NUM_CACHE_TXS_DEFAULT,
            recovery_mode: SwiftSyncRecoveryMode::RestartFromScratch,
            #[cfg(any(test, fuzzing))]
            salt_override: None,
        }
    }
}

impl SwiftSyncIngestConfig {
    pub fn is_valid(&self) -> bool {
        self.run_memory_budget >= SWIFTSYNC_RUN_MEMORY_BUDGET_MIN && self.out_num_cache_txs_max >= 1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwiftSyncIngestInfo {
    pub height: usize,
    pub tip_hash: bitcoin_hashes::sha256d::Hash,
    pub coins_loaded: u64,
    pub next_out_num: u64,
    pub runs_written: u32,
    pub recovery_mode: SwiftSyncRecoveryMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LocalFileKind {
    Blocks,
    Spent,
}

impl LocalFileKind {
    fn role(self) -> &'static str {
        match self {
            LocalFileKind::Blocks => "blocks",
            LocalFileKind::Spent => "spent",
        }
    }

    fn magic(self) -> [u8; 4] {
        match self {
            LocalFileKind::Blocks => LOCAL_BLOCKS_MAGIC,
            LocalFileKind::Spent => LOCAL_SPENT_MAGIC,
        }
    }
}

#[derive(Debug)]
pub(crate) enum SwiftSyncInputError {
    Io(std::io::Error),
    Hintsfile(crate::swiftsync::HintsfileIoError),
    InvalidMagic {
        file: LocalFileKind,
        magic: [u8; 4],
    },
    UnsupportedVersion {
        file: LocalFileKind,
        version: u8,
    },
    BlockCountMismatch {
        blocks: u32,
        spent: u32,
        hints: u32,
    },
    UnexpectedEnd,
    TrailingData,
    BlockLengthOutOfRange(u32),
    BlockHashMismatch {
        height: u32,
        expected: bitcoin_hashes::sha256d::Hash,
        actual: bitcoin_hashes::sha256d::Hash,
    },
    SpentCountTooLarge(u64),
    NonCanonicalCompactSize,
    Compression(crate::coin_compression::CompressionError),
    CoinCodeOverflow(u64),
    SpentCoin(crate::swiftsync::SpentCoinError),
}

impl std::fmt::Display for SwiftSyncInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SwiftSyncInputError::Io(error) => write!(f, "swiftsync input I/O error: {error}"),
            SwiftSyncInputError::Hintsfile(error) => {
                write!(f, "swiftsync hintsfile error: {error}")
            }
            SwiftSyncInputError::InvalidMagic { file, magic } => {
                let role = file.role();
                let expected = file.magic();
                write!(
                    f,
                    "swiftsync {role} file invalid magic {magic:02x?}, expected {} ({expected:02x?})",
                    expected.escape_ascii()
                )
            }
            SwiftSyncInputError::UnsupportedVersion { file, version } => {
                let role = file.role();
                write!(
                    f,
                    "swiftsync {role} file unsupported version {version}, expected {LOCAL_FILE_VERSION}"
                )
            }
            SwiftSyncInputError::BlockCountMismatch {
                blocks,
                spent,
                hints,
            } => write!(
                f,
                "swiftsync input block counts disagree: blocks={blocks}, spent={spent}, hints={hints}"
            ),
            SwiftSyncInputError::UnexpectedEnd => write!(f, "swiftsync input ended unexpectedly"),
            SwiftSyncInputError::TrailingData => write!(f, "swiftsync input has trailing data"),
            SwiftSyncInputError::BlockLengthOutOfRange(len) => {
                write!(f, "swiftsync input block length {len} is out of range")
            }
            SwiftSyncInputError::BlockHashMismatch {
                height,
                expected,
                actual,
            } => write!(
                f,
                "swiftsync spent coins block hash mismatch at height {height}: expected {}, got {}",
                crate::chain::hash_display(*expected),
                crate::chain::hash_display(*actual),
            ),
            SwiftSyncInputError::SpentCountTooLarge(count) => {
                write!(f, "swiftsync spent coin count {count} exceeds block limit")
            }
            SwiftSyncInputError::NonCanonicalCompactSize => {
                write!(f, "swiftsync input non-canonical compact size")
            }
            SwiftSyncInputError::Compression(error) => {
                write!(f, "swiftsync spent coin compression error: {error}")
            }
            SwiftSyncInputError::CoinCodeOverflow(code) => {
                write!(f, "swiftsync spent coin code {code} exceeds u32::MAX")
            }
            SwiftSyncInputError::SpentCoin(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SwiftSyncInputError {}

impl From<std::io::Error> for SwiftSyncInputError {
    fn from(error: std::io::Error) -> SwiftSyncInputError {
        SwiftSyncInputError::Io(error)
    }
}

impl From<crate::swiftsync::HintsfileIoError> for SwiftSyncInputError {
    fn from(error: crate::swiftsync::HintsfileIoError) -> SwiftSyncInputError {
        SwiftSyncInputError::Hintsfile(error)
    }
}

impl From<crate::coin_compression::CompressionError> for SwiftSyncInputError {
    fn from(error: crate::coin_compression::CompressionError) -> SwiftSyncInputError {
        SwiftSyncInputError::Compression(error)
    }
}

impl From<crate::swiftsync::SpentCoinError> for SwiftSyncInputError {
    fn from(error: crate::swiftsync::SpentCoinError) -> SwiftSyncInputError {
        SwiftSyncInputError::SpentCoin(error)
    }
}

#[derive(Debug)]
pub(crate) enum RunSortError {
    Storage(crate::storage::StorageError),
    TooManyRuns,
    DuplicateOutPoint,
    CorruptRun(u32),
}

impl std::fmt::Display for RunSortError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunSortError::Storage(error) => write!(f, "swiftsync run storage error: {error}"),
            RunSortError::TooManyRuns => write!(f, "swiftsync run count exceeded u32::MAX"),
            RunSortError::DuplicateOutPoint => {
                write!(f, "swiftsync hinted coins contain a duplicate outpoint")
            }
            RunSortError::CorruptRun(run_id) => {
                write!(f, "swiftsync sorted run {run_id} failed integrity check")
            }
        }
    }
}

impl std::error::Error for RunSortError {}

impl From<crate::storage::StorageError> for RunSortError {
    fn from(error: crate::storage::StorageError) -> RunSortError {
        RunSortError::Storage(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SwiftSyncAbsorbBlame {
    BlockPeer,
    SpentPeer,
    Fatal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SwiftSyncFinishDisposition {
    FallbackToIbd,
    Fatal,
}

#[derive(Debug)]
pub struct SwiftSyncIngestError {
    pub(crate) kind: SwiftSyncIngestErrorKind,
}

impl SwiftSyncIngestError {
    #[cfg(test)]
    pub(crate) fn kind(&self) -> &SwiftSyncIngestErrorKind {
        &self.kind
    }

    pub(crate) fn is_storage_error(&self) -> bool {
        match &self.kind {
            SwiftSyncIngestErrorKind::Storage(_)
            | SwiftSyncIngestErrorKind::Open(_)
            | SwiftSyncIngestErrorKind::CorruptStoredBlock { .. }
            | SwiftSyncIngestErrorKind::RunSort(
                RunSortError::Storage(_) | RunSortError::CorruptRun(_),
            )
            | SwiftSyncIngestErrorKind::BlockCheck {
                error:
                    crate::swiftsync::SwiftSyncBlockError::Consensus(
                        crate::utxo::ConnectError::Storage(_),
                    ),
                ..
            } => true,
            SwiftSyncIngestErrorKind::InvalidConfig
            | SwiftSyncIngestErrorKind::CommitInFlight
            | SwiftSyncIngestErrorKind::SnapshotAlreadyActive
            | SwiftSyncIngestErrorKind::RequiresPersistentStore
            | SwiftSyncIngestErrorKind::ChainNotEmpty { .. }
            | SwiftSyncIngestErrorKind::InsufficientHeaderWork
            | SwiftSyncIngestErrorKind::ZeroTargetHeight
            | SwiftSyncIngestErrorKind::MissingHeaders { .. }
            | SwiftSyncIngestErrorKind::SaltIo(_)
            | SwiftSyncIngestErrorKind::Input(_)
            | SwiftSyncIngestErrorKind::InvalidBlock { .. }
            | SwiftSyncIngestErrorKind::BlockCheck { .. }
            | SwiftSyncIngestErrorKind::OutNumOverflow
            | SwiftSyncIngestErrorKind::SpentCoinNotInBlock { .. }
            | SwiftSyncIngestErrorKind::SpentCoinMismatch { .. }
            | SwiftSyncIngestErrorKind::NonZeroAccumulator
            | SwiftSyncIngestErrorKind::RunSort(
                RunSortError::TooManyRuns | RunSortError::DuplicateOutPoint,
            ) => false,
        }
    }

    pub(crate) fn finish_disposition(&self) -> SwiftSyncFinishDisposition {
        let disposition = match &self.kind {
            SwiftSyncIngestErrorKind::NonZeroAccumulator
            | SwiftSyncIngestErrorKind::MissingHeaders { .. }
            | SwiftSyncIngestErrorKind::RunSort(RunSortError::DuplicateOutPoint) => {
                SwiftSyncFinishDisposition::FallbackToIbd
            }
            SwiftSyncIngestErrorKind::InvalidConfig
            | SwiftSyncIngestErrorKind::CommitInFlight
            | SwiftSyncIngestErrorKind::SnapshotAlreadyActive
            | SwiftSyncIngestErrorKind::RequiresPersistentStore
            | SwiftSyncIngestErrorKind::ChainNotEmpty { .. }
            | SwiftSyncIngestErrorKind::InsufficientHeaderWork
            | SwiftSyncIngestErrorKind::ZeroTargetHeight
            | SwiftSyncIngestErrorKind::SaltIo(_)
            | SwiftSyncIngestErrorKind::Input(_)
            | SwiftSyncIngestErrorKind::InvalidBlock { .. }
            | SwiftSyncIngestErrorKind::BlockCheck { .. }
            | SwiftSyncIngestErrorKind::OutNumOverflow
            | SwiftSyncIngestErrorKind::SpentCoinNotInBlock { .. }
            | SwiftSyncIngestErrorKind::SpentCoinMismatch { .. }
            | SwiftSyncIngestErrorKind::RunSort(
                RunSortError::Storage(_) | RunSortError::CorruptRun(_) | RunSortError::TooManyRuns,
            )
            | SwiftSyncIngestErrorKind::Storage(_)
            | SwiftSyncIngestErrorKind::Open(_)
            | SwiftSyncIngestErrorKind::CorruptStoredBlock { .. } => {
                SwiftSyncFinishDisposition::Fatal
            }
        };
        if self.is_storage_error() {
            assert_eq!(disposition, SwiftSyncFinishDisposition::Fatal);
        }
        disposition
    }

    pub(crate) fn absorb_blame(&self) -> SwiftSyncAbsorbBlame {
        match &self.kind {
            SwiftSyncIngestErrorKind::InvalidBlock { .. } => SwiftSyncAbsorbBlame::BlockPeer,
            SwiftSyncIngestErrorKind::SpentCoinNotInBlock { .. }
            | SwiftSyncIngestErrorKind::SpentCoinMismatch { .. } => SwiftSyncAbsorbBlame::SpentPeer,
            SwiftSyncIngestErrorKind::BlockCheck { error, .. } => match error {
                crate::swiftsync::SwiftSyncBlockError::SameBlockOutOfOrderSpend
                | crate::swiftsync::SwiftSyncBlockError::Consensus(
                    crate::utxo::ConnectError::MissingInputs
                    | crate::utxo::ConnectError::DuplicateTxId,
                ) => SwiftSyncAbsorbBlame::BlockPeer,
                crate::swiftsync::SwiftSyncBlockError::MissingSpentCoin
                | crate::swiftsync::SwiftSyncBlockError::ExtraSpentCoins { .. }
                | crate::swiftsync::SwiftSyncBlockError::SpentCoinHeightNotBelowBlock { .. }
                | crate::swiftsync::SwiftSyncBlockError::Consensus(
                    crate::utxo::ConnectError::PrematureCoinbaseSpend
                    | crate::utxo::ConnectError::InputsBelowOutputs
                    | crate::utxo::ConnectError::NonFinalSequence
                    | crate::utxo::ConnectError::SigOpsTooMany
                    | crate::utxo::ConnectError::CoinbaseAmount
                    | crate::utxo::ConnectError::Script(_),
                ) => SwiftSyncAbsorbBlame::SpentPeer,
                crate::swiftsync::SwiftSyncBlockError::BlockHeightTooLarge(_)
                | crate::swiftsync::SwiftSyncBlockError::DuplicateHintIndex(_)
                | crate::swiftsync::SwiftSyncBlockError::HintIndexOutOfRange { .. }
                | crate::swiftsync::SwiftSyncBlockError::HintedUnspendableOutput { .. }
                | crate::swiftsync::SwiftSyncBlockError::HintedOutputSpentInBlock { .. }
                | crate::swiftsync::SwiftSyncBlockError::Consensus(
                    crate::utxo::ConnectError::OutNumOverflow
                    | crate::utxo::ConnectError::Storage(_),
                ) => SwiftSyncAbsorbBlame::Fatal,
            },
            _ => SwiftSyncAbsorbBlame::Fatal,
        }
    }
}

impl std::fmt::Display for SwiftSyncIngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.kind)
    }
}

impl std::error::Error for SwiftSyncIngestError {}

impl From<SwiftSyncIngestErrorKind> for SwiftSyncIngestError {
    fn from(kind: SwiftSyncIngestErrorKind) -> SwiftSyncIngestError {
        SwiftSyncIngestError { kind }
    }
}

#[derive(Debug)]
pub(crate) enum SwiftSyncIngestErrorKind {
    InvalidConfig,
    CommitInFlight,
    SnapshotAlreadyActive,
    RequiresPersistentStore,
    ChainNotEmpty {
        height: usize,
    },
    InsufficientHeaderWork,
    ZeroTargetHeight,
    MissingHeaders {
        target_height: usize,
        header_height: usize,
    },
    SaltIo(std::io::Error),
    Input(SwiftSyncInputError),
    InvalidBlock {
        height: usize,
    },
    BlockCheck {
        height: usize,
        error: crate::swiftsync::SwiftSyncBlockError,
    },
    OutNumOverflow,
    SpentCoinNotInBlock {
        height: usize,
        coin_height: std::num::NonZeroU32,
        outpoint: crate::transaction::NonNullOutPoint,
    },
    SpentCoinMismatch {
        height: usize,
        coin_height: std::num::NonZeroU32,
        outpoint: crate::transaction::NonNullOutPoint,
    },
    NonZeroAccumulator,
    RunSort(RunSortError),
    Storage(crate::storage::StorageError),
    Open(crate::storage::OpenError),
    CorruptStoredBlock {
        height: usize,
    },
}

impl std::fmt::Display for SwiftSyncIngestErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SwiftSyncIngestErrorKind::InvalidConfig => write!(f, "invalid swiftsync ingest config"),
            SwiftSyncIngestErrorKind::CommitInFlight => {
                write!(
                    f,
                    "cannot run swiftsync while a storage commit is in flight"
                )
            }
            SwiftSyncIngestErrorKind::SnapshotAlreadyActive => {
                write!(f, "cannot run swiftsync on a snapshot-backed chain")
            }
            SwiftSyncIngestErrorKind::RequiresPersistentStore => {
                write!(f, "swiftsync ingest requires a persistent storage backend")
            }
            SwiftSyncIngestErrorKind::ChainNotEmpty { height } => {
                write!(
                    f,
                    "swiftsync requires an empty coin store at height 0, found height {height}"
                )
            }
            SwiftSyncIngestErrorKind::InsufficientHeaderWork => {
                write!(f, "header chain work is below minimum chain work")
            }
            SwiftSyncIngestErrorKind::ZeroTargetHeight => {
                write!(f, "swiftsync hintsfile target height must be at least 1")
            }
            SwiftSyncIngestErrorKind::MissingHeaders {
                target_height,
                header_height,
            } => write!(
                f,
                "swiftsync target height {target_height} exceeds stored header height {header_height}"
            ),
            SwiftSyncIngestErrorKind::SaltIo(error) => {
                write!(f, "failed to generate swiftsync salt: {error}")
            }
            SwiftSyncIngestErrorKind::Input(error) => write!(f, "{error}"),
            SwiftSyncIngestErrorKind::InvalidBlock { height } => {
                write!(f, "swiftsync block at height {height} failed decoding")
            }
            SwiftSyncIngestErrorKind::BlockCheck { height, error } => {
                write!(f, "swiftsync block {height} failed validation: {error}")
            }
            SwiftSyncIngestErrorKind::OutNumOverflow => write!(f, "global output number overflow"),
            SwiftSyncIngestErrorKind::SpentCoinNotInBlock {
                height,
                coin_height,
                outpoint,
            } => {
                let outpoint = outpoint.outpoint();
                write!(
                    f,
                    "swiftsync spent coin {}:{} at block {height} does not exist in claimed creating block {}",
                    crate::chain::hash_display(outpoint.txid),
                    outpoint.vout,
                    coin_height.get()
                )
            }
            SwiftSyncIngestErrorKind::SpentCoinMismatch {
                height,
                coin_height,
                outpoint,
            } => {
                let outpoint = outpoint.outpoint();
                write!(
                    f,
                    "swiftsync spent coin {}:{} at block {height} does not match creating block {}",
                    crate::chain::hash_display(outpoint.txid),
                    outpoint.vout,
                    coin_height.get()
                )
            }
            SwiftSyncIngestErrorKind::NonZeroAccumulator => {
                write!(
                    f,
                    "swiftsync accumulator is nonzero after all blocks; hints or spent coins are invalid and no coins were accepted"
                )
            }
            SwiftSyncIngestErrorKind::RunSort(error) => write!(f, "{error}"),
            SwiftSyncIngestErrorKind::Storage(error) => {
                write!(f, "swiftsync storage error: {error}")
            }
            SwiftSyncIngestErrorKind::Open(error) => {
                write!(f, "swiftsync failed to open chain store: {error}")
            }
            SwiftSyncIngestErrorKind::CorruptStoredBlock { height } => {
                write!(
                    f,
                    "swiftsync failed to read staged block at height {height}"
                )
            }
        }
    }
}

impl From<SwiftSyncInputError> for SwiftSyncIngestError {
    fn from(error: SwiftSyncInputError) -> SwiftSyncIngestError {
        SwiftSyncIngestErrorKind::Input(error).into()
    }
}

impl From<RunSortError> for SwiftSyncIngestError {
    fn from(error: RunSortError) -> SwiftSyncIngestError {
        SwiftSyncIngestErrorKind::RunSort(error).into()
    }
}

impl From<crate::storage::StorageError> for SwiftSyncIngestError {
    fn from(error: crate::storage::StorageError) -> SwiftSyncIngestError {
        SwiftSyncIngestErrorKind::Storage(error).into()
    }
}

impl From<crate::storage::OpenError> for SwiftSyncIngestError {
    fn from(error: crate::storage::OpenError) -> SwiftSyncIngestError {
        SwiftSyncIngestErrorKind::Open(error).into()
    }
}

fn read_exact_input<R: std::io::Read>(
    reader: &mut R,
    out: &mut [u8],
) -> Result<(), SwiftSyncInputError> {
    assert!(!out.is_empty());
    match reader.read_exact(out) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(SwiftSyncInputError::UnexpectedEnd)
        }
        Err(error) => Err(SwiftSyncInputError::Io(error)),
    }
}

fn read_compact_u64_input<R: std::io::Read>(reader: &mut R) -> Result<u64, SwiftSyncInputError> {
    let mut prefix = [0u8; 1];
    read_exact_input(reader, &mut prefix)?;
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
        read_exact_input(reader, &mut buf[1..total])?;
    }
    let mut slice = &buf[..total];
    let value = read_compact_u64(&mut slice).map_err(|error| match error {
        crate::serialize::CompactSizeReadError::UnexpectedEnd => SwiftSyncInputError::UnexpectedEnd,
        crate::serialize::CompactSizeReadError::NonCanonical => {
            SwiftSyncInputError::NonCanonicalCompactSize
        }
    })?;
    assert!(slice.is_empty());
    Ok(value)
}

fn read_varint_input<R: std::io::Read>(
    reader: &mut R,
    out: &mut Vec<u8>,
) -> Result<u64, SwiftSyncInputError> {
    let start = out.len();
    for _ in 0..crate::coin_compression::VARINT_BYTES_MAX {
        let mut byte = [0u8; 1];
        read_exact_input(reader, &mut byte)?;
        out.push(byte[0]);
        if (byte[0] & 0x80) == 0 {
            let mut slice = &out[start..];
            let value = crate::coin_compression::decode_varint(&mut slice)?;
            assert!(slice.is_empty());
            return Ok(value);
        }
    }
    Err(crate::coin_compression::CompressionError::VarIntOverflow.into())
}

fn read_compressed_script_input<R: std::io::Read>(
    reader: &mut R,
    scratch: &mut Vec<u8>,
) -> Result<Vec<u8>, SwiftSyncInputError> {
    scratch.clear();
    let tag = read_varint_input(reader, scratch)?;
    let payload_len = match tag {
        0 | 1 => 20usize,
        2..=5 => 32usize,
        _ => {
            let raw_len = tag - 6;
            if raw_len > SCRIPT_SIZE_MAX_U64 {
                return Err(
                    crate::coin_compression::CompressionError::ScriptTooLarge(raw_len).into(),
                );
            }
            usize::try_from(raw_len).expect("bounded script length fits in usize")
        }
    };
    let old_len = scratch.len();
    scratch.resize(old_len + payload_len, 0);
    read_exact_input(reader, &mut scratch[old_len..])?;
    let mut slice = scratch.as_slice();
    let script = crate::coin_compression::decompress_script(&mut slice)?;
    assert!(slice.is_empty());
    Ok(script)
}

#[cfg(test)]
pub(crate) struct SwiftSyncBlocksFileWriter<W: std::io::Write> {
    writer: std::io::BufWriter<W>,
    expected_blocks: u32,
    written_blocks: u32,
}

#[cfg(test)]
impl<W: std::io::Write> SwiftSyncBlocksFileWriter<W> {
    pub(crate) fn new(writer: W, block_count: u32) -> Result<Self, std::io::Error> {
        use std::io::Write;
        let mut buf = std::io::BufWriter::with_capacity(LOCAL_FILE_IO_BUFFER_BYTES, writer);
        let mut header = Vec::with_capacity(LOCAL_FILE_HEADER_SIZE);
        LOCAL_BLOCKS_MAGIC.encode(&mut header);
        LOCAL_FILE_VERSION.encode(&mut header);
        block_count.encode(&mut header);
        assert_eq!(header.len(), LOCAL_FILE_HEADER_SIZE);
        buf.write_all(&header)?;
        Ok(SwiftSyncBlocksFileWriter {
            writer: buf,
            expected_blocks: block_count,
            written_blocks: 0,
        })
    }

    pub(crate) fn write_block(&mut self, raw_block: &[u8]) -> Result<(), std::io::Error> {
        use std::io::Write;
        assert!(self.written_blocks < self.expected_blocks);
        assert!(raw_block.len() >= crate::storage::BLOCK_RAW_SIZE_MIN as usize);
        assert!(raw_block.len() <= crate::transaction::BLOCK_WEIGHT_MAX);
        let len = u32::try_from(raw_block.len()).expect("block length fits in u32");
        self.writer.write_all(&len.to_le_bytes())?;
        self.writer.write_all(raw_block)?;
        self.written_blocks += 1;
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<W, std::io::Error> {
        use std::io::Write;
        assert_eq!(self.written_blocks, self.expected_blocks);
        self.writer.flush()?;
        self.writer.into_inner().map_err(|error| error.into_error())
    }
}

struct LocalFileReader<R: std::io::BufRead> {
    reader: R,
    block_count: u32,
    blocks_read: u32,
    failed: bool,
}

impl<R: std::io::BufRead> LocalFileReader<R> {
    fn open(mut reader: R, file: LocalFileKind) -> Result<Self, SwiftSyncInputError> {
        let mut header = [0u8; LOCAL_FILE_HEADER_SIZE];
        read_exact_input(&mut reader, &mut header)?;
        let mut slice = header.as_slice();
        let magic = <[u8; 4]>::decode(&mut slice).expect("fixed header has magic");
        if magic != file.magic() {
            return Err(SwiftSyncInputError::InvalidMagic { file, magic });
        }
        let version = u8::decode(&mut slice).expect("fixed header has version");
        if version != LOCAL_FILE_VERSION {
            return Err(SwiftSyncInputError::UnsupportedVersion { file, version });
        }
        let block_count = u32::decode(&mut slice).expect("fixed header has block_count");
        assert!(slice.is_empty());
        Ok(LocalFileReader {
            reader,
            block_count,
            blocks_read: 0,
            failed: false,
        })
    }

    fn block_count(&self) -> u32 {
        self.block_count
    }

    fn next_record<T>(
        &mut self,
        decode: impl FnOnce(&mut R) -> Result<T, SwiftSyncInputError>,
    ) -> Result<Option<T>, SwiftSyncInputError> {
        assert!(!self.failed);
        let result = self.read_next_record(decode);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn read_next_record<T>(
        &mut self,
        decode: impl FnOnce(&mut R) -> Result<T, SwiftSyncInputError>,
    ) -> Result<Option<T>, SwiftSyncInputError> {
        if self.blocks_read == self.block_count {
            if !self.reader.fill_buf()?.is_empty() {
                return Err(SwiftSyncInputError::TrailingData);
            }
            return Ok(None);
        }
        let record = decode(&mut self.reader)?;
        self.blocks_read += 1;
        assert!(self.blocks_read <= self.block_count);
        Ok(Some(record))
    }
}

pub(crate) struct SwiftSyncBlocksFileReader<R: std::io::BufRead> {
    inner: LocalFileReader<R>,
}

impl<R: std::io::BufRead> SwiftSyncBlocksFileReader<R> {
    pub(crate) fn open(reader: R) -> Result<Self, SwiftSyncInputError> {
        Ok(SwiftSyncBlocksFileReader {
            inner: LocalFileReader::open(reader, LocalFileKind::Blocks)?,
        })
    }

    pub(crate) fn block_count(&self) -> u32 {
        self.inner.block_count()
    }

    pub(crate) fn next_block(&mut self) -> Result<Option<Vec<u8>>, SwiftSyncInputError> {
        self.inner.next_record(Self::read_next_block)
    }

    fn read_next_block(reader: &mut R) -> Result<Vec<u8>, SwiftSyncInputError> {
        let mut len_bytes = [0u8; 4];
        read_exact_input(reader, &mut len_bytes)?;
        let raw_len = u32::from_le_bytes(len_bytes);
        let raw_len_usize = usize::try_from(raw_len).expect("u32 fits in usize");
        if raw_len < crate::storage::BLOCK_RAW_SIZE_MIN
            || raw_len_usize > crate::transaction::BLOCK_WEIGHT_MAX
        {
            return Err(SwiftSyncInputError::BlockLengthOutOfRange(raw_len));
        }
        let mut raw = vec![0u8; raw_len_usize];
        read_exact_input(reader, &mut raw)?;
        Ok(raw)
    }
}

#[cfg(test)]
pub(crate) struct SwiftSyncSpentFileWriter<W: std::io::Write> {
    writer: std::io::BufWriter<W>,
    expected_blocks: u32,
    written_blocks: u32,
    scratch: Vec<u8>,
}

#[cfg(test)]
impl<W: std::io::Write> SwiftSyncSpentFileWriter<W> {
    pub(crate) fn new(writer: W, block_count: u32) -> Result<Self, std::io::Error> {
        use std::io::Write;
        let mut buf = std::io::BufWriter::with_capacity(LOCAL_FILE_IO_BUFFER_BYTES, writer);
        let mut header = Vec::with_capacity(LOCAL_FILE_HEADER_SIZE);
        LOCAL_SPENT_MAGIC.encode(&mut header);
        LOCAL_FILE_VERSION.encode(&mut header);
        block_count.encode(&mut header);
        assert_eq!(header.len(), LOCAL_FILE_HEADER_SIZE);
        buf.write_all(&header)?;
        Ok(SwiftSyncSpentFileWriter {
            writer: buf,
            expected_blocks: block_count,
            written_blocks: 0,
            scratch: Vec::new(),
        })
    }

    pub(crate) fn write_block_spent(
        &mut self,
        block_hash: bitcoin_hashes::sha256d::Hash,
        spent_coins: &[crate::swiftsync::SpentCoin],
    ) -> Result<(), std::io::Error> {
        use std::io::Write;
        assert!(self.written_blocks < self.expected_blocks);
        assert!(spent_coins.len() <= crate::transaction::TX_INPUTS_COUNT_MAX);
        self.scratch.clear();
        block_hash.encode(&mut self.scratch);
        write_compact_u64(
            &mut self.scratch,
            u64::try_from(spent_coins.len()).expect("usize fits in u64"),
        );
        for coin in spent_coins {
            let height = coin.height().get();
            assert!(height <= crate::undo::COIN_HEIGHT_MAX);
            let code = (height << 1) + u32::from(coin.is_coinbase());
            crate::coin_compression::encode_varint(&mut self.scratch, u64::from(code));
            let amount = u64::try_from(coin.output().value().satoshis())
                .expect("spendable coin amount is non-negative");
            crate::coin_compression::encode_varint(
                &mut self.scratch,
                crate::coin_compression::compress_amount(amount)
                    .expect("spendable coin amount is in money range"),
            );
            crate::coin_compression::compress_script(
                coin.output().script_pubkey().as_slice(),
                &mut self.scratch,
            )
            .expect("spendable script fits size limit");
        }
        self.writer.write_all(&self.scratch)?;
        self.written_blocks += 1;
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<W, std::io::Error> {
        use std::io::Write;
        assert_eq!(self.written_blocks, self.expected_blocks);
        self.writer.flush()?;
        self.writer.into_inner().map_err(|error| error.into_error())
    }
}

pub(crate) struct SwiftSyncSpentFileReader<R: std::io::BufRead> {
    inner: LocalFileReader<R>,
    scratch: Vec<u8>,
}

impl<R: std::io::BufRead> SwiftSyncSpentFileReader<R> {
    pub(crate) fn open(reader: R) -> Result<Self, SwiftSyncInputError> {
        Ok(SwiftSyncSpentFileReader {
            inner: LocalFileReader::open(reader, LocalFileKind::Spent)?,
            scratch: Vec::new(),
        })
    }

    pub(crate) fn block_count(&self) -> u32 {
        self.inner.block_count()
    }

    pub(crate) fn next_block_spent(
        &mut self,
    ) -> Result<
        Option<(
            bitcoin_hashes::sha256d::Hash,
            Vec<crate::swiftsync::SpentCoin>,
        )>,
        SwiftSyncInputError,
    > {
        self.inner
            .next_record(|reader| Self::read_next_block_spent(reader, &mut self.scratch))
    }

    fn read_next_block_spent(
        reader: &mut R,
        scratch: &mut Vec<u8>,
    ) -> Result<
        (
            bitcoin_hashes::sha256d::Hash,
            Vec<crate::swiftsync::SpentCoin>,
        ),
        SwiftSyncInputError,
    > {
        let mut hash_bytes = [0u8; 32];
        read_exact_input(reader, &mut hash_bytes)?;
        let block_hash = bitcoin_hashes::sha256d::Hash::from_byte_array(hash_bytes);
        let count_u64 = read_compact_u64_input(reader)?;
        let max_count =
            u64::try_from(crate::transaction::TX_INPUTS_COUNT_MAX).expect("usize fits in u64");
        if count_u64 > max_count {
            return Err(SwiftSyncInputError::SpentCountTooLarge(count_u64));
        }
        let count = usize::try_from(count_u64).expect("bounded count fits in usize");
        let mut coins = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            scratch.clear();
            let code_u64 = read_varint_input(reader, scratch)?;
            let code = u32::try_from(code_u64)
                .map_err(|_| SwiftSyncInputError::CoinCodeOverflow(code_u64))?;
            let height = code >> 1;
            let is_coinbase = (code & 1) == 1;
            scratch.clear();
            let compressed_amount = read_varint_input(reader, scratch)?;
            let amount_u64 = crate::coin_compression::decompress_amount(compressed_amount)?;
            let amount_i64 = i64::try_from(amount_u64).expect("decompressed amount fits in i64");
            let script = read_compressed_script_input(reader, scratch)?;
            let coin =
                crate::swiftsync::SpentCoin::from_raw(amount_i64, script, height, is_coinbase)?;
            coins.push(coin);
        }
        assert_eq!(coins.len(), count);
        Ok((block_hash, coins))
    }
}

pub(crate) trait SwiftSyncInputSource {
    fn stop_height(&self) -> u32;

    fn next_block(
        &mut self,
        height: std::num::NonZeroU32,
        expected_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<
        (
            Vec<u8>,
            Vec<crate::swiftsync::SpentCoin>,
            crate::swiftsync::EliasFano,
        ),
        SwiftSyncInputError,
    >;

    fn finish_eof(self) -> Result<(), SwiftSyncInputError>;
}

pub(crate) struct LocalSwiftSyncFiles<RB, RS, RH>
where
    RB: std::io::BufRead,
    RS: std::io::BufRead,
    RH: std::io::BufRead,
{
    blocks: SwiftSyncBlocksFileReader<RB>,
    spent: SwiftSyncSpentFileReader<RS>,
    hints: crate::swiftsync::HintsfileFileReader<RH>,
    stop_height: u32,
}

impl
    LocalSwiftSyncFiles<
        std::io::BufReader<std::fs::File>,
        std::io::BufReader<std::fs::File>,
        std::io::BufReader<std::fs::File>,
    >
{
    pub(crate) fn open_paths(
        blocks_path: &std::path::Path,
        spent_path: &std::path::Path,
        hints_path: &std::path::Path,
    ) -> Result<Self, SwiftSyncInputError> {
        let blocks_file = std::fs::File::open(blocks_path)?;
        let spent_file = std::fs::File::open(spent_path)?;
        let hints_file = std::fs::File::open(hints_path)?;
        Self::open_readers(
            std::io::BufReader::with_capacity(LOCAL_FILE_IO_BUFFER_BYTES, blocks_file),
            std::io::BufReader::with_capacity(LOCAL_FILE_IO_BUFFER_BYTES, spent_file),
            std::io::BufReader::with_capacity(LOCAL_FILE_IO_BUFFER_BYTES, hints_file),
        )
    }
}

impl<RB, RS, RH> LocalSwiftSyncFiles<RB, RS, RH>
where
    RB: std::io::BufRead,
    RS: std::io::BufRead,
    RH: std::io::BufRead,
{
    pub(crate) fn open_readers(
        blocks_reader: RB,
        spent_reader: RS,
        hints_reader: RH,
    ) -> Result<Self, SwiftSyncInputError> {
        let blocks = SwiftSyncBlocksFileReader::open(blocks_reader)?;
        let spent = SwiftSyncSpentFileReader::open(spent_reader)?;
        let hints = crate::swiftsync::HintsfileFileReader::open(hints_reader)?;
        if blocks.block_count() != spent.block_count()
            || blocks.block_count() != hints.stop_height()
        {
            return Err(SwiftSyncInputError::BlockCountMismatch {
                blocks: blocks.block_count(),
                spent: spent.block_count(),
                hints: hints.stop_height(),
            });
        }
        let stop_height = hints.stop_height();
        Ok(LocalSwiftSyncFiles {
            blocks,
            spent,
            hints,
            stop_height,
        })
    }
}

impl<RB, RS, RH> SwiftSyncInputSource for LocalSwiftSyncFiles<RB, RS, RH>
where
    RB: std::io::BufRead,
    RS: std::io::BufRead,
    RH: std::io::BufRead,
{
    fn stop_height(&self) -> u32 {
        self.stop_height
    }

    fn next_block(
        &mut self,
        height: std::num::NonZeroU32,
        expected_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<
        (
            Vec<u8>,
            Vec<crate::swiftsync::SpentCoin>,
            crate::swiftsync::EliasFano,
        ),
        SwiftSyncInputError,
    > {
        let raw_block = self
            .blocks
            .next_block()?
            .ok_or(SwiftSyncInputError::UnexpectedEnd)?;
        let (spent_hash, spent_coins) = self
            .spent
            .next_block_spent()?
            .ok_or(SwiftSyncInputError::UnexpectedEnd)?;
        if spent_hash != expected_hash {
            return Err(SwiftSyncInputError::BlockHashMismatch {
                height: height.get(),
                expected: expected_hash,
                actual: spent_hash,
            });
        }
        let hints = self
            .hints
            .next_block_hints()?
            .ok_or(SwiftSyncInputError::UnexpectedEnd)?;
        Ok((raw_block, spent_coins, hints))
    }

    fn finish_eof(mut self) -> Result<(), SwiftSyncInputError> {
        if self.blocks.next_block()?.is_some() {
            return Err(SwiftSyncInputError::TrailingData);
        }
        if self.spent.next_block_spent()?.is_some() {
            return Err(SwiftSyncInputError::TrailingData);
        }
        if self.hints.next_block_hints()?.is_some() {
            return Err(SwiftSyncInputError::TrailingData);
        }
        Ok(())
    }
}

fn encode_run_coin(
    out: &mut Vec<u8>,
    outpoint: crate::transaction::NonNullOutPoint,
    coin: &crate::utxo_forest::ForestCoin,
) {
    let start = out.len();
    outpoint.encode(out);
    let height = coin.height().get();
    assert!(height <= crate::undo::COIN_HEIGHT_MAX);
    let code = (height << 1) + u32::from(coin.is_coinbase());
    crate::coin_compression::encode_varint(out, u64::from(code));
    coin.out_num().to_le_bytes().encode(out);
    let amount = u64::try_from(coin.value().satoshis()).expect("coin amount is non-negative");
    crate::coin_compression::encode_varint(
        out,
        crate::coin_compression::compress_amount(amount).expect("coin amount is in money range"),
    );
    crate::coin_compression::compress_script(coin.script_pubkey().as_slice(), out)
        .expect("spendable script fits size limit");
    assert!(out.len() - start <= COIN_ENCODED_MAX_BYTES);
}

#[derive(Clone, Copy, Debug)]
struct RunMeta {
    run_id: std::num::NonZeroU32,
    coin_count: std::num::NonZeroU64,
    payload_len: std::num::NonZeroU64,
    payload_digest: [u8; 32],
}

fn encode_run_header_sector(meta: RunMeta) -> crate::storage::Sector {
    let mut sector = crate::storage::Sector::ZERO;
    let mut header = Vec::with_capacity(RUN_HEADER_SIZE);
    RUN_MAGIC.encode(&mut header);
    RUN_VERSION.encode(&mut header);
    meta.run_id.get().encode(&mut header);
    meta.coin_count.get().encode(&mut header);
    meta.payload_len.get().encode(&mut header);
    meta.payload_digest.encode(&mut header);
    assert_eq!(header.len(), RUN_HEADER_SIZE);
    sector.as_bytes_mut()[..RUN_HEADER_SIZE].copy_from_slice(&header);
    assert!(
        sector.as_bytes()[RUN_HEADER_SIZE..]
            .iter()
            .all(|&byte| byte == 0)
    );
    sector
}

fn decode_run_header_sector(
    sector: &crate::storage::Sector,
    expected_run_id: std::num::NonZeroU32,
) -> Option<RunMeta> {
    let bytes = sector.as_bytes();
    let mut input = &bytes[..RUN_HEADER_SIZE];
    let magic = <[u8; 4]>::decode(&mut input).ok()?;
    if magic != RUN_MAGIC {
        return None;
    }
    let version = u32::decode(&mut input).ok()?;
    if version != RUN_VERSION {
        return None;
    }
    let run_id = u32::decode(&mut input).ok()?;
    if run_id != expected_run_id.get() {
        return None;
    }
    let coin_count = std::num::NonZeroU64::new(u64::decode(&mut input).ok()?)?;
    let payload_len = std::num::NonZeroU64::new(u64::decode(&mut input).ok()?)?;
    let payload_digest = <[u8; 32]>::decode(&mut input).ok()?;
    assert!(input.is_empty());
    if !bytes[RUN_HEADER_SIZE..].iter().all(|&byte| byte == 0) {
        return None;
    }
    Some(RunMeta {
        run_id: expected_run_id,
        coin_count,
        payload_len,
        payload_digest,
    })
}

struct StreamingRunWriter<'a> {
    storage: &'a mut dyn crate::storage::Storage,
    run_id: std::num::NonZeroU32,
    sector_cursor: u64,
    pending_bytes: Vec<u8>,
    record_scratch: Vec<u8>,
    sha256: bitcoin_hashes::sha256::HashEngine,
    payload_len: u64,
    coin_count: u64,
    last_outpoint: Option<crate::transaction::NonNullOutPoint>,
}

impl<'a> StreamingRunWriter<'a> {
    fn new(
        storage: &'a mut dyn crate::storage::Storage,
        run_id: std::num::NonZeroU32,
    ) -> StreamingRunWriter<'a> {
        StreamingRunWriter {
            storage,
            run_id,
            sector_cursor: 1,
            pending_bytes: Vec::with_capacity(RUN_WRITE_CHUNK_BYTES + COIN_ENCODED_MAX_BYTES),
            record_scratch: Vec::with_capacity(256),
            sha256: bitcoin_hashes::sha256::Hash::engine(),
            payload_len: 0,
            coin_count: 0,
            last_outpoint: None,
        }
    }

    fn push(
        &mut self,
        outpoint: crate::transaction::NonNullOutPoint,
        coin: &crate::utxo_forest::ForestCoin,
    ) -> Result<(), RunSortError> {
        if let Some(prev) = self.last_outpoint
            && outpoint <= prev
        {
            return Err(RunSortError::DuplicateOutPoint);
        }
        self.last_outpoint = Some(outpoint);
        self.record_scratch.clear();
        encode_run_coin(&mut self.record_scratch, outpoint, coin);
        assert!(!self.record_scratch.is_empty());
        self.sha256.input(&self.record_scratch);
        self.payload_len = self
            .payload_len
            .checked_add(u64::try_from(self.record_scratch.len()).expect("usize fits in u64"))
            .expect("run payload length fits in u64");
        self.coin_count = self
            .coin_count
            .checked_add(1)
            .expect("run coin count fits in u64");
        assert!(self.payload_len >= self.coin_count);
        self.pending_bytes.extend_from_slice(&self.record_scratch);
        if self.pending_bytes.len() >= RUN_WRITE_CHUNK_BYTES {
            self.flush_full_sectors()?;
        }
        Ok(())
    }

    fn flush_full_sectors(&mut self) -> Result<(), RunSortError> {
        let full_sectors = self.pending_bytes.len() / crate::storage::SECTOR_SIZE;
        if full_sectors == 0 {
            return Ok(());
        }
        let flush_bytes = full_sectors * crate::storage::SECTOR_SIZE;
        assert!(flush_bytes.is_multiple_of(crate::storage::SECTOR_SIZE));
        let file = crate::storage::FileId::SwiftSyncRun(self.run_id.get());
        self.storage.write_padded_bytes(
            file,
            self.sector_cursor,
            &self.pending_bytes[..flush_bytes],
        )?;
        self.sector_cursor = self
            .sector_cursor
            .checked_add(u64::try_from(full_sectors).expect("usize fits in u64"))
            .expect("sector cursor fits in u64");
        self.pending_bytes.drain(..flush_bytes);
        assert!(self.pending_bytes.len() < crate::storage::SECTOR_SIZE);
        Ok(())
    }

    fn finish(mut self) -> Result<RunMeta, RunSortError> {
        let coin_count =
            std::num::NonZeroU64::new(self.coin_count).expect("run has at least one coin");
        let payload_len =
            std::num::NonZeroU64::new(self.payload_len).expect("nonempty run has payload bytes");
        let file = crate::storage::FileId::SwiftSyncRun(self.run_id.get());
        if !self.pending_bytes.is_empty() {
            let sectors = self
                .pending_bytes
                .len()
                .div_ceil(crate::storage::SECTOR_SIZE);
            self.storage
                .write_padded_bytes(file, self.sector_cursor, &self.pending_bytes)?;
            self.sector_cursor = self
                .sector_cursor
                .checked_add(u64::try_from(sectors).expect("usize fits in u64"))
                .expect("sector cursor fits in u64");
            self.pending_bytes.clear();
        }
        let expected_end_sector = 1u64
            .checked_add(payload_len.get().div_ceil(SECTOR_SIZE_U64))
            .expect("sector count fits in u64");
        assert_eq!(self.sector_cursor, expected_end_sector);
        let payload_digest = bitcoin_hashes::sha256::Hash::from_engine(self.sha256).to_byte_array();
        let meta = RunMeta {
            run_id: self.run_id,
            coin_count,
            payload_len,
            payload_digest,
        };
        let header_sector = encode_run_header_sector(meta);
        self.storage
            .write_sectors(file, 0, std::slice::from_ref(&header_sector))?;
        Ok(meta)
    }
}

struct RunReader {
    meta: RunMeta,
    next_sector: u64,
    total_payload_sectors: u64,
    read_chunk_sectors: usize,
    buf: Vec<u8>,
    buf_pos: usize,
    record_scratch: Vec<u8>,
    bytes_remaining: u64,
    coins_read: u64,
    sha256: bitcoin_hashes::sha256::HashEngine,
    last_outpoint: Option<crate::transaction::NonNullOutPoint>,
}

impl RunReader {
    fn open(
        storage: &dyn crate::storage::Storage,
        expected: RunMeta,
        read_chunk_sectors: usize,
    ) -> Result<RunReader, RunSortError> {
        assert!(read_chunk_sectors >= 1);
        assert!(read_chunk_sectors <= RUN_READ_CHUNK_SECTORS_MAX);
        let file = crate::storage::FileId::SwiftSyncRun(expected.run_id.get());
        let mut header_sector = crate::storage::Sector::ZERO;
        storage.read_sectors(file, 0, std::slice::from_mut(&mut header_sector))?;
        let Some(decoded) = decode_run_header_sector(&header_sector, expected.run_id) else {
            return Err(RunSortError::CorruptRun(expected.run_id.get()));
        };
        if decoded.coin_count != expected.coin_count
            || decoded.payload_len != expected.payload_len
            || decoded.payload_digest != expected.payload_digest
        {
            return Err(RunSortError::CorruptRun(expected.run_id.get()));
        }
        let total_payload_sectors = decoded.payload_len.get().div_ceil(SECTOR_SIZE_U64);
        assert!(total_payload_sectors >= 1);
        Ok(RunReader {
            meta: decoded,
            next_sector: 1,
            total_payload_sectors,
            read_chunk_sectors,
            buf: Vec::with_capacity(read_chunk_sectors * crate::storage::SECTOR_SIZE),
            buf_pos: 0,
            record_scratch: Vec::with_capacity(64),
            bytes_remaining: decoded.payload_len.get(),
            coins_read: 0,
            sha256: bitcoin_hashes::sha256::Hash::engine(),
            last_outpoint: None,
        })
    }

    fn refill(
        &mut self,
        storage: &dyn crate::storage::Storage,
        sector_scratch: &mut Vec<crate::storage::Sector>,
    ) -> Result<bool, RunSortError> {
        if self.bytes_remaining == 0 {
            return Ok(false);
        }
        let payload_sectors_read = self.next_sector - 1;
        if payload_sectors_read >= self.total_payload_sectors {
            return Err(RunSortError::CorruptRun(self.meta.run_id.get()));
        }
        let sectors_left = self.total_payload_sectors - payload_sectors_read;
        let read_chunk_u64 = u64::try_from(self.read_chunk_sectors).expect("usize fits in u64");
        let to_read = usize::try_from(sectors_left.min(read_chunk_u64))
            .expect("bounded chunk sectors fit in usize");
        assert!(to_read >= 1);
        sector_scratch.resize(to_read, crate::storage::Sector::ZERO);
        let file = crate::storage::FileId::SwiftSyncRun(self.meta.run_id.get());
        storage.read_sectors(file, self.next_sector, &mut sector_scratch[..to_read])?;
        self.next_sector += u64::try_from(to_read).expect("usize fits in u64");
        self.buf.clear();
        self.buf_pos = 0;
        let raw_bytes = to_read * crate::storage::SECTOR_SIZE;
        let raw_bytes_u64 = u64::try_from(raw_bytes).expect("usize fits in u64");
        let take_bytes = usize::try_from(self.bytes_remaining.min(raw_bytes_u64))
            .expect("bounded chunk bytes fit in usize");
        assert!(take_bytes >= 1);
        let mut remaining = take_bytes;
        for sector in &sector_scratch[..to_read] {
            if remaining == 0 {
                break;
            }
            let take = remaining.min(crate::storage::SECTOR_SIZE);
            let slice = &sector.as_bytes()[..take];
            self.sha256.input(slice);
            self.buf.extend_from_slice(slice);
            remaining -= take;
        }
        assert_eq!(remaining, 0);
        self.bytes_remaining -= u64::try_from(take_bytes).expect("usize fits in u64");
        Ok(true)
    }

    fn read_exact(
        &mut self,
        storage: &dyn crate::storage::Storage,
        sector_scratch: &mut Vec<crate::storage::Sector>,
        mut out: &mut [u8],
    ) -> Result<(), RunSortError> {
        while !out.is_empty() {
            if self.buf_pos == self.buf.len() && !self.refill(storage, sector_scratch)? {
                return Err(RunSortError::CorruptRun(self.meta.run_id.get()));
            }
            let avail = self.buf.len() - self.buf_pos;
            let take = avail.min(out.len());
            assert!(take >= 1);
            out[..take].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + take]);
            self.buf_pos += take;
            out = &mut out[take..];
        }
        Ok(())
    }

    fn read_varint_into_scratch(
        &mut self,
        storage: &dyn crate::storage::Storage,
        sector_scratch: &mut Vec<crate::storage::Sector>,
    ) -> Result<u64, RunSortError> {
        let start = self.record_scratch.len();
        for _ in 0..crate::coin_compression::VARINT_BYTES_MAX {
            let mut byte = [0u8; 1];
            self.read_exact(storage, sector_scratch, &mut byte)?;
            self.record_scratch.push(byte[0]);
            if (byte[0] & 0x80) == 0 {
                let mut slice = &self.record_scratch[start..];
                let value = crate::coin_compression::decode_varint(&mut slice)
                    .map_err(|_| RunSortError::CorruptRun(self.meta.run_id.get()))?;
                assert!(slice.is_empty());
                return Ok(value);
            }
        }
        Err(RunSortError::CorruptRun(self.meta.run_id.get()))
    }

    fn next_coin(
        &mut self,
        storage: &dyn crate::storage::Storage,
        sector_scratch: &mut Vec<crate::storage::Sector>,
    ) -> Result<
        Option<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )>,
        RunSortError,
    > {
        if self.coins_read == self.meta.coin_count.get() {
            if self.buf_pos != self.buf.len() || self.bytes_remaining != 0 {
                return Err(RunSortError::CorruptRun(self.meta.run_id.get()));
            }
            let digest =
                bitcoin_hashes::sha256::Hash::from_engine(self.sha256.clone()).to_byte_array();
            if digest != self.meta.payload_digest {
                return Err(RunSortError::CorruptRun(self.meta.run_id.get()));
            }
            return Ok(None);
        }
        let run_id = self.meta.run_id.get();
        let mut op_bytes = [0u8; 36];
        self.read_exact(storage, sector_scratch, &mut op_bytes)?;
        let mut op_slice = op_bytes.as_slice();
        let raw_op = crate::transaction::OutPoint::decode(&mut op_slice)
            .map_err(|_| RunSortError::CorruptRun(run_id))?;
        let outpoint = crate::transaction::NonNullOutPoint::new(raw_op)
            .ok_or(RunSortError::CorruptRun(run_id))?;
        if let Some(prev) = self.last_outpoint
            && outpoint <= prev
        {
            return Err(RunSortError::CorruptRun(run_id));
        }
        self.last_outpoint = Some(outpoint);

        self.record_scratch.clear();
        let code_u64 = self.read_varint_into_scratch(storage, sector_scratch)?;
        let code = u32::try_from(code_u64).map_err(|_| RunSortError::CorruptRun(run_id))?;
        let height_raw = code >> 1;
        let is_coinbase = (code & 1) == 1;
        let height = std::num::NonZeroU32::new(height_raw)
            .filter(|h| h.get() <= crate::undo::COIN_HEIGHT_MAX)
            .ok_or(RunSortError::CorruptRun(run_id))?;

        let mut raw_out_num = [0u8; crate::utxo_forest::OUT_NUM_BYTES];
        self.read_exact(storage, sector_scratch, &mut raw_out_num)?;
        let out_num = crate::utxo_forest::OutNum::from_le_bytes(raw_out_num);

        self.record_scratch.clear();
        let compressed_amount = self.read_varint_into_scratch(storage, sector_scratch)?;
        let amount_u64 = crate::coin_compression::decompress_amount(compressed_amount)
            .map_err(|_| RunSortError::CorruptRun(run_id))?;
        let amount_i64 = i64::try_from(amount_u64).expect("decompressed amount fits in i64");
        let value = crate::transaction::Amount::from_satoshis(amount_i64)
            .map_err(|_| RunSortError::CorruptRun(run_id))?;

        self.record_scratch.clear();
        let tag = self.read_varint_into_scratch(storage, sector_scratch)?;
        let payload_len = match tag {
            0 | 1 => 20usize,
            2..=5 => 32usize,
            _ => {
                let raw_len = tag - 6;
                if raw_len > SCRIPT_SIZE_MAX_U64 {
                    return Err(RunSortError::CorruptRun(run_id));
                }
                usize::try_from(raw_len).expect("bounded script length fits in usize")
            }
        };
        let old_len = self.record_scratch.len();
        self.record_scratch.resize(old_len + payload_len, 0);
        let mut payload = std::mem::take(&mut self.record_scratch);
        let read_result = self.read_exact(storage, sector_scratch, &mut payload[old_len..]);
        self.record_scratch = payload;
        read_result?;
        let mut script_slice = self.record_scratch.as_slice();
        let script_bytes = crate::coin_compression::decompress_script(&mut script_slice)
            .map_err(|_| RunSortError::CorruptRun(run_id))?;
        assert!(script_slice.is_empty());
        let script_pubkey = crate::transaction::SpendableScript::new(script_bytes)
            .map_err(|_| RunSortError::CorruptRun(run_id))?;

        self.coins_read += 1;
        assert!(self.coins_read <= self.meta.coin_count.get());
        Ok(Some((
            outpoint,
            crate::utxo_forest::ForestCoin::new(value, script_pubkey, height, is_coinbase, out_num),
        )))
    }
}

enum MergeSource {
    Disk(Box<RunReader>),
    Memory(
        std::vec::IntoIter<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )>,
    ),
}

impl MergeSource {
    fn next_coin(
        &mut self,
        storage: &dyn crate::storage::Storage,
        sector_scratch: &mut Vec<crate::storage::Sector>,
    ) -> Result<
        Option<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )>,
        RunSortError,
    > {
        match self {
            MergeSource::Disk(reader) => reader.next_coin(storage, sector_scratch),
            MergeSource::Memory(iter) => Ok(iter.next()),
        }
    }
}

struct HeapItem {
    outpoint: crate::transaction::NonNullOutPoint,
    coin: crate::utxo_forest::ForestCoin,
    source_index: usize,
}

impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.outpoint == other.outpoint && self.source_index == other.source_index
    }
}

impl Eq for HeapItem {}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .outpoint
            .cmp(&self.outpoint)
            .then_with(|| other.source_index.cmp(&self.source_index))
    }
}

pub(crate) enum MergeEmitError<E> {
    Sort(RunSortError),
    Emit(E),
}

struct HintedCoinRunSorter {
    memory_budget: usize,
    buffer: Vec<(
        crate::transaction::NonNullOutPoint,
        crate::utxo_forest::ForestCoin,
    )>,
    buffer_bytes: usize,
    runs: std::collections::VecDeque<RunMeta>,
    next_run_id: Option<std::num::NonZeroU32>,
    runs_written: u32,
    total_coins: u64,
}

impl HintedCoinRunSorter {
    fn new(memory_budget: usize) -> HintedCoinRunSorter {
        assert!(memory_budget >= SWIFTSYNC_RUN_MEMORY_BUDGET_MIN);
        HintedCoinRunSorter {
            memory_budget,
            buffer: Vec::new(),
            buffer_bytes: 0,
            runs: std::collections::VecDeque::new(),
            next_run_id: Some(std::num::NonZeroU32::MIN),
            runs_written: 0,
            total_coins: 0,
        }
    }

    fn alloc_run_id(&mut self) -> Result<std::num::NonZeroU32, RunSortError> {
        let id = self.next_run_id.ok_or(RunSortError::TooManyRuns)?;
        self.next_run_id = id.checked_add(1);
        self.runs_written = self.runs_written.saturating_add(1);
        Ok(id)
    }

    fn push(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
        outpoint: crate::transaction::NonNullOutPoint,
        coin: crate::utxo_forest::ForestCoin,
    ) -> Result<(), RunSortError> {
        let entry_bytes = OUTPOINT_MEM_BYTES + coin.memory_bytes();
        if !self.buffer.is_empty()
            && self.buffer_bytes.saturating_add(entry_bytes) > self.memory_budget
        {
            self.spill_buffer(storage)?;
        }
        self.buffer.push((outpoint, coin));
        self.buffer_bytes = self.buffer_bytes.saturating_add(entry_bytes);
        self.total_coins = self
            .total_coins
            .checked_add(1)
            .expect("total hinted coins fit in u64");
        Ok(())
    }

    fn spill_buffer(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
    ) -> Result<(), RunSortError> {
        assert!(!self.buffer.is_empty());
        let spilled_count = u64::try_from(self.buffer.len()).expect("usize fits in u64");
        self.buffer.sort_unstable_by_key(|(outpoint, _)| *outpoint);
        let run_id = self.alloc_run_id()?;
        let mut writer = StreamingRunWriter::new(storage, run_id);
        for (outpoint, coin) in self.buffer.drain(..) {
            writer.push(outpoint, &coin)?;
        }
        let meta = writer.finish()?;
        assert_eq!(meta.coin_count.get(), spilled_count);
        self.runs.push_back(meta);
        self.buffer_bytes = 0;
        assert!(self.buffer.is_empty());
        Ok(())
    }

    fn merge_parameters(&self) -> (usize, usize) {
        let max_readers =
            (self.memory_budget / crate::storage::SECTOR_SIZE).clamp(2, MERGE_FAN_IN_MAX);
        let read_chunk_sectors = (self.memory_budget / (max_readers * crate::storage::SECTOR_SIZE))
            .clamp(1, RUN_READ_CHUNK_SECTORS_MAX);
        assert!(max_readers >= 2);
        assert!(read_chunk_sectors >= 1);
        (max_readers, read_chunk_sectors)
    }

    fn reduce_runs_to_fan_in(
        &mut self,
        storage: &mut dyn crate::storage::Storage,
    ) -> Result<usize, RunSortError> {
        let (fan_in, read_chunk_sectors) = self.merge_parameters();
        if !self.runs.is_empty() && !self.buffer.is_empty() && self.runs.len() >= fan_in {
            self.spill_buffer(storage)?;
        }
        let mut sector_scratch = Vec::with_capacity(read_chunk_sectors);
        while self.runs.len() > fan_in {
            let runs_before = self.runs.len();
            let batch_len = self.runs.len().min(fan_in);
            let mut batch = Vec::with_capacity(batch_len);
            let mut batch_expected_coins: u64 = 0;
            let mut batch_max_id: u32 = 0;
            for _ in 0..batch_len {
                let meta = self
                    .runs
                    .pop_front()
                    .expect("runs length checked above fan_in");
                assert!(meta.run_id.get() > batch_max_id);
                batch_max_id = meta.run_id.get();
                batch_expected_coins = batch_expected_coins
                    .checked_add(meta.coin_count.get())
                    .expect("merged coin count fits in u64");
                batch.push(meta);
            }
            let out_run_id = self.alloc_run_id()?;
            assert!(out_run_id.get() > batch_max_id);
            let mut readers = Vec::with_capacity(batch.len());
            for meta in batch {
                readers.push(RunReader::open(storage, meta, read_chunk_sectors)?);
            }
            let mut heap = std::collections::BinaryHeap::with_capacity(readers.len());
            for (index, reader) in readers.iter_mut().enumerate() {
                if let Some((outpoint, coin)) = reader.next_coin(storage, &mut sector_scratch)? {
                    heap.push(HeapItem {
                        outpoint,
                        coin,
                        source_index: index,
                    });
                }
            }
            let mut writer = StreamingRunWriter::new(storage, out_run_id);
            while let Some(item) = heap.pop() {
                writer.push(item.outpoint, &item.coin)?;
                if let Some((outpoint, coin)) =
                    readers[item.source_index].next_coin(writer.storage, &mut sector_scratch)?
                {
                    heap.push(HeapItem {
                        outpoint,
                        coin,
                        source_index: item.source_index,
                    });
                }
            }
            let merged_meta = writer.finish()?;
            assert_eq!(merged_meta.coin_count.get(), batch_expected_coins);
            drop(readers);
            self.runs.push_back(merged_meta);
            assert!(self.runs.len() < runs_before);
            let min_live_id = self
                .runs
                .front()
                .expect("runs nonempty after pushing merged run")
                .run_id
                .get();
            assert!(batch_max_id < min_live_id);
            storage
                .remove_segments_below(crate::storage::SegmentKind::SwiftSyncRun, min_live_id)?;
        }
        assert!(self.runs.len() <= fan_in);
        Ok(read_chunk_sectors)
    }

    fn merge_into<E>(
        mut self,
        storage: &dyn crate::storage::Storage,
        read_chunk_sectors: usize,
        mut emit: impl FnMut(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        ) -> Result<(), E>,
    ) -> Result<u64, MergeEmitError<E>> {
        if self.runs.is_empty() {
            self.buffer.sort_unstable_by_key(|(outpoint, _)| *outpoint);
            let mut prev: Option<crate::transaction::NonNullOutPoint> = None;
            let mut emitted: u64 = 0;
            for (outpoint, coin) in self.buffer {
                if let Some(last) = prev
                    && outpoint <= last
                {
                    return Err(MergeEmitError::Sort(RunSortError::DuplicateOutPoint));
                }
                prev = Some(outpoint);
                emit(outpoint, coin).map_err(MergeEmitError::Emit)?;
                emitted += 1;
            }
            assert_eq!(emitted, self.total_coins);
            return Ok(emitted);
        }

        let mut sources =
            Vec::with_capacity(self.runs.len() + usize::from(!self.buffer.is_empty()));
        for meta in self.runs {
            let reader =
                RunReader::open(storage, meta, read_chunk_sectors).map_err(MergeEmitError::Sort)?;
            sources.push(MergeSource::Disk(Box::new(reader)));
        }
        if !self.buffer.is_empty() {
            self.buffer.sort_unstable_by_key(|(outpoint, _)| *outpoint);
            for pair in self.buffer.windows(2) {
                if pair[1].0 <= pair[0].0 {
                    return Err(MergeEmitError::Sort(RunSortError::DuplicateOutPoint));
                }
            }
            sources.push(MergeSource::Memory(self.buffer.into_iter()));
        }

        let mut sector_scratch = Vec::with_capacity(read_chunk_sectors);
        let mut heap = std::collections::BinaryHeap::with_capacity(sources.len());
        for (index, source) in sources.iter_mut().enumerate() {
            if let Some((outpoint, coin)) = source
                .next_coin(storage, &mut sector_scratch)
                .map_err(MergeEmitError::Sort)?
            {
                heap.push(HeapItem {
                    outpoint,
                    coin,
                    source_index: index,
                });
            }
        }

        let mut prev: Option<crate::transaction::NonNullOutPoint> = None;
        let mut emitted: u64 = 0;
        while let Some(item) = heap.pop() {
            if let Some(last) = prev
                && item.outpoint <= last
            {
                return Err(MergeEmitError::Sort(RunSortError::DuplicateOutPoint));
            }
            prev = Some(item.outpoint);
            emit(item.outpoint, item.coin).map_err(MergeEmitError::Emit)?;
            emitted += 1;
            if let Some((outpoint, coin)) = sources[item.source_index]
                .next_coin(storage, &mut sector_scratch)
                .map_err(MergeEmitError::Sort)?
            {
                heap.push(HeapItem {
                    outpoint,
                    coin,
                    source_index: item.source_index,
                });
            }
        }
        assert_eq!(emitted, self.total_coins);
        Ok(emitted)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TxOutputSpan {
    offset: u32,
    count: std::num::NonZeroU32,
}

impl TxOutputSpan {
    fn take(next_offset: &mut u32, count: usize) -> Option<Self> {
        let offset = *next_offset;
        let count = std::num::NonZeroU32::new(u32::try_from(count).ok()?)?;
        let end = offset.checked_add(count.get())?;
        if end as usize > crate::transaction::TX_OUTPUTS_COUNT_MAX {
            return None;
        }
        assert!(offset < end);
        *next_offset = end;
        Some(Self { offset, count })
    }
}

type TxOutputSpans = std::collections::HashMap<bitcoin_hashes::sha256d::Hash, TxOutputSpan>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OutputCommitment([u8; OUTPUT_COMMITMENT_BYTES]);

impl OutputCommitment {
    fn new(
        is_coinbase: bool,
        value: crate::transaction::Amount,
        script_pubkey: &[u8],
    ) -> OutputCommitment {
        assert!(script_pubkey.len() <= crate::transaction::BLOCK_BASE_SIZE_MAX);
        let script_len = u64::try_from(script_pubkey.len()).expect("usize fits in u64");
        let mut engine = bitcoin_hashes::sha256::Hash::engine();
        engine.input(&[u8::from(is_coinbase)]);
        engine.input(&value.satoshis().to_le_bytes());
        engine.input(&script_len.to_le_bytes());
        engine.input(script_pubkey);
        let digest = bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array();
        let mut bytes = [0u8; OUTPUT_COMMITMENT_BYTES];
        bytes.copy_from_slice(&digest[..OUTPUT_COMMITMENT_BYTES]);
        OutputCommitment(bytes)
    }
}

struct ScannedBlockOutputs {
    txs: TxOutputSpans,
    outputs: Vec<OutputCommitment>,
}

impl ScannedBlockOutputs {
    fn into_cached(self, first_out_num: u64) -> CachedBlockTxOffsets {
        CachedBlockTxOffsets::new(first_out_num, self.txs, self.outputs)
    }
}

struct CachedBlockTxOffsets {
    first_out_num: u64,
    txs: TxOutputSpans,
    outputs: Vec<OutputCommitment>,
}

impl CachedBlockTxOffsets {
    fn new(
        first_out_num: u64,
        txs: TxOutputSpans,
        outputs: Vec<OutputCommitment>,
    ) -> CachedBlockTxOffsets {
        assert!(!txs.is_empty());
        assert!(outputs.len() >= txs.len());
        assert!(outputs.len() <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
        debug_assert!(txs.values().all(|span| {
            span.offset
                .checked_add(span.count.get())
                .is_some_and(|end| {
                    usize::try_from(end).expect("u32 fits in usize") <= outputs.len()
                })
        }));
        CachedBlockTxOffsets {
            first_out_num,
            txs,
            outputs,
        }
    }

    fn lookup(&self, raw: crate::transaction::OutPoint) -> Option<(u32, OutputCommitment)> {
        let span = self
            .txs
            .get(&raw.txid)
            .filter(|span| raw.vout < span.count.get())?;
        let output_offset = span
            .offset
            .checked_add(raw.vout)
            .expect("validated output offset plus vout fits in u32");
        let output_index = usize::try_from(output_offset).expect("u32 fits in usize");
        assert!(output_index < self.outputs.len());
        Some((output_offset, self.outputs[output_index]))
    }
}

struct CachedBlockEntry {
    last_used: u64,
    offsets: CachedBlockTxOffsets,
}

fn scan_block_tx_offsets(raw: &[u8]) -> Option<ScannedBlockOutputs> {
    use crate::transaction::{SizeMin, Transaction, TxIn, TxOut};

    const TX_SIZE_MIN: usize = Transaction::SIZE_MIN + TxIn::SIZE_MIN + TxOut::SIZE_MIN;
    let mut input = raw;
    crate::block::BlockHeader::decode(&mut input).ok()?;
    let tx_count = crate::serialize::read_compact_size(&mut input).ok()?;
    let base_bytes_max = crate::transaction::BLOCK_BASE_SIZE_MAX - crate::block::BLOCK_HEADER_SIZE;
    let tx_count_max = input.len().min(base_bytes_max) / TX_SIZE_MIN;
    if !(1..=tx_count_max).contains(&tx_count) {
        return None;
    }
    assert!(tx_count <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
    let mut txs = TxOutputSpans::with_capacity(tx_count);
    let mut outputs = Vec::with_capacity(tx_count);
    let mut next_offset = 0;
    for tx_index in 0..tx_count {
        let is_coinbase = tx_index == 0;
        let mut out_count = 0usize;
        let mut invalid_output = false;
        let span = crate::transaction::scan_raw_with_inputs_and_output_values(
            &mut input,
            |_| {},
            |value, script_pubkey| {
                out_count += 1;
                if !invalid_output && outputs.len() < crate::transaction::TX_OUTPUTS_COUNT_MAX {
                    if script_pubkey.len() <= crate::transaction::BLOCK_BASE_SIZE_MAX
                        && let Ok(amount) = crate::transaction::Amount::from_satoshis(value)
                    {
                        outputs.push(OutputCommitment::new(is_coinbase, amount, script_pubkey));
                    } else {
                        invalid_output = true;
                    }
                }
            },
        )
        .ok()?;
        if invalid_output {
            return None;
        }
        let span_outputs = TxOutputSpan::take(&mut next_offset, out_count)?;
        if txs.insert(span.txid(), span_outputs).is_some() {
            return None;
        }
    }
    if !input.is_empty() {
        return None;
    }
    let next_offset_usize = usize::try_from(next_offset).expect("u32 fits in usize");
    assert_eq!(txs.len(), tx_count);
    assert!(!txs.is_empty());
    assert!(next_offset_usize >= tx_count);
    assert_eq!(outputs.len(), next_offset_usize);
    Some(ScannedBlockOutputs { txs, outputs })
}

struct BlockOutNumCache {
    max_txs: usize,
    total_txs: usize,
    max_outputs: usize,
    total_outputs: usize,
    clock: u64,
    lru: std::collections::BTreeMap<u64, std::num::NonZeroU32>,
    entries: std::collections::HashMap<std::num::NonZeroU32, CachedBlockEntry>,
    #[cfg(test)]
    store_read_count: usize,
}

impl BlockOutNumCache {
    fn new(max_txs: usize) -> BlockOutNumCache {
        Self::with_limits(max_txs, OUT_NUM_CACHE_OUTPUTS_MAX)
    }

    fn with_limits(max_txs: usize, max_outputs: usize) -> BlockOutNumCache {
        assert!(max_txs >= 1);
        assert!(max_outputs >= 1);
        BlockOutNumCache {
            max_txs,
            total_txs: 0,
            max_outputs,
            total_outputs: 0,
            clock: 0,
            lru: std::collections::BTreeMap::new(),
            entries: std::collections::HashMap::new(),
            #[cfg(test)]
            store_read_count: 0,
        }
    }

    fn contains(&self, height: std::num::NonZeroU32) -> bool {
        self.entries.contains_key(&height)
    }

    fn next_sequence(clock: &mut u64) -> u64 {
        *clock = clock.checked_add(1).expect("lru sequence fits in u64");
        *clock
    }

    fn get(&mut self, height: std::num::NonZeroU32) -> Option<&CachedBlockTxOffsets> {
        assert_eq!(self.lru.len(), self.entries.len());
        let entry = self.entries.get_mut(&height)?;
        assert!(entry.last_used <= self.clock);
        if entry.last_used < self.clock {
            let removed = self.lru.remove(&entry.last_used);
            assert_eq!(removed, Some(height));
            entry.last_used = Self::next_sequence(&mut self.clock);
            let previous = self.lru.insert(entry.last_used, height);
            assert!(previous.is_none());
        }
        Some(&entry.offsets)
    }

    fn insert_entry(&mut self, height: std::num::NonZeroU32, entry: CachedBlockTxOffsets) {
        let entry_txs = entry.txs.len();
        let entry_outputs = entry.outputs.len();
        assert!(entry_txs >= 1);
        assert!(entry_outputs >= entry_txs);
        assert!(entry_outputs <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
        assert_eq!(self.lru.len(), self.entries.len());
        if (entry_txs > self.max_txs || entry_outputs > self.max_outputs)
            && !self.entries.is_empty()
        {
            self.entries.clear();
            self.lru.clear();
            self.total_txs = 0;
            self.total_outputs = 0;
        }
        let sequence = Self::next_sequence(&mut self.clock);
        if let Some(previous) = self.entries.insert(
            height,
            CachedBlockEntry {
                last_used: sequence,
                offsets: entry,
            },
        ) {
            self.total_txs -= previous.offsets.txs.len();
            self.total_outputs -= previous.offsets.outputs.len();
            let removed = self.lru.remove(&previous.last_used);
            assert_eq!(removed, Some(height));
        }
        let prev_lru = self.lru.insert(sequence, height);
        assert!(prev_lru.is_none());
        self.total_txs = self
            .total_txs
            .checked_add(entry_txs)
            .expect("cached tx count fits in usize");
        self.total_outputs = self
            .total_outputs
            .checked_add(entry_outputs)
            .expect("cached output count fits in usize");
        let evictions_max = self.entries.len().saturating_sub(1);
        for _ in 0..evictions_max {
            if self.total_txs <= self.max_txs && self.total_outputs <= self.max_outputs {
                break;
            }
            let (last_used, oldest) = self
                .lru
                .pop_first()
                .expect("lru tracks every cached height");
            let evicted = self
                .entries
                .remove(&oldest)
                .expect("entries contains every height in the lru");
            assert_eq!(evicted.last_used, last_used);
            self.total_txs -= evicted.offsets.txs.len();
            self.total_outputs -= evicted.offsets.outputs.len();
        }
        assert_eq!(self.lru.len(), self.entries.len());
        if self.entries.len() > 1 {
            assert!(self.total_txs <= self.max_txs);
            assert!(self.total_outputs <= self.max_outputs);
        }
    }

    fn insert_checked_block(
        &mut self,
        height: std::num::NonZeroU32,
        first_out_num: u64,
        block: &crate::block::CheckedBlock,
    ) {
        let tx_count = block.transactions_count().get();
        let outputs_count = usize::try_from(block.outputs_count()).expect("u32 fits in usize");
        let mut txs = TxOutputSpans::with_capacity(tx_count);
        let mut outputs = Vec::with_capacity(outputs_count);
        let mut next_offset = 0;
        let mut insert = |txid, is_coinbase, tx_outputs: &crate::transaction::CheckedOutputs| {
            let span = TxOutputSpan::take(&mut next_offset, tx_outputs.len().get())
                .expect("checked transactions have outputs within the block limit");
            for output in tx_outputs.iter() {
                outputs.push(OutputCommitment::new(
                    is_coinbase,
                    output.value(),
                    output.script_pubkey(),
                ));
            }
            let previous = txs.insert(txid, span);
            assert!(previous.is_none());
        };
        insert(block.coinbase().txid(), true, block.coinbase().outputs());
        for tx in block.rest() {
            insert(tx.txid(), false, tx.outputs());
        }
        assert_eq!(txs.len(), tx_count);
        assert_eq!(next_offset, block.outputs_count());
        assert_eq!(outputs.len(), outputs_count);
        self.insert_entry(
            height,
            CachedBlockTxOffsets::new(first_out_num, txs, outputs),
        );
    }

    fn load_from_store(
        &mut self,
        store: &crate::storage::HeaderStore,
        coin_height: std::num::NonZeroU32,
        first_out_num: u64,
    ) -> Result<(), SwiftSyncIngestError> {
        assert!(!self.entries.contains_key(&coin_height));
        #[cfg(test)]
        {
            self.store_read_count += 1;
        }
        let height_usize = std::num::NonZeroUsize::try_from(coin_height)
            .expect("nonzero u32 height fits in nonzero usize");
        let raw = store
            .read_block(height_usize)
            .map_err(|error| match error {
                crate::storage::ReadBlockError::Io(io) => SwiftSyncIngestErrorKind::Storage(io),
                crate::storage::ReadBlockError::Corrupt => {
                    SwiftSyncIngestErrorKind::CorruptStoredBlock {
                        height: height_usize.get(),
                    }
                }
            })?;
        let scanned =
            scan_block_tx_offsets(&raw).ok_or(SwiftSyncIngestErrorKind::CorruptStoredBlock {
                height: height_usize.get(),
            })?;
        self.insert_entry(coin_height, scanned.into_cached(first_out_num));
        Ok(())
    }

    fn resolve_spent_out_num(
        &mut self,
        store: &crate::storage::HeaderStore,
        block_first_out_nums: &[u64],
        spending_height: usize,
        spent_coin: &crate::swiftsync::SpentCoin,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> Result<crate::utxo_forest::OutNum, SwiftSyncIngestError> {
        let coin_height = spent_coin.height();
        let coin_height_usize = usize::try_from(coin_height.get()).expect("u32 fits in usize");
        assert!(coin_height_usize >= 1);
        assert!(coin_height_usize < spending_height);
        assert!(coin_height_usize <= block_first_out_nums.len());
        let first_out_num = block_first_out_nums[coin_height_usize - 1];
        let entry = match self.get(coin_height) {
            Some(entry) => entry,
            None => {
                self.load_from_store(store, coin_height, first_out_num)?;
                self.get(coin_height).expect("loaded height is cached")
            }
        };
        assert_eq!(entry.first_out_num, first_out_num);
        let raw = outpoint.outpoint();
        let Some((output_offset, expected_commitment)) = entry.lookup(raw) else {
            return Err(SwiftSyncIngestErrorKind::SpentCoinNotInBlock {
                height: spending_height,
                coin_height,
                outpoint,
            }
            .into());
        };
        let actual_commitment = OutputCommitment::new(
            spent_coin.is_coinbase(),
            spent_coin.output().value(),
            spent_coin.output().script_pubkey().as_slice(),
        );
        if actual_commitment != expected_commitment {
            return Err(SwiftSyncIngestErrorKind::SpentCoinMismatch {
                height: spending_height,
                coin_height,
                outpoint,
            }
            .into());
        }
        let raw_out_num = first_out_num
            .checked_add(u64::from(output_offset))
            .ok_or(SwiftSyncIngestErrorKind::OutNumOverflow)?;
        Ok(crate::utxo_forest::OutNum::new(raw_out_num)
            .ok_or(SwiftSyncIngestErrorKind::OutNumOverflow)?)
    }
}

struct OwnedStagedRecord {
    raw_block: Vec<u8>,
    raw_undo: Vec<u8>,
    tx_count: u32,
    out_count: u32,
}

pub(crate) struct SwiftSyncIngestOutcome {
    pub(crate) forest: crate::utxo_forest::ExternalCoinForest,
    pub(crate) grid_checkpoint: crate::grid::GridCheckpoint,
    pub(crate) coins_count: u64,
    pub(crate) next_out_num: u64,
    pub(crate) runs_written: u32,
    pub(crate) block_tx_counts: Vec<std::num::NonZeroU32>,
    pub(crate) recovery_mode: SwiftSyncRecoveryMode,
    #[cfg(any(test, fuzzing))]
    pub(crate) spent_bitset: Option<crate::swiftsync::SpentBitset>,
}

pub(crate) struct SwiftSyncRunSession {
    recovery_mode: SwiftSyncRecoveryMode,
    accumulator: crate::swiftsync::SwiftSyncAccumulator,
    run_sorter: HintedCoinRunSorter,
    out_num_cache: BlockOutNumCache,
    target_height: usize,
    next_height: usize,
    next_out_num: u64,
    block_first_out_nums: Vec<u64>,
    block_tx_counts: Vec<std::num::NonZeroU32>,
    pending_stage: Vec<OwnedStagedRecord>,
    pending_stage_bytes: usize,
    #[cfg(test)]
    stage_flush_count: usize,
}

impl SwiftSyncRunSession {
    pub(crate) fn start(
        target_height: usize,
        config: SwiftSyncIngestConfig,
    ) -> Result<SwiftSyncRunSession, SwiftSyncIngestError> {
        if !config.is_valid() {
            return Err(SwiftSyncIngestErrorKind::InvalidConfig.into());
        }
        assert!(target_height >= 1);
        #[cfg(any(test, fuzzing))]
        let salt = match config.salt_override {
            Some(salt) => salt,
            None => crate::swiftsync::SwiftSyncSalt::random()
                .map_err(SwiftSyncIngestErrorKind::SaltIo)?,
        };
        #[cfg(not(any(test, fuzzing)))]
        let salt =
            crate::swiftsync::SwiftSyncSalt::random().map_err(SwiftSyncIngestErrorKind::SaltIo)?;
        Ok(SwiftSyncRunSession {
            recovery_mode: config.recovery_mode,
            accumulator: crate::swiftsync::SwiftSyncAccumulator::new(salt),
            run_sorter: HintedCoinRunSorter::new(config.run_memory_budget),
            out_num_cache: BlockOutNumCache::new(config.out_num_cache_txs_max),
            target_height,
            next_height: 1,
            next_out_num: 0,
            block_first_out_nums: Vec::with_capacity(target_height),
            block_tx_counts: Vec::with_capacity(target_height),
            pending_stage: Vec::new(),
            pending_stage_bytes: 0,
            #[cfg(test)]
            stage_flush_count: 0,
        })
    }

    fn flush_staged_batch(
        &mut self,
        store: &mut crate::storage::HeaderStore,
    ) -> Result<(), SwiftSyncIngestError> {
        if self.pending_stage.is_empty() {
            return Ok(());
        }
        let records: Vec<crate::storage::BlockRecord<'_>> = self
            .pending_stage
            .iter()
            .map(|entry| crate::storage::BlockRecord {
                raw_block: entry.raw_block.as_slice(),
                raw_undo: entry.raw_undo.as_slice(),
                tx_count: entry.tx_count,
                out_count: entry.out_count,
            })
            .collect();
        store.stage_blocks(&records)?;
        assert_eq!(store.staged_blocks_height(), self.next_height - 1);
        #[cfg(test)]
        {
            self.stage_flush_count += 1;
        }
        self.pending_stage.clear();
        self.pending_stage_bytes = 0;
        assert!(self.pending_stage.is_empty());
        assert_eq!(self.pending_stage_bytes, 0);
        Ok(())
    }

    pub(crate) fn next_height(&self) -> usize {
        self.next_height
    }

    pub(crate) fn target_height(&self) -> usize {
        self.target_height
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn absorb_block_retaining_on_err(
        &mut self,
        store: &mut crate::storage::HeaderStore,
        block: &crate::block::CheckedBlock,
        raw_block: Vec<u8>,
        spent_coins: Vec<crate::swiftsync::SpentCoin>,
        hints: &crate::swiftsync::EliasFano,
        ancestor_median_time_past: impl Fn(usize) -> u32,
        script_pool: &mut crate::script_pool::ScriptPool,
    ) -> Result<
        (),
        (
            SwiftSyncIngestError,
            Vec<u8>,
            Vec<crate::swiftsync::SpentCoin>,
        ),
    > {
        let height = block.position().height().get();
        assert_eq!(height, self.next_height);
        assert!(height <= self.target_height);

        let (checked, block_delta) = match self.accumulator.check_block_delta(
            block,
            &spent_coins,
            hints,
            ancestor_median_time_past,
            script_pool,
        ) {
            Ok(ok) => ok,
            Err(error) => {
                return Err((
                    SwiftSyncIngestErrorKind::BlockCheck { height, error }.into(),
                    raw_block,
                    spent_coins,
                ));
            }
        };

        let first_out_num = self.next_out_num;
        let out_count = block.outputs_count();
        let Some(next_out_num) = first_out_num
            .checked_add(u64::from(out_count))
            .filter(|&v| v <= crate::utxo_forest::OUT_NUM_COUNT_MAX)
        else {
            return Err((
                SwiftSyncIngestErrorKind::OutNumOverflow.into(),
                raw_block,
                spent_coins,
            ));
        };

        let (hinted_coins, external_spend_outpoints) = checked.into_ingest_parts();
        assert_eq!(external_spend_outpoints.len(), spent_coins.len());

        let mut spent_out_nums: Vec<crate::utxo_forest::OutNum> =
            Vec::with_capacity(spent_coins.len());
        assert_eq!(
            store.staged_blocks_height() + self.pending_stage.len(),
            height - 1
        );
        for (outpoint, spent_coin) in external_spend_outpoints.iter().zip(spent_coins.iter()) {
            let coin_height = spent_coin.height();
            let coin_height_usize = usize::try_from(coin_height.get()).expect("u32 fits in usize");
            if coin_height_usize > store.staged_blocks_height()
                && !self.out_num_cache.contains(coin_height)
                && let Err(error) = self.flush_staged_batch(store)
            {
                return Err((error, raw_block, spent_coins));
            }
            let out_num = match self.out_num_cache.resolve_spent_out_num(
                store,
                &self.block_first_out_nums,
                height,
                spent_coin,
                *outpoint,
            ) {
                Ok(out_num) => out_num,
                Err(error) => return Err((error, raw_block, spent_coins)),
            };
            assert!(out_num.get() < first_out_num);
            spent_out_nums.push(out_num);
        }
        assert_eq!(spent_out_nums.len(), spent_coins.len());

        let mut overwritten_undo: crate::undo::UndoCoins = Vec::new();
        if let Some(prior_height) = crate::chainparams::bip30_repeat_prior_height(block.position())
        {
            let prior_height_usize =
                usize::try_from(prior_height.get()).expect("u32 fits in usize");
            assert!(prior_height_usize >= 1);
            assert!(prior_height_usize <= self.block_first_out_nums.len());
            let prior_first_out_num = self.block_first_out_nums[prior_height_usize - 1];
            let coinbase_txid = block.coinbase().txid();
            for (vout, output) in (0u32..).zip(block.coinbase().outputs().iter()) {
                if let crate::transaction::CheckedOutput::Spendable(spendable) = output {
                    let outpoint =
                        crate::transaction::NonNullOutPoint::from_txid_vout(coinbase_txid, vout);
                    let Some(out_num) = prior_first_out_num
                        .checked_add(u64::from(vout))
                        .and_then(crate::utxo_forest::OutNum::new)
                    else {
                        return Err((
                            SwiftSyncIngestErrorKind::OutNumOverflow.into(),
                            raw_block,
                            spent_coins,
                        ));
                    };
                    assert!(out_num.get() < first_out_num);
                    overwritten_undo.push((
                        outpoint,
                        crate::utxo_forest::ForestCoin::from_output(
                            spendable.clone(),
                            prior_height,
                            true,
                            out_num,
                        ),
                    ));
                }
            }
        }
        overwritten_undo.sort_unstable_by_key(|(outpoint, _)| *outpoint);

        let mut spent_undo: crate::undo::UndoCoins = Vec::with_capacity(spent_coins.len());
        for ((outpoint, spent_coin), out_num) in external_spend_outpoints
            .into_iter()
            .zip(spent_coins)
            .zip(spent_out_nums)
        {
            spent_undo.push((outpoint, spent_coin.into_forest_coin(out_num)));
        }
        let raw_undo =
            crate::undo::encode_undo(block.position().hash(), &spent_undo, &overwritten_undo);

        self.accumulator.merge(&block_delta);

        for hinted in hinted_coins {
            let (outpoint, coin) = match hinted.into_forest_entry(first_out_num) {
                Ok(entry) => entry,
                Err(_) => {
                    return Err((
                        SwiftSyncIngestErrorKind::OutNumOverflow.into(),
                        raw_block,
                        Vec::new(),
                    ));
                }
            };
            assert!(coin.out_num().get() >= first_out_num);
            assert!(coin.out_num().get() < next_out_num);
            if let Err(error) = self.run_sorter.push(store.storage_mut(), outpoint, coin) {
                return Err((error.into(), raw_block, Vec::new()));
            }
        }

        let height_u32 = std::num::NonZeroU32::try_from(block.position().height())
            .expect("validated block height fits in NonZeroU32");
        self.out_num_cache
            .insert_checked_block(height_u32, first_out_num, block);
        self.block_first_out_nums.push(first_out_num);
        let tx_count_u32 = u32::try_from(block.transactions_count().get())
            .expect("checked block transaction count fits in u32");
        let tx_count_nz =
            std::num::NonZeroU32::new(tx_count_u32).expect("checked block has coinbase");
        self.block_tx_counts.push(tx_count_nz);
        self.next_out_num = next_out_num;
        self.next_height += 1;

        let record_bytes = raw_block.len().saturating_add(raw_undo.len());
        self.pending_stage.push(OwnedStagedRecord {
            raw_block,
            raw_undo,
            tx_count: tx_count_u32,
            out_count,
        });
        self.pending_stage_bytes = self.pending_stage_bytes.saturating_add(record_bytes);
        if self.pending_stage_bytes >= STAGE_BATCH_BYTES_MAX
            && let Err(error) = self.flush_staged_batch(store)
        {
            return Err((error, Vec::new(), Vec::new()));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn absorb_block(
        &mut self,
        store: &mut crate::storage::HeaderStore,
        block: &crate::block::CheckedBlock,
        raw_block: Vec<u8>,
        spent_coins: Vec<crate::swiftsync::SpentCoin>,
        hints: &crate::swiftsync::EliasFano,
        ancestor_median_time_past: impl Fn(usize) -> u32,
        script_pool: &mut crate::script_pool::ScriptPool,
    ) -> Result<(), SwiftSyncIngestError> {
        self.absorb_block_retaining_on_err(
            store,
            block,
            raw_block,
            spent_coins,
            hints,
            ancestor_median_time_past,
            script_pool,
        )
        .map_err(|(error, _, _)| error)
    }

    pub(crate) fn finish_and_ingest(
        mut self,
        store: &mut crate::storage::HeaderStore,
        grid_blocks_max: u64,
        forest_config: crate::utxo_forest::ForestConfig,
        #[cfg(any(test, fuzzing))] track_spent_bitset: bool,
    ) -> Result<SwiftSyncIngestOutcome, SwiftSyncIngestError> {
        assert_eq!(self.next_height, self.target_height + 1);
        assert_eq!(self.block_tx_counts.len(), self.target_height);

        self.accumulator
            .finish()
            .map_err(|_| SwiftSyncIngestErrorKind::NonZeroAccumulator)?;

        self.flush_staged_batch(store)?;
        drop(self.out_num_cache);
        assert_eq!(store.staged_blocks_height(), self.target_height);
        assert_eq!(store.staged_next_out_num(), self.next_out_num);

        let read_chunk_sectors = self.run_sorter.reduce_runs_to_fan_in(store.storage_mut())?;
        let runs_written = self.run_sorter.runs_written;
        let expected_coins = self.run_sorter.total_coins;

        if store
            .storage()
            .file_bytes(crate::storage::FileId::UtxoGrid)?
            != 0
        {
            store
                .storage_mut()
                .truncate_sectors(crate::storage::FileId::UtxoGrid, 0)?;
            store.storage_mut().sync(crate::storage::FileId::UtxoGrid)?;
        }

        let mut grid_storage = store
            .storage()
            .utxo_grid_storage()
            .ok_or(SwiftSyncIngestErrorKind::RequiresPersistentStore)?;

        #[cfg(any(test, fuzzing))]
        let mut spent_bitset =
            track_spent_bitset.then(|| crate::swiftsync::SpentBitset::all_spent(self.next_out_num));

        let mut emitted_coins: u64 = 0;
        let mut run_sorter = Some(self.run_sorter);
        let run_storage = store.storage();
        let ingest_result = crate::utxo_forest::ExternalCoinForest::ingest_snapshot_bottom_level(
            grid_storage.as_mut(),
            crate::storage::FileId::UtxoGrid,
            grid_blocks_max,
            forest_config,
            |push| -> Result<(), SwiftSyncIngestError> {
                let sorter = run_sorter
                    .take()
                    .expect("ingest_snapshot_bottom_level invokes feed once");
                let count = sorter
                    .merge_into(run_storage, read_chunk_sectors, |outpoint, coin| {
                        #[cfg(any(test, fuzzing))]
                        if let Some(bitset) = &mut spent_bitset {
                            bitset.mark_unspent(coin.out_num());
                        }
                        emitted_coins += 1;
                        push(crate::utxo_forest::TableEntry::new(
                            outpoint,
                            crate::utxo_forest::TableValue::Coin(coin),
                        ))
                        .map_err(|error| {
                            SwiftSyncIngestError::from(SwiftSyncIngestErrorKind::Storage(
                                error.to_storage_error(),
                            ))
                        })
                    })
                    .map_err(|error| match error {
                        MergeEmitError::Sort(sort_err) => {
                            SwiftSyncIngestError::from(SwiftSyncIngestErrorKind::RunSort(sort_err))
                        }
                        MergeEmitError::Emit(emit_err) => emit_err,
                    })?;
                assert_eq!(count, expected_coins);
                assert_eq!(emitted_coins, expected_coins);
                Ok(())
            },
        );
        let (forest, grid_checkpoint) = match ingest_result {
            Ok(ok) => ok,
            Err(crate::utxo_forest::SnapshotIngestError::Feed(feed)) => return Err(feed),
            Err(crate::utxo_forest::SnapshotIngestError::Forest(forest)) => {
                return Err(SwiftSyncIngestErrorKind::Storage(forest.to_storage_error()).into());
            }
        };
        assert_eq!(emitted_coins, expected_coins);
        assert!(emitted_coins <= self.next_out_num);
        #[cfg(any(test, fuzzing))]
        if let Some(bitset) = &spent_bitset {
            assert_eq!(bitset.len(), self.next_out_num);
            assert_eq!(bitset.unspent_count(), emitted_coins);
        }

        Ok(SwiftSyncIngestOutcome {
            forest,
            grid_checkpoint,
            coins_count: emitted_coins,
            next_out_num: self.next_out_num,
            runs_written,
            block_tx_counts: self.block_tx_counts,
            recovery_mode: self.recovery_mode,
            #[cfg(any(test, fuzzing))]
            spent_bitset,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_regtest_block(
        height: usize,
        prev: crate::block::BlockHeader,
        nonce_tag: u32,
        coinbase_outputs: Vec<crate::transaction::TxOut>,
        rest: Vec<crate::transaction::Transaction>,
    ) -> crate::block::Block {
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.extend_from_slice(&nonce_tag.to_le_bytes());
        let coinbase = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
                },
                script_sig,
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            coinbase_outputs,
            0,
        )
        .unwrap();
        let mut txids = Vec::with_capacity(1 + rest.len());
        txids.push(coinbase.txid().to_byte_array());
        for tx in &rest {
            txids.push(tx.txid().to_byte_array());
        }
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev.hash(),
            merkle_root: crate::merkle::root(txids).hash,
            time: prev.time + 1,
            bits: crate::chainparams::Network::Regtest.genesis().bits,
            nonce: 0,
        });
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest,
            }),
        }
    }

    fn spend_tx(
        inputs: Vec<(bitcoin_hashes::sha256d::Hash, u32)>,
        outputs: Vec<crate::transaction::TxOut>,
    ) -> crate::transaction::Transaction {
        crate::transaction::Transaction::new(
            1,
            inputs
                .into_iter()
                .map(|(txid, vout)| crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint { txid, vout },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                })
                .collect(),
            outputs,
            0,
        )
        .unwrap()
    }

    fn op_true(value: i64) -> crate::transaction::TxOut {
        crate::transaction::TxOut {
            value,
            script_pubkey: vec![0x51],
        }
    }

    fn op_true_padded(value: i64, tag: u32) -> crate::transaction::TxOut {
        let mut script = Vec::with_capacity(22);
        script.push(0x00);
        script.push(0x14);
        let bytes = tag.to_le_bytes();
        for i in 0..20 {
            script.push(bytes[i % 4].wrapping_add(i as u8));
        }
        crate::transaction::TxOut {
            value,
            script_pubkey: script,
        }
    }

    fn op_return(tag: u8) -> crate::transaction::TxOut {
        crate::transaction::TxOut {
            value: 0,
            script_pubkey: vec![crate::script::OP_RETURN, 0x01, tag],
        }
    }

    fn decode_checked(
        chain: &crate::chain::Chain,
        height: usize,
        block: &crate::block::Block,
    ) -> crate::block::CheckedBlock {
        let mut raw = Vec::new();
        block.encode(&mut raw);
        let position = chain
            .block_position(std::num::NonZeroUsize::new(height).unwrap())
            .unwrap();
        crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
    }

    fn build_regtest_chain_with_spends(
        extra_spend_blocks: usize,
    ) -> (Vec<crate::block::Block>, Vec<crate::block::Block>) {
        assert!(extra_spend_blocks >= 3);
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let mut blocks = Vec::with_capacity(101 + extra_spend_blocks);
        let mut prev = genesis;
        for height in 1..=101usize {
            let outputs = match height {
                1 => vec![op_true(5_000_000_000), op_return(0x01)],
                2 => vec![op_true(3_000_000_000), op_true(2_000_000_000)],
                3 => vec![
                    op_true(1_500_000_000),
                    op_return(0x02),
                    op_true(3_500_000_000),
                ],
                _ => vec![op_true(5_000_000_000)],
            };
            let block = make_regtest_block(height, prev, height as u32, outputs, Vec::new());
            prev = block.header;
            blocks.push(block);
        }

        let mut spendable_pool: Vec<(bitcoin_hashes::sha256d::Hash, u32, i64)> = Vec::new();
        for idx in 0..extra_spend_blocks {
            let height = 102 + idx;
            let mature_idx = idx;
            let cb_tx = &blocks[mature_idx].transactions.as_ref().unwrap().first;
            let cb_txid = cb_tx.txid();
            let mut rest = Vec::new();
            let mut inputs = vec![(cb_txid, 0u32)];
            let mut total_in = cb_tx.outputs()[0].value;
            if let Some((prev_txid, prev_vout, prev_val)) = spendable_pool.pop() {
                inputs.push((prev_txid, prev_vout));
                total_in += prev_val;
            }
            let out_a = total_in / 3;
            let out_b = total_in / 3;
            let fan_out = 40usize;
            let fan_each = 10_000i64;
            let out_c = total_in - out_a - out_b - (fan_out as i64) * fan_each - 10_000;
            let mut tx1_outputs = vec![
                op_true(out_a),
                op_return((height & 0xff) as u8),
                op_true(out_b),
                op_true(out_c),
            ];
            for k in 0..fan_out {
                tx1_outputs.push(op_true_padded(
                    fan_each,
                    (height as u32) * 100 + (k as u32) + 1,
                ));
            }
            let tx1 = spend_tx(inputs, tx1_outputs);
            let tx2 = spend_tx(
                vec![(tx1.txid(), 0)],
                vec![op_true(out_a / 2), op_true(out_a - out_a / 2 - 1_000)],
            );
            spendable_pool.push((tx1.txid(), 2, out_b));
            spendable_pool.push((tx2.txid(), 0, out_a / 2));
            rest.push(tx1);
            rest.push(tx2);

            let block = make_regtest_block(
                height,
                prev,
                height as u32,
                vec![op_true(5_000_000_000)],
                rest,
            );
            prev = block.header;
            blocks.push(block);
        }

        let fork_base = blocks[103].header;
        let cb4_txid = blocks[3].transactions.as_ref().unwrap().first.txid();
        let cb5_txid = blocks[4].transactions.as_ref().unwrap().first.txid();
        let mut fork = Vec::new();
        let mut fork_prev = fork_base;
        for step in 0..(extra_spend_blocks + 3) {
            let height = 105 + step;
            let rest = match step {
                0 => vec![spend_tx(
                    vec![(cb4_txid, 0)],
                    vec![op_true(2_400_000_000), op_true(2_500_000_000)],
                )],
                1 => vec![spend_tx(
                    vec![(cb5_txid, 0)],
                    vec![op_true(4_900_000_000), op_return(0xfe)],
                )],
                _ => Vec::new(),
            };
            let block = make_regtest_block(
                height,
                fork_prev,
                10_000 + height as u32,
                vec![op_true(5_000_000_000)],
                rest,
            );
            fork_prev = block.header;
            fork.push(block);
        }
        (blocks, fork)
    }

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "elo-swiftsync-ingest-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn connect_all_blocks(chain: &mut crate::chain::Chain, blocks: &[crate::block::Block]) {
        let start_height = chain.connected_height() + 1;
        let checked: Vec<_> = blocks
            .iter()
            .enumerate()
            .map(|(offset, block)| decode_checked(chain, start_height + offset, block))
            .collect();
        let rest: Vec<_> = checked[1..].iter().collect();
        chain.connect_blocks(&checked[0], &rest).unwrap();
    }

    fn encoded_coin_set_bytes(
        coins: &std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        >,
    ) -> u64 {
        coins
            .values()
            .map(|coin| {
                let script_len = coin.script_pubkey().as_slice().len();
                let entry_bytes = 36
                    + 1
                    + 8
                    + 4
                    + 1
                    + crate::utxo_forest::OUT_NUM_BYTES
                    + crate::serialize::compact_size_length(script_len)
                    + script_len;
                u64::try_from(entry_bytes).expect("usize fits in u64")
            })
            .sum()
    }

    #[test]
    fn swiftsync_regtest_matches_normal_sync_and_connects_disconnects_and_restarts() {
        let network = crate::chainparams::Network::Regtest;
        let (all_blocks, fork_blocks) = build_regtest_chain_with_spends(9);
        assert_eq!(all_blocks.len(), 110);
        let sync_height = 108usize;
        let sync_blocks = &all_blocks[..sync_height];
        let post_blocks = &all_blocks[sync_height..];

        let root = unique_temp_dir("parity");
        let normal_dir = root.join("normal");
        let swift_dir = root.join("swift");
        let files_dir = root.join("files");
        std::fs::create_dir_all(&files_dir).unwrap();
        let blocks_path = files_dir.join("blocks.dat");
        let spent_path = files_dir.join("spent.dat");
        let hints_path = files_dir.join("hints.dat");

        let sync_headers: Vec<_> = sync_blocks.iter().map(|b| b.header).collect();
        let mut normal_chain = crate::chain::Chain::open(
            network,
            &normal_dir,
            crate::fixtures::CLOCK,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        normal_chain
            .extend(
                crate::fixtures::headers_batch(&sync_headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_all_blocks(&mut normal_chain, sync_blocks);
        normal_chain.flush().unwrap();
        normal_chain.export_swiftsync_local_files(&blocks_path, &spent_path, &hints_path);

        let normal_stats = normal_chain.utxo_stats().unwrap();
        let normal_coins = normal_chain.collect_all_coins().unwrap();
        let normal_hints = normal_chain.produce_hintsfile(sync_height).unwrap();

        let posix = crate::storage::PosixStorage::open(&swift_dir).unwrap();
        let mut swift_chain = crate::chain::Chain::open_with_storage_and_spent_bitset_tracking(
            network,
            Box::new(posix),
            crate::fixtures::CLOCK,
            true,
        )
        .unwrap();
        swift_chain
            .extend(
                crate::fixtures::headers_batch(&sync_headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        assert_eq!(swift_chain.connected_height(), 0);
        assert_eq!(swift_chain.utxo_summary().coins_count(), 0);

        let config = SwiftSyncIngestConfig {
            run_memory_budget: SWIFTSYNC_RUN_MEMORY_BUDGET_MIN,
            out_num_cache_txs_max: 4,
            recovery_mode: SwiftSyncRecoveryMode::RestartFromScratch,
            salt_override: Some(crate::swiftsync::SwiftSyncSalt::from_bytes([0x42; 32])),
        };
        let info = swift_chain
            .swiftsync_from_local_files(&blocks_path, &spent_path, &hints_path, config)
            .unwrap();
        assert_eq!(info.height, sync_height);
        assert_eq!(info.tip_hash, sync_blocks[sync_height - 1].header.hash());
        assert_eq!(info.coins_loaded, normal_stats.txouts());
        assert_eq!(
            info.recovery_mode,
            SwiftSyncRecoveryMode::RestartFromScratch
        );
        assert!(info.runs_written >= 2);

        let swift_stats = swift_chain.utxo_stats().unwrap();
        assert_eq!(swift_stats, normal_stats);

        let swift_coins = swift_chain.collect_all_coins().unwrap();
        assert_eq!(swift_coins, normal_coins);
        assert_eq!(
            swift_chain.produce_hintsfile(sync_height).unwrap(),
            normal_hints
        );

        let counts = swift_chain.forest_level_table_counts().unwrap();
        for &upper in &counts[..crate::utxo_forest::FOREST_LEVELS_COUNT - 1] {
            assert_eq!(upper, 0);
        }
        assert!(counts[crate::utxo_forest::FOREST_LEVELS_COUNT - 1] >= 1);

        let runs_dir = swift_dir.join(crate::storage::SegmentKind::SwiftSyncRun.dir_name());
        if runs_dir.exists() {
            assert_eq!(std::fs::read_dir(&runs_dir).unwrap().count(), 0);
        }

        let post_headers: Vec<_> = post_blocks.iter().map(|b| b.header).collect();
        normal_chain
            .extend(
                crate::fixtures::headers_batch(&post_headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_all_blocks(&mut normal_chain, post_blocks);
        normal_chain.flush().unwrap();

        swift_chain
            .extend(
                crate::fixtures::headers_batch(&post_headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_all_blocks(&mut swift_chain, post_blocks);
        swift_chain.flush().unwrap();

        assert_eq!(
            swift_chain.utxo_stats().unwrap(),
            normal_chain.utxo_stats().unwrap()
        );
        assert_eq!(
            swift_chain.collect_all_coins().unwrap(),
            normal_chain.collect_all_coins().unwrap()
        );

        let fork_headers: Vec<_> = fork_blocks.iter().map(|b| b.header).collect();
        let normal_reorg = normal_chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            normal_reorg,
            Some(crate::chain::Extended::Reorged {
                full: false,
                fork_height: 104,
            })
        );
        connect_all_blocks(&mut normal_chain, &fork_blocks);
        normal_chain.flush().unwrap();

        let swift_reorg = swift_chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            swift_reorg,
            Some(crate::chain::Extended::Reorged {
                full: false,
                fork_height: 104,
            })
        );
        connect_all_blocks(&mut swift_chain, &fork_blocks);
        swift_chain.flush().unwrap();

        let reorg_height = 104 + fork_blocks.len();
        assert_eq!(swift_chain.connected_height(), reorg_height);
        assert_eq!(normal_chain.connected_height(), reorg_height);
        assert_eq!(
            swift_chain.utxo_stats().unwrap(),
            normal_chain.utxo_stats().unwrap()
        );
        assert_eq!(
            swift_chain.collect_all_coins().unwrap(),
            normal_chain.collect_all_coins().unwrap()
        );
        assert_eq!(
            swift_chain.produce_hintsfile(reorg_height).unwrap(),
            normal_chain.produce_hintsfile(reorg_height).unwrap()
        );

        drop(swift_chain);
        std::fs::create_dir_all(&runs_dir).unwrap();
        std::fs::write(runs_dir.join("run00001.dat"), vec![0u8; 4096]).unwrap();
        std::fs::write(runs_dir.join("run00002.dat"), vec![0u8; 4096]).unwrap();

        let reopened = crate::chain::Chain::open(
            network,
            &swift_dir,
            crate::fixtures::CLOCK,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(std::fs::read_dir(&runs_dir).unwrap().count(), 0);
        assert_eq!(reopened.connected_height(), reorg_height);
        assert_eq!(
            reopened.utxo_stats().unwrap(),
            normal_chain.utxo_stats().unwrap()
        );
        assert_eq!(
            reopened.collect_all_coins().unwrap(),
            normal_chain.collect_all_coins().unwrap()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn swiftsync_crash_at_every_write_step_yields_old_or_finished_state_and_cleans_runs() {
        let network = crate::chainparams::Network::Regtest;
        let (all_blocks, _) = build_regtest_chain_with_spends(6);
        let sync_height = all_blocks.len();
        assert_eq!(sync_height, 107);
        let headers: Vec<_> = all_blocks.iter().map(|b| b.header).collect();

        let root = unique_temp_dir("crash");
        let blocks_path = root.join("blocks.dat");
        let spent_path = root.join("spent.dat");
        let hints_path = root.join("hints.dat");

        let normal_sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut normal_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(normal_sim),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        normal_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_all_blocks(&mut normal_chain, &all_blocks);
        normal_chain.flush().unwrap();
        normal_chain.export_swiftsync_local_files(&blocks_path, &spent_path, &hints_path);
        let expected_stats = normal_chain.utxo_stats().unwrap();
        let expected_coins = normal_chain.collect_all_coins().unwrap();

        let sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut swift_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(sim.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        swift_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let base_disk = sim.disk().reboot();
        sim.disk().clear_trace();

        let config = SwiftSyncIngestConfig {
            run_memory_budget: SWIFTSYNC_RUN_MEMORY_BUDGET_MIN,
            out_num_cache_txs_max: 8,
            recovery_mode: SwiftSyncRecoveryMode::RestartFromScratch,
            salt_override: Some(crate::swiftsync::SwiftSyncSalt::from_bytes([0x7a; 32])),
        };
        let info = swift_chain
            .swiftsync_from_local_files(&blocks_path, &spent_path, &hints_path, config)
            .unwrap();
        assert!(info.runs_written >= 2);
        assert!(
            sim.disk()
                .segment_ids(crate::storage::SegmentKind::SwiftSyncRun)
                .is_empty()
        );
        let ops = sim.disk().ops().to_vec();
        assert!(!ops.is_empty());

        let mut saw_old = false;
        let mut saw_finished = false;
        let mut first_finished_op: Option<usize> = None;
        let mut pre_commit_disk_with_runs: Option<crate::storage::test_support::SimDisk> = None;

        for (stop_op, op) in ops.iter().enumerate() {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                &base_disk, &ops, stop_op, None,
            );
            let had_runs_before_open = !crashed
                .segment_ids(crate::storage::SegmentKind::SwiftSyncRun)
                .is_empty();
            let crashed_sim = crate::storage::test_support::SharedSimStorage::new(crashed.clone());
            let reopened = crate::chain::Chain::open_with_storage(
                network,
                Box::new(crashed_sim.clone()),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            assert!(
                crashed_sim
                    .disk()
                    .segment_ids(crate::storage::SegmentKind::SwiftSyncRun)
                    .is_empty(),
                "leftover swiftsync runs must be removed on reopen at op {stop_op}"
            );
            match reopened.connected_height() {
                0 => {
                    assert!(
                        first_finished_op.is_none(),
                        "crash at op {stop_op} reverted after commit"
                    );
                    saw_old = true;
                    assert_eq!(reopened.utxo_summary().coins_count(), 0);
                    assert_eq!(reopened.best_block_hash(), network.genesis().hash());
                    assert!(
                        crashed_sim
                            .disk()
                            .durable_bytes(crate::storage::FileId::UtxoGrid)
                            .is_empty()
                    );
                    if had_runs_before_open && pre_commit_disk_with_runs.is_none() {
                        pre_commit_disk_with_runs = Some(crashed);
                    }
                }
                h if h == sync_height => {
                    saw_finished = true;
                    first_finished_op.get_or_insert(stop_op);
                    let stats = reopened.utxo_stats().unwrap();
                    assert_eq!(stats, expected_stats);
                    assert_eq!(reopened.collect_all_coins().unwrap(), expected_coins);
                }
                other => {
                    panic!("unexpected intermediate height {other} after crash at op {stop_op}")
                }
            }

            if matches!(
                op,
                crate::storage::test_support::RecordedOp::Write {
                    file: crate::storage::FileId::Superblock,
                    ..
                }
            ) {
                for torn_bytes in [1usize, 16, 64, 512, 2048, 4095] {
                    let torn = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                        &base_disk,
                        &ops,
                        stop_op,
                        Some(torn_bytes),
                    );
                    let torn_sim = crate::storage::test_support::SharedSimStorage::new(torn);
                    let torn_chain = crate::chain::Chain::open_with_storage(
                        network,
                        Box::new(torn_sim.clone()),
                        crate::fixtures::CLOCK,
                    )
                    .unwrap();
                    assert!(
                        torn_sim
                            .disk()
                            .segment_ids(crate::storage::SegmentKind::SwiftSyncRun)
                            .is_empty()
                    );
                    match torn_chain.connected_height() {
                        0 => {
                            assert_eq!(torn_chain.utxo_summary().coins_count(), 0);
                            assert_eq!(torn_chain.best_block_hash(), network.genesis().hash());
                        }
                        h if h == sync_height => {
                            assert_eq!(torn_chain.utxo_stats().unwrap(), expected_stats);
                            assert_eq!(torn_chain.collect_all_coins().unwrap(), expected_coins);
                        }
                        other => panic!(
                            "unexpected intermediate height {other} after torn superblock write at op {stop_op} ({torn_bytes} bytes)"
                        ),
                    }
                }
            }
        }
        assert!(saw_old);
        assert!(saw_finished);

        let retry_disk =
            pre_commit_disk_with_runs.expect("recorded at least one run write before commit");
        let retry_sim = crate::storage::test_support::SharedSimStorage::new(retry_disk);
        let mut retry_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(retry_sim.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(retry_chain.connected_height(), 0);
        assert!(
            retry_sim
                .disk()
                .segment_ids(crate::storage::SegmentKind::SwiftSyncRun)
                .is_empty()
        );
        retry_chain
            .swiftsync_from_local_files(&blocks_path, &spent_path, &hints_path, config)
            .unwrap();
        assert_eq!(retry_chain.utxo_stats().unwrap(), expected_stats);
        assert_eq!(retry_chain.collect_all_coins().unwrap(), expected_coins);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn swiftsync_nonzero_accumulator_leaves_no_coins_and_errors_clearly() {
        let network = crate::chainparams::Network::Regtest;
        let (all_blocks, _) = build_regtest_chain_with_spends(5);
        let sync_height = all_blocks.len();
        let headers: Vec<_> = all_blocks.iter().map(|b| b.header).collect();

        let root = unique_temp_dir("nonzero");
        let blocks_path = root.join("blocks.dat");
        let spent_path = root.join("spent.dat");
        let hints_path = root.join("hints.dat");
        let bad_hints_path = root.join("bad_hints.dat");

        let normal_sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut normal_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(normal_sim),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        normal_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_all_blocks(&mut normal_chain, &all_blocks);
        normal_chain.flush().unwrap();
        normal_chain.export_swiftsync_local_files(&blocks_path, &spent_path, &hints_path);

        let orig_hints =
            crate::swiftsync::Hintsfile::decode(&std::fs::read(&hints_path).unwrap()).unwrap();
        let mut mutated_records = Vec::with_capacity(sync_height);
        for h in 1..=sync_height {
            let h_nz = std::num::NonZeroU32::new(h as u32).unwrap();
            if h == 10 {
                mutated_records.push(crate::swiftsync::EliasFano::empty());
            } else {
                mutated_records.push(orig_hints.block_hints(h_nz).unwrap().clone());
            }
        }
        let mut bad_bytes = Vec::new();
        crate::swiftsync::Hintsfile::new(mutated_records)
            .unwrap()
            .encode(&mut bad_bytes);
        std::fs::write(&bad_hints_path, &bad_bytes).unwrap();

        let sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut swift_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(sim.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        swift_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        sim.disk().clear_trace();

        let config = SwiftSyncIngestConfig {
            run_memory_budget: SWIFTSYNC_RUN_MEMORY_BUDGET_MIN,
            out_num_cache_txs_max: 8,
            recovery_mode: SwiftSyncRecoveryMode::RestartFromScratch,
            salt_override: Some(crate::swiftsync::SwiftSyncSalt::from_bytes([0x99; 32])),
        };
        let err = swift_chain
            .swiftsync_from_local_files(&blocks_path, &spent_path, &bad_hints_path, config)
            .unwrap_err();
        assert!(matches!(
            err.kind(),
            SwiftSyncIngestErrorKind::NonZeroAccumulator
        ));
        let msg = err.to_string();
        assert!(msg.contains("nonzero"));
        assert!(msg.contains("no coins"));

        let utxo_grid_writes = sim
            .disk()
            .ops()
            .iter()
            .filter(|op| {
                matches!(
                    op,
                    crate::storage::test_support::RecordedOp::Write {
                        file: crate::storage::FileId::UtxoGrid,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(utxo_grid_writes, 0);
        assert!(
            sim.disk()
                .durable_bytes(crate::storage::FileId::UtxoGrid)
                .is_empty()
        );
        assert!(
            sim.disk()
                .segment_ids(crate::storage::SegmentKind::SwiftSyncRun)
                .is_empty()
        );
        assert_eq!(swift_chain.connected_height(), 0);
        assert_eq!(swift_chain.utxo_summary().coins_count(), 0);
        assert_eq!(swift_chain.best_block_hash(), network.genesis().hash());

        let rebooted_sim = crate::storage::test_support::SharedSimStorage::new(sim.disk().reboot());
        let mut reopened = crate::chain::Chain::open_with_storage(
            network,
            Box::new(rebooted_sim),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(reopened.connected_height(), 0);
        assert_eq!(reopened.utxo_summary().coins_count(), 0);

        reopened
            .swiftsync_from_local_files(&blocks_path, &spent_path, &hints_path, config)
            .unwrap();
        assert_eq!(reopened.connected_height(), sync_height);
        assert_eq!(
            reopened.utxo_stats().unwrap(),
            normal_chain.utxo_stats().unwrap()
        );

        let not_empty = reopened
            .swiftsync_from_local_files(&blocks_path, &spent_path, &hints_path, config)
            .unwrap_err();
        assert!(matches!(
            not_empty.kind(),
            SwiftSyncIngestErrorKind::ChainNotEmpty { height } if *height == sync_height
        ));

        let bad_config = SwiftSyncIngestConfig {
            run_memory_budget: 1024,
            ..config
        };
        assert!(matches!(
            reopened
                .swiftsync_from_local_files(&blocks_path, &spent_path, &hints_path, bad_config)
                .unwrap_err()
                .kind(),
            SwiftSyncIngestErrorKind::InvalidConfig
        ));

        let mut mem_chain = crate::chain::Chain::new(network);
        mem_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        assert!(matches!(
            mem_chain
                .swiftsync_from_local_files(&blocks_path, &spent_path, &hints_path, config)
                .unwrap_err()
                .kind(),
            SwiftSyncIngestErrorKind::RequiresPersistentStore
        ));

        let short_sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut short_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(short_sim),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        short_chain
            .extend(
                crate::fixtures::headers_batch(&headers[..10]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        assert!(matches!(
            short_chain
                .swiftsync_from_local_files(&blocks_path, &spent_path, &hints_path, config)
                .unwrap_err()
                .kind(),
            SwiftSyncIngestErrorKind::MissingHeaders {
                target_height,
                header_height: 10,
            } if *target_height == sync_height
        ));

        let pub_dir = root.join("public-api");
        {
            let mut prep = crate::chain::Chain::open(
                network,
                &pub_dir,
                crate::fixtures::CLOCK,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            prep.extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        }
        let pub_info = crate::chain::swiftsync_from_local_files(
            network,
            &pub_dir,
            crate::fixtures::CLOCK,
            &blocks_path,
            &spent_path,
            &hints_path,
            config,
        )
        .unwrap();
        assert_eq!(pub_info.height, sync_height);
        let pub_reopened = crate::chain::Chain::open(
            network,
            &pub_dir,
            crate::fixtures::CLOCK,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(
            pub_reopened.utxo_stats().unwrap(),
            normal_chain.utxo_stats().unwrap()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn swiftsync_coin_store_write_amplification_within_stated_bound() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let mut blocks = Vec::with_capacity(145);
        let mut prev = genesis;
        for height in 1..=101usize {
            let block = make_regtest_block(
                height,
                prev,
                height as u32,
                vec![op_true(5_000_000_000)],
                Vec::new(),
            );
            prev = block.header;
            blocks.push(block);
        }
        let mut tag_counter: u32 = 1;
        for idx in 0..44usize {
            let height = 102 + idx;
            let cb_txid = blocks[idx].transactions.as_ref().unwrap().first.txid();
            let fan_out = 250usize;
            let per_out = 5_000_000_000i64 / (fan_out as i64 + 1);
            let mut outputs = Vec::with_capacity(fan_out);
            for _ in 0..fan_out {
                outputs.push(op_true_padded(per_out, tag_counter));
                tag_counter += 1;
            }
            let tx = spend_tx(vec![(cb_txid, 0)], outputs);
            let block = make_regtest_block(
                height,
                prev,
                height as u32,
                vec![op_true(5_000_000_000)],
                vec![tx],
            );
            prev = block.header;
            blocks.push(block);
        }
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();

        let root = unique_temp_dir("write-amp");
        let blocks_path = root.join("blocks.dat");
        let spent_path = root.join("spent.dat");
        let hints_path = root.join("hints.dat");

        let normal_sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut normal_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(normal_sim),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        normal_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_all_blocks(&mut normal_chain, &blocks);
        normal_chain.flush().unwrap();
        normal_chain.export_swiftsync_local_files(&blocks_path, &spent_path, &hints_path);
        let expected_stats = normal_chain.utxo_stats().unwrap();
        let expected_coins = normal_chain.collect_all_coins().unwrap();
        let final_set_bytes = encoded_coin_set_bytes(&expected_coins);
        assert!(final_set_bytes >= 800_000);

        let sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut swift_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(sim.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        swift_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        sim.disk().clear_trace();

        let config = SwiftSyncIngestConfig {
            run_memory_budget: 128 * 1024,
            out_num_cache_txs_max: OUT_NUM_CACHE_TXS_DEFAULT,
            recovery_mode: SwiftSyncRecoveryMode::RestartFromScratch,
            salt_override: Some(crate::swiftsync::SwiftSyncSalt::from_bytes([0x55; 32])),
        };
        let info = swift_chain
            .swiftsync_from_local_files(&blocks_path, &spent_path, &hints_path, config)
            .unwrap();
        assert!(info.runs_written >= 6);
        assert_eq!(swift_chain.utxo_stats().unwrap(), expected_stats);
        assert_eq!(swift_chain.collect_all_coins().unwrap(), expected_coins);

        let mut utxo_grid_bytes_written: u64 = 0;
        let mut run_bytes_written: u64 = 0;
        for op in sim.disk().ops() {
            if let crate::storage::test_support::RecordedOp::Write { file, data, .. } = op {
                let bytes = u64::try_from(data.len() * crate::storage::SECTOR_SIZE)
                    .expect("usize fits in u64");
                match file {
                    crate::storage::FileId::UtxoGrid => utxo_grid_bytes_written += bytes,
                    crate::storage::FileId::SwiftSyncRun(_) => run_bytes_written += bytes,
                    _ => {}
                }
            }
        }
        assert!(utxo_grid_bytes_written >= final_set_bytes);
        assert!(
            utxo_grid_bytes_written * 100 <= final_set_bytes * 150,
            "coin store write amplification too high: grid_bytes={utxo_grid_bytes_written}, final_set_bytes={final_set_bytes}"
        );
        assert!(
            (utxo_grid_bytes_written + run_bytes_written) * 100 <= final_set_bytes * 260,
            "total write amplification too high: grid_bytes={utxo_grid_bytes_written}, run_bytes={run_bytes_written}, final_set_bytes={final_set_bytes}"
        );

        let counts = swift_chain.forest_level_table_counts().unwrap();
        for &upper in &counts[..crate::utxo_forest::FOREST_LEVELS_COUNT - 1] {
            assert_eq!(upper, 0);
        }
        assert!(counts[crate::utxo_forest::FOREST_LEVELS_COUNT - 1] >= 1);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn swiftsync_multi_pass_merge_with_tiny_budget_matches_normal_sync() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let mut blocks = Vec::with_capacity(112);
        let mut prev = genesis;
        for height in 1..=101usize {
            let block = make_regtest_block(
                height,
                prev,
                height as u32,
                vec![op_true(5_000_000_000)],
                Vec::new(),
            );
            prev = block.header;
            blocks.push(block);
        }
        let mut tag_counter: u32 = 1;
        for idx in 0..10usize {
            let height = 102 + idx;
            let cb_txid = blocks[idx].transactions.as_ref().unwrap().first.txid();
            let fan_out = 180usize;
            let per_out = 5_000_000_000i64 / (fan_out as i64 + 1);
            let mut outputs = Vec::with_capacity(fan_out);
            for _ in 0..fan_out {
                outputs.push(op_true_padded(per_out, tag_counter));
                tag_counter += 1;
            }
            let tx = spend_tx(vec![(cb_txid, 0)], outputs);
            let block = make_regtest_block(
                height,
                prev,
                height as u32,
                vec![op_true(5_000_000_000)],
                vec![tx],
            );
            prev = block.header;
            blocks.push(block);
        }
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();

        let root = unique_temp_dir("multipass");
        let blocks_path = root.join("blocks.dat");
        let spent_path = root.join("spent.dat");
        let hints_path = root.join("hints.dat");

        let normal_sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut normal_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(normal_sim),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        normal_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_all_blocks(&mut normal_chain, &blocks);
        normal_chain.flush().unwrap();
        normal_chain.export_swiftsync_local_files(&blocks_path, &spent_path, &hints_path);
        let expected_stats = normal_chain.utxo_stats().unwrap();
        let expected_coins = normal_chain.collect_all_coins().unwrap();

        let sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut swift_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(sim.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        swift_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();

        let config = SwiftSyncIngestConfig {
            run_memory_budget: SWIFTSYNC_RUN_MEMORY_BUDGET_MIN,
            out_num_cache_txs_max: 4,
            recovery_mode: SwiftSyncRecoveryMode::RestartFromScratch,
            salt_override: Some(crate::swiftsync::SwiftSyncSalt::from_bytes([0x33; 32])),
        };
        let info = swift_chain
            .swiftsync_from_local_files(&blocks_path, &spent_path, &hints_path, config)
            .unwrap();
        assert!(info.runs_written > 10);
        assert!(
            sim.disk()
                .segment_ids(crate::storage::SegmentKind::SwiftSyncRun)
                .is_empty()
        );
        assert_eq!(swift_chain.utxo_stats().unwrap(), expected_stats);
        assert_eq!(swift_chain.collect_all_coins().unwrap(), expected_coins);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn swiftsync_rejects_pending_utxo_io_and_invalid_config_without_creating_dir() {
        let network = crate::chainparams::Network::Regtest;
        let (all_blocks, _) = build_regtest_chain_with_spends(3);
        let headers: Vec<_> = all_blocks.iter().map(|b| b.header).collect();

        let root = unique_temp_dir("guards");
        let blocks_path = root.join("blocks.dat");
        let spent_path = root.join("spent.dat");
        let hints_path = root.join("hints.dat");

        let normal_sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut normal_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(normal_sim),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        normal_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_all_blocks(&mut normal_chain, &all_blocks);
        normal_chain.flush().unwrap();
        normal_chain.export_swiftsync_local_files(&blocks_path, &spent_path, &hints_path);

        let untouched_dir = root.join("never-created");
        let invalid_config = SwiftSyncIngestConfig {
            run_memory_budget: 1024,
            ..SwiftSyncIngestConfig::default()
        };
        let err = crate::chain::swiftsync_from_local_files(
            network,
            &untouched_dir,
            crate::fixtures::CLOCK,
            &blocks_path,
            &spent_path,
            &hints_path,
            invalid_config,
        )
        .unwrap_err();
        assert!(matches!(
            err.kind(),
            SwiftSyncIngestErrorKind::InvalidConfig
        ));
        assert!(!untouched_dir.exists());

        let sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut swift_chain =
            crate::chain::Chain::open_with_storage(network, Box::new(sim), crate::fixtures::CLOCK)
                .unwrap();
        swift_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let mut swift_inner = swift_chain.into_inner();
        swift_inner.request_checkpoint();
        let in_flight = swift_inner
            .swiftsync_from_local_files(
                &blocks_path,
                &spent_path,
                &hints_path,
                SwiftSyncIngestConfig::default(),
            )
            .unwrap_err();
        assert!(matches!(
            in_flight.kind(),
            SwiftSyncIngestErrorKind::CommitInFlight
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn swiftsync_cleanup_failure_marks_store_needs_recovery() {
        let network = crate::chainparams::Network::Regtest;
        let (all_blocks, _) = build_regtest_chain_with_spends(3);
        let sync_height = all_blocks.len();
        let headers: Vec<_> = all_blocks.iter().map(|b| b.header).collect();

        let root = unique_temp_dir("cleanup-fail");
        let blocks_path = root.join("blocks.dat");
        let spent_path = root.join("spent.dat");
        let hints_path = root.join("hints.dat");
        let bad_hints_path = root.join("bad_hints.dat");

        let normal_sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut normal_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(normal_sim),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        normal_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_all_blocks(&mut normal_chain, &all_blocks);
        normal_chain.flush().unwrap();
        normal_chain.export_swiftsync_local_files(&blocks_path, &spent_path, &hints_path);

        let orig_hints =
            crate::swiftsync::Hintsfile::decode(&std::fs::read(&hints_path).unwrap()).unwrap();
        let mut mutated_records = Vec::with_capacity(sync_height);
        for h in 1..=sync_height {
            let h_nz = std::num::NonZeroU32::new(h as u32).unwrap();
            if h == 10 {
                mutated_records.push(crate::swiftsync::EliasFano::empty());
            } else {
                mutated_records.push(orig_hints.block_hints(h_nz).unwrap().clone());
            }
        }
        let mut bad_bytes = Vec::new();
        crate::swiftsync::Hintsfile::new(mutated_records)
            .unwrap()
            .encode(&mut bad_bytes);
        std::fs::write(&bad_hints_path, &bad_bytes).unwrap();

        let sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut swift_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(sim.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        swift_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        sim.fail_next(
            crate::storage::FileId::BlockSegment(0),
            crate::storage::Operation::Sync,
        );
        let config = SwiftSyncIngestConfig {
            out_num_cache_txs_max: 4,
            ..SwiftSyncIngestConfig::default()
        };
        let err = swift_chain
            .swiftsync_from_local_files(&blocks_path, &spent_path, &bad_hints_path, config)
            .unwrap_err();
        assert!(matches!(
            err.kind(),
            SwiftSyncIngestErrorKind::NonZeroAccumulator
        ));

        let retry = swift_chain
            .swiftsync_from_local_files(&blocks_path, &spent_path, &hints_path, config)
            .unwrap_err();
        assert!(matches!(
            retry.kind(),
            SwiftSyncIngestErrorKind::Storage(crate::storage::StorageError::NeedsRecovery)
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn swiftsync_empty_utxo_set_matches_normal_sync() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let mut blocks = Vec::with_capacity(3);
        let mut prev = genesis;
        for height in 1..=3usize {
            let block = make_regtest_block(
                height,
                prev,
                height as u32,
                vec![op_return(height as u8)],
                Vec::new(),
            );
            prev = block.header;
            blocks.push(block);
        }
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();

        let root = unique_temp_dir("empty-utxo");
        let blocks_path = root.join("blocks.dat");
        let spent_path = root.join("spent.dat");
        let hints_path = root.join("hints.dat");

        let normal_sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut normal_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(normal_sim),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        normal_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_all_blocks(&mut normal_chain, &blocks);
        normal_chain.flush().unwrap();
        normal_chain.export_swiftsync_local_files(&blocks_path, &spent_path, &hints_path);

        let swift_dir = root.join("swift");
        let mut swift_chain = crate::chain::Chain::open(
            network,
            &swift_dir,
            crate::fixtures::CLOCK,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        swift_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let info = swift_chain
            .swiftsync_from_local_files(
                &blocks_path,
                &spent_path,
                &hints_path,
                SwiftSyncIngestConfig::default(),
            )
            .unwrap();
        assert_eq!(info.height, 3);
        assert_eq!(info.coins_loaded, 0);
        assert_eq!(info.runs_written, 0);
        assert_eq!(
            swift_chain.utxo_stats().unwrap(),
            normal_chain.utxo_stats().unwrap()
        );
        assert!(swift_chain.collect_all_coins().unwrap().is_empty());

        drop(swift_chain);
        let reopened = crate::chain::Chain::open(
            network,
            &swift_dir,
            crate::fixtures::CLOCK,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(reopened.connected_height(), 3);
        assert_eq!(
            reopened.utxo_stats().unwrap(),
            normal_chain.utxo_stats().unwrap()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn run_header_rejects_zero_counts_and_posix_reclaims_consumed_runs() {
        let run_id = std::num::NonZeroU32::new(1).unwrap();
        let mut zero_coins_sector = crate::storage::Sector::ZERO;
        let mut header = Vec::with_capacity(RUN_HEADER_SIZE);
        RUN_MAGIC.encode(&mut header);
        RUN_VERSION.encode(&mut header);
        run_id.get().encode(&mut header);
        0u64.encode(&mut header);
        64u64.encode(&mut header);
        [0xab; 32].encode(&mut header);
        zero_coins_sector.as_bytes_mut()[..RUN_HEADER_SIZE].copy_from_slice(&header);
        assert!(decode_run_header_sector(&zero_coins_sector, run_id).is_none());

        let mut zero_len_sector = crate::storage::Sector::ZERO;
        header.clear();
        RUN_MAGIC.encode(&mut header);
        RUN_VERSION.encode(&mut header);
        run_id.get().encode(&mut header);
        1u64.encode(&mut header);
        0u64.encode(&mut header);
        [0xab; 32].encode(&mut header);
        zero_len_sector.as_bytes_mut()[..RUN_HEADER_SIZE].copy_from_slice(&header);
        assert!(decode_run_header_sector(&zero_len_sector, run_id).is_none());

        let root = unique_temp_dir("posix-reclaim");
        let mut posix = crate::storage::PosixStorage::open(&root).unwrap();
        let sector = crate::storage::Sector::ZERO;
        for id in 1..=3u32 {
            crate::storage::Storage::write_sectors(
                &mut posix,
                crate::storage::FileId::SwiftSyncRun(id),
                0,
                std::slice::from_ref(&sector),
            )
            .unwrap();
        }
        crate::storage::Storage::remove_segments_below(
            &mut posix,
            crate::storage::SegmentKind::SwiftSyncRun,
            3,
        )
        .unwrap();
        assert_eq!(
            crate::storage::Storage::file_bytes(&posix, crate::storage::FileId::SwiftSyncRun(1))
                .unwrap(),
            0
        );
        assert_eq!(
            crate::storage::Storage::file_bytes(&posix, crate::storage::FileId::SwiftSyncRun(2))
                .unwrap(),
            0
        );
        assert_eq!(
            crate::storage::Storage::file_bytes(&posix, crate::storage::FileId::SwiftSyncRun(3))
                .unwrap(),
            crate::storage::SECTOR_SIZE as u64
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn absorb_blame_distinguishes_block_peer_spent_peer_and_fatal_errors() {
        let block_err = |kind: SwiftSyncIngestErrorKind| SwiftSyncIngestError::from(kind);

        assert_eq!(
            block_err(SwiftSyncIngestErrorKind::InvalidBlock { height: 1 }).absorb_blame(),
            SwiftSyncAbsorbBlame::BlockPeer
        );
        assert_eq!(
            block_err(SwiftSyncIngestErrorKind::BlockCheck {
                height: 2,
                error: crate::swiftsync::SwiftSyncBlockError::SameBlockOutOfOrderSpend,
            })
            .absorb_blame(),
            SwiftSyncAbsorbBlame::BlockPeer
        );
        assert_eq!(
            block_err(SwiftSyncIngestErrorKind::BlockCheck {
                height: 2,
                error: crate::swiftsync::SwiftSyncBlockError::Consensus(
                    crate::utxo::ConnectError::MissingInputs
                ),
            })
            .absorb_blame(),
            SwiftSyncAbsorbBlame::BlockPeer
        );

        assert_eq!(
            block_err(SwiftSyncIngestErrorKind::BlockCheck {
                height: 2,
                error: crate::swiftsync::SwiftSyncBlockError::MissingSpentCoin,
            })
            .absorb_blame(),
            SwiftSyncAbsorbBlame::SpentPeer
        );
        assert_eq!(
            block_err(SwiftSyncIngestErrorKind::BlockCheck {
                height: 2,
                error: crate::swiftsync::SwiftSyncBlockError::Consensus(
                    crate::utxo::ConnectError::InputsBelowOutputs
                ),
            })
            .absorb_blame(),
            SwiftSyncAbsorbBlame::SpentPeer
        );

        let storage_err = block_err(SwiftSyncIngestErrorKind::BlockCheck {
            height: 2,
            error: crate::swiftsync::SwiftSyncBlockError::Consensus(
                crate::utxo::ConnectError::Storage(crate::storage::StorageError::needs_recovery()),
            ),
        });
        assert_eq!(storage_err.absorb_blame(), SwiftSyncAbsorbBlame::Fatal);
        assert!(storage_err.is_storage_error());

        assert_eq!(
            block_err(SwiftSyncIngestErrorKind::BlockCheck {
                height: 2,
                error: crate::swiftsync::SwiftSyncBlockError::Consensus(
                    crate::utxo::ConnectError::OutNumOverflow
                ),
            })
            .absorb_blame(),
            SwiftSyncAbsorbBlame::Fatal
        );
        assert_eq!(
            block_err(SwiftSyncIngestErrorKind::BlockCheck {
                height: 2,
                error: crate::swiftsync::SwiftSyncBlockError::HintIndexOutOfRange {
                    index: 9,
                    outputs_count: 1,
                },
            })
            .absorb_blame(),
            SwiftSyncAbsorbBlame::Fatal
        );
    }

    #[test]
    fn finish_disposition_and_storage_error_classification() {
        let make = |kind: SwiftSyncIngestErrorKind| SwiftSyncIngestError::from(kind);

        let run_sort_storage = make(SwiftSyncIngestErrorKind::RunSort(RunSortError::Storage(
            crate::storage::StorageError::needs_recovery(),
        )));
        assert!(run_sort_storage.is_storage_error());
        assert_eq!(
            run_sort_storage.finish_disposition(),
            SwiftSyncFinishDisposition::Fatal
        );

        let run_sort_corrupt = make(SwiftSyncIngestErrorKind::RunSort(RunSortError::CorruptRun(
            7,
        )));
        assert!(run_sort_corrupt.is_storage_error());
        assert_eq!(
            run_sort_corrupt.finish_disposition(),
            SwiftSyncFinishDisposition::Fatal
        );

        let corrupt_staged = make(SwiftSyncIngestErrorKind::CorruptStoredBlock { height: 5 });
        assert!(corrupt_staged.is_storage_error());
        assert_eq!(
            corrupt_staged.finish_disposition(),
            SwiftSyncFinishDisposition::Fatal
        );

        let invalid_config = make(SwiftSyncIngestErrorKind::InvalidConfig);
        assert!(!invalid_config.is_storage_error());
        assert_eq!(
            invalid_config.finish_disposition(),
            SwiftSyncFinishDisposition::Fatal
        );

        let too_many_runs = make(SwiftSyncIngestErrorKind::RunSort(RunSortError::TooManyRuns));
        assert!(!too_many_runs.is_storage_error());
        assert_eq!(
            too_many_runs.finish_disposition(),
            SwiftSyncFinishDisposition::Fatal
        );

        let nonzero = make(SwiftSyncIngestErrorKind::NonZeroAccumulator);
        assert!(!nonzero.is_storage_error());
        assert_eq!(
            nonzero.finish_disposition(),
            SwiftSyncFinishDisposition::FallbackToIbd
        );

        let missing_headers = make(SwiftSyncIngestErrorKind::MissingHeaders {
            target_height: 10,
            header_height: 8,
        });
        assert!(!missing_headers.is_storage_error());
        assert_eq!(
            missing_headers.finish_disposition(),
            SwiftSyncFinishDisposition::FallbackToIbd
        );

        let duplicate_outpoint = make(SwiftSyncIngestErrorKind::RunSort(
            RunSortError::DuplicateOutPoint,
        ));
        assert!(!duplicate_outpoint.is_storage_error());
        assert_eq!(
            duplicate_outpoint.finish_disposition(),
            SwiftSyncFinishDisposition::FallbackToIbd
        );
    }

    fn make_local_file_header(magic: [u8; 4], version: u8, block_count: u32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(LOCAL_FILE_HEADER_SIZE);
        magic.encode(&mut bytes);
        version.encode(&mut bytes);
        block_count.encode(&mut bytes);
        bytes
    }

    #[test]
    fn local_file_readers_reject_invalid_magic_before_unsupported_version() {
        let bad_magic = *b"XXXX";
        let bad_header = make_local_file_header(bad_magic, LOCAL_FILE_VERSION + 1, 0);

        assert!(matches!(
            SwiftSyncBlocksFileReader::open(std::io::Cursor::new(bad_header.clone())),
            Err(SwiftSyncInputError::InvalidMagic {
                file: LocalFileKind::Blocks,
                magic,
            }) if magic == bad_magic
        ));
        assert!(matches!(
            SwiftSyncSpentFileReader::open(std::io::Cursor::new(bad_header)),
            Err(SwiftSyncInputError::InvalidMagic {
                file: LocalFileKind::Spent,
                magic,
            }) if magic == bad_magic
        ));

        let swapped_blocks = make_local_file_header(LOCAL_SPENT_MAGIC, LOCAL_FILE_VERSION, 0);
        assert!(matches!(
            SwiftSyncBlocksFileReader::open(std::io::Cursor::new(swapped_blocks)),
            Err(SwiftSyncInputError::InvalidMagic {
                file: LocalFileKind::Blocks,
                magic,
            }) if magic == LOCAL_SPENT_MAGIC
        ));

        let swapped_spent = make_local_file_header(LOCAL_BLOCKS_MAGIC, LOCAL_FILE_VERSION, 0);
        assert!(matches!(
            SwiftSyncSpentFileReader::open(std::io::Cursor::new(swapped_spent)),
            Err(SwiftSyncInputError::InvalidMagic {
                file: LocalFileKind::Spent,
                magic,
            }) if magic == LOCAL_BLOCKS_MAGIC
        ));
    }

    #[test]
    fn local_file_readers_reject_unsupported_version() {
        let bad_version = LOCAL_FILE_VERSION + 1;

        let blocks_header = make_local_file_header(LOCAL_BLOCKS_MAGIC, bad_version, 0);
        assert!(matches!(
            SwiftSyncBlocksFileReader::open(std::io::Cursor::new(blocks_header)),
            Err(SwiftSyncInputError::UnsupportedVersion {
                file: LocalFileKind::Blocks,
                version,
            }) if version == bad_version
        ));

        let spent_header = make_local_file_header(LOCAL_SPENT_MAGIC, bad_version, 0);
        assert!(matches!(
            SwiftSyncSpentFileReader::open(std::io::Cursor::new(spent_header)),
            Err(SwiftSyncInputError::UnsupportedVersion {
                file: LocalFileKind::Spent,
                version,
            }) if version == bad_version
        ));
    }

    #[test]
    fn local_file_readers_reject_trailing_data_at_eof() {
        let mut blocks_bytes = make_local_file_header(LOCAL_BLOCKS_MAGIC, LOCAL_FILE_VERSION, 0);
        blocks_bytes.push(0xaa);
        let mut blocks_reader =
            SwiftSyncBlocksFileReader::open(std::io::Cursor::new(blocks_bytes)).unwrap();
        assert_eq!(blocks_reader.block_count(), 0);
        assert!(matches!(
            blocks_reader.next_block(),
            Err(SwiftSyncInputError::TrailingData)
        ));

        let mut spent_bytes = make_local_file_header(LOCAL_SPENT_MAGIC, LOCAL_FILE_VERSION, 0);
        spent_bytes.push(0xbb);
        let mut spent_reader =
            SwiftSyncSpentFileReader::open(std::io::Cursor::new(spent_bytes)).unwrap();
        assert_eq!(spent_reader.block_count(), 0);
        assert!(matches!(
            spent_reader.next_block_spent(),
            Err(SwiftSyncInputError::TrailingData)
        ));
    }

    #[test]
    #[should_panic(expected = "assertion failed: !self.failed")]
    fn blocks_reader_panics_on_call_after_eof_error_latch() {
        let mut bytes = make_local_file_header(LOCAL_BLOCKS_MAGIC, LOCAL_FILE_VERSION, 0);
        bytes.push(0x01);
        let mut reader = SwiftSyncBlocksFileReader::open(std::io::Cursor::new(bytes)).unwrap();
        assert!(matches!(
            reader.next_block(),
            Err(SwiftSyncInputError::TrailingData)
        ));
        let _ = reader.next_block();
    }

    #[test]
    #[should_panic(expected = "assertion failed: !self.failed")]
    fn spent_reader_panics_on_call_after_eof_error_latch() {
        let mut bytes = make_local_file_header(LOCAL_SPENT_MAGIC, LOCAL_FILE_VERSION, 0);
        bytes.push(0x01);
        let mut reader = SwiftSyncSpentFileReader::open(std::io::Cursor::new(bytes)).unwrap();
        assert!(matches!(
            reader.next_block_spent(),
            Err(SwiftSyncInputError::TrailingData)
        ));
        let _ = reader.next_block_spent();
    }

    #[test]
    #[should_panic(expected = "assertion failed: !self.failed")]
    fn blocks_reader_panics_on_call_after_decode_error_latch() {
        let bytes = make_local_file_header(LOCAL_BLOCKS_MAGIC, LOCAL_FILE_VERSION, 1);
        let mut reader = SwiftSyncBlocksFileReader::open(std::io::Cursor::new(bytes)).unwrap();
        assert!(matches!(
            reader.next_block(),
            Err(SwiftSyncInputError::UnexpectedEnd)
        ));
        let _ = reader.next_block();
    }

    #[test]
    #[should_panic(expected = "assertion failed: !self.failed")]
    fn spent_reader_panics_on_call_after_decode_error_latch() {
        let bytes = make_local_file_header(LOCAL_SPENT_MAGIC, LOCAL_FILE_VERSION, 1);
        let mut reader = SwiftSyncSpentFileReader::open(std::io::Cursor::new(bytes)).unwrap();
        assert!(matches!(
            reader.next_block_spent(),
            Err(SwiftSyncInputError::UnexpectedEnd)
        ));
        let _ = reader.next_block_spent();
    }

    #[test]
    fn swiftsync_input_and_ingest_error_display_formatting() {
        let mut blocks_bytes = Vec::new();
        let blocks_writer = SwiftSyncBlocksFileWriter::new(&mut blocks_bytes, 0).unwrap();
        blocks_writer.finish().unwrap();

        let mut spent_bytes = Vec::new();
        let spent_writer = SwiftSyncSpentFileWriter::new(&mut spent_bytes, 0).unwrap();
        spent_writer.finish().unwrap();

        let swapped_into_blocks =
            SwiftSyncBlocksFileReader::open(std::io::Cursor::new(spent_bytes.as_slice()))
                .err()
                .unwrap();
        assert_eq!(
            swapped_into_blocks.to_string(),
            "swiftsync blocks file invalid magic [45, 4c, 53, 53], expected ELSB ([45, 4c, 53, 42])"
        );

        let swapped_into_spent =
            SwiftSyncSpentFileReader::open(std::io::Cursor::new(blocks_bytes.as_slice()))
                .err()
                .unwrap();
        assert_eq!(
            swapped_into_spent.to_string(),
            "swiftsync spent file invalid magic [45, 4c, 53, 42], expected ELSS ([45, 4c, 53, 53])"
        );

        let binary_header = [0x00u8, 0x0a, 0x7f, 0xff, 1, 0, 0, 0, 0];
        let binary_blocks_err =
            SwiftSyncBlocksFileReader::open(std::io::Cursor::new(binary_header.as_slice()))
                .err()
                .unwrap();
        assert_eq!(
            binary_blocks_err.to_string(),
            "swiftsync blocks file invalid magic [00, 0a, 7f, ff], expected ELSB ([45, 4c, 53, 42])"
        );
        let binary_spent_err =
            SwiftSyncSpentFileReader::open(std::io::Cursor::new(binary_header.as_slice()))
                .err()
                .unwrap();
        assert_eq!(
            binary_spent_err.to_string(),
            "swiftsync spent file invalid magic [00, 0a, 7f, ff], expected ELSS ([45, 4c, 53, 53])"
        );

        let mut bad_blocks_version = blocks_bytes.clone();
        bad_blocks_version[4] = 2;
        let blocks_ver_err =
            SwiftSyncBlocksFileReader::open(std::io::Cursor::new(bad_blocks_version.as_slice()))
                .err()
                .unwrap();
        assert_eq!(
            blocks_ver_err.to_string(),
            "swiftsync blocks file unsupported version 2, expected 1"
        );

        let mut bad_spent_version = spent_bytes.clone();
        bad_spent_version[4] = 9;
        let spent_ver_err =
            SwiftSyncSpentFileReader::open(std::io::Cursor::new(bad_spent_version.as_slice()))
                .err()
                .unwrap();
        assert_eq!(
            spent_ver_err.to_string(),
            "swiftsync spent file unsupported version 9, expected 1"
        );

        let mut expected_bytes = [0x11u8; 32];
        expected_bytes[31] = 0xab;
        let expected_hash = bitcoin_hashes::sha256d::Hash::from_byte_array(expected_bytes);
        let mut actual_bytes = [0x22u8; 32];
        actual_bytes[31] = 0xcd;
        let actual_hash = bitcoin_hashes::sha256d::Hash::from_byte_array(actual_bytes);
        let mismatch = SwiftSyncInputError::BlockHashMismatch {
            height: 42,
            expected: expected_hash,
            actual: actual_hash,
        };
        assert_eq!(
            mismatch.to_string(),
            format!(
                "swiftsync spent coins block hash mismatch at height 42: expected ab{}, got cd{}",
                "11".repeat(31),
                "22".repeat(31),
            )
        );

        let mut txid_bytes = [0x33u8; 32];
        txid_bytes[31] = 0xef;
        let txid = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
        let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, 7);
        let missing_coin =
            SwiftSyncIngestError::from(SwiftSyncIngestErrorKind::SpentCoinNotInBlock {
                height: 100,
                coin_height: std::num::NonZeroU32::new(50).unwrap(),
                outpoint,
            });
        assert_eq!(
            missing_coin.to_string(),
            format!(
                "swiftsync spent coin ef{}:7 at block 100 does not exist in claimed creating block 50",
                "33".repeat(31),
            )
        );

        let mismatched_coin =
            SwiftSyncIngestError::from(SwiftSyncIngestErrorKind::SpentCoinMismatch {
                height: 100,
                coin_height: std::num::NonZeroU32::new(50).unwrap(),
                outpoint,
            });
        assert_eq!(
            mismatched_coin.to_string(),
            format!(
                "swiftsync spent coin ef{}:7 at block 100 does not match creating block 50",
                "33".repeat(31),
            )
        );
        assert_eq!(
            mismatched_coin.absorb_blame(),
            SwiftSyncAbsorbBlame::SpentPeer
        );
        assert_eq!(
            mismatched_coin.finish_disposition(),
            SwiftSyncFinishDisposition::Fatal
        );
        assert!(!mismatched_coin.is_storage_error());
    }

    fn regtest_header_store(headers: &[crate::block::BlockHeader]) -> crate::storage::HeaderStore {
        let network = crate::chainparams::Network::Regtest;
        let sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        {
            let mut chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(sim.clone()),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            chain
                .extend(
                    crate::fixtures::headers_batch(headers),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            chain.flush().unwrap();
        }
        let (store, _) = crate::storage::HeaderStore::open(Box::new(sim), network).unwrap();
        assert_eq!(store.staged_blocks_height(), 0);
        store
    }

    struct IngestBlock {
        checked: crate::block::CheckedBlock,
        raw: Vec<u8>,
        spent: Vec<crate::swiftsync::SpentCoin>,
        hints: crate::swiftsync::EliasFano,
    }

    struct IngestFixture {
        normal_chain: crate::chain::Chain,
        store: crate::storage::HeaderStore,
        blocks: std::vec::IntoIter<IngestBlock>,
        script_pool: crate::script_pool::ScriptPool,
    }

    impl IngestFixture {
        fn new(label: &str, blocks: &[crate::block::Block]) -> Self {
            let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
            let root = unique_temp_dir(label);
            let blocks_path = root.join("blocks.dat");
            let spent_path = root.join("spent.dat");
            let hints_path = root.join("hints.dat");
            let sim = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let mut normal_chain = crate::chain::Chain::open_with_storage(
                crate::chainparams::Network::Regtest,
                Box::new(sim),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            normal_chain
                .extend(
                    crate::fixtures::headers_batch(&headers),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            connect_all_blocks(&mut normal_chain, blocks);
            normal_chain.flush().unwrap();
            normal_chain.export_swiftsync_local_files(&blocks_path, &spent_path, &hints_path);
            let mut source =
                LocalSwiftSyncFiles::open_paths(&blocks_path, &spent_path, &hints_path).unwrap();
            let mut inputs = Vec::with_capacity(blocks.len());
            for (index, block) in blocks.iter().enumerate() {
                let height = std::num::NonZeroUsize::new(index + 1).unwrap();
                let (raw, spent, hints) = source
                    .next_block(
                        std::num::NonZeroU32::try_from(height).unwrap(),
                        block.header.hash(),
                    )
                    .unwrap();
                let position = normal_chain.block_position(height).unwrap();
                let checked = crate::block::CheckedBlock::decode_raw(position, &raw).unwrap();
                inputs.push(IngestBlock {
                    checked,
                    raw,
                    spent,
                    hints,
                });
            }
            source.finish_eof().unwrap();
            std::fs::remove_dir_all(&root).unwrap();
            Self {
                normal_chain,
                store: regtest_header_store(&headers),
                blocks: inputs.into_iter(),
                script_pool: crate::script_pool::ScriptPool::single_thread(),
            }
        }

        fn absorb_next(&mut self, session: &mut SwiftSyncRunSession) {
            let block = self.blocks.next().unwrap();
            assert_eq!(block.checked.height().get(), session.next_height());
            session
                .absorb_block(
                    &mut self.store,
                    &block.checked,
                    block.raw,
                    block.spent,
                    &block.hints,
                    |height| {
                        self.normal_chain
                            .with_inner(|chain| chain.median_time_past(height))
                    },
                    &mut self.script_pool,
                )
                .unwrap();
        }
    }

    #[test]
    fn swiftsync_cache_and_stage_flush_benchmark() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let spend_blocks = 60usize;
        let total_blocks = 101 + spend_blocks;
        let mut blocks = Vec::with_capacity(total_blocks);
        let mut prev = genesis;
        for height in 1..=101usize {
            let mut outputs = vec![op_true(1_000_000_000)];
            for k in 0..8u32 {
                outputs.push(op_return(((height as u32) ^ k) as u8));
            }
            let block = make_regtest_block(height, prev, height as u32, outputs, Vec::new());
            prev = block.header;
            blocks.push(block);
        }

        let mut hot_outputs: Vec<(bitcoin_hashes::sha256d::Hash, u32, i64)> = Vec::new();
        let mut recent_output: Option<(bitcoin_hashes::sha256d::Hash, u32, i64)> = None;
        for idx in 0..spend_blocks {
            let height = 102 + idx;
            let cb_tx = &blocks[idx].transactions.as_ref().unwrap().first;
            let cb_txid = cb_tx.txid();
            let mut rest = Vec::new();
            if idx == 0 {
                let mut outputs = Vec::with_capacity(spend_blocks + 20);
                for _ in 0..spend_blocks {
                    outputs.push(op_true(1_000_000));
                }
                for k in 0..20u32 {
                    outputs.push(op_true_padded(10_000, k));
                }
                let fan_tx = spend_tx(vec![(cb_txid, 0)], outputs);
                let fan_txid = fan_tx.txid();
                for vout in 0..spend_blocks as u32 {
                    hot_outputs.push((fan_txid, vout, 1_000_000));
                }
                rest.push(fan_tx);
                for k in 0..5u32 {
                    let prev_ref = hot_outputs.pop().unwrap();
                    let t = spend_tx(
                        vec![(prev_ref.0, prev_ref.1)],
                        vec![op_true(prev_ref.2 - 1_000)],
                    );
                    if k == 4 {
                        recent_output = Some((t.txid(), 0, prev_ref.2 - 1_000));
                    }
                    rest.push(t);
                }
            } else {
                let mut inputs = vec![(cb_txid, 0u32)];
                let mut total_in = cb_tx.outputs()[0].value;
                if let Some((hot_txid, hot_vout, hot_val)) = hot_outputs.pop() {
                    inputs.push((hot_txid, hot_vout));
                    total_in += hot_val;
                }
                if let Some((rec_txid, rec_vout, rec_val)) = recent_output.take() {
                    inputs.push((rec_txid, rec_vout));
                    total_in += rec_val;
                }
                let mut outputs = vec![op_true(total_in - 500_000)];
                for k in 0..16u32 {
                    outputs.push(op_true_padded(10_000, (height as u32) * 100 + k));
                }
                let tx1 = spend_tx(inputs, outputs);
                let tx1_txid = tx1.txid();
                let tx2 = spend_tx(vec![(tx1_txid, 0)], vec![op_true(total_in - 501_000)]);
                recent_output = Some((tx2.txid(), 0, total_in - 501_000));
                rest.push(tx1);
                rest.push(tx2);
            }
            let block = make_regtest_block(
                height,
                prev,
                height as u32,
                vec![op_true(1_000_000_000)],
                rest,
            );
            prev = block.header;
            blocks.push(block);
        }

        let mut fixture = IngestFixture::new("bench", &blocks);
        let config = SwiftSyncIngestConfig {
            out_num_cache_txs_max: 45,
            salt_override: Some(crate::swiftsync::SwiftSyncSalt::from_bytes([0x11; 32])),
            ..SwiftSyncIngestConfig::default()
        };
        let mut session = SwiftSyncRunSession::start(total_blocks, config).unwrap();
        let start = std::time::Instant::now();
        for _ in 0..total_blocks {
            fixture.absorb_next(&mut session);
        }
        let elapsed = start.elapsed();
        eprintln!(
            "swiftsync_bench: blocks={} elapsed_us={} stage_flushes={} read_block_misses={}",
            total_blocks,
            elapsed.as_micros(),
            session.stage_flush_count,
            session.out_num_cache.store_read_count,
        );
        assert_eq!(session.next_height(), total_blocks + 1);
        assert_eq!(session.stage_flush_count, 1);
        assert_eq!(session.out_num_cache.store_read_count, spend_blocks);
    }

    #[test]
    fn default_out_num_cache_size_and_config_validation() {
        assert_eq!(OUT_NUM_CACHE_TXS_DEFAULT, 2_000_000);
        let default_cfg = SwiftSyncIngestConfig::default();
        assert_eq!(default_cfg.out_num_cache_txs_max, 2_000_000);
        assert_eq!(default_cfg.run_memory_budget, 64 * 1024 * 1024);
        assert!(default_cfg.is_valid());
        let zero_cache = SwiftSyncIngestConfig {
            out_num_cache_txs_max: 0,
            ..default_cfg
        };
        assert!(!zero_cache.is_valid());
    }

    #[test]
    fn block_out_num_cache_lru_evicts_least_recently_used_and_updates_on_hit_and_replace() {
        let network = crate::chainparams::Network::Regtest;
        let sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let (store, _) = crate::storage::HeaderStore::open(Box::new(sim), network).unwrap();

        let h1 = std::num::NonZeroU32::new(1).unwrap();
        let h2 = std::num::NonZeroU32::new(2).unwrap();
        let h3 = std::num::NonZeroU32::new(3).unwrap();
        let h4 = std::num::NonZeroU32::new(4).unwrap();

        let tx1 = bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]);
        let tx2 = bitcoin_hashes::sha256d::Hash::from_byte_array([2; 32]);
        let tx3 = bitcoin_hashes::sha256d::Hash::from_byte_array([3; 32]);
        let tx4 = bitcoin_hashes::sha256d::Hash::from_byte_array([4; 32]);

        let make_entry = |first_out_num: u64, txid: bitcoin_hashes::sha256d::Hash| {
            let mut txs = std::collections::HashMap::new();
            txs.insert(
                txid,
                TxOutputSpan {
                    offset: 0,
                    count: std::num::NonZeroU32::new(2).unwrap(),
                },
            );
            let outputs = vec![
                OutputCommitment::new(
                    true,
                    crate::transaction::Amount::from_satoshis(1_000).unwrap(),
                    &[0x51],
                ),
                OutputCommitment::new(
                    true,
                    crate::transaction::Amount::from_satoshis(2_000).unwrap(),
                    &[0x51],
                ),
            ];
            CachedBlockTxOffsets::new(first_out_num, txs, outputs)
        };

        let mut cache = BlockOutNumCache::new(2);
        cache.insert_entry(h1, make_entry(0, tx1));
        cache.insert_entry(h2, make_entry(2, tx2));
        assert!(cache.contains(h1));
        assert!(cache.contains(h2));

        let block_first_out_nums = [0u64, 2, 4, 6];
        let valid_coin = crate::swiftsync::SpentCoin::from_raw(2_000, vec![0x51], 1, true).unwrap();
        let out_num = cache
            .resolve_spent_out_num(
                &store,
                &block_first_out_nums,
                5,
                &valid_coin,
                crate::transaction::NonNullOutPoint::from_txid_vout(tx1, 1),
            )
            .unwrap();
        assert_eq!(out_num.get(), 1);
        assert_eq!(cache.store_read_count, 0);
        let clock = cache.clock;
        let error = cache
            .resolve_spent_out_num(
                &store,
                &block_first_out_nums,
                5,
                &valid_coin,
                crate::transaction::NonNullOutPoint::from_txid_vout(tx1, 2),
            )
            .unwrap_err();
        assert_eq!(error.absorb_blame(), SwiftSyncAbsorbBlame::SpentPeer);
        assert_eq!(cache.clock, clock);
        assert_eq!(cache.store_read_count, 0);

        cache.insert_entry(h3, make_entry(4, tx3));
        assert!(cache.contains(h1));
        assert!(!cache.contains(h2));
        assert!(cache.contains(h3));
        assert_eq!(cache.total_txs, 2);
        assert_eq!(cache.total_outputs, 4);

        cache.insert_entry(h1, make_entry(0, tx1));
        cache.insert_entry(h4, make_entry(6, tx4));
        assert!(cache.contains(h1));
        assert!(!cache.contains(h3));
        assert!(cache.contains(h4));
        assert_eq!(cache.total_txs, 2);
        assert_eq!(cache.total_outputs, 4);

        let mut oversized = make_entry(0, tx1);
        let mut next_offset = 2;
        for txid in [tx2, tx3] {
            oversized
                .txs
                .insert(txid, TxOutputSpan::take(&mut next_offset, 1).unwrap());
            oversized.outputs.push(OutputCommitment::new(
                false,
                crate::transaction::Amount::from_satoshis(500).unwrap(),
                &[0x51],
            ));
        }
        cache.insert_entry(h1, oversized);
        assert_eq!(cache.total_txs, 3);
        assert_eq!(cache.total_outputs, 4);
        assert_eq!(cache.entries.len(), 1);
        assert!(cache.contains(h1));
        cache.insert_entry(h4, make_entry(6, tx4));
        assert_eq!(cache.total_txs, 1);
        assert_eq!(cache.total_outputs, 2);
        assert!(!cache.contains(h1));
        assert!(cache.contains(h4));

        let mut output_bounded = BlockOutNumCache::with_limits(16, 3);
        output_bounded.insert_entry(h1, make_entry(0, tx1));
        output_bounded.insert_entry(h2, make_entry(2, tx2));
        assert!(!output_bounded.contains(h1));
        assert!(output_bounded.contains(h2));
        assert_eq!(output_bounded.total_outputs, 2);
    }

    #[test]
    fn pending_stage_flush_guard_flushes_only_for_buffered_misses() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let mut blocks = Vec::with_capacity(106);
        let mut prev = genesis;
        for height in 1..=101usize {
            let block = make_regtest_block(
                height,
                prev,
                height as u32,
                vec![op_true(1_000_000_000)],
                Vec::new(),
            );
            prev = block.header;
            blocks.push(block);
        }

        let cb1_txid = blocks[0].transactions.as_ref().unwrap().first.txid();
        let tx102 = spend_tx(vec![(cb1_txid, 0)], vec![op_true(999_990_000)]);
        let b102 = make_regtest_block(102, prev, 102, vec![op_true(1_000_000_000)], vec![tx102]);
        prev = b102.header;
        blocks.push(b102);

        let cb2_txid = blocks[1].transactions.as_ref().unwrap().first.txid();
        let tx103 = spend_tx(
            vec![(cb2_txid, 0)],
            vec![op_true(400_000_000), op_true(500_000_000)],
        );
        let tx103_txid = tx103.txid();
        let b103 = make_regtest_block(103, prev, 103, vec![op_true(1_000_000_000)], vec![tx103]);
        prev = b103.header;
        blocks.push(b103);

        let tx104 = spend_tx(vec![(tx103_txid, 0)], vec![op_true(399_990_000)]);
        let tx104_txid = tx104.txid();
        let b104 = make_regtest_block(104, prev, 104, vec![op_true(1_000_000_000)], vec![tx104]);
        prev = b104.header;
        blocks.push(b104);

        let tx105 = spend_tx(vec![(tx103_txid, 1)], vec![op_true(499_990_000)]);
        let b105 = make_regtest_block(105, prev, 105, vec![op_true(1_000_000_000)], vec![tx105]);
        prev = b105.header;
        blocks.push(b105);

        let tx106 = spend_tx(vec![(tx104_txid, 0)], vec![op_true(399_980_000)]);
        blocks.push(make_regtest_block(
            106,
            prev,
            106,
            vec![op_true(1_000_000_000)],
            vec![tx106],
        ));

        let total_blocks = blocks.len();
        let mut fixture = IngestFixture::new("flush-guard", &blocks);
        let config = SwiftSyncIngestConfig {
            out_num_cache_txs_max: 2,
            salt_override: Some(crate::swiftsync::SwiftSyncSalt::from_bytes([0x22; 32])),
            ..SwiftSyncIngestConfig::default()
        };
        let mut session = SwiftSyncRunSession::start(total_blocks, config).unwrap();
        for _ in 0..101 {
            fixture.absorb_next(&mut session);
        }
        assert_eq!(session.stage_flush_count, 0);
        assert_eq!(session.pending_stage.len(), 101);

        fixture.absorb_next(&mut session);
        assert_eq!(session.stage_flush_count, 1);
        assert_eq!(session.pending_stage.len(), 1);
        assert_eq!(session.out_num_cache.store_read_count, 1);

        fixture.absorb_next(&mut session);
        assert_eq!(session.stage_flush_count, 1);
        assert_eq!(session.pending_stage.len(), 2);
        assert_eq!(session.out_num_cache.store_read_count, 2);

        fixture.absorb_next(&mut session);
        assert_eq!(session.stage_flush_count, 1);
        assert_eq!(session.pending_stage.len(), 3);
        assert_eq!(session.out_num_cache.store_read_count, 2);

        fixture.absorb_next(&mut session);
        assert_eq!(session.stage_flush_count, 2);
        assert_eq!(session.pending_stage.len(), 1);
        assert_eq!(session.out_num_cache.store_read_count, 3);

        assert_eq!(fixture.store.staged_blocks_height(), 104);
        fixture.absorb_next(&mut session);
        assert_eq!(session.stage_flush_count, 2);
        assert_eq!(session.pending_stage.len(), 2);
        assert_eq!(session.out_num_cache.store_read_count, 4);

        assert_eq!(fixture.blocks.len(), 0);
        let outcome = session
            .finish_and_ingest(
                &mut fixture.store,
                16,
                crate::utxo_forest::ForestConfig::for_chain(
                    std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
                ),
                false,
            )
            .unwrap();
        assert_eq!(
            outcome.coins_count,
            fixture.normal_chain.utxo_stats().unwrap().txouts()
        );
    }

    #[test]
    fn transaction_output_spans_are_nonempty_and_bounded() {
        let limit = u32::try_from(crate::transaction::TX_OUTPUTS_COUNT_MAX).unwrap();
        let mut next = limit - 1;
        assert_eq!(TxOutputSpan::take(&mut next, 0), None);
        assert_eq!(next, limit - 1);
        let last = TxOutputSpan::take(&mut next, 1).unwrap();
        assert_eq!(last.offset, limit - 1);
        assert_eq!(last.count.get(), 1);
        assert_eq!(next, limit);
        assert_eq!(TxOutputSpan::take(&mut next, 1), None);
        assert_eq!(TxOutputSpan::take(&mut next, u32::MAX as usize), None);
        assert_eq!(TxOutputSpan::take(&mut next, usize::MAX), None);
        assert_eq!(next, limit);
    }

    #[test]
    fn raw_block_scan_bounds_transaction_count_by_base_size() {
        const TX_SIZE_MIN: usize = 60;
        let header = crate::chainparams::Network::Regtest.genesis().to_bytes();
        let txid = bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]);
        let encode = |count: usize| {
            let mut raw = header.to_vec();
            crate::serialize::write_compact_size(&mut raw, count);
            for vout in 0..u32::try_from(count).unwrap() {
                spend_tx(
                    vec![(txid, vout)],
                    vec![crate::transaction::TxOut {
                        value: 1,
                        script_pubkey: Vec::new(),
                    }],
                )
                .encode(&mut raw);
            }
            raw
        };
        let limit = crate::transaction::BLOCK_BASE_SIZE_MAX;
        let count = (limit - header.len()) / TX_SIZE_MIN;
        let full = encode(count);
        assert!(full.len() <= limit);
        let scanned = scan_block_tx_offsets(&full).unwrap();
        assert_eq!(scanned.txs.len(), count);
        assert_eq!(scanned.outputs.len(), count);
        let oversized = encode(count + 1);
        assert!(oversized.len() > limit);
        assert!(scan_block_tx_offsets(&oversized).is_none());
    }

    #[test]
    fn raw_block_scan_requires_outputs_in_every_transaction() {
        let network = crate::chainparams::Network::Regtest;
        let empty = spend_tx(
            vec![(bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]), 0)],
            Vec::new(),
        );
        let block = make_regtest_block(
            1,
            network.genesis(),
            1,
            vec![op_true(1), op_true(2)],
            vec![empty],
        );
        let mut raw = Vec::new();
        block.encode(&mut raw);
        assert!(scan_block_tx_offsets(&raw).is_none());
    }

    #[test]
    fn raw_block_scan_matches_full_decode_and_rejects_corrupt_blocks() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let legacy_tx = spend_tx(
            vec![(
                bitcoin_hashes::sha256d::Hash::from_byte_array([0xaa; 32]),
                0,
            )],
            vec![op_true(100_000), op_return(0x01), op_true(200_000)],
        );
        let witness_tx = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xbb; 32]),
                    vout: 1,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::from_reserved_value([0x51; 32]),
            }],
            vec![op_true(50_000), op_true(25_000)],
            0,
        )
        .unwrap();
        let block = make_regtest_block(
            1,
            genesis,
            7,
            vec![op_true(5_000_000_000), op_return(0x09)],
            vec![legacy_tx.clone(), witness_tx.clone()],
        );
        let mut raw = Vec::new();
        block.encode(&mut raw);

        let mut decode_slice = raw.as_slice();
        let decoded = <crate::block::Block as Decode>::decode(&mut decode_slice).unwrap();
        assert!(decode_slice.is_empty());
        let mut expected = std::collections::HashMap::new();
        let mut expected_outputs = Vec::new();
        let mut expected_offset: u32 = 0;
        for (tx_index, tx) in decoded.transactions.as_ref().unwrap().iter().enumerate() {
            let out_count = u32::try_from(tx.outputs().len()).unwrap();
            expected.entry(tx.txid()).or_insert(TxOutputSpan {
                offset: expected_offset,
                count: std::num::NonZeroU32::new(out_count).unwrap(),
            });
            for output in tx.outputs() {
                expected_outputs.push(OutputCommitment::new(
                    tx_index == 0,
                    crate::transaction::Amount::from_satoshis(output.value).unwrap(),
                    &output.script_pubkey,
                ));
            }
            expected_offset += out_count;
        }

        let scanned = scan_block_tx_offsets(&raw).unwrap();
        assert_eq!(scanned.txs, expected);
        assert_eq!(scanned.outputs, expected_outputs);
        assert_eq!(scanned.txs.len(), 3);
        assert_eq!(scanned.txs[&legacy_tx.txid()].offset, 2);
        assert_eq!(scanned.txs[&legacy_tx.txid()].count.get(), 3);
        assert_eq!(scanned.txs[&witness_tx.txid()].offset, 5);
        assert_eq!(scanned.txs[&witness_tx.txid()].count.get(), 2);

        let negative_value_tx = spend_tx(
            vec![(
                bitcoin_hashes::sha256d::Hash::from_byte_array([0xcc; 32]),
                0,
            )],
            vec![crate::transaction::TxOut {
                value: -1,
                script_pubkey: vec![0x51],
            }],
        );
        let negative_value_block = make_regtest_block(
            1,
            genesis,
            8,
            vec![op_true(5_000_000_000)],
            vec![negative_value_tx],
        );
        let mut negative_value_raw = Vec::new();
        negative_value_block.encode(&mut negative_value_raw);
        assert!(scan_block_tx_offsets(&negative_value_raw).is_none());

        let duplicate_tx_block = make_regtest_block(
            1,
            genesis,
            9,
            vec![op_true(5_000_000_000)],
            vec![legacy_tx.clone(), legacy_tx.clone()],
        );
        let mut duplicate_tx_raw = Vec::new();
        duplicate_tx_block.encode(&mut duplicate_tx_raw);
        assert!(scan_block_tx_offsets(&duplicate_tx_raw).is_none());

        let truncated = &raw[..raw.len() - 1];
        assert!(scan_block_tx_offsets(truncated).is_none());

        let mut trailing = raw.clone();
        trailing.push(0x00);
        assert!(scan_block_tx_offsets(&trailing).is_none());

        let mut zero_txs = Vec::new();
        block.header.encode(&mut zero_txs);
        write_compact_u64(&mut zero_txs, 0);
        assert!(scan_block_tx_offsets(&zero_txs).is_none());

        let mut zero_outputs = Vec::new();
        block.header.encode(&mut zero_outputs);
        write_compact_u64(&mut zero_outputs, 1);
        1u32.encode(&mut zero_outputs);
        write_compact_u64(&mut zero_outputs, 0);
        0u8.encode(&mut zero_outputs);
        0u32.encode(&mut zero_outputs);
        assert!(scan_block_tx_offsets(&zero_outputs).is_none());

        let mut store = regtest_header_store(&[block.header]);
        let raw_undo = crate::undo::encode_undo(block.header.hash(), &[], &[]);
        let record = crate::storage::BlockRecord {
            raw_block: raw.as_slice(),
            raw_undo: raw_undo.as_slice(),
            tx_count: 3,
            out_count: expected_offset,
        };
        store.stage_blocks(&[record]).unwrap();

        let mut cache = BlockOutNumCache::new(16);
        let witness_coin =
            crate::swiftsync::SpentCoin::from_raw(25_000, vec![0x51], 1, false).unwrap();
        let witness_out = cache
            .resolve_spent_out_num(
                &store,
                &[10],
                2,
                &witness_coin,
                crate::transaction::NonNullOutPoint::from_txid_vout(witness_tx.txid(), 1),
            )
            .unwrap();
        assert_eq!(witness_out.get(), 16);
        assert_eq!(cache.store_read_count, 1);

        let mut bad_store = regtest_header_store(&[block.header]);
        bad_store
            .stage_blocks(&[crate::storage::BlockRecord {
                raw_block: &trailing,
                raw_undo: raw_undo.as_slice(),
                tx_count: 3,
                out_count: expected_offset,
            }])
            .unwrap();
        let mut bad_cache = BlockOutNumCache::new(16);
        let witness_coin_0 =
            crate::swiftsync::SpentCoin::from_raw(50_000, vec![0x51], 1, false).unwrap();
        let err = bad_cache
            .resolve_spent_out_num(
                &bad_store,
                &[0],
                2,
                &witness_coin_0,
                crate::transaction::NonNullOutPoint::from_txid_vout(witness_tx.txid(), 0),
            )
            .unwrap_err();
        assert!(matches!(
            err.kind(),
            SwiftSyncIngestErrorKind::CorruptStoredBlock { height: 1 }
        ));
    }

    #[test]
    fn swiftsync_rejects_mismatched_spent_coin_fields_on_cache_hit_and_miss() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let mut blocks = Vec::with_capacity(102);
        let mut prev = genesis;
        for height in 1..=101usize {
            let block = make_regtest_block(
                height,
                prev,
                height as u32,
                vec![op_true(1_000_000_000)],
                Vec::new(),
            );
            prev = block.header;
            blocks.push(block);
        }

        let cb1_txid = blocks[0].transactions.as_ref().unwrap().first.txid();
        let spend = spend_tx(vec![(cb1_txid, 0)], vec![op_true(999_990_000)]);
        blocks.push(make_regtest_block(
            102,
            prev,
            102,
            vec![op_true(1_000_000_000)],
            vec![spend],
        ));
        let expected_outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(cb1_txid, 0);
        let expected_coin_height = std::num::NonZeroU32::new(1).unwrap();

        for (label, out_num_cache_txs_max, expect_store_reads) in [
            ("mismatch-hit", 256usize, 0usize),
            ("mismatch-miss", 2usize, 1usize),
        ] {
            let mut fixture = IngestFixture::new(label, &blocks);
            let config = SwiftSyncIngestConfig {
                out_num_cache_txs_max,
                salt_override: Some(crate::swiftsync::SwiftSyncSalt::from_bytes([0x44; 32])),
                ..SwiftSyncIngestConfig::default()
            };
            let mut session = SwiftSyncRunSession::start(blocks.len(), config).unwrap();
            for _ in 0..101 {
                fixture.absorb_next(&mut session);
            }
            assert_eq!(
                session.out_num_cache.contains(expected_coin_height),
                expect_store_reads == 0
            );

            let spend_block = fixture.blocks.next().unwrap();
            assert_eq!(spend_block.spent.len(), 1);
            let valid_coin = &spend_block.spent[0];
            assert_eq!(valid_coin.height(), expected_coin_height);
            assert!(valid_coin.is_coinbase());

            let mutated_coins = [
                crate::swiftsync::SpentCoin::from_raw(
                    valid_coin.value().satoshis(),
                    valid_coin.script_pubkey().as_slice().to_vec(),
                    valid_coin.height().get(),
                    false,
                )
                .unwrap(),
                crate::swiftsync::SpentCoin::from_raw(
                    valid_coin.value().satoshis() + 1,
                    valid_coin.script_pubkey().as_slice().to_vec(),
                    valid_coin.height().get(),
                    valid_coin.is_coinbase(),
                )
                .unwrap(),
                crate::swiftsync::SpentCoin::from_raw(
                    valid_coin.value().satoshis(),
                    vec![0x51, 0x61],
                    valid_coin.height().get(),
                    valid_coin.is_coinbase(),
                )
                .unwrap(),
            ];

            let acc_before = session.accumulator.limbs();
            let next_out_num_before = session.next_out_num;
            let mut raw_block = spend_block.raw;

            for mutated in mutated_coins {
                let (err, returned_raw, returned_spent) = session
                    .absorb_block_retaining_on_err(
                        &mut fixture.store,
                        &spend_block.checked,
                        raw_block,
                        vec![mutated.clone()],
                        &spend_block.hints,
                        |height| {
                            fixture
                                .normal_chain
                                .with_inner(|chain| chain.median_time_past(height))
                        },
                        &mut fixture.script_pool,
                    )
                    .unwrap_err();
                assert!(matches!(
                    err.kind(),
                    SwiftSyncIngestErrorKind::SpentCoinMismatch {
                        height: 102,
                        coin_height,
                        outpoint,
                    } if *coin_height == expected_coin_height && *outpoint == expected_outpoint
                ));
                assert_eq!(err.absorb_blame(), SwiftSyncAbsorbBlame::SpentPeer);
                assert_eq!(err.finish_disposition(), SwiftSyncFinishDisposition::Fatal);
                assert!(!err.is_storage_error());
                assert_eq!(returned_spent, vec![mutated]);
                assert_eq!(session.accumulator.limbs(), acc_before);
                assert_eq!(session.next_height(), 102);
                assert_eq!(session.next_out_num, next_out_num_before);
                assert_eq!(
                    fixture.store.staged_blocks_height() + session.pending_stage.len(),
                    101
                );
                raw_block = returned_raw;
            }

            assert_eq!(session.out_num_cache.store_read_count, expect_store_reads);

            session
                .absorb_block_retaining_on_err(
                    &mut fixture.store,
                    &spend_block.checked,
                    raw_block,
                    spend_block.spent,
                    &spend_block.hints,
                    |height| {
                        fixture
                            .normal_chain
                            .with_inner(|chain| chain.median_time_past(height))
                    },
                    &mut fixture.script_pool,
                )
                .unwrap();

            let outcome = session
                .finish_and_ingest(
                    &mut fixture.store,
                    16,
                    crate::utxo_forest::ForestConfig::for_chain(
                        std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
                    ),
                    false,
                )
                .unwrap();
            assert_eq!(
                outcome.coins_count,
                fixture.normal_chain.utxo_stats().unwrap().txouts()
            );
        }
    }
}

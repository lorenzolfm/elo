pub use crate::chain_owner::{
    ChainCallError, ChainHandle, ChainOwner, OpenChainProgressError, OpenEvent,
    PRUNE_EVENTS_CAPACITY,
};
pub use crate::storage::{PRUNE_TARGET_MIN_MIB, PruneMode};

const MEDIAN_TIME_HEADERS_COUNT_MAX: usize = 11;

const _: () = assert!(!MEDIAN_TIME_HEADERS_COUNT_MAX.is_multiple_of(2));

pub(crate) const TIME_AHEAD_SECONDS_MAX: u64 = 2 * 60 * 60;

pub const DEFAULT_NURSERY_BYTES_BUDGET: std::num::NonZeroUsize =
    crate::utxo_forest::DEFAULT_NURSERY_BYTES_BUDGET;

pub const DEFAULT_MEMPOOL_BYTES: std::num::NonZeroUsize = crate::mempool::DEFAULT_MEMPOOL_BYTES;

const UTXO_GRID_BLOCKS_MAX: u64 = 2 * crate::grid::FREE_SET_CHUNK_BITS_MAX;

const COMPACTION_STEPS_PER_CHECKPOINT_MAX: usize = 16;

pub(crate) use crate::storage::INVALIDATED_BLOCKS_MAX;

pub(crate) const INVALID_TIPS_MAX: usize = 32;

pub(crate) const VERIFY_CHAIN_LEVEL_MAX: u8 = 4;

const _: () = assert!(INVALID_TIPS_MAX >= 1);
const _: () = assert!(INVALIDATED_BLOCKS_MAX >= INVALID_TIPS_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct VerifyChainLevel(u8);

impl VerifyChainLevel {
    pub(crate) const DEFAULT: VerifyChainLevel = VerifyChainLevel(3);

    pub(crate) const fn new(level: u8) -> Option<VerifyChainLevel> {
        if level <= VERIFY_CHAIN_LEVEL_MAX {
            Some(VerifyChainLevel(level))
        } else {
            None
        }
    }

    pub(crate) const fn get(self) -> u8 {
        self.0
    }
}

const _: () = assert!(VerifyChainLevel::DEFAULT.get() <= VERIFY_CHAIN_LEVEL_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VerifyChainBlocks {
    All,
    Last(std::num::NonZeroUsize),
}

impl VerifyChainBlocks {
    pub(crate) const DEFAULT: VerifyChainBlocks =
        VerifyChainBlocks::Last(std::num::NonZeroUsize::new(6).unwrap());

    pub(crate) const fn from_count(count: usize) -> VerifyChainBlocks {
        match std::num::NonZeroUsize::new(count) {
            Some(last) => VerifyChainBlocks::Last(last),
            None => VerifyChainBlocks::All,
        }
    }
}

const O_NONBLOCK: i32 = 0o4000;

#[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64"))]
const O_NOFOLLOW: i32 = 0o400000;

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_NOFOLLOW: i32 = 0o100000;

const _: () = assert!(O_NONBLOCK != 0);
const _: () = assert!(O_NOFOLLOW != 0);
const _: () = assert!((O_NONBLOCK & O_NOFOLLOW) == 0);

#[derive(Debug)]
pub(crate) struct SnapshotFile(std::fs::File);

impl SnapshotFile {
    pub(crate) fn open(path: &std::path::Path) -> std::io::Result<SnapshotFile> {
        use std::os::unix::fs::OpenOptionsExt;

        assert!(!path.as_os_str().is_empty());
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK | O_NOFOLLOW)
            .open(path)?;
        let metadata = file.metadata()?;
        if metadata.file_type().is_file() {
            Ok(SnapshotFile(file))
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UTXO snapshot path must be a regular file",
            ))
        }
    }

    fn into_file(self) -> std::fs::File {
        self.0
    }
}

const _: () = assert!(UTXO_GRID_BLOCKS_MAX >= crate::grid::GRID_BLOCKS_MIN);
const _: () = assert!(UTXO_GRID_BLOCKS_MAX <= crate::grid::GRID_BLOCKS_MAX);
const _: () = assert!(COMPACTION_STEPS_PER_CHECKPOINT_MAX >= 1);

static NEXT_CHAIN_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainId(std::num::NonZeroU64);

impl ChainId {
    fn next() -> ChainId {
        let id = NEXT_CHAIN_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        ChainId(std::num::NonZeroU64::new(id).expect("chain id does not wrap to zero"))
    }
}

#[cfg(test)]
#[derive(Debug)]
pub struct Chain {
    inner: std::rc::Rc<std::cell::RefCell<ChainInner>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeaderStatus {
    Connected {
        confirmations: std::num::NonZeroU64,
        tx_count: Option<std::num::NonZeroU32>,
        next_hash: Option<bitcoin_hashes::sha256d::Hash>,
    },
    Unconnected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeaderInfo {
    pub(crate) header: crate::block::BlockHeader,
    pub(crate) hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) status: HeaderStatus,
    pub(crate) height: usize,
    pub(crate) median_time: u32,
    pub(crate) target: [u8; 32],
    pub(crate) chain_work: crate::pow::Work,
    pub(crate) prev_hash: Option<bitcoin_hashes::sha256d::Hash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainTxWindow {
    pub(crate) blocks_count: std::num::NonZeroUsize,
    pub(crate) interval_seconds: i64,
    pub(crate) tx_count: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainTxStats {
    pub(crate) time: u32,
    pub(crate) tx_count: Option<u64>,
    pub(crate) final_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) final_height: usize,
    pub(crate) window: Option<ChainTxWindow>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChainTxStatsError {
    BlockNotFound,
    NotInMainChain,
    InvalidBlockCount,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeploymentInfo {
    pub(crate) hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) height: usize,
    pub(crate) signalled: Vec<(crate::versionbits::Deployment, crate::versionbits::Status)>,
}

const IBD_TIP_AGE_SECONDS_MAX: u64 = 24 * 60 * 60;

const FEE_ESTIMATE_TIP_AGE_SECONDS_MAX: u64 = 3 * 60 * 60;

const _: () = assert!(FEE_ESTIMATE_TIP_AGE_SECONDS_MAX <= IBD_TIP_AGE_SECONDS_MAX);

const PROGRESS_TIP_RECENT_SECONDS_MAX: u64 = 2 * 60 * 60;

fn verification_progress(
    data: crate::chainparams::ChainTxData,
    tx_count: u64,
    tip_time: u32,
    headers_ahead: usize,
    clock: u64,
) -> f64 {
    assert!(tx_count >= 1);
    assert!(data.tx_rate.is_finite());
    assert!(data.tx_rate >= 0.0);
    let (tx_known, age_seconds) = if tx_count <= data.tx_count {
        (data.tx_count, clock.saturating_sub(data.time))
    } else {
        let tip_time = u64::from(tip_time);
        if clock.abs_diff(tip_time) <= PROGRESS_TIP_RECENT_SECONDS_MAX {
            const { assert!(usize::BITS <= u64::BITS) };
            let spacing_seconds = crate::pow::TARGET_SPACING_SECONDS;
            (
                tx_count,
                (headers_ahead as u64).saturating_mul(spacing_seconds),
            )
        } else {
            (tx_count, clock.saturating_sub(tip_time))
        }
    };
    assert!(tx_count <= tx_known);
    let tx_total = (tx_known as f64) + (age_seconds as f64) * data.tx_rate;
    assert!(tx_total.is_finite());
    assert!(tx_total >= tx_count as f64);
    let progress = (tx_count as f64) / tx_total;
    assert!(progress > 0.0);
    assert!(progress <= 1.0);
    progress
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockchainPruneInfo {
    pub(crate) prune_height: u64,
    pub(crate) target_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct BlockchainInfo {
    pub(crate) network: crate::chainparams::Network,
    pub(crate) blocks: usize,
    pub(crate) headers: usize,
    pub(crate) best_block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) bits: u32,
    pub(crate) target: [u8; 32],
    pub(crate) time: u32,
    pub(crate) median_time: u32,
    pub(crate) chain_work: crate::pow::Work,
    pub(crate) initial_block_download: bool,
    pub(crate) verification_progress: f64,
    pub(crate) size_on_disk: u64,
    pub(crate) prune: Option<BlockchainPruneInfo>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OpenProgressError<E> {
    Open(crate::storage::OpenError),
    Progress(E),
}

impl<E> From<crate::storage::OpenError> for OpenProgressError<E> {
    fn from(error: crate::storage::OpenError) -> OpenProgressError<E> {
        OpenProgressError::Open(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ActiveChainTip {
    pub(crate) height: usize,
    pub(crate) hash: bitcoin_hashes::sha256d::Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeadersOnlyChainTip {
    pub(crate) height: usize,
    pub(crate) hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) branch_len: std::num::NonZeroUsize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InvalidChainTip {
    pub(crate) height: usize,
    pub(crate) hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) branch_len: std::num::NonZeroUsize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InvalidTipsSnapshot {
    entries: [Option<InvalidChainTip>; INVALID_TIPS_MAX],
    len: usize,
}

impl InvalidTipsSnapshot {
    pub(crate) const EMPTY: InvalidTipsSnapshot = InvalidTipsSnapshot {
        entries: [None; INVALID_TIPS_MAX],
        len: 0,
    };

    fn push(&mut self, tip: InvalidChainTip) {
        assert!(self.len < INVALID_TIPS_MAX);
        self.entries[self.len] = Some(tip);
        self.len += 1;
        assert!(self.len <= INVALID_TIPS_MAX);
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = InvalidChainTip> + '_ {
        assert!(self.len <= INVALID_TIPS_MAX);
        self.entries[..self.len]
            .iter()
            .map(|entry| entry.expect("invalid tip entry within len must be populated"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainTips {
    pub(crate) headers_only: Option<HeadersOnlyChainTip>,
    pub(crate) active: ActiveChainTip,
    pub(crate) invalid: InvalidTipsSnapshot,
}

#[derive(Debug)]
pub(crate) enum InvalidateBlockError {
    NotFound,
    Genesis,
    BelowMinimumChainWork,
    SnapshotBacked,
    Pruned,
    CapacityReached,
    Storage(crate::storage::StorageError),
}

impl std::fmt::Display for InvalidateBlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InvalidateBlockError::NotFound => write!(f, "Block not found"),
            InvalidateBlockError::Genesis => write!(f, "Cannot invalidate genesis block"),
            InvalidateBlockError::BelowMinimumChainWork => {
                write!(f, "Cannot invalidate below minimum chain work")
            }
            InvalidateBlockError::SnapshotBacked => {
                write!(f, "Cannot invalidate below assumeutxo snapshot base height")
            }
            InvalidateBlockError::Pruned => write!(f, "Cannot invalidate into pruned blocks"),
            InvalidateBlockError::CapacityReached => {
                write!(f, "Invalidated block tracking capacity reached")
            }
            InvalidateBlockError::Storage(error) => write!(f, "storage: {error}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReconsiderBlockError {
    NotFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadStoredBlockError {
    NotFound,
    NoDatadir,
    NotStored,
    Pruned,
    ReadFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PruneTrigger {
    Auto,
    Manual,
}

impl PruneTrigger {
    pub const fn name(self) -> &'static str {
        match self {
            PruneTrigger::Auto => "auto",
            PruneTrigger::Manual => "manual",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PruneEvent {
    pub mode: PruneTrigger,
    pub prune_height: std::num::NonZeroU64,
    pub size_on_disk_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AutoPruneOutcome {
    Unchanged,
    SegmentsPrunedOnly,
    Pruned(PruneEvent),
}

impl AutoPruneOutcome {
    pub(crate) const fn event(self) -> Option<PruneEvent> {
        match self {
            AutoPruneOutcome::Pruned(event) => Some(event),
            AutoPruneOutcome::Unchanged | AutoPruneOutcome::SegmentsPrunedOnly => None,
        }
    }
}

fn prune_event_on_advance(
    mode: PruneTrigger,
    before: crate::storage::PruneState,
    after: crate::storage::PruneState,
    size_on_disk_bytes: u64,
) -> Option<PruneEvent> {
    assert!(after.prune_height() >= before.prune_height());
    assert!(after.blk_min_segment() >= before.blk_min_segment());
    assert!(after.undo_min_segment() >= before.undo_min_segment());
    if after.prune_height() > before.prune_height() {
        assert_ne!(after, before);
        let crate::storage::PruneState::Pruned(range) = after else {
            unreachable!("advancing prune_height produces a pruned state");
        };
        Some(PruneEvent {
            mode,
            prune_height: range.prune_height(),
            size_on_disk_bytes,
        })
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PruneBlockchainError {
    NotPruneMode,
    AutomaticMode,
    Storage(crate::storage::StorageError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadIndexError {
    CommitInFlight,
    ElectrumIndexSyncing,
    BlockNotFound,
    BlockNotConnected,
    FilterNotFound,
    TransactionNotFound,
    Index(crate::index::IndexError),
}

impl From<crate::index::IndexError> for ReadIndexError {
    fn from(error: crate::index::IndexError) -> ReadIndexError {
        ReadIndexError::Index(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockTransactionLookup<T> {
    Found(T),
    Missing,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadUtxoError {
    CommitInFlight,
    ChangedDuringScan,
    ScanTaskFailed,
    MissingDuringReorg,
    Storage(crate::storage::StorageError),
}

impl From<crate::storage::StorageError> for ReadUtxoError {
    fn from(error: crate::storage::StorageError) -> ReadUtxoError {
        ReadUtxoError::Storage(error)
    }
}

#[derive(Debug)]
pub(crate) struct IndexedTransaction {
    pub(crate) stored: crate::index::StoredTransaction,
    pub(crate) transaction: crate::transaction::HashedTransaction,
    pub(crate) block_time: u32,
    pub(crate) confirmations: std::num::NonZeroU64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ActiveIndexHeights {
    pub(crate) blockfilter: Option<usize>,
    pub(crate) txpos: Option<usize>,
    pub(crate) txid: Option<usize>,
    pub(crate) electrum: Option<usize>,
}

impl ActiveIndexHeights {
    fn up_to(self, height_max: usize) -> ActiveIndexHeights {
        let clamp = |height: Option<usize>| height.map(|height| height.min(height_max));
        ActiveIndexHeights {
            blockfilter: clamp(self.blockfilter),
            txpos: clamp(self.txpos),
            txid: clamp(self.txid),
            electrum: clamp(self.electrum),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HintsScanVersion {
    pub(crate) forest: Option<crate::utxo_forest::ForestVersion>,
    pub(crate) reorg_epoch: Option<u64>,
}

impl HintsScanVersion {
    pub(crate) fn is_stale(&self, current: &HintsScanVersion) -> bool {
        let forest_changed = self.forest.is_some() && self.forest != current.forest;
        let reorg_changed = self.reorg_epoch.is_some() && self.reorg_epoch != current.reorg_epoch;
        forest_changed || reorg_changed
    }
}

#[must_use]
#[derive(Debug)]
pub(crate) struct HintsScan {
    network: crate::chainparams::Network,
    utxo: crate::utxo::UtxoScan,
    block_ranges: crate::utxo::BlockOutRangeSource,
}

impl HintsScan {
    pub(crate) fn version(&self) -> HintsScanVersion {
        HintsScanVersion {
            forest: self.utxo.version(),
            reorg_epoch: self.block_ranges.reorg_epoch(),
        }
    }

    pub(crate) fn dump_to_file(
        self,
        dest_path: &std::path::Path,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<crate::utxo::DumpSwiftSyncHintsInfo, crate::utxo::DumpHintsError> {
        self.utxo
            .dump_swiftsync_hints(self.network, self.block_ranges, dest_path, stop)
    }
}

#[derive(Debug)]
pub(crate) enum HintsScanError {
    ReadUtxo(ReadUtxoError),
    SnapshotValidationIncomplete,
    SnapshotBackedUnsupported,
    Hintsfile(crate::swiftsync::HintsfileError),
}

pub use crate::swiftsync_ingest::{
    SwiftSyncIngestConfig, SwiftSyncIngestError, SwiftSyncIngestInfo, SwiftSyncRecoveryMode,
};

pub fn swiftsync_from_local_files(
    network: crate::chainparams::Network,
    dir: &std::path::Path,
    clock: u64,
    blocks_path: &std::path::Path,
    spent_path: &std::path::Path,
    hints_path: &std::path::Path,
    config: SwiftSyncIngestConfig,
) -> Result<SwiftSyncIngestInfo, SwiftSyncIngestError> {
    if !config.is_valid() {
        return Err(crate::swiftsync_ingest::SwiftSyncIngestErrorKind::InvalidConfig.into());
    }
    let storage = crate::storage::PosixStorage::open(dir)?;
    let mut ignore = |_| Ok::<(), std::convert::Infallible>(());
    let mut inner = match ChainInner::open_with_storage_work_min_and_nursery(
        network,
        Box::new(storage),
        clock,
        crate::pow::chain_work_min(network),
        DEFAULT_NURSERY_BYTES_BUDGET,
        crate::script_pool::ScriptPool::single_thread(),
        &mut ignore,
    ) {
        Ok(inner) => inner,
        Err(OpenProgressError::Open(error)) => return Err(error.into()),
        Err(OpenProgressError::Progress(infallible)) => match infallible {},
    };
    inner.swiftsync_from_local_files(blocks_path, spent_path, hints_path, config)
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProduceHintsError {
    HeightMismatch { requested: usize, connected: usize },
    SnapshotValidationIncomplete,
    SnapshotBackedUnsupported,
    Hintsfile(crate::swiftsync::HintsfileError),
    Storage(crate::storage::StorageError),
    CorruptBlockMeta,
}

#[cfg(test)]
impl std::fmt::Display for ProduceHintsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProduceHintsError::HeightMismatch {
                requested,
                connected,
            } => write!(
                f,
                "cannot produce hints for height {requested} while connected height is {connected}"
            ),
            ProduceHintsError::SnapshotValidationIncomplete => write!(
                f,
                "cannot produce hints while assumeutxo background validation is incomplete"
            ),
            ProduceHintsError::SnapshotBackedUnsupported => write!(
                f,
                "cannot produce hints on a snapshot-backed chain without per-block output ranges"
            ),
            ProduceHintsError::Hintsfile(error) => write!(f, "hintsfile: {error}"),
            ProduceHintsError::Storage(error) => write!(f, "storage: {error}"),
            ProduceHintsError::CorruptBlockMeta => write!(f, "corrupt block metadata"),
        }
    }
}

#[cfg(test)]
impl std::error::Error for ProduceHintsError {}

pub(crate) type SharedHeaderStore = std::sync::Arc<StoreLocks>;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct ChainStateInfo {
    pub(crate) blocks: usize,
    pub(crate) best_block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) bits: u32,
    pub(crate) target: [u8; 32],
    pub(crate) difficulty: f64,
    pub(crate) verification_progress: f64,
    pub(crate) coins_tip_cache_bytes: u64,
    pub(crate) snapshot_blockhash: Option<bitcoin_hashes::sha256d::Hash>,
    pub(crate) validated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ChainStatesInfo {
    pub(crate) headers: usize,
    pub(crate) chainstates: Vec<ChainStateInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoadTxOutSetInfo {
    pub(crate) coins_loaded: u64,
    pub(crate) tip_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) base_height: usize,
    pub(crate) path: std::path::PathBuf,
}

#[derive(Debug)]
pub(crate) enum LoadSnapshotError {
    SnapshotAlreadyActive,
    CommitInFlight,
    Io(std::io::Error),
    Snapshot(crate::swiftsync::SnapshotIoError),
    NetworkMismatch {
        expected: crate::chainparams::Network,
        found: crate::chainparams::Network,
    },
    BlockNotInHeaderChain(bitcoin_hashes::sha256d::Hash),
    BlockNotAheadOfTip {
        snapshot_height: usize,
        connected_height: usize,
    },
    UnknownSnapshotBlock {
        network: crate::chainparams::Network,
        height: usize,
        hash: bitcoin_hashes::sha256d::Hash,
    },
    CoinHeightExceedsSnapshot {
        coin_height: u32,
        snapshot_height: usize,
    },
    UtxoHashMismatch {
        expected: bitcoin_hashes::sha256d::Hash,
        actual: bitcoin_hashes::sha256d::Hash,
    },
    Storage(crate::storage::StorageError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BackgroundValidationProgress {
    pub(crate) height: usize,
    pub(crate) target: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackgroundValidationStep {
    NoBackground,
    Progress {
        height: usize,
        target: usize,
    },
    Completed {
        snapshot_height: usize,
    },
    HashMismatch {
        expected: bitcoin_hashes::sha256d::Hash,
        actual: bitcoin_hashes::sha256d::Hash,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackgroundStatus {
    Validating,
    HashMismatch {
        expected: bitcoin_hashes::sha256d::Hash,
        actual: bitcoin_hashes::sha256d::Hash,
    },
}

#[derive(Debug)]
struct BackgroundChainState {
    snapshot_height: std::num::NonZeroUsize,
    snapshot_block_hash: bitcoin_hashes::sha256d::Hash,
    snapshot_utxo_hash: bitcoin_hashes::sha256d::Hash,
    snapshot_tx_count: std::num::NonZeroU64,
    utxo: crate::utxo::UtxoSet,
    tx_total: std::num::NonZeroU64,
    dirty_blocks: usize,
    status: BackgroundStatus,
}

#[derive(Debug)]
enum ChainStateMode {
    Standard,
    SnapshotBacked {
        active_grid_slot: crate::storage::UtxoGridSlot,
        snapshot_height: std::num::NonZeroUsize,
        background: Option<Box<BackgroundChainState>>,
    },
}

impl ChainStateMode {
    const fn is_snapshot_backed(&self) -> bool {
        matches!(self, ChainStateMode::SnapshotBacked { .. })
    }

    const fn active_grid_slot(&self) -> crate::storage::UtxoGridSlot {
        match self {
            ChainStateMode::Standard => crate::storage::UtxoGridSlot::Primary,
            ChainStateMode::SnapshotBacked {
                active_grid_slot, ..
            } => *active_grid_slot,
        }
    }

    const fn active_grid_file(&self) -> crate::storage::FileId {
        self.active_grid_slot().file()
    }

    fn background(&self) -> Option<&BackgroundChainState> {
        match self {
            ChainStateMode::Standard => None,
            ChainStateMode::SnapshotBacked { background, .. } => background.as_deref(),
        }
    }

    fn background_mut(&mut self) -> Option<&mut BackgroundChainState> {
        match self {
            ChainStateMode::Standard => None,
            ChainStateMode::SnapshotBacked { background, .. } => background.as_deref_mut(),
        }
    }

    fn active_background_progress(&self) -> Option<BackgroundValidationProgress> {
        let bg = self.background()?;
        if bg.status != BackgroundStatus::Validating {
            return None;
        }
        let height = bg.utxo.height();
        let target = bg.snapshot_height.get();
        (height < target).then_some(BackgroundValidationProgress { height, target })
    }
}

const BACKGROUND_CHECKPOINT_INTERVAL: usize = 16;

fn snapshot_coin_to_forest_entry(
    coin: crate::swiftsync::SnapshotCoin,
    snapshot_height: usize,
    out_num_index: u64,
) -> Result<
    (
        crate::transaction::NonNullOutPoint,
        crate::utxo_forest::ForestCoin,
    ),
    LoadSnapshotError,
> {
    let coin_height = coin.height().get();
    let coin_height_usize = usize::try_from(coin_height).expect("u32 fits in usize");
    if coin_height_usize > snapshot_height {
        return Err(LoadSnapshotError::CoinHeightExceedsSnapshot {
            coin_height,
            snapshot_height,
        });
    }
    let txid = coin.txid();
    let vout = coin.vout();
    let height = coin.height();
    let is_coinbase = coin.is_coinbase();
    let amount_i64 = i64::try_from(coin.amount()).map_err(|_| {
        LoadSnapshotError::Snapshot(crate::swiftsync::SnapshotIoError::Snapshot(
            crate::swiftsync::SnapshotError::AmountOverflow,
        ))
    })?;
    let amount = crate::transaction::Amount::from_satoshis(amount_i64).map_err(|_| {
        LoadSnapshotError::Snapshot(crate::swiftsync::SnapshotIoError::Snapshot(
            crate::swiftsync::SnapshotError::AmountOverflow,
        ))
    })?;
    let script = coin.into_spendable_script();
    let outpoint =
        crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint { txid, vout })
            .ok_or(LoadSnapshotError::Snapshot(
                crate::swiftsync::SnapshotIoError::Snapshot(
                    crate::swiftsync::SnapshotError::NullOutPoint,
                ),
            ))?;
    let out_num = crate::utxo_forest::OutNum::new(out_num_index).ok_or(
        LoadSnapshotError::Snapshot(crate::swiftsync::SnapshotIoError::Snapshot(
            crate::swiftsync::SnapshotError::CoinsCountTooLarge(out_num_index),
        )),
    )?;
    let forest_coin =
        crate::utxo_forest::ForestCoin::new(amount, script, height, is_coinbase, out_num);
    Ok((outpoint, forest_coin))
}

#[derive(Debug)]
pub(crate) struct StoreLocks {
    store: std::sync::Mutex<crate::storage::HeaderStore>,
    index_writer: std::sync::Mutex<()>,
    size_on_disk: std::sync::Arc<std::sync::atomic::AtomicU64>,
    utxo_grid_reader: Option<std::sync::Arc<dyn crate::storage::SectorReader>>,
    snapshot_utxo_grid_reader: Option<std::sync::Arc<dyn crate::storage::SectorReader>>,
    #[cfg(test)]
    lock_count: std::sync::atomic::AtomicU64,
}

impl StoreLocks {
    fn new(store: crate::storage::HeaderStore) -> Self {
        let size_on_disk = store.cached_size_on_disk();
        let utxo_grid_reader = store
            .storage()
            .sector_reader(crate::storage::FileId::UtxoGrid);
        let snapshot_utxo_grid_reader = store
            .storage()
            .sector_reader(crate::storage::FileId::SnapshotUtxoGrid);
        Self {
            size_on_disk,
            utxo_grid_reader,
            snapshot_utxo_grid_reader,
            store: std::sync::Mutex::new(store),
            index_writer: std::sync::Mutex::new(()),
            #[cfg(test)]
            lock_count: std::sync::atomic::AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn utxo_grid_reader(
        &self,
    ) -> Option<std::sync::Arc<dyn crate::storage::SectorReader>> {
        self.utxo_grid_reader.clone()
    }

    pub(crate) fn utxo_grid_reader_for(
        &self,
        slot: crate::storage::UtxoGridSlot,
    ) -> Option<std::sync::Arc<dyn crate::storage::SectorReader>> {
        match slot {
            crate::storage::UtxoGridSlot::Primary => self.utxo_grid_reader.clone(),
            crate::storage::UtxoGridSlot::Snapshot => self.snapshot_utxo_grid_reader.clone(),
        }
    }

    pub(crate) fn lock_index_writer(&self) -> std::sync::MutexGuard<'_, ()> {
        self.index_writer
            .lock()
            .expect("index writer lock poisoned")
    }

    #[cfg(test)]
    pub(crate) fn is_index_commit_in_flight(&self) -> bool {
        matches!(
            self.index_writer.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }

    fn size_on_disk(&self) -> u64 {
        self.size_on_disk.load(std::sync::atomic::Ordering::Acquire)
    }
}

pub(crate) fn lock_header_store(
    store: &StoreLocks,
) -> std::sync::MutexGuard<'_, crate::storage::HeaderStore> {
    match store.store.lock() {
        Ok(guard) => guard,
        Err(poisoned) => panic!("header store lock poisoned: {poisoned}"),
    }
}

fn stage_blocks(
    store: &StoreLocks,
    records: &[crate::storage::BlockRecord<'_>],
) -> Result<(), crate::storage::StorageError> {
    let plan = {
        let mut guard = lock_header_store(store);
        match guard.begin_stage_blocks(records)? {
            Some(plan) => plan,
            None => return guard.stage_blocks(records),
        }
    };
    let prepared = plan.prepare(records)?;
    lock_header_store(store).commit_staged_blocks(prepared)
}

#[derive(Debug)]
enum StoreState {
    Memory,
    Persistent(SharedHeaderStore),
    CommitInFlight,
}

impl StoreState {
    fn utxo_grid_reader_for(
        &self,
        slot: crate::storage::UtxoGridSlot,
    ) -> Option<std::sync::Arc<dyn crate::storage::SectorReader>> {
        match self {
            StoreState::Persistent(store) => store.utxo_grid_reader_for(slot),
            StoreState::Memory => None,
            StoreState::CommitInFlight => unreachable!("storage commit already in flight"),
        }
    }

    fn lock_if_persistent(&self) -> Option<std::sync::MutexGuard<'_, crate::storage::HeaderStore>> {
        match self {
            StoreState::Persistent(store) => {
                #[cfg(test)]
                store
                    .lock_count
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Some(lock_header_store(store))
            }
            StoreState::Memory => None,
            StoreState::CommitInFlight => unreachable!("storage commit already in flight"),
        }
    }

    fn take_for_commit(&mut self) -> SharedHeaderStore {
        match std::mem::replace(self, StoreState::CommitInFlight) {
            StoreState::Persistent(store) => store,
            StoreState::Memory => unreachable!("commit requires a persistent store"),
            StoreState::CommitInFlight => unreachable!("storage commit already in flight"),
        }
    }
}

#[derive(Debug)]
struct DisconnectStep {
    decoded: crate::utxo::DecodedBlockDisconnect,
    prev_hash: bitcoin_hashes::sha256d::Hash,
    out_range: crate::swiftsync::BlockOutRange,
    block_work: crate::pow::Work,
    tx_count: u32,
}

#[cfg(any(test, fuzzing))]
impl DisconnectStep {
    fn to_bitset_disconnect(&self) -> crate::utxo::BitsetDisconnect {
        let expected_removed_unspent =
            u64::try_from(self.decoded.created.len() + self.decoded.overwritten.len())
                .expect("block output count fits in u64");
        assert!(expected_removed_unspent <= u64::from(self.out_range.out_count().get()));
        let first_out_num = self.out_range.first_out_num();
        let restored_out_nums: Vec<crate::utxo_forest::OutNum> = self
            .decoded
            .spent
            .iter()
            .chain(&self.decoded.overwritten)
            .map(|(_, coin)| {
                let out_num = coin.out_num();
                assert!(out_num.get() < first_out_num);
                out_num
            })
            .collect();
        crate::utxo::BitsetDisconnect {
            out_range: self.out_range,
            expected_removed_unspent,
            restored_out_nums,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainSnapshot {
    pub(crate) indexes: ActiveIndexHeights,
    chain_id: ChainId,
    network: crate::chainparams::Network,
    tip: Tip,
    tip_time: u32,
    utxo: crate::utxo::UtxoSummary,
    forest: crate::utxo::UtxoForestMetrics,
    blocks_connected: u64,
    best_block_hash: bitcoin_hashes::sha256d::Hash,
    best_block_bits: u32,
    best_block_target: [u8; 32],
    best_block_time: u32,
    best_block_median_time: u32,
    connected_work: crate::pow::Work,
    work_min: crate::pow::Work,
    connected_tx_total: u64,
    size_on_disk: u64,
    prune_mode: crate::storage::PruneMode,
    prune_state: crate::storage::PruneState,
    background_validation: Option<BackgroundValidationProgress>,
    invalid_tips: InvalidTipsSnapshot,
    invalidation_epoch: u64,
}

impl ChainSnapshot {
    pub(crate) fn invalidation_epoch(self) -> u64 {
        self.invalidation_epoch
    }

    pub(crate) fn background_validation(self) -> Option<BackgroundValidationProgress> {
        self.background_validation
    }

    pub(crate) fn chain_id(self) -> ChainId {
        self.chain_id
    }

    pub fn network(self) -> crate::chainparams::Network {
        self.network
    }

    pub fn tip(self) -> Tip {
        self.tip
    }

    pub(crate) fn tip_time(self) -> u32 {
        self.tip_time
    }

    pub(crate) fn utxo(self) -> crate::utxo::UtxoSummary {
        self.utxo
    }

    pub(crate) fn forest(self) -> crate::utxo::UtxoForestMetrics {
        self.forest
    }

    pub fn blocks_connected(self) -> u64 {
        self.blocks_connected
    }

    pub(crate) fn size_on_disk(self) -> u64 {
        self.size_on_disk
    }

    pub(crate) fn prune_state(self) -> crate::storage::PruneState {
        self.prune_state
    }

    pub fn block_count(self) -> usize {
        self.utxo.height()
    }

    pub fn best_block_hash(self) -> bitcoin_hashes::sha256d::Hash {
        self.best_block_hash
    }

    pub(crate) fn connected_work(self) -> crate::pow::Work {
        self.connected_work
    }

    pub(crate) fn has_minimum_work(self) -> bool {
        self.connected_work >= self.work_min
    }

    pub(crate) fn tip_bits(self) -> u32 {
        self.best_block_bits
    }

    pub(crate) fn is_initial_download(self, clock: u64) -> bool {
        is_initial_download(
            self.connected_work,
            self.work_min,
            self.best_block_time,
            clock,
        )
    }

    pub(crate) fn blockchain_info(self, clock: u64) -> BlockchainInfo {
        let blocks = self.utxo.height();
        let headers = self.tip.height();
        assert!(blocks <= headers);
        assert!(self.connected_work <= self.tip.work());
        if blocks == headers {
            assert_eq!(self.connected_work, self.tip.work());
        }
        let initial_block_download = self.is_initial_download(clock);
        let verification_progress = verification_progress(
            self.network.chain_tx_data(),
            self.connected_tx_total,
            self.best_block_time,
            headers - blocks,
            clock,
        );
        let prune = (self.prune_mode.is_enabled() || self.prune_state.is_pruned()).then_some(
            BlockchainPruneInfo {
                prune_height: self.prune_state.prune_height(),
                target_bytes: self.prune_mode.target_bytes(),
            },
        );
        BlockchainInfo {
            network: self.network,
            blocks,
            headers,
            best_block_hash: self.best_block_hash,
            bits: self.best_block_bits,
            target: self.best_block_target,
            time: self.best_block_time,
            median_time: self.best_block_median_time,
            chain_work: self.connected_work,
            initial_block_download,
            verification_progress,
            size_on_disk: self.size_on_disk,
            prune,
        }
    }

    pub(crate) fn chain_tips(self) -> ChainTips {
        let blocks = self.utxo.height();
        let headers = self.tip.height();
        assert!(blocks <= headers);
        let headers_only =
            std::num::NonZeroUsize::new(headers - blocks).map(|branch_len| HeadersOnlyChainTip {
                height: headers,
                hash: self.tip.hash(),
                branch_len,
            });
        let active = ActiveChainTip {
            height: blocks,
            hash: self.best_block_hash,
        };
        ChainTips {
            headers_only,
            active,
            invalid: self.invalid_tips,
        }
    }
}

pub(crate) trait ChainAccess {
    fn id(&self) -> ChainId;
    fn network(&self) -> crate::chainparams::Network;
    fn tip(&self) -> Tip;
    fn tip_time(&self) -> u32;
    fn connected_height(&self) -> usize;
    fn utxo_summary(&self) -> crate::utxo::UtxoSummary;
    fn forest_metrics(&self) -> crate::utxo::UtxoForestMetrics;
    fn blocks_connected(&self) -> u64;
    fn invalidation_epoch(&self) -> u64;
    fn contains_header(&self, hash: bitcoin_hashes::sha256d::Hash) -> bool;
    fn header_work_and_height(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<(crate::pow::Work, usize)>;
    fn locator(&self) -> Vec<bitcoin_hashes::sha256d::Hash>;
    fn block_position(&self, height: std::num::NonZeroUsize) -> Option<BlockPosition>;
    fn sync_start_on_tip(&self) -> SyncStart;
    fn sync_start(&self, height: usize) -> SyncStart;
    fn branch_tip_current(&self, tip: BranchTip) -> Option<BranchTip>;
    fn extend_branch_tip(
        &self,
        tip: BranchTip,
        headers: &crate::protocol::Headers,
    ) -> Result<Announced, ExtendError>;
    fn prepare_extend(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
    ) -> Result<ChainStep<()>, ExtendError>;
    fn prepare_extend_headers(
        &mut self,
        headers: Vec<crate::block::BlockHeader>,
        clock: u64,
    ) -> Result<ChainStep<()>, ExtendError>;
    fn finish_header_commit<T>(
        &mut self,
        token: PendingCommitToken<T>,
        completed: CompletedStoreCommit,
    ) -> Result<T, ExtendError>;
    #[cfg(any(test, fuzzing))]
    fn connect_blocks(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
    ) -> Result<
        (
            crate::utxo::ConnectedBlock,
            Vec<crate::utxo::ConnectedBlock>,
        ),
        crate::utxo::ConnectError,
    >;
}

#[derive(Clone, Copy, Debug, Default)]
struct HeaderHashBuildHasher;

struct HeaderHashHasher(u64);

impl std::hash::BuildHasher for HeaderHashBuildHasher {
    type Hasher = HeaderHashHasher;

    fn build_hasher(&self) -> HeaderHashHasher {
        HeaderHashHasher(0)
    }
}

impl std::hash::Hasher for HeaderHashHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write_usize(&mut self, length: usize) {
        assert_eq!(
            length,
            <bitcoin_hashes::sha256d::Hash as bitcoin_hashes::Hash>::LEN,
            "unexpected header hash length"
        );
    }

    fn write(&mut self, bytes: &[u8]) {
        let first = bytes
            .first_chunk::<8>()
            .expect("header hash key has at least 8 bytes");
        self.0 = u64::from_le_bytes(*first);
    }
}
#[derive(Debug)]
pub(crate) struct ChainInner {
    id: ChainId,
    below_tip: Vec<crate::block::BlockHeader>,
    below_tip_work: Vec<crate::pow::Work>,
    tip: crate::block::BlockHeader,
    header_heights:
        std::collections::HashMap<bitcoin_hashes::sha256d::Hash, usize, HeaderHashBuildHasher>,
    work: crate::pow::Work,
    utxo: crate::utxo::UtxoSet,
    script_pool: crate::script_pool::ScriptPool,
    connected_work: crate::pow::Work,
    connected_tx_counts: Vec<std::num::NonZeroU32>,
    connected_tx_total: u64,
    blocks_connected: u64,
    work_min: crate::pow::Work,
    store: StoreState,
    prune_mode: crate::storage::PruneMode,
    index_config: crate::index::IndexConfig,
    utxo_io: UtxoIo,
    mode: ChainStateMode,
    snapshot_tx: Option<tokio::sync::watch::Sender<ChainSnapshot>>,
    zmq_sender: Option<crate::zmq::MessageSender>,
    connect_log: Option<Vec<LoggedBlock>>,
    invalidated_blocks:
        std::collections::HashSet<bitcoin_hashes::sha256d::Hash, HeaderHashBuildHasher>,
    invalidated_order: std::collections::VecDeque<bitcoin_hashes::sha256d::Hash>,
    invalidated: InvalidatedHeaders,
    invalidation_epoch: u64,
    precious_block: Option<bitcoin_hashes::sha256d::Hash>,
    swiftsync_session: Option<ActiveSwiftSyncSession>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InvalidatedHeader {
    prev: bitcoin_hashes::sha256d::Hash,
    height: usize,
}

#[derive(Debug)]
struct InvalidatedHeaders {
    entries: std::collections::HashMap<
        bitcoin_hashes::sha256d::Hash,
        InvalidatedHeader,
        HeaderHashBuildHasher,
    >,
}

impl InvalidatedHeaders {
    fn new() -> InvalidatedHeaders {
        InvalidatedHeaders {
            entries: std::collections::HashMap::with_hasher(HeaderHashBuildHasher),
        }
    }

    fn contains(&self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        self.entries.contains_key(&hash)
    }

    fn has_child(&self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        self.entries.values().any(|entry| entry.prev == hash)
    }

    fn tip_count(&self) -> usize {
        assert!(self.entries.len() <= INVALIDATED_BLOCKS_MAX);
        self.entries
            .keys()
            .filter(|&&hash| !self.has_child(hash))
            .count()
    }

    fn can_insert_branch(&self, count: usize, tip_hash: bitcoin_hashes::sha256d::Hash) -> bool {
        assert!(count >= 1);
        if self.entries.len().saturating_add(count) > INVALIDATED_BLOCKS_MAX {
            return false;
        }
        let added_tips = usize::from(!self.has_child(tip_hash));
        self.tip_count().saturating_add(added_tips) <= INVALID_TIPS_MAX
    }

    fn insert_branch(&mut self, headers: &[(bitcoin_hashes::sha256d::Hash, InvalidatedHeader)]) {
        assert!(!headers.is_empty());
        let tip_hash = headers.last().expect("branch is non-empty").0;
        assert!(self.can_insert_branch(headers.len(), tip_hash));
        for &(hash, entry) in headers {
            assert!(entry.height >= 1);
            assert!(self.entries.insert(hash, entry).is_none());
        }
        assert!(self.entries.len() <= INVALIDATED_BLOCKS_MAX);
        assert!(self.tip_count() <= INVALID_TIPS_MAX);
    }

    fn is_descendant_of(
        &self,
        mut hash: bitcoin_hashes::sha256d::Hash,
        ancestor: bitcoin_hashes::sha256d::Hash,
    ) -> bool {
        let mut steps = 0usize;
        while let Some(entry) = self.entries.get(&hash) {
            steps += 1;
            assert!(steps <= INVALIDATED_BLOCKS_MAX);
            if entry.prev == ancestor {
                return true;
            }
            hash = entry.prev;
        }
        false
    }

    fn has_descendant(&self, ancestor: bitcoin_hashes::sha256d::Hash) -> bool {
        self.entries
            .keys()
            .any(|&hash| self.is_descendant_of(hash, ancestor))
    }

    fn reconsider(&mut self, target: bitcoin_hashes::sha256d::Hash) -> usize {
        let mut to_remove = Vec::new();
        if let Some(mut entry) = self.entries.get(&target).copied() {
            to_remove.push(target);
            let mut steps = 0usize;
            while let Some(parent) = self.entries.get(&entry.prev).copied() {
                steps += 1;
                assert!(steps <= INVALIDATED_BLOCKS_MAX);
                assert_eq!(parent.height + 1, entry.height);
                to_remove.push(entry.prev);
                entry = parent;
            }
        }
        for &hash in self.entries.keys() {
            if self.is_descendant_of(hash, target) {
                to_remove.push(hash);
            }
        }
        let mut removed = 0usize;
        for hash in to_remove {
            if self.entries.remove(&hash).is_some() {
                removed += 1;
            }
        }
        assert!(!self.contains(target));
        assert!(!self.has_descendant(target));
        assert!(self.entries.len() <= INVALIDATED_BLOCKS_MAX);
        assert!(self.tip_count() <= INVALID_TIPS_MAX);
        removed
    }

    fn tips_snapshot(&self) -> InvalidTipsSnapshot {
        assert!(self.entries.len() <= INVALIDATED_BLOCKS_MAX);
        let mut tips = Vec::with_capacity(INVALID_TIPS_MAX);
        for (&hash, &entry) in &self.entries {
            if self.has_child(hash) {
                continue;
            }
            let mut root = entry;
            let mut steps = 0usize;
            while let Some(&parent) = self.entries.get(&root.prev) {
                steps += 1;
                assert!(steps <= INVALIDATED_BLOCKS_MAX);
                assert_eq!(parent.height + 1, root.height);
                root = parent;
            }
            assert!(root.height >= 1);
            assert!(entry.height >= root.height);
            let branch_len = std::num::NonZeroUsize::new(entry.height - (root.height - 1))
                .expect("invalidated branch has positive length");
            tips.push(InvalidChainTip {
                height: entry.height,
                hash,
                branch_len,
            });
        }
        assert!(tips.len() <= INVALID_TIPS_MAX);
        tips.sort_by(|left, right| {
            right
                .height
                .cmp(&left.height)
                .then_with(|| left.hash.cmp(&right.hash))
        });
        let mut snapshot = InvalidTipsSnapshot::EMPTY;
        for tip in tips {
            snapshot.push(tip);
        }
        snapshot
    }
}

struct ActiveSwiftSyncSession {
    session: crate::swiftsync_ingest::SwiftSyncRunSession,
    absorbed_hashes: Vec<bitcoin_hashes::sha256d::Hash>,
}

impl std::fmt::Debug for ActiveSwiftSyncSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveSwiftSyncSession")
            .field("next_height", &self.session.next_height())
            .field("target_height", &self.session.target_height())
            .field("absorbed_hashes", &self.absorbed_hashes.len())
            .finish()
    }
}

#[derive(Debug)]
pub(crate) enum SwiftSyncAbsorbFailure {
    BlockPeer {
        spent_coins: Vec<crate::swiftsync::SpentCoin>,
    },
    SpentPeer {
        raw_block: Vec<u8>,
    },
    Fatal(crate::swiftsync_ingest::SwiftSyncIngestError),
}

#[derive(Debug, Default)]
enum UtxoIo {
    #[default]
    Idle,
    CheckpointReady(Option<UncommittedBatch>),
    CheckpointRunning(Option<UncommittedBatch>),
    CompactionReady,
    CompactionRunning,
}

#[derive(Debug)]
struct UncommittedBatch {
    connected_before: usize,
    connected_tx_total_before: u64,
    rollbacks: Vec<(crate::utxo::BatchBlockRollback, crate::pow::Work)>,
    logged: Vec<LoggedBlock>,
    zmq_batch: crate::zmq::BlockBatch,
}

#[derive(Clone, Debug)]
pub(crate) struct LoggedBlock {
    pub(crate) height: usize,
    pub(crate) hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) bytes: usize,
    pub(crate) transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]>,
}

impl LoggedBlock {
    fn new(block: &crate::block::CheckedBlock) -> LoggedBlock {
        LoggedBlock {
            height: block.position().height().get(),
            hash: block.position().hash(),
            bytes: block.buffered_bytes(),
            transactions: block.rest_shared(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecentTimes {
    times: [u32; MEDIAN_TIME_HEADERS_COUNT_MAX],
    count: usize,
}

impl RecentTimes {
    #[cfg(any(test, fuzzing))]
    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn single(time: u32) -> RecentTimes {
        let mut times = [0; MEDIAN_TIME_HEADERS_COUNT_MAX];
        times[0] = time;
        RecentTimes { times, count: 1 }
    }

    pub(crate) fn push(&mut self, time: u32) {
        assert!(self.count >= 1);
        assert!(self.count <= MEDIAN_TIME_HEADERS_COUNT_MAX);
        if self.count < MEDIAN_TIME_HEADERS_COUNT_MAX {
            self.times[self.count] = time;
            self.count += 1;
        } else {
            self.times.copy_within(1.., 0);
            self.times[MEDIAN_TIME_HEADERS_COUNT_MAX - 1] = time;
        }
        assert!(self.count <= MEDIAN_TIME_HEADERS_COUNT_MAX);
    }

    pub(crate) fn median_time_past(self) -> u32 {
        assert!(self.count >= 1);
        assert!(self.count <= MEDIAN_TIME_HEADERS_COUNT_MAX);
        let mut sorted = self.times;
        let window = &mut sorted[..self.count];
        window.sort_unstable();
        window[self.count / 2]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashRateWindow {
    SinceRetarget,
    Blocks(std::num::NonZeroUsize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashRateHeight {
    Tip,
    At(usize),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct MiningInfo {
    pub(crate) network: crate::chainparams::Network,
    pub(crate) blocks: usize,
    pub(crate) bits: u32,
    pub(crate) target: [u8; 32],
    pub(crate) network_hash_ps: f64,
    pub(crate) next: MiningBase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MiningBase {
    pub(crate) network: crate::chainparams::Network,
    pub(crate) height: std::num::NonZeroUsize,
    pub(crate) prev_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) time: u32,
    pub(crate) time_min: u32,
    pub(crate) bits: u32,
    pub(crate) recent_times: RecentTimes,
}

impl MiningBase {
    pub(crate) fn advance_regtest(
        self,
        header: &crate::block::BlockHeader,
        clock: u64,
    ) -> MiningBase {
        assert_eq!(self.network, crate::chainparams::Network::Regtest);
        assert_eq!(header.prev, self.prev_hash);
        assert_eq!(header.bits, self.bits);
        let mut recent_times = self.recent_times;
        recent_times.push(header.time);
        let time_min = recent_times.median_time_past().saturating_add(1);
        MiningBase {
            height: self.height.saturating_add(1),
            prev_hash: header.hash(),
            time: time_min.max(u32::try_from(clock).unwrap_or(u32::MAX)),
            time_min,
            recent_times,
            ..self
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tip {
    height: usize,
    hash: bitcoin_hashes::sha256d::Hash,
    work: crate::pow::Work,
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Position {
    Genesis {
        network: crate::chainparams::Network,
        hash: bitcoin_hashes::sha256d::Hash,
    },
    Block(BlockPosition),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockPosition {
    network: crate::chainparams::Network,
    height: std::num::NonZeroUsize,
    hash: bitcoin_hashes::sha256d::Hash,
    prev_median_time_past: u32,
}

pub(crate) const LOCATOR_DENSE_COUNT: usize = 12;

pub(crate) const BRANCH_TIP_HEADERS_BEHIND_MAX: usize = 144;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Extended {
    Tip {
        full: bool,
    },
    Reorged {
        full: bool,
        fork_height: usize,
    },
    Kept,
    KeptOver(BranchTip),
    Branch(Branch),
    BelowMargin {
        start: SyncStart,
        branch_work_min: crate::pow::Work,
        headers: crate::protocol::Headers,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BranchTip {
    hash: bitcoin_hashes::sha256d::Hash,
    work_max: crate::pow::Work,
    ours_height: usize,
    ours_hash: bitcoin_hashes::sha256d::Hash,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Announced {
    Kept(BranchTip),
    Ask,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SyncStart {
    network: crate::chainparams::Network,
    height: usize,
    hash: bitcoin_hashes::sha256d::Hash,
    bits: u32,
    work: crate::pow::Work,
    median_time_past: u32,
    chain_work: crate::pow::Work,
}

#[derive(Debug)]
enum Batch {
    Answer(crate::protocol::Headers),
    Released {
        headers: Vec<crate::block::BlockHeader>,
        full: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Branch {
    fork_height: usize,
    above_fork: AboveFork,
    chain_work: crate::pow::Work,
}

#[derive(Debug, PartialEq, Eq)]
enum AboveFork {
    Empty {
        fork_hash: bitcoin_hashes::sha256d::Hash,
    },
    Headers {
        headers: Vec<crate::block::BlockHeader>,
        work: crate::pow::Work,
        last_hash: bitcoin_hashes::sha256d::Hash,
        time_max: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtendError {
    NotOnTip,
    NotOnBranch,
    NotContinuous,
    ProofOfWork,
    WrongBits,
    TimeTooOld,
    TimeTimewarpAttack,
    TimeTooNew,
    VersionTooLow,
    Invalidated,
    Storage(crate::storage::StorageError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommitKind {
    Restart,
    Headers,
}

#[derive(Debug)]
struct StoreCommitInner {
    chain_id: ChainId,
    kind: CommitKind,
    store: SharedHeaderStore,
    plan: crate::storage::HeaderCommitPlan,
}

#[derive(Debug)]
pub(crate) struct StoreCommit(Box<StoreCommitInner>);

#[derive(Debug)]
pub(crate) struct CompletedStoreCommit {
    chain_id: ChainId,
    kind: CommitKind,
    store: SharedHeaderStore,
    result: Result<(), crate::storage::StorageError>,
}

impl StoreCommit {
    fn new(
        chain_id: ChainId,
        kind: CommitKind,
        store: SharedHeaderStore,
        plan: crate::storage::HeaderCommitPlan,
    ) -> Self {
        StoreCommit(Box::new(StoreCommitInner {
            chain_id,
            kind,
            store,
            plan,
        }))
    }

    pub(crate) fn run(self) -> CompletedStoreCommit {
        let inner = *self.0;
        let result = {
            let mut store = lock_header_store(&inner.store);
            store.execute_commit(inner.plan)
        };
        CompletedStoreCommit {
            chain_id: inner.chain_id,
            kind: inner.kind,
            store: inner.store,
            result,
        }
    }
}

#[derive(Debug)]
enum UtxoJobStorage {
    Detached(Box<dyn crate::storage::Storage>),
    Locked(SharedHeaderStore),
}

impl UtxoJobStorage {
    fn new(
        detached: Option<Box<dyn crate::storage::Storage>>,
        store: &SharedHeaderStore,
    ) -> UtxoJobStorage {
        detached.map_or_else(
            || UtxoJobStorage::Locked(std::sync::Arc::clone(store)),
            UtxoJobStorage::Detached,
        )
    }

    fn with<T>(self, write: impl FnOnce(&mut dyn crate::storage::Storage) -> T) -> T {
        match self {
            UtxoJobStorage::Detached(mut storage) => write(storage.as_mut()),
            UtxoJobStorage::Locked(store) => write(lock_header_store(&store).storage_mut()),
        }
    }
}

#[derive(Debug)]
enum UtxoWork {
    Checkpoint {
        blocks: Box<crate::storage::StagedBlocksPrepareSnapshot>,
        forest: crate::utxo_forest::ForestFlushJob,
    },
    SnapshotCheckpoint {
        forest: crate::utxo_forest::ForestFlushJob,
    },
    Compaction(crate::utxo_forest::ForestCompactionJob),
}

#[must_use]
#[derive(Debug)]
pub(crate) struct UtxoJob {
    chain_id: ChainId,
    storage: UtxoJobStorage,
    work: UtxoWork,
}

#[derive(Debug)]
struct TimedForestFlush {
    prepared: crate::utxo_forest::PreparedForestFlush,
    elapsed: std::time::Duration,
}

#[derive(Debug)]
struct PreparedCheckpoint {
    blocks: crate::storage::PreparedBlocksCommit,
    forest: Option<TimedForestFlush>,
    checkpoint_started: std::time::Instant,
}

#[derive(Debug)]
struct PreparedSnapshotCheckpoint {
    forest: Option<TimedForestFlush>,
    checkpoint_started: std::time::Instant,
}

#[derive(Debug)]
struct PreparedCompactionWork {
    prepared: crate::utxo_forest::PreparedForestCompaction,
    started: std::time::Instant,
}

#[derive(Debug)]
enum UtxoWorkResult {
    Checkpoint(Result<Box<PreparedCheckpoint>, crate::storage::StorageError>),
    SnapshotCheckpoint(Result<Box<PreparedSnapshotCheckpoint>, crate::storage::StorageError>),
    Compaction(Result<Option<Box<PreparedCompactionWork>>, crate::storage::StorageError>),
}

#[must_use]
#[derive(Debug)]
pub(crate) struct CompletedUtxoJob {
    chain_id: ChainId,
    result: UtxoWorkResult,
}

impl UtxoJob {
    pub(crate) fn run(self) -> CompletedUtxoJob {
        let UtxoJob {
            chain_id,
            storage,
            work,
        } = self;
        let result = match work {
            UtxoWork::Checkpoint { blocks, forest } => {
                let checkpoint_started = std::time::Instant::now();
                UtxoWorkResult::Checkpoint(storage.with(|storage| {
                    let blocks =
                        crate::storage::HeaderStore::write_staged_blocks(*blocks, storage)?;
                    let flush_started = std::time::Instant::now();
                    let forest = forest
                        .write(storage)
                        .map_err(crate::utxo_forest::ForestError::to_storage_error)?;
                    let flush_elapsed = flush_started.elapsed();
                    let (blocks, forest) = blocks.and(forest).sync(storage)?;
                    let forest = forest.map(|prepared| TimedForestFlush {
                        prepared,
                        elapsed: flush_elapsed,
                    });
                    Ok(Box::new(PreparedCheckpoint {
                        blocks,
                        forest,
                        checkpoint_started,
                    }))
                }))
            }
            UtxoWork::SnapshotCheckpoint { forest } => {
                let checkpoint_started = std::time::Instant::now();
                UtxoWorkResult::SnapshotCheckpoint(storage.with(|storage| {
                    let flush_started = std::time::Instant::now();
                    let written = forest
                        .write(storage)
                        .map_err(crate::utxo_forest::ForestError::to_storage_error)?;
                    let flush_elapsed = flush_started.elapsed();
                    let forest = written.sync(storage)?.map(|prepared| TimedForestFlush {
                        prepared,
                        elapsed: flush_elapsed,
                    });
                    Ok(Box::new(PreparedSnapshotCheckpoint {
                        forest,
                        checkpoint_started,
                    }))
                }))
            }
            UtxoWork::Compaction(forest) => {
                let started = std::time::Instant::now();
                UtxoWorkResult::Compaction(
                    storage
                        .with(|storage| forest.run(storage))
                        .map(|prepared| {
                            prepared.map(|prepared| {
                                Box::new(PreparedCompactionWork { prepared, started })
                            })
                        })
                        .map_err(crate::utxo_forest::ForestError::to_storage_error),
                )
            }
        };
        CompletedUtxoJob { chain_id, result }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CommittedExtended {
    Tip { full: bool },
    Reorged { full: bool, fork_height: usize },
}

impl CommittedExtended {
    pub(crate) fn is_full(self) -> bool {
        match self {
            CommittedExtended::Tip { full } | CommittedExtended::Reorged { full, .. } => full,
        }
    }

    #[cfg(test)]
    fn into_extended(self) -> Extended {
        match self {
            CommittedExtended::Tip { full } => Extended::Tip { full },
            CommittedExtended::Reorged { full, fork_height } => {
                Extended::Reorged { full, fork_height }
            }
        }
    }
}

#[derive(Debug)]
struct ValidatedTip {
    headers: Vec<crate::block::BlockHeader>,
    time_max: u64,
    new_work: crate::pow::Work,
    last_hash: bitcoin_hashes::sha256d::Hash,
    expected_len: usize,
}

fn snapshot_undo_corrupt(segment: u32) -> crate::storage::StorageError {
    crate::storage::StorageError::from_io(
        crate::storage::FileId::SnapshotUndoSegment(segment),
        crate::storage::Operation::Read,
        &std::io::Error::from(std::io::ErrorKind::InvalidData),
    )
}

struct SnapshotDisconnect {
    undo: crate::storage::SnapshotUndoCursor,
    tx_total: std::num::NonZeroU64,
}

enum PersistentReorgError {
    SnapshotBacked,
    Pruned { blk_min_segment: u32 },
    Storage(crate::storage::StorageError),
}

impl PersistentReorgError {
    fn into_storage(self, mode: &ChainStateMode) -> crate::storage::StorageError {
        let (file, kind) = match self {
            Self::SnapshotBacked => (mode.active_grid_file(), std::io::ErrorKind::Unsupported),
            Self::Pruned { blk_min_segment } => (
                crate::storage::FileId::BlockSegment(blk_min_segment),
                std::io::ErrorKind::NotFound,
            ),
            Self::Storage(error) => return error,
        };
        crate::storage::StorageError::from_io(
            file,
            crate::storage::Operation::Read,
            &std::io::Error::from(kind),
        )
    }
}

#[derive(Debug)]
enum ReorgAction {
    Memory,
    None,
    ToCommitted {
        committed_coins: u64,
        committed_next_out: u64,
        #[cfg(any(test, fuzzing))]
        bitset_reorg: crate::utxo::BitsetReorg,
    },
    Staged {
        steps: Vec<DisconnectStep>,
    },
    ResetToGenesis {
        prepared_reset: Option<Box<crate::utxo_forest::PreparedForestReset>>,
    },
    FlushBelowCommitted {
        prepared_flush: Option<Box<TimedForestFlush>>,
        new_coins_count: u64,
        new_next_out_num: u64,
        disconnected_work: crate::pow::Work,
        #[cfg(any(test, fuzzing))]
        bitset_reorg: crate::utxo::BitsetReorg,
    },
}

#[derive(Debug)]
struct ValidatedReorg {
    fork_height: usize,
    work_at_fork: crate::pow::Work,
    headers: Vec<crate::block::BlockHeader>,
    time_max: u64,
    new_work: crate::pow::Work,
    last_hash: bitcoin_hashes::sha256d::Hash,
    expected_len: usize,
    action: ReorgAction,
}

#[derive(Debug)]
enum ValidatedUpdate {
    Tip(ValidatedTip),
    Reorg(ValidatedReorg),
}

#[derive(Debug)]
pub(crate) struct PendingCommitToken<T> {
    chain_id: ChainId,
    update: Box<ValidatedUpdate>,
    outcome: T,
}

#[derive(Debug)]
pub(crate) enum ChainStep<T> {
    Done(T),
    Pending(PendingCommitToken<T>, StoreCommit),
}

#[derive(Debug)]
pub(crate) enum ExtendStep {
    Done(Extended),
    Pending(PendingCommitToken<CommittedExtended>, StoreCommit),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectBatchMode {
    Trial,
    Commit { stop_on_flush: bool },
}

struct ConnectedBatch {
    first: crate::utxo::ConnectedBlock,
    rest: Vec<crate::utxo::ConnectedBlock>,
    undos: Vec<Vec<u8>>,
    rollbacks: Vec<(crate::utxo::BatchBlockRollback, crate::pow::Work)>,
    tx_counts: Vec<std::num::NonZeroU32>,
    fees: Vec<crate::transaction::Amount>,
}

#[derive(Debug)]
pub(crate) enum ConnectBlocksError {
    Block {
        index: usize,
        error: crate::utxo::ConnectError,
    },
    Storage(crate::storage::StorageError),
}

impl ConnectBlocksError {
    fn from_block(index: usize, error: crate::utxo::ConnectError) -> Self {
        match error {
            crate::utxo::ConnectError::Storage(storage) => Self::Storage(storage),
            error => Self::Block { index, error },
        }
    }

    #[cfg(any(test, fuzzing))]
    fn into_connect_error(self) -> crate::utxo::ConnectError {
        match self {
            Self::Block { error, .. } => error,
            Self::Storage(error) => crate::utxo::ConnectError::Storage(error),
        }
    }
}

impl ChainStep<()> {
    fn into_extend_tip(self, full: bool) -> ExtendStep {
        match self {
            ChainStep::Done(()) => ExtendStep::Done(Extended::Tip { full }),
            ChainStep::Pending(token, commit) => ExtendStep::Pending(
                PendingCommitToken {
                    chain_id: token.chain_id,
                    update: token.update,
                    outcome: CommittedExtended::Tip { full },
                },
                commit,
            ),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Ancestors<'a> {
    below_tip: &'a [crate::block::BlockHeader],
    tip: &'a crate::block::BlockHeader,
    batch: &'a [crate::block::BlockHeader],
}

#[cfg(test)]
impl Chain {
    fn wrap(inner: ChainInner) -> Chain {
        Chain {
            inner: std::rc::Rc::new(std::cell::RefCell::new(inner)),
        }
    }

    pub fn new(network: crate::chainparams::Network) -> Chain {
        Chain::with_config(network, crate::script_pool::ScriptPool::single_thread())
    }

    pub fn with_config(
        network: crate::chainparams::Network,
        script_pool: crate::script_pool::ScriptPool,
    ) -> Chain {
        Chain::wrap(ChainInner::from_id_with_nursery_bytes(
            ChainId::next(),
            network,
            crate::pow::chain_work_min(network),
            DEFAULT_NURSERY_BYTES_BUDGET,
            script_pool,
        ))
    }

    pub(crate) fn with_work_min(
        network: crate::chainparams::Network,
        work_min: crate::pow::Work,
    ) -> Chain {
        Chain::wrap(ChainInner::from_id_with_nursery_bytes(
            ChainId::next(),
            network,
            work_min,
            DEFAULT_NURSERY_BYTES_BUDGET,
            crate::script_pool::ScriptPool::single_thread(),
        ))
    }

    pub fn open(
        network: crate::chainparams::Network,
        dir: &std::path::Path,
        clock: u64,
        script_pool: crate::script_pool::ScriptPool,
    ) -> Result<Chain, crate::storage::OpenError> {
        Chain::open_with_nursery_bytes(
            network,
            dir,
            clock,
            DEFAULT_NURSERY_BYTES_BUDGET,
            script_pool,
        )
    }

    pub fn open_with_nursery_bytes(
        network: crate::chainparams::Network,
        dir: &std::path::Path,
        clock: u64,
        nursery_bytes_budget: std::num::NonZeroUsize,
        script_pool: crate::script_pool::ScriptPool,
    ) -> Result<Chain, crate::storage::OpenError> {
        let storage = crate::storage::PosixStorage::open(dir)?;
        Chain::open_with_storage_work_min_and_nursery(
            network,
            Box::new(storage),
            clock,
            crate::pow::chain_work_min(network),
            nursery_bytes_budget,
            script_pool,
        )
    }

    pub fn flush(&mut self) -> Result<(), crate::storage::StorageError> {
        self.inner.borrow_mut().flush()
    }

    pub(crate) fn utxo_stats(
        &self,
    ) -> Result<crate::utxo::UtxoSetStats, crate::storage::StorageError> {
        self.inner.borrow().utxo_stats()
    }

    pub fn produce_hintsfile(
        &self,
        height: usize,
    ) -> Result<crate::swiftsync::Hintsfile, ProduceHintsError> {
        self.inner.borrow().produce_hintsfile(height)
    }

    pub fn write_hintsfile(
        &self,
        height: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), ProduceHintsError> {
        let hintsfile = self.produce_hintsfile(height)?;
        hintsfile.encode(out);
        Ok(())
    }

    pub fn with_spent_bitset<R>(
        &self,
        f: impl FnOnce(&crate::swiftsync::SpentBitset) -> R,
    ) -> Option<R> {
        let inner = self.inner.borrow();
        inner.utxo.spent_bitset().map(f)
    }

    pub(crate) fn with_inner<R>(&self, f: impl FnOnce(&ChainInner) -> R) -> R {
        f(&self.inner.borrow())
    }

    #[cfg(test)]
    pub(crate) fn forest_level_table_counts(
        &self,
    ) -> Option<[usize; crate::utxo_forest::FOREST_LEVELS_COUNT]> {
        self.inner
            .borrow()
            .utxo
            .forest()
            .map(crate::utxo_forest::ExternalCoinForest::level_table_counts)
    }

    #[cfg(test)]
    pub(crate) fn collect_all_coins(
        &self,
    ) -> Result<
        std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        >,
        crate::storage::StorageError,
    > {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let scan = self.inner.borrow().utxo_scan(&stop).expect("utxo scan");
        scan.collect_coins()
    }

    #[cfg(test)]
    pub(crate) fn export_swiftsync_local_files(
        &self,
        blocks_path: &std::path::Path,
        spent_path: &std::path::Path,
        hints_path: &std::path::Path,
    ) {
        let inner = self.inner.borrow();
        let height = inner.connected_height();
        let height_u32 = u32::try_from(height).expect("test height fits in u32");
        let hints = inner.produce_hintsfile(height).unwrap();
        let mut hints_bytes = Vec::new();
        hints.encode(&mut hints_bytes);
        std::fs::write(hints_path, &hints_bytes).unwrap();

        let StoreState::Persistent(store_locks) = &inner.store else {
            panic!("export_swiftsync_local_files requires persistent store");
        };
        let store = lock_header_store(store_locks);
        let blocks_file = std::fs::File::create(blocks_path).unwrap();
        let spent_file = std::fs::File::create(spent_path).unwrap();
        let mut blocks_writer =
            crate::swiftsync_ingest::SwiftSyncBlocksFileWriter::new(blocks_file, height_u32)
                .unwrap();
        let mut spent_writer =
            crate::swiftsync_ingest::SwiftSyncSpentFileWriter::new(spent_file, height_u32).unwrap();
        for h in 1..=height {
            let h_nz = std::num::NonZeroUsize::new(h).unwrap();
            let (_meta, raw_block, raw_undo) = store.read_block_and_undo(h_nz).unwrap();
            let position = inner.block_position(h_nz).unwrap();
            let checked = crate::block::CheckedBlock::decode_raw(position, &raw_block).unwrap();
            let spends = crate::undo::BlockSpends::from_checked(&checked).unwrap();
            let decoded_undo = crate::undo::decode_undo(&spends, &raw_undo).unwrap();
            let spent_coins: Vec<crate::swiftsync::SpentCoin> = decoded_undo
                .spent
                .iter()
                .map(|(_, coin)| {
                    crate::swiftsync::SpentCoin::from_forest_coin(coin)
                        .expect("stored undo coin converts to SpentCoin")
                })
                .collect();
            blocks_writer.write_block(&raw_block).unwrap();
            spent_writer
                .write_block_spent(position.hash(), &spent_coins)
                .unwrap();
        }
        blocks_writer.finish().unwrap();
        spent_writer.finish().unwrap();
    }

    pub(crate) fn into_inner(self) -> ChainInner {
        std::rc::Rc::try_unwrap(self.inner)
            .expect("test Chain has unique ownership")
            .into_inner()
    }

    pub(crate) fn block_count(&self) -> usize {
        self.inner.borrow().connected_height()
    }

    pub(crate) fn block_hash(&self, height: usize) -> Option<bitcoin_hashes::sha256d::Hash> {
        self.inner.borrow().block_hash(height)
    }

    pub(crate) fn header(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<crate::block::BlockHeader> {
        self.inner.borrow().header(hash)
    }

    pub(crate) fn header_info(&self, hash: bitcoin_hashes::sha256d::Hash) -> Option<HeaderInfo> {
        self.inner.borrow().header_info(hash)
    }

    pub(crate) fn blockchain_info(&self, clock: u64) -> BlockchainInfo {
        self.inner.borrow().snapshot().blockchain_info(clock)
    }

    pub(crate) fn read_raw_block(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Vec<u8>, ReadStoredBlockError> {
        self.inner.borrow().read_raw_block(hash)
    }

    pub(crate) fn read_block(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<(HeaderInfo, Vec<u8>), ReadStoredBlockError> {
        self.inner.borrow().read_block(hash)
    }

    pub(crate) fn block_read_plan(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<BlockReadPlan, ReadStoredBlockError> {
        self.inner.borrow().block_read_plan(hash)
    }

    pub(crate) fn committed_blocks_height(&self) -> Option<usize> {
        let store = self.shared_store()?;
        Some(lock_header_store(&store).staged_blocks_height())
    }

    pub(crate) fn committed_block_hash(
        &self,
        height: usize,
    ) -> Option<bitcoin_hashes::sha256d::Hash> {
        let inner = self.inner.borrow();
        let StoreState::Persistent(store) = &inner.store else {
            return None;
        };
        let staged_height = lock_header_store(store).staged_blocks_height();
        (height <= staged_height).then(|| inner.header_at(height).hash())
    }

    pub(crate) fn shared_store(&self) -> Option<SharedHeaderStore> {
        match &self.inner.borrow().store {
            StoreState::Persistent(store) => Some(std::sync::Arc::clone(store)),
            StoreState::Memory | StoreState::CommitInFlight => None,
        }
    }

    pub(crate) fn with_store<R>(
        &self,
        f: impl FnOnce(&crate::storage::HeaderStore) -> R,
    ) -> Option<R> {
        let store = self.shared_store()?;
        let guard = lock_header_store(&store);
        Some(f(&guard))
    }

    pub(crate) fn with_store_mut<R>(
        &self,
        f: impl FnOnce(&mut crate::storage::HeaderStore) -> R,
    ) -> Option<R> {
        let store = self.shared_store()?;
        let mut guard = lock_header_store(&store);
        Some(f(&mut guard))
    }

    pub(crate) fn watch_snapshots(&mut self) -> tokio::sync::watch::Receiver<ChainSnapshot> {
        let mut inner = self.inner.borrow_mut();
        let (snapshot_tx, snapshot_rx) = tokio::sync::watch::channel(inner.snapshot());
        inner.attach_snapshot_sender(snapshot_tx);
        snapshot_rx
    }

    pub(crate) fn new_with_spent_bitset_tracking(
        network: crate::chainparams::Network,
        track_spent_bitset: bool,
    ) -> Chain {
        Chain::wrap(ChainInner::from_id_with_nursery_bytes_and_tracking(
            ChainId::next(),
            network,
            crate::pow::chain_work_min(network),
            DEFAULT_NURSERY_BYTES_BUDGET,
            crate::script_pool::ScriptPool::single_thread(),
            track_spent_bitset,
        ))
    }

    pub(crate) fn open_with_storage_and_spent_bitset_tracking(
        network: crate::chainparams::Network,
        storage: Box<dyn crate::storage::Storage>,
        clock: u64,
        track_spent_bitset: bool,
    ) -> Result<Chain, crate::storage::OpenError> {
        let mut ignore = |_| Ok::<(), std::convert::Infallible>(());
        match ChainInner::open_with_storage_work_min_nursery_and_tracking(
            network,
            storage,
            clock,
            crate::pow::chain_work_min(network),
            DEFAULT_NURSERY_BYTES_BUDGET,
            crate::script_pool::ScriptPool::single_thread(),
            track_spent_bitset,
            &mut ignore,
        ) {
            Ok(inner) => Ok(Chain::wrap(inner)),
            Err(OpenProgressError::Open(error)) => Err(error),
            Err(OpenProgressError::Progress(infallible)) => match infallible {},
        }
    }

    pub(crate) fn open_with_storage_and_nursery_bytes(
        network: crate::chainparams::Network,
        storage: Box<dyn crate::storage::Storage>,
        clock: u64,
        nursery_bytes_budget: std::num::NonZeroUsize,
    ) -> Result<Chain, crate::storage::OpenError> {
        Chain::open_with_storage_work_min_and_nursery(
            network,
            storage,
            clock,
            crate::pow::chain_work_min(network),
            nursery_bytes_budget,
            crate::script_pool::ScriptPool::single_thread(),
        )
    }

    pub(crate) fn open_with_storage(
        network: crate::chainparams::Network,
        storage: Box<dyn crate::storage::Storage>,
        clock: u64,
    ) -> Result<Chain, crate::storage::OpenError> {
        Chain::open_with_storage_work_min(
            network,
            storage,
            clock,
            crate::pow::chain_work_min(network),
            crate::script_pool::ScriptPool::single_thread(),
        )
    }

    pub(crate) fn replace_store_for_test(&mut self, store: crate::storage::HeaderStore) {
        let mut inner = self.inner.borrow_mut();
        inner.store = StoreState::Persistent(std::sync::Arc::new(StoreLocks::new(store)));
    }

    #[cfg(test)]
    pub(crate) fn set_segment_sectors_max_for_test(&mut self, sectors: u32) {
        let inner = self.inner.borrow();
        let StoreState::Persistent(store) = &inner.store else {
            panic!("expected persistent store");
        };
        let mut guard = lock_header_store(store);
        guard.set_segment_sectors_max(sectors);
    }

    #[cfg(test)]
    pub(crate) fn checkpoint_utxo_for_test(&mut self) -> Result<(), crate::storage::StorageError> {
        self.inner.borrow_mut().checkpoint_utxo()
    }

    #[cfg(test)]
    pub(crate) fn set_prune_mode_for_test(&mut self, prune_mode: crate::storage::PruneMode) {
        self.inner.borrow_mut().set_prune_mode(prune_mode);
    }

    pub fn filter_height(&self) -> Option<usize> {
        self.inner.borrow().filter_height()
    }

    pub fn read_block_filter(
        &self,
        height: usize,
    ) -> Result<Option<crate::index::StoredFilter>, crate::index::IndexError> {
        self.inner.borrow().read_block_filter(height)
    }

    pub fn txpos_height(&self) -> Option<usize> {
        self.inner.borrow().txpos_height()
    }

    pub fn txid_height(&self) -> Option<usize> {
        self.inner.borrow().txid_height()
    }

    pub fn electrum_height(&self) -> Option<usize> {
        self.inner.borrow().electrum_height()
    }

    pub fn read_transaction_by_txid(
        &self,
        txid: [u8; 32],
    ) -> Result<Option<crate::index::StoredTransaction>, crate::index::IndexError> {
        let hash = bitcoin_hashes::sha256d::Hash::from_byte_array(txid);
        self.inner.borrow().lookup_transaction(hash)
    }

    pub fn read_transactions_by_script_hash(
        &self,
        script_hash: [u8; 32],
    ) -> Result<Vec<crate::index::StoredTransaction>, crate::index::IndexError> {
        let hash = bitcoin_hashes::sha256::Hash::from_byte_array(script_hash);
        self.inner
            .borrow()
            .lookup_script_hash(hash, crate::txindex::ELECTRUM_PREFIX_CANDIDATES_MAX)
    }

    pub(crate) fn open_with_storage_work_min(
        network: crate::chainparams::Network,
        storage: Box<dyn crate::storage::Storage>,
        clock: u64,
        work_min: crate::pow::Work,
        script_pool: crate::script_pool::ScriptPool,
    ) -> Result<Chain, crate::storage::OpenError> {
        Chain::open_with_storage_work_min_and_nursery(
            network,
            storage,
            clock,
            work_min,
            DEFAULT_NURSERY_BYTES_BUDGET,
            script_pool,
        )
    }

    fn open_with_storage_work_min_and_nursery(
        network: crate::chainparams::Network,
        storage: Box<dyn crate::storage::Storage>,
        clock: u64,
        work_min: crate::pow::Work,
        nursery_bytes_budget: std::num::NonZeroUsize,
        script_pool: crate::script_pool::ScriptPool,
    ) -> Result<Chain, crate::storage::OpenError> {
        match ChainInner::open_with_storage_work_min_and_nursery(
            network,
            storage,
            clock,
            work_min,
            nursery_bytes_budget,
            script_pool,
            &mut |_| Ok::<(), std::convert::Infallible>(()),
        ) {
            Ok(inner) => Ok(Chain::wrap(inner)),
            Err(OpenProgressError::Open(error)) => Err(error),
            Err(OpenProgressError::Progress(never)) => match never {},
        }
    }

    fn open_with_storage_work_min_nursery_and_progress<E>(
        network: crate::chainparams::Network,
        storage: Box<dyn crate::storage::Storage>,
        clock: u64,
        work_min: crate::pow::Work,
        nursery_bytes_budget: std::num::NonZeroUsize,
        script_pool: crate::script_pool::ScriptPool,
        on_migration: &mut dyn FnMut(crate::storage::MigrationEvent) -> Result<(), E>,
    ) -> Result<Chain, OpenProgressError<E>> {
        ChainInner::open_with_storage_work_min_and_nursery(
            network,
            storage,
            clock,
            work_min,
            nursery_bytes_budget,
            script_pool,
            on_migration,
        )
        .map(Chain::wrap)
    }

    pub(crate) fn prepare_restart_if_below(
        &mut self,
        work_min: crate::pow::Work,
    ) -> Result<Option<StoreCommit>, crate::storage::StorageError> {
        self.inner.borrow_mut().prepare_restart_if_below(work_min)
    }

    pub(crate) fn finish_restart(
        &mut self,
        completed: CompletedStoreCommit,
    ) -> Result<(), crate::storage::StorageError> {
        self.inner.borrow_mut().finish_restart(completed)
    }

    pub(crate) fn restart_if_below(
        &mut self,
        work_min: crate::pow::Work,
    ) -> Result<(), crate::storage::StorageError> {
        if let Some(commit) = self.prepare_restart_if_below(work_min)? {
            let completed = commit.run();
            self.finish_restart(completed)?;
        }
        Ok(())
    }

    pub(crate) fn prepare_extend(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
    ) -> Result<ChainStep<()>, ExtendError> {
        self.inner.borrow_mut().prepare_extend(headers, clock)
    }

    pub(crate) fn prepare_extend_headers(
        &mut self,
        headers: Vec<crate::block::BlockHeader>,
        clock: u64,
    ) -> Result<ChainStep<()>, ExtendError> {
        self.inner
            .borrow_mut()
            .prepare_extend_headers(headers, clock)
    }

    pub(crate) fn prepare_extend_on_locator(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<Option<ExtendStep>, ExtendError> {
        self.inner
            .borrow_mut()
            .prepare_extend_on_locator(headers, clock, work_min)
    }

    pub(crate) fn prepare_extend_branch(
        &mut self,
        branch: Branch,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<ExtendStep, ExtendError> {
        self.inner
            .borrow_mut()
            .prepare_extend_branch(branch, headers, clock, work_min)
    }

    pub(crate) fn prepare_extend_low_work_branch(
        &mut self,
        start: SyncStart,
        headers: Vec<crate::block::BlockHeader>,
        full: bool,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<ExtendStep, ExtendError> {
        self.inner
            .borrow_mut()
            .prepare_extend_low_work_branch(start, headers, full, clock, work_min)
    }

    pub(crate) fn finish_header_commit<T>(
        &mut self,
        token: PendingCommitToken<T>,
        completed: CompletedStoreCommit,
    ) -> Result<T, ExtendError> {
        let mut inner = self.inner.borrow_mut();
        let outcome = inner.finish_header_commit(token, completed)?;
        inner.run_utxo_jobs().map_err(ExtendError::Storage)?;
        Ok(outcome)
    }

    pub(crate) fn extend(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
    ) -> Result<(), ExtendError> {
        match self.prepare_extend(headers, clock)? {
            ChainStep::Done(()) => Ok(()),
            ChainStep::Pending(token, commit) => {
                let completed = commit.run();
                self.finish_header_commit(token, completed)
            }
        }
    }

    pub(crate) fn extend_on_locator(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<Option<Extended>, ExtendError> {
        match self.prepare_extend_on_locator(headers, clock, work_min)? {
            None => Ok(None),
            Some(ExtendStep::Done(extended)) => Ok(Some(extended)),
            Some(ExtendStep::Pending(token, commit)) => {
                let completed = commit.run();
                self.finish_header_commit(token, completed)
                    .map(|committed| Some(committed.into_extended()))
            }
        }
    }

    pub(crate) fn extend_branch(
        &mut self,
        branch: Branch,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<Extended, ExtendError> {
        match self.prepare_extend_branch(branch, headers, clock, work_min)? {
            ExtendStep::Done(extended) => Ok(extended),
            ExtendStep::Pending(token, commit) => {
                let completed = commit.run();
                self.finish_header_commit(token, completed)
                    .map(CommittedExtended::into_extended)
            }
        }
    }

    pub(crate) fn extend_low_work_branch(
        &mut self,
        start: SyncStart,
        headers: Vec<crate::block::BlockHeader>,
        full: bool,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<Extended, ExtendError> {
        match self.prepare_extend_low_work_branch(start, headers, full, clock, work_min)? {
            ExtendStep::Done(extended) => Ok(extended),
            ExtendStep::Pending(token, commit) => {
                let completed = commit.run();
                self.finish_header_commit(token, completed)
                    .map(CommittedExtended::into_extended)
            }
        }
    }

    pub(crate) fn sync_start_on_tip(&self) -> SyncStart {
        self.inner.borrow().sync_start_on_tip()
    }

    pub(crate) fn branch_tip_current(&self, tip: BranchTip) -> Option<BranchTip> {
        self.inner.borrow().branch_tip_current(tip)
    }

    pub(crate) fn extend_branch_tip(
        &self,
        tip: BranchTip,
        headers: &crate::protocol::Headers,
    ) -> Result<Announced, ExtendError> {
        self.inner.borrow().extend_branch_tip(tip, headers)
    }

    pub(crate) fn contains_header(&self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        self.inner.borrow().header_heights.contains_key(&hash)
    }

    pub(crate) fn header_work_and_height(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<(crate::pow::Work, usize)> {
        self.inner.borrow().header_work_and_height(hash)
    }

    pub(crate) fn locator(&self) -> Vec<bitcoin_hashes::sha256d::Hash> {
        self.inner.borrow().locator()
    }

    pub fn network(&self) -> crate::chainparams::Network {
        self.inner.borrow().network()
    }

    pub(crate) fn block_position(&self, height: std::num::NonZeroUsize) -> Option<BlockPosition> {
        self.inner.borrow().block_position(height)
    }

    pub(crate) fn id(&self) -> ChainId {
        self.inner.borrow().id()
    }

    pub fn connected_height(&self) -> usize {
        self.inner.borrow().connected_height()
    }

    pub(crate) fn utxo_summary(&self) -> crate::utxo::UtxoSummary {
        self.inner.borrow().utxo_summary()
    }

    pub(crate) fn forest_metrics(&self) -> crate::utxo::UtxoForestMetrics {
        self.inner.borrow().forest_metrics()
    }

    pub(crate) fn is_commit_in_flight(&self) -> bool {
        self.inner.borrow().is_commit_in_flight()
    }

    fn next_out_num(&self) -> u64 {
        self.inner.borrow().next_out_num()
    }

    fn coin_out_num(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> Option<crate::utxo_forest::OutNum> {
        self.inner
            .borrow()
            .coin(outpoint)
            .unwrap()
            .map(|coin| coin.out_num())
    }

    pub(crate) fn blocks_connected(&self) -> u64 {
        self.inner.borrow().blocks_connected()
    }

    pub(crate) fn connect_blocks(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
    ) -> Result<
        (
            crate::utxo::ConnectedBlock,
            Vec<crate::utxo::ConnectedBlock>,
        ),
        crate::utxo::ConnectError,
    > {
        self.inner.borrow_mut().connect_blocks(first, rest)
    }

    pub(crate) fn connect_blocks_indexed(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
    ) -> Result<
        (
            crate::utxo::ConnectedBlock,
            Vec<crate::utxo::ConnectedBlock>,
        ),
        ConnectBlocksError,
    > {
        self.inner.borrow_mut().connect_blocks_indexed(first, rest)
    }

    pub(crate) fn connect_window_blocks(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
    ) -> crate::chain_owner::NodeConnectBlocksOutcome {
        let mut inner = self.inner.borrow_mut();
        let outcome = crate::chain_owner::connect_window_blocks(&mut inner, first, rest);
        match inner.run_utxo_jobs() {
            Ok(()) => outcome,
            Err(error) => crate::chain_owner::NodeConnectBlocksOutcome::Storage {
                error,
                connected_height: inner.connected_height(),
            },
        }
    }

    pub fn swiftsync_from_local_files(
        &mut self,
        blocks_path: &std::path::Path,
        spent_path: &std::path::Path,
        hints_path: &std::path::Path,
        config: SwiftSyncIngestConfig,
    ) -> Result<SwiftSyncIngestInfo, SwiftSyncIngestError> {
        self.inner.borrow_mut().swiftsync_from_local_files(
            blocks_path,
            spent_path,
            hints_path,
            config,
        )
    }

    pub fn tip(&self) -> Tip {
        self.inner.borrow().tip()
    }

    pub fn best_block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.inner.borrow().snapshot().best_block_hash()
    }

    pub(crate) fn tip_time(&self) -> u32 {
        self.inner.borrow().tip.time
    }
}

#[cfg(test)]
impl ChainAccess for Chain {
    fn id(&self) -> ChainId {
        Chain::id(self)
    }

    fn network(&self) -> crate::chainparams::Network {
        Chain::network(self)
    }

    fn tip(&self) -> Tip {
        Chain::tip(self)
    }

    fn tip_time(&self) -> u32 {
        Chain::tip_time(self)
    }

    fn connected_height(&self) -> usize {
        Chain::connected_height(self)
    }

    fn utxo_summary(&self) -> crate::utxo::UtxoSummary {
        Chain::utxo_summary(self)
    }

    fn forest_metrics(&self) -> crate::utxo::UtxoForestMetrics {
        Chain::forest_metrics(self)
    }

    fn blocks_connected(&self) -> u64 {
        Chain::blocks_connected(self)
    }

    fn invalidation_epoch(&self) -> u64 {
        self.inner.borrow().invalidation_epoch()
    }

    fn contains_header(&self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        Chain::contains_header(self, hash)
    }

    fn header_work_and_height(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<(crate::pow::Work, usize)> {
        Chain::header_work_and_height(self, hash)
    }

    fn locator(&self) -> Vec<bitcoin_hashes::sha256d::Hash> {
        Chain::locator(self)
    }

    fn block_position(&self, height: std::num::NonZeroUsize) -> Option<BlockPosition> {
        Chain::block_position(self, height)
    }

    fn sync_start_on_tip(&self) -> SyncStart {
        Chain::sync_start_on_tip(self)
    }

    fn sync_start(&self, height: usize) -> SyncStart {
        self.inner.borrow().sync_start(height)
    }

    fn branch_tip_current(&self, tip: BranchTip) -> Option<BranchTip> {
        Chain::branch_tip_current(self, tip)
    }

    fn extend_branch_tip(
        &self,
        tip: BranchTip,
        headers: &crate::protocol::Headers,
    ) -> Result<Announced, ExtendError> {
        Chain::extend_branch_tip(self, tip, headers)
    }

    fn prepare_extend(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
    ) -> Result<ChainStep<()>, ExtendError> {
        Chain::prepare_extend(self, headers, clock)
    }

    fn prepare_extend_headers(
        &mut self,
        headers: Vec<crate::block::BlockHeader>,
        clock: u64,
    ) -> Result<ChainStep<()>, ExtendError> {
        Chain::prepare_extend_headers(self, headers, clock)
    }

    fn finish_header_commit<T>(
        &mut self,
        token: PendingCommitToken<T>,
        completed: CompletedStoreCommit,
    ) -> Result<T, ExtendError> {
        Chain::finish_header_commit(self, token, completed)
    }

    #[cfg(any(test, fuzzing))]
    fn connect_blocks(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
    ) -> Result<
        (
            crate::utxo::ConnectedBlock,
            Vec<crate::utxo::ConnectedBlock>,
        ),
        crate::utxo::ConnectError,
    > {
        Chain::connect_blocks(self, first, rest)
    }
}

impl ChainAccess for ChainInner {
    fn id(&self) -> ChainId {
        ChainInner::id(self)
    }

    fn network(&self) -> crate::chainparams::Network {
        ChainInner::network(self)
    }

    fn tip(&self) -> Tip {
        ChainInner::tip(self)
    }

    fn tip_time(&self) -> u32 {
        ChainInner::tip_time(self)
    }

    fn connected_height(&self) -> usize {
        ChainInner::connected_height(self)
    }

    fn utxo_summary(&self) -> crate::utxo::UtxoSummary {
        ChainInner::utxo_summary(self)
    }

    fn forest_metrics(&self) -> crate::utxo::UtxoForestMetrics {
        ChainInner::forest_metrics(self)
    }

    fn blocks_connected(&self) -> u64 {
        ChainInner::blocks_connected(self)
    }

    fn invalidation_epoch(&self) -> u64 {
        ChainInner::invalidation_epoch(self)
    }

    fn contains_header(&self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        self.header_heights.contains_key(&hash)
    }

    fn header_work_and_height(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<(crate::pow::Work, usize)> {
        ChainInner::header_work_and_height(self, hash)
    }

    fn locator(&self) -> Vec<bitcoin_hashes::sha256d::Hash> {
        ChainInner::locator(self)
    }

    fn block_position(&self, height: std::num::NonZeroUsize) -> Option<BlockPosition> {
        ChainInner::block_position(self, height)
    }

    fn sync_start_on_tip(&self) -> SyncStart {
        ChainInner::sync_start_on_tip(self)
    }

    fn sync_start(&self, height: usize) -> SyncStart {
        ChainInner::sync_start(self, height)
    }

    fn branch_tip_current(&self, tip: BranchTip) -> Option<BranchTip> {
        ChainInner::branch_tip_current(self, tip)
    }

    fn extend_branch_tip(
        &self,
        tip: BranchTip,
        headers: &crate::protocol::Headers,
    ) -> Result<Announced, ExtendError> {
        ChainInner::extend_branch_tip(self, tip, headers)
    }

    fn prepare_extend(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
    ) -> Result<ChainStep<()>, ExtendError> {
        ChainInner::prepare_extend(self, headers, clock)
    }

    fn prepare_extend_headers(
        &mut self,
        headers: Vec<crate::block::BlockHeader>,
        clock: u64,
    ) -> Result<ChainStep<()>, ExtendError> {
        ChainInner::prepare_extend_headers(self, headers, clock)
    }

    fn finish_header_commit<T>(
        &mut self,
        token: PendingCommitToken<T>,
        completed: CompletedStoreCommit,
    ) -> Result<T, ExtendError> {
        ChainInner::finish_header_commit(self, token, completed)
    }

    #[cfg(any(test, fuzzing))]
    fn connect_blocks(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
    ) -> Result<
        (
            crate::utxo::ConnectedBlock,
            Vec<crate::utxo::ConnectedBlock>,
        ),
        crate::utxo::ConnectError,
    > {
        ChainInner::connect_blocks(self, first, rest)
    }
}

#[expect(clippy::too_many_arguments)]
fn restore_ready_utxo_state(
    chain: &mut ChainInner,
    store: &mut crate::storage::HeaderStore,
    loaded: &crate::storage::LoadedHeaders,
    mut forest: crate::utxo_forest::ExternalCoinForest,
    forest_config: crate::utxo_forest::ForestConfig,
    network: crate::chainparams::Network,
    #[cfg(any(test, fuzzing))] track_spent_bitset: bool,
    work_cache: &mut crate::pow::WorkCache,
    forest_open_error: impl Fn(crate::utxo_forest::ForestError) -> crate::storage::OpenError,
) -> Result<(), crate::storage::OpenError> {
    let assumeutxo = store.assumeutxo().clone();
    if let crate::storage::AssumeUtxoSuperblock::SnapshotBacked(snapshot) = assumeutxo {
        let snapshot = *snapshot;
        let active_height = usize::try_from(snapshot.active_utxo_height.get()).map_err(|_| {
            crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::Superblock)
        })?;
        let active_height_nz = std::num::NonZeroUsize::new(active_height).ok_or(
            crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::Superblock),
        )?;
        if active_height > chain.below_tip.len() {
            return Err(crate::storage::OpenError::Corrupt(
                crate::storage::CorruptReason::Superblock,
            ));
        }
        let mut connected_work = chain.connected_work;
        for height in 1..=active_height {
            let block_work = stored_work_cached(work_cache, chain.header_at(height));
            connected_work = connected_work.saturating_add(block_work);
        }
        assert!(connected_work <= chain.work);
        chain.connected_work = connected_work;
        chain.connected_tx_total = snapshot.active_tx_count.get();
        chain.blocks_connected = snapshot.active_utxo_height.get();
        let best_block = chain.header_at(active_height).hash();
        let next_out_num = snapshot
            .undo
            .map_or(store.utxo_checkpoint().coins_count, |undo| {
                undo.next_out_num
            });
        chain.utxo = crate::utxo::UtxoSet::from_snapshot_forest(
            network,
            active_height,
            best_block,
            store.utxo_checkpoint().coins_count,
            next_out_num,
            forest,
        );
        let (snapshot_height_nz, background) = if let Some(pending) = snapshot.pending {
            let snapshot_height = usize::try_from(pending.snapshot_height.get()).map_err(|_| {
                crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::Superblock)
            })?;
            let snapshot_height_nz = std::num::NonZeroUsize::new(snapshot_height).ok_or(
                crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::Superblock),
            )?;
            let bg_height = usize::try_from(pending.bg_height).map_err(|_| {
                crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::Superblock)
            })?;
            if snapshot_height > chain.below_tip.len()
                || active_height < snapshot_height
                || bg_height > snapshot_height
            {
                return Err(crate::storage::OpenError::Corrupt(
                    crate::storage::CorruptReason::Superblock,
                ));
            }
            let snapshot_block_hash =
                bitcoin_hashes::sha256d::Hash::from_byte_array(pending.snapshot_block_hash);
            if chain.header_at(snapshot_height).hash() != snapshot_block_hash {
                return Err(crate::storage::OpenError::Corrupt(
                    crate::storage::CorruptReason::Superblock,
                ));
            }
            let bg_best_block =
                bitcoin_hashes::sha256d::Hash::from_byte_array(pending.bg_best_block);
            if chain.header_at(bg_height).hash() != bg_best_block {
                return Err(crate::storage::OpenError::Corrupt(
                    crate::storage::CorruptReason::Superblock,
                ));
            }
            let bg_file = snapshot.active_grid_slot.other().file();
            let bg_forest = if let Some(grid_checkpoint) = &pending.bg_utxo.grid {
                crate::utxo_forest::ExternalCoinForest::open(
                    store.storage(),
                    bg_file,
                    grid_checkpoint,
                    forest_config,
                )
                .map_err(&forest_open_error)?
            } else {
                crate::utxo_forest::ExternalCoinForest::new_empty(
                    bg_file,
                    UTXO_GRID_BLOCKS_MAX,
                    forest_config,
                )
                .map_err(&forest_open_error)?
            };
            let bg_utxo = crate::utxo::UtxoSet::from_forest(
                network,
                bg_height,
                bg_best_block,
                pending.bg_utxo.coins_count,
                pending.bg_utxo.coins_count,
                #[cfg(any(test, fuzzing))]
                None,
                bg_forest,
            );
            (
                snapshot_height_nz,
                Some(Box::new(BackgroundChainState {
                    snapshot_height: snapshot_height_nz,
                    snapshot_block_hash,
                    snapshot_utxo_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(
                        pending.snapshot_utxo_hash,
                    ),
                    snapshot_tx_count: pending.snapshot_tx_count,
                    utxo: bg_utxo,
                    tx_total: pending.bg_tx_count,
                    dirty_blocks: 0,
                    status: BackgroundStatus::Validating,
                })),
            )
        } else {
            let base_height_nz = if let Some(undo) = snapshot.undo {
                let base_height = usize::try_from(undo.base_height.get()).map_err(|_| {
                    crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::Superblock)
                })?;
                std::num::NonZeroUsize::new(base_height).ok_or(
                    crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::Superblock),
                )?
            } else {
                active_height_nz
            };
            (base_height_nz, None)
        };
        chain.mode = ChainStateMode::SnapshotBacked {
            active_grid_slot: snapshot.active_grid_slot,
            snapshot_height: snapshot_height_nz,
            background,
        };
        return Ok(());
    }
    let stored_blocks = store.blocks_height();
    assert!(stored_blocks <= chain.below_tip.len());
    if chain.work < chain.work_min {
        if stored_blocks > 0 {
            let prepared = forest
                .prepare_reset_empty(store.storage_mut())
                .map_err(forest_open_error)?;
            let reset_utxo = crate::storage::UtxoCheckpoint {
                coins_count: 0,
                grid: prepared
                    .as_ref()
                    .map(|reset| reset.grid_checkpoint().clone()),
            };
            if let Err(error) = store.reset_blocks_and_utxo(reset_utxo) {
                forest.mark_needs_recovery();
                return Err(crate::storage::OpenError::Io(error));
            }
            if let Some(reset) = prepared {
                forest.finish_reset_empty(reset);
            }
        }
        chain.utxo = crate::utxo::UtxoSet::from_forest(
            network,
            0,
            network.genesis().hash(),
            0,
            0,
            #[cfg(any(test, fuzzing))]
            track_spent_bitset.then(crate::swiftsync::SpentBitset::new),
            forest,
        );
    } else {
        let mut connected_work = chain.connected_work;
        for height in 1..=stored_blocks {
            let block_work = stored_work_cached(work_cache, chain.header_at(height));
            connected_work = connected_work.saturating_add(block_work);
        }
        assert!(connected_work <= chain.work);
        assert_eq!(loaded.block_tx_counts.len(), stored_blocks);
        chain.connected_work = connected_work;
        for &tx_count in &loaded.block_tx_counts {
            chain.push_connected_tx_count(tx_count);
        }
        const { assert!(usize::BITS <= u64::BITS) };
        chain.blocks_connected = stored_blocks as u64;
        let best_block = chain.header_at(stored_blocks).hash();
        #[cfg(any(test, fuzzing))]
        let spent_bitset =
            (track_spent_bitset && stored_blocks == 0).then(crate::swiftsync::SpentBitset::new);
        chain.utxo = crate::utxo::UtxoSet::from_forest(
            network,
            stored_blocks,
            best_block,
            store.utxo_checkpoint().coins_count,
            store.next_out_num(),
            #[cfg(any(test, fuzzing))]
            spent_bitset,
            forest,
        );
    }
    assert_eq!(chain.utxo.height(), store.blocks_height());
    assert_eq!(
        chain.blocks_connected,
        u64::try_from(store.blocks_height()).expect("stored blocks fit in u64")
    );
    Ok(())
}

fn flush_and_compact_migration_forest(
    utxo: &mut crate::utxo::UtxoSet,
    storage: &mut dyn crate::storage::Storage,
    last_grid_checkpoint: &mut Option<crate::grid::GridCheckpoint>,
    forest_open_error: impl Fn(crate::utxo_forest::ForestError) -> crate::storage::OpenError,
) -> Result<(), crate::storage::OpenError> {
    let flush_started = std::time::Instant::now();
    let flush_result = {
        let forest = utxo
            .forest_mut()
            .expect("migration utxo set is backed by external coin forest");
        let prepared = forest
            .prepare_flush_all(storage, true)
            .map_err(&forest_open_error)?;
        prepared.map(|flush| {
            *last_grid_checkpoint = Some(flush.grid_checkpoint().clone());
            forest.finish_flush(flush)
        })
    };
    let flush_elapsed = flush_started.elapsed();
    if let Some((flushes, flush_bytes)) = flush_result {
        utxo.record_flush(flushes, flush_bytes, flush_elapsed);
    }
    let compaction_started = std::time::Instant::now();
    let compaction_report = {
        let forest = utxo
            .forest_mut()
            .expect("migration utxo set is backed by external coin forest");
        let prepared = forest
            .prepare_compact_batch(storage, COMPACTION_STEPS_PER_CHECKPOINT_MAX)
            .map_err(forest_open_error)?;
        prepared.map(|batch| {
            *last_grid_checkpoint = Some(batch.grid_checkpoint().clone());
            forest.finish_compact_step(batch)
        })
    };
    let compaction_elapsed = compaction_started.elapsed();
    if let Some(report) = compaction_report {
        let steps = std::num::NonZeroU64::new(report.steps)
            .expect("completed compaction ran at least one step");
        utxo.record_compaction(steps, report.output_bytes, compaction_elapsed);
    }
    assert!(utxo.nursery().is_empty());
    assert!(last_grid_checkpoint.is_some());
    Ok(())
}

impl ChainInner {
    pub(crate) fn new_with_config(
        network: crate::chainparams::Network,
        script_pool: crate::script_pool::ScriptPool,
    ) -> ChainInner {
        ChainInner::from_id_with_nursery_bytes(
            ChainId::next(),
            network,
            crate::pow::chain_work_min(network),
            DEFAULT_NURSERY_BYTES_BUDGET,
            script_pool,
        )
    }

    pub(crate) fn open_with_storage_work_min_and_nursery<E>(
        network: crate::chainparams::Network,
        storage: Box<dyn crate::storage::Storage>,
        clock: u64,
        work_min: crate::pow::Work,
        nursery_bytes_budget: std::num::NonZeroUsize,
        script_pool: crate::script_pool::ScriptPool,
        on_migration: &mut dyn FnMut(crate::storage::MigrationEvent) -> Result<(), E>,
    ) -> Result<ChainInner, OpenProgressError<E>> {
        ChainInner::open_with_storage_work_min_nursery_and_tracking(
            network,
            storage,
            clock,
            work_min,
            nursery_bytes_budget,
            script_pool,
            #[cfg(any(test, fuzzing))]
            crate::utxo::DEFAULT_TRACK_SPENT_BITSET,
            on_migration,
        )
    }

    #[cfg_attr(any(test, fuzzing), expect(clippy::too_many_arguments))]
    fn open_with_storage_work_min_nursery_and_tracking<E>(
        network: crate::chainparams::Network,
        storage: Box<dyn crate::storage::Storage>,
        clock: u64,
        work_min: crate::pow::Work,
        nursery_bytes_budget: std::num::NonZeroUsize,
        script_pool: crate::script_pool::ScriptPool,
        #[cfg(any(test, fuzzing))] track_spent_bitset: bool,
        on_migration: &mut dyn FnMut(crate::storage::MigrationEvent) -> Result<(), E>,
    ) -> Result<ChainInner, OpenProgressError<E>> {
        let opened = crate::storage::HeaderStore::open_or_migrate(storage, network)?;
        let loaded = match &opened {
            crate::storage::OpenedStore::Ready { loaded, .. }
            | crate::storage::OpenedStore::LegacyV3 { loaded, .. }
            | crate::storage::OpenedStore::LegacyV4 { loaded, .. }
            | crate::storage::OpenedStore::LegacyV5 { loaded, .. }
            | crate::storage::OpenedStore::LegacyV6 { loaded, .. } => loaded,
        };
        let mut chain = ChainInner::from_id_with_nursery_bytes_and_tracking(
            ChainId::next(),
            network,
            work_min,
            nursery_bytes_budget,
            script_pool,
            #[cfg(any(test, fuzzing))]
            track_spent_bitset,
        );
        let Some((&first, rest)) = loaded.headers.split_first() else {
            return Err(OpenProgressError::Open(crate::storage::OpenError::Corrupt(
                crate::storage::CorruptReason::Superblock,
            )));
        };
        if first != network.genesis() {
            return Err(OpenProgressError::Open(crate::storage::OpenError::Corrupt(
                crate::storage::CorruptReason::GenesisMismatch,
            )));
        }
        let mut work_cache = crate::pow::WorkCache::new(network);
        if !rest.is_empty() {
            let limit = time_max(clock);
            let (last_hash, work_batch) =
                chain
                    .check(0, rest, 0, limit, &mut work_cache)
                    .map_err(|error| {
                        OpenProgressError::Open(crate::storage::OpenError::InvalidHeader(error))
                    })?;
            let total_work = chain.work.saturating_add(work_batch);
            if last_hash != loaded.tip_hash || total_work != loaded.tip_work {
                return Err(OpenProgressError::Open(crate::storage::OpenError::Corrupt(
                    crate::storage::CorruptReason::TipMismatch,
                )));
            }
            chain.extend_store(rest, last_hash, limit, total_work, &mut work_cache);
        } else if chain.tip.hash() != loaded.tip_hash || chain.work != loaded.tip_work {
            return Err(OpenProgressError::Open(crate::storage::OpenError::Corrupt(
                crate::storage::CorruptReason::TipMismatch,
            )));
        }
        assert_eq!(chain.below_tip.len() + 1, loaded.headers.len());
        assert_eq!(chain.below_tip_work.len(), chain.below_tip.len());
        assert_eq!(chain.header_heights.len(), chain.below_tip.len() + 1);
        assert_eq!(chain.tip.hash(), loaded.tip_hash);
        assert_eq!(chain.work, loaded.tip_work);

        let forest_open_error = |error: crate::utxo_forest::ForestError| match error {
            crate::utxo_forest::ForestError::Grid(crate::grid::GridError::Io(io))
            | crate::utxo_forest::ForestError::GridWrite(crate::grid::GridWriteError::Io(io))
            | crate::utxo_forest::ForestError::Checkpoint(crate::grid::GridCheckpointError::Io(
                io,
            )) => crate::storage::OpenError::Io(io),
            _ => crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::UtxoGrid),
        };
        let forest_config = crate::utxo_forest::ForestConfig::for_chain(nursery_bytes_budget);

        let open_forest_from_checkpoint = |storage: &dyn crate::storage::Storage,
                                           file: crate::storage::FileId,
                                           utxo_checkpoint: &crate::storage::UtxoCheckpoint,
                                           stored_blocks: usize|
         -> Result<
            crate::utxo_forest::ExternalCoinForest,
            crate::storage::OpenError,
        > {
            if let Some(grid_checkpoint) = &utxo_checkpoint.grid {
                crate::utxo_forest::ExternalCoinForest::open(
                    storage,
                    file,
                    grid_checkpoint,
                    forest_config,
                )
                .map_err(forest_open_error)
            } else {
                assert_eq!(utxo_checkpoint.coins_count, 0);
                if stored_blocks != 0 {
                    return Err(crate::storage::OpenError::Corrupt(
                        crate::storage::CorruptReason::UtxoGrid,
                    ));
                }
                crate::utxo_forest::ExternalCoinForest::new_empty(
                    file,
                    UTXO_GRID_BLOCKS_MAX,
                    forest_config,
                )
                .map_err(forest_open_error)
            }
        };

        let mut restore_ready_store =
            |chain: &mut ChainInner,
             mut store: crate::storage::HeaderStore,
             loaded: &crate::storage::LoadedHeaders|
             -> Result<crate::storage::HeaderStore, crate::storage::OpenError> {
                let stored_blocks = store.blocks_height();
                assert!(stored_blocks <= chain.below_tip.len());
                let active_file = store.active_utxo_file();
                let forest_blocks = if store.assumeutxo().is_snapshot_backed() {
                    0
                } else {
                    stored_blocks
                };
                let forest = open_forest_from_checkpoint(
                    store.storage(),
                    active_file,
                    store.utxo_checkpoint(),
                    forest_blocks,
                )?;
                restore_ready_utxo_state(
                    chain,
                    &mut store,
                    loaded,
                    forest,
                    forest_config,
                    network,
                    #[cfg(any(test, fuzzing))]
                    track_spent_bitset,
                    &mut work_cache,
                    forest_open_error,
                )?;
                Ok(store)
            };

        let mut store = match opened {
            crate::storage::OpenedStore::Ready {
                store,
                loaded,
                recovered_migration,
            } => {
                if let Some(from) = recovered_migration {
                    on_migration(crate::storage::MigrationEvent::Recover {
                        from: from.as_u32(),
                        to: crate::storage::FORMAT_VERSION,
                        headers: chain.below_tip.len(),
                        blocks: store.blocks_height(),
                    })
                    .map_err(OpenProgressError::Progress)?;
                }
                restore_ready_store(&mut chain, *store, &loaded)?
            }
            crate::storage::OpenedStore::LegacyV6 {
                store: legacy,
                loaded,
            } => {
                let header_height = chain.below_tip.len();
                let stored_blocks = legacy.blocks_height();
                on_migration(crate::storage::MigrationEvent::Start {
                    from: crate::storage::LEGACY_V6_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: header_height,
                    blocks: stored_blocks,
                })
                .map_err(OpenProgressError::Progress)?;
                let migrated = legacy.finish_migration()?;
                on_migration(crate::storage::MigrationEvent::Done {
                    from: crate::storage::LEGACY_V6_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: header_height,
                    blocks: stored_blocks,
                })
                .map_err(OpenProgressError::Progress)?;
                restore_ready_store(&mut chain, migrated, &loaded)?
            }
            crate::storage::OpenedStore::LegacyV5 {
                store: legacy,
                loaded,
            } => {
                let header_height = chain.below_tip.len();
                let stored_blocks = legacy.blocks_height();
                on_migration(crate::storage::MigrationEvent::Start {
                    from: crate::storage::LEGACY_V5_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: header_height,
                    blocks: stored_blocks,
                })
                .map_err(OpenProgressError::Progress)?;
                let migrated = legacy.finish_migration()?;
                on_migration(crate::storage::MigrationEvent::Done {
                    from: crate::storage::LEGACY_V5_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: header_height,
                    blocks: stored_blocks,
                })
                .map_err(OpenProgressError::Progress)?;
                restore_ready_store(&mut chain, migrated, &loaded)?
            }
            crate::storage::OpenedStore::LegacyV4 {
                store: legacy,
                loaded,
            } => {
                let header_height = chain.below_tip.len();
                let stored_blocks = legacy.blocks_height();
                assert!(stored_blocks <= header_height);
                let forest = open_forest_from_checkpoint(
                    legacy.storage(),
                    crate::storage::FileId::UtxoGrid,
                    legacy.utxo_checkpoint(),
                    stored_blocks,
                )?;
                on_migration(crate::storage::MigrationEvent::Start {
                    from: crate::storage::LEGACY_V4_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: header_height,
                    blocks: stored_blocks,
                })
                .map_err(OpenProgressError::Progress)?;
                let mut migrated = legacy.finish_migration()?;
                on_migration(crate::storage::MigrationEvent::Done {
                    from: crate::storage::LEGACY_V4_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: header_height,
                    blocks: stored_blocks,
                })
                .map_err(OpenProgressError::Progress)?;
                restore_ready_utxo_state(
                    &mut chain,
                    &mut migrated,
                    &loaded,
                    forest,
                    forest_config,
                    network,
                    #[cfg(any(test, fuzzing))]
                    track_spent_bitset,
                    &mut work_cache,
                    forest_open_error,
                )?;
                migrated
            }
            crate::storage::OpenedStore::LegacyV3 {
                store: mut legacy,
                loaded,
            } => {
                let header_height = chain.below_tip.len();
                let stored_blocks = legacy.blocks_height();
                assert!(stored_blocks <= header_height);
                on_migration(crate::storage::MigrationEvent::Start {
                    from: crate::storage::LEGACY_V3_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: header_height,
                    blocks: stored_blocks,
                })
                .map_err(OpenProgressError::Progress)?;
                let forest = crate::utxo_forest::ExternalCoinForest::new_empty(
                    crate::storage::FileId::UtxoGrid,
                    UTXO_GRID_BLOCKS_MAX,
                    forest_config,
                )
                .map_err(forest_open_error)?;

                if chain.work < work_min || stored_blocks == 0 {
                    let migrated =
                        legacy.finish_migration(crate::storage::V3MigrationOutcome::ResetBlocks)?;
                    chain.utxo = crate::utxo::UtxoSet::from_forest(
                        network,
                        0,
                        network.genesis().hash(),
                        0,
                        0,
                        #[cfg(any(test, fuzzing))]
                        track_spent_bitset.then(crate::swiftsync::SpentBitset::new),
                        forest,
                    );
                    on_migration(crate::storage::MigrationEvent::Done {
                        from: crate::storage::LEGACY_V3_FORMAT_VERSION,
                        to: crate::storage::FORMAT_VERSION,
                        headers: header_height,
                        blocks: 0,
                    })
                    .map_err(OpenProgressError::Progress)?;
                    migrated
                } else {
                    chain.utxo = crate::utxo::UtxoSet::from_forest(
                        network,
                        0,
                        network.genesis().hash(),
                        0,
                        0,
                        #[cfg(any(test, fuzzing))]
                        track_spent_bitset.then(crate::swiftsync::SpentBitset::new),
                        forest,
                    );
                    let mut last_grid_checkpoint: Option<crate::grid::GridCheckpoint> = None;
                    for height in 1..=stored_blocks {
                        let height_nz =
                            std::num::NonZeroUsize::new(height).expect("height is nonzero");
                        let (meta, raw_block, stored_undo) =
                            match legacy.read_block_and_undo(height_nz) {
                                Ok(data) => data,
                                Err(crate::storage::ReadBlockError::Io(io)) => {
                                    return Err(OpenProgressError::Open(
                                        crate::storage::OpenError::Io(io),
                                    ));
                                }
                                Err(crate::storage::ReadBlockError::Corrupt) => {
                                    return Err(OpenProgressError::Open(
                                        crate::storage::OpenError::Corrupt(
                                            crate::storage::CorruptReason::BlockData,
                                        ),
                                    ));
                                }
                            };
                        let position = chain
                            .block_position(height_nz)
                            .expect("stored block height within loaded headers");
                        let Some(checked) =
                            crate::block::CheckedBlock::decode_raw(position, &raw_block)
                        else {
                            return Err(OpenProgressError::Open(
                                crate::storage::OpenError::Corrupt(
                                    crate::storage::CorruptReason::BlockData,
                                ),
                            ));
                        };
                        assert_eq!(meta.first_out_num, chain.utxo.next_out_num());
                        if usize::try_from(meta.tx_count).ok()
                            != Some(checked.transactions_count().get())
                            || meta.out_count != checked.outputs_count()
                        {
                            return Err(OpenProgressError::Open(
                                crate::storage::OpenError::Corrupt(
                                    crate::storage::CorruptReason::BlockData,
                                ),
                            ));
                        }
                        let block_work =
                            stored_work_cached(&mut work_cache, chain.header_at(height));
                        let block_chain_work = chain.connected_work.saturating_add(block_work);
                        assert!(block_chain_work <= chain.work);
                        let bip30_check = chain.bip30_check(height_nz);
                        let below_tip = &chain.below_tip;
                        let tip = &chain.tip;
                        let outcome = match chain.utxo.connect_block_with_storage(
                            Some(legacy.storage()),
                            &checked,
                            bip30_check,
                            |ancestor_height| median_time_past_at(below_tip, tip, ancestor_height),
                            &mut chain.script_pool,
                        ) {
                            Ok(outcome) => outcome,
                            Err(crate::utxo::ConnectError::Storage(io)) => {
                                return Err(OpenProgressError::Open(
                                    crate::storage::OpenError::Io(io),
                                ));
                            }
                            Err(_) => {
                                return Err(OpenProgressError::Open(
                                    crate::storage::OpenError::Corrupt(
                                        crate::storage::CorruptReason::BlockData,
                                    ),
                                ));
                            }
                        };
                        let same_undo = crate::undo::BlockSpends::from_checked(&checked)
                            .is_some_and(|spends| {
                                crate::undo::decode_undo(&spends, &stored_undo).is_ok_and(
                                    |stored| {
                                        crate::undo::decode_undo(&spends, &outcome.raw_undo)
                                            == Ok(stored)
                                    },
                                )
                            });
                        if !same_undo {
                            return Err(OpenProgressError::Open(
                                crate::storage::OpenError::Corrupt(
                                    crate::storage::CorruptReason::BlockData,
                                ),
                            ));
                        }
                        assert_eq!(
                            chain.utxo.next_out_num(),
                            meta.first_out_num + u64::from(meta.out_count)
                        );
                        chain.connected_work = block_chain_work;
                        let tx_count = loaded.block_tx_counts[height - 1];
                        assert_eq!(tx_count.get(), meta.tx_count);
                        chain.push_connected_tx_count(tx_count);
                        chain.blocks_connected += 1;
                        if chain.utxo.needs_flush() {
                            flush_and_compact_migration_forest(
                                &mut chain.utxo,
                                legacy.storage_mut(),
                                &mut last_grid_checkpoint,
                                forest_open_error,
                            )?;
                            on_migration(crate::storage::MigrationEvent::Replay {
                                from: crate::storage::LEGACY_V3_FORMAT_VERSION,
                                to: crate::storage::FORMAT_VERSION,
                                height,
                                blocks: stored_blocks,
                            })
                            .map_err(OpenProgressError::Progress)?;
                        }
                    }
                    flush_and_compact_migration_forest(
                        &mut chain.utxo,
                        legacy.storage_mut(),
                        &mut last_grid_checkpoint,
                        forest_open_error,
                    )?;
                    let grid = last_grid_checkpoint
                        .expect("final migration flush produces grid checkpoint");
                    assert!(chain.utxo.nursery().is_empty());
                    let migrated = legacy.finish_migration(
                        crate::storage::V3MigrationOutcome::KeepBlocks {
                            coins_count: chain.utxo.coins_count(),
                            grid,
                        },
                    )?;
                    on_migration(crate::storage::MigrationEvent::Done {
                        from: crate::storage::LEGACY_V3_FORMAT_VERSION,
                        to: crate::storage::FORMAT_VERSION,
                        headers: header_height,
                        blocks: stored_blocks,
                    })
                    .map_err(OpenProgressError::Progress)?;
                    migrated
                }
            }
        };
        if let Some(snapshot) = store.assumeutxo().snapshot_backed() {
            assert_eq!(
                chain.utxo.height(),
                usize::try_from(snapshot.active_utxo_height.get())
                    .expect("snapshot active height fits in usize")
            );
        } else {
            assert_eq!(chain.utxo.height(), store.blocks_height());
            assert_eq!(chain.utxo.next_out_num(), store.next_out_num());
        }
        assert_eq!(
            chain.utxo.coins_count(),
            store.utxo_checkpoint().coins_count
        );
        let mut first_invalid: Option<usize> = None;
        for &hash in store.invalid_blocks() {
            assert!(chain.invalidated_blocks.insert(hash));
            chain.invalidated_order.push_back(hash);
            if let Some(height) = chain.header_height(hash) {
                if height <= chain.connected_height() {
                    return Err(OpenProgressError::Open(crate::storage::OpenError::Corrupt(
                        crate::storage::CorruptReason::InvalidBlocks,
                    )));
                }
                first_invalid = Some(first_invalid.map_or(height, |prior| prior.min(height)));
            }
        }
        assert!(chain.invalidated_blocks.len() <= INVALIDATED_BLOCKS_MAX);
        if let Some(height) = first_invalid {
            chain
                .commit_header_truncation(&mut store, height - 1)
                .map_err(crate::storage::OpenError::Io)?;
            chain.truncate_headers_to(height - 1);
        }
        chain.store = StoreState::Persistent(std::sync::Arc::new(StoreLocks::new(store)));
        Ok(chain)
    }

    fn from_id_with_nursery_bytes(
        id: ChainId,
        network: crate::chainparams::Network,
        work_min: crate::pow::Work,
        nursery_bytes_budget: std::num::NonZeroUsize,
        script_pool: crate::script_pool::ScriptPool,
    ) -> ChainInner {
        ChainInner::from_id_with_nursery_bytes_and_tracking(
            id,
            network,
            work_min,
            nursery_bytes_budget,
            script_pool,
            #[cfg(any(test, fuzzing))]
            crate::utxo::DEFAULT_TRACK_SPENT_BITSET,
        )
    }

    fn from_id_with_nursery_bytes_and_tracking(
        id: ChainId,
        network: crate::chainparams::Network,
        work_min: crate::pow::Work,
        nursery_bytes_budget: std::num::NonZeroUsize,
        script_pool: crate::script_pool::ScriptPool,
        #[cfg(any(test, fuzzing))] track_spent_bitset: bool,
    ) -> ChainInner {
        let genesis = network.genesis();
        let Some((genesis_hash, work)) = crate::pow::proven(&genesis, network) else {
            panic!("the genesis of {network:?} has no proof of work");
        };
        let mut header_heights = std::collections::HashMap::with_hasher(HeaderHashBuildHasher);
        assert_eq!(header_heights.insert(genesis_hash, 0), None);
        ChainInner {
            id,
            below_tip: Vec::new(),
            below_tip_work: Vec::new(),
            tip: genesis,
            header_heights,
            work,
            utxo: crate::utxo::UtxoSet::new_with_nursery_bytes_and_tracking(
                network,
                nursery_bytes_budget,
                #[cfg(any(test, fuzzing))]
                track_spent_bitset,
            ),
            script_pool,
            connected_work: work,
            connected_tx_counts: vec![std::num::NonZeroU32::MIN],
            connected_tx_total: 1,
            blocks_connected: 0,
            work_min,
            store: StoreState::Memory,
            prune_mode: crate::storage::PruneMode::Disabled,
            index_config: crate::index::IndexConfig::default(),
            utxo_io: UtxoIo::Idle,
            mode: ChainStateMode::Standard,
            snapshot_tx: None,
            zmq_sender: None,
            connect_log: None,
            invalidated_blocks: std::collections::HashSet::with_hasher(HeaderHashBuildHasher),
            invalidated_order: std::collections::VecDeque::new(),
            invalidated: InvalidatedHeaders::new(),
            invalidation_epoch: 0,
            precious_block: None,
            swiftsync_session: None,
        }
    }

    pub(crate) fn attach_snapshot_sender(&mut self, tx: tokio::sync::watch::Sender<ChainSnapshot>) {
        self.snapshot_tx = Some(tx);
    }

    pub(crate) fn attach_zmq(&mut self, sender: crate::zmq::MessageSender) {
        self.zmq_sender = Some(sender);
    }

    fn zmq_batch(
        &self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
    ) -> crate::zmq::BlockBatch {
        let Some(sender) = &self.zmq_sender else {
            return crate::zmq::BlockBatch::empty();
        };
        let best_block = header_at(&self.below_tip, &self.tip, self.utxo.height());
        let is_initial_download = is_initial_download(
            self.connected_work,
            self.work_min,
            best_block.time,
            sender.clock(),
        );
        sender.block_batch(
            std::iter::once(first).chain(rest.iter().copied()),
            is_initial_download,
        )
    }

    pub(crate) fn publish_zmq_transaction(
        &mut self,
        transaction: &crate::mempool::UnconfirmedTransaction,
    ) {
        assert!(!self.has_uncommitted_batch());
        let Some(sender) = &mut self.zmq_sender else {
            return;
        };
        let best_block = header_at(&self.below_tip, &self.tip, self.utxo.height());
        let is_initial_download = is_initial_download(
            self.connected_work,
            self.work_min,
            best_block.time,
            sender.clock(),
        );
        sender.publish_transaction(transaction, is_initial_download);
    }

    fn publish_zmq_block_disconnects(
        &mut self,
        hashes: &[bitcoin_hashes::sha256d::Hash],
        is_initial_download: bool,
    ) {
        assert!(!self.has_uncommitted_batch());
        assert!(!hashes.is_empty());
        let Some(sender) = &mut self.zmq_sender else {
            return;
        };
        sender.publish_block_disconnects(hashes, is_initial_download);
    }

    pub(crate) fn publish_zmq_mempool_events(&mut self, events: &[crate::mempool::SequenceEvent]) {
        assert!(!self.has_uncommitted_batch());
        if events.is_empty() {
            return;
        }
        let Some(sender) = &mut self.zmq_sender else {
            return;
        };
        let best_block = header_at(&self.below_tip, &self.tip, self.utxo.height());
        let is_initial_download = is_initial_download(
            self.connected_work,
            self.work_min,
            best_block.time,
            sender.clock(),
        );
        sender.publish_mempool_events(events, is_initial_download);
    }

    pub(crate) fn publish_snapshot(&self) {
        if let Some(tx) = &self.snapshot_tx {
            let snapshot = if self.has_uncommitted_batch() {
                let published = *tx.borrow();
                self.refresh_storage_metrics(published)
            } else {
                self.snapshot()
            };
            tx.send_if_modified(|previous| {
                if *previous == snapshot {
                    return false;
                }
                *previous = snapshot;
                true
            });
        }
    }

    fn storage_metrics(&self) -> (u64, ActiveIndexHeights, crate::storage::PruneState) {
        match &self.store {
            StoreState::Persistent(store) => {
                let guard = lock_header_store(store);
                (
                    store.size_on_disk(),
                    self.active_indexes(&guard),
                    guard.prune_state(),
                )
            }
            StoreState::Memory | StoreState::CommitInFlight => (
                0,
                ActiveIndexHeights::default(),
                crate::storage::PruneState::EMPTY,
            ),
        }
    }

    fn refresh_storage_metrics(&self, published: ChainSnapshot) -> ChainSnapshot {
        let (size_on_disk, indexes, prune_state) = self.storage_metrics();
        let connected_height = published.utxo.height();
        assert!(connected_height <= self.connected_height());
        ChainSnapshot {
            size_on_disk,
            indexes: indexes.up_to(connected_height),
            prune_mode: self.prune_mode,
            prune_state,
            ..published
        }
    }

    pub(crate) fn snapshot(&self) -> ChainSnapshot {
        assert!(!self.has_uncommitted_batch());
        let blocks = self.connected_height();
        assert!(self.blocks_connected >= u64::try_from(blocks).expect("usize fits in u64"));
        let header = *self.header_at(blocks);
        let network = self.network();
        let Some(best_block_target) = crate::pow::target_bytes(header.bits, network) else {
            unreachable!("a header of the chain has bits with no target");
        };
        let best_block_median_time = median_time_past_at(&self.below_tip, &self.tip, blocks);
        let (size_on_disk, indexes, prune_state) = self.storage_metrics();
        let invalid_tips = self.invalidated.tips_snapshot();
        ChainSnapshot {
            indexes,
            chain_id: self.id,
            network,
            tip: self.tip(),
            tip_time: self.tip.time,
            utxo: self.utxo_summary(),
            forest: self.forest_metrics(),
            blocks_connected: self.blocks_connected,
            best_block_hash: header.hash(),
            best_block_bits: header.bits,
            best_block_target,
            best_block_time: header.time,
            best_block_median_time,
            connected_work: self.connected_work,
            work_min: self.work_min,
            connected_tx_total: self.connected_tx_total,
            size_on_disk,
            prune_mode: self.prune_mode,
            prune_state,
            background_validation: self.mode.active_background_progress(),
            invalid_tips,
            invalidation_epoch: self.invalidation_epoch,
        }
    }

    pub(crate) fn configure_prune_mode(
        &mut self,
        prune_mode: crate::storage::PruneMode,
    ) -> Result<(), crate::storage::OpenError> {
        if !prune_mode.is_enabled()
            && let StoreState::Persistent(store) = &self.store
            && lock_header_store(store).prune_state().is_pruned()
        {
            return Err(crate::storage::OpenError::PrunedRequiresPruneMode);
        }
        self.prune_mode = prune_mode;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_prune_mode(&mut self, prune_mode: crate::storage::PruneMode) {
        self.prune_mode = prune_mode;
    }

    pub(crate) fn set_index_config(&mut self, config: crate::index::IndexConfig) {
        self.index_config = config;
    }

    fn prune_index_floor(&self, store: &crate::storage::HeaderStore) -> usize {
        let mut floor = store.blocks_height();
        if self.index_config.blockfilterindex {
            let height = store
                .persisted_filter_tip()
                .and_then(|tip| self.active_index_height(tip.height, tip.block_hash))
                .unwrap_or(0);
            floor = floor.min(height);
        }
        if self.index_config.txindex {
            let txpos_height = store
                .persisted_txpos_tip()
                .and_then(|tip| self.active_index_height(tip.height, tip.block_hash))
                .unwrap_or(0);
            let txid_height = store
                .persisted_txid_tip()
                .and_then(|tip| self.active_index_height(tip.height, tip.block_hash))
                .unwrap_or(0);
            floor = floor.min(txpos_height).min(txid_height);
        }
        if self.index_config.electrumindex {
            let electrum_height = store
                .persisted_electrum_tip()
                .and_then(|tip| self.active_index_height(tip.height, tip.block_hash))
                .unwrap_or(0);
            floor = floor.min(electrum_height);
        }
        floor
    }

    pub(crate) fn maybe_auto_prune_without_publish(
        &mut self,
    ) -> Result<AutoPruneOutcome, crate::storage::StorageError> {
        let Some(target_bytes) = self.prune_mode.target_bytes() else {
            return Ok(AutoPruneOutcome::Unchanged);
        };
        let target_bytes =
            std::num::NonZeroU64::new(target_bytes).expect("prune target bytes is non-zero");
        self.auto_prune_to_target_without_publish(target_bytes)
    }

    fn auto_prune_to_target_without_publish(
        &mut self,
        target_bytes: std::num::NonZeroU64,
    ) -> Result<AutoPruneOutcome, crate::storage::StorageError> {
        assert!(self.prune_mode.is_automatic());
        #[cfg(not(test))]
        assert!(target_bytes.get() >= crate::storage::PRUNE_TARGET_MIN_BYTES);
        let StoreState::Persistent(store) = &self.store else {
            return Ok(AutoPruneOutcome::Unchanged);
        };
        let mut guard = lock_header_store(store);
        if guard.is_commit_in_flight() {
            return Ok(AutoPruneOutcome::Unchanged);
        }
        let before = guard.prune_state();
        let floor = self.prune_index_floor(&guard);
        let returned_height = guard.prune_blocks(floor, Some(target_bytes.get()))?;
        let after = guard.prune_state();
        assert_eq!(returned_height, after.prune_height());
        if let Some(event) =
            prune_event_on_advance(PruneTrigger::Auto, before, after, store.size_on_disk())
        {
            Ok(AutoPruneOutcome::Pruned(event))
        } else if after != before {
            Ok(AutoPruneOutcome::SegmentsPrunedOnly)
        } else {
            Ok(AutoPruneOutcome::Unchanged)
        }
    }

    fn auto_prune_to_target(
        &mut self,
        target_bytes: std::num::NonZeroU64,
    ) -> Result<Option<PruneEvent>, crate::storage::StorageError> {
        let outcome = self.auto_prune_to_target_without_publish(target_bytes)?;
        if outcome != AutoPruneOutcome::Unchanged {
            self.publish_snapshot();
        }
        Ok(outcome.event())
    }

    pub(crate) fn maybe_auto_prune(
        &mut self,
    ) -> Result<Option<PruneEvent>, crate::storage::StorageError> {
        let Some(target_bytes) = self.prune_mode.target_bytes() else {
            return Ok(None);
        };
        let target_bytes =
            std::num::NonZeroU64::new(target_bytes).expect("prune target bytes is non-zero");
        self.auto_prune_to_target(target_bytes)
    }

    #[cfg(test)]
    pub(crate) fn prune_blockchain(
        &mut self,
        height_or_timestamp: u64,
    ) -> Result<u64, PruneBlockchainError> {
        self.prune_blockchain_with_event(height_or_timestamp)
            .map(|(height, _)| height)
    }

    pub(crate) fn prune_blockchain_with_event(
        &mut self,
        height_or_timestamp: u64,
    ) -> Result<(u64, Option<PruneEvent>), PruneBlockchainError> {
        const PRUNE_TIMESTAMP_THRESHOLD: u64 = 1_000_000_000;
        const PRUNE_TIMESTAMP_MARGIN_SECONDS: u64 = 2 * 60 * 60;
        match self.prune_mode {
            crate::storage::PruneMode::Disabled => return Err(PruneBlockchainError::NotPruneMode),
            crate::storage::PruneMode::Automatic(_) => {
                return Err(PruneBlockchainError::AutomaticMode);
            }
            crate::storage::PruneMode::Manual => {}
        }
        if self.is_swiftsync_active() {
            return Ok((0, None));
        }
        let StoreState::Persistent(store) = &self.store else {
            return Err(PruneBlockchainError::NotPruneMode);
        };
        let target_height = if height_or_timestamp > PRUNE_TIMESTAMP_THRESHOLD {
            let cutoff = height_or_timestamp.saturating_sub(PRUNE_TIMESTAMP_MARGIN_SECONDS);
            let connected = self.connected_height();
            let mut max_time = u64::from(self.header_at(0).time);
            let mut resolved = 0usize;
            for height in 1..=connected {
                max_time = max_time.max(u64::from(self.header_at(height).time));
                if max_time <= cutoff {
                    resolved = height;
                } else {
                    break;
                }
            }
            resolved
        } else {
            usize::try_from(height_or_timestamp).unwrap_or(usize::MAX)
        };
        let (prune_height, event) = {
            let mut guard = lock_header_store(store);
            let before = guard.prune_state();
            let floor = self.prune_index_floor(&guard);
            let max_height = target_height.min(floor);
            let prune_height = guard
                .prune_blocks(max_height, None)
                .map_err(PruneBlockchainError::Storage)?;
            let after = guard.prune_state();
            assert_eq!(prune_height, after.prune_height());
            let event =
                prune_event_on_advance(PruneTrigger::Manual, before, after, store.size_on_disk());
            (prune_height, event)
        };
        self.publish_snapshot();
        Ok((prune_height, event))
    }

    pub(crate) fn is_commit_in_flight(&self) -> bool {
        matches!(self.store, StoreState::CommitInFlight)
    }

    pub(crate) fn shared_store(&self) -> Option<SharedHeaderStore> {
        match &self.store {
            StoreState::Persistent(store) => Some(std::sync::Arc::clone(store)),
            StoreState::Memory | StoreState::CommitInFlight => None,
        }
    }

    pub(crate) fn is_current(&self, clock: u64) -> bool {
        let height = self.connected_height();
        let is_tip_recent = u64::from(self.header_at(height).time)
            >= clock.saturating_sub(FEE_ESTIMATE_TIP_AGE_SECONDS_MAX);
        is_tip_recent && height + 1 >= self.below_tip.len() && self.connected_work >= self.work_min
    }

    pub(crate) fn header_hash_at(&self, height: usize) -> bitcoin_hashes::sha256d::Hash {
        self.header_at(height).hash()
    }

    pub(crate) fn tip_time(&self) -> u32 {
        self.tip.time
    }

    pub(crate) fn with_store<R>(
        &self,
        f: impl FnOnce(&crate::storage::HeaderStore) -> R,
    ) -> Option<R> {
        match &self.store {
            StoreState::Persistent(store) => Some(f(&lock_header_store(store))),
            StoreState::Memory | StoreState::CommitInFlight => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_store_mut<R>(
        &self,
        f: impl FnOnce(&mut crate::storage::HeaderStore) -> R,
    ) -> Option<R> {
        match &self.store {
            StoreState::Persistent(store) => Some(f(&mut lock_header_store(store))),
            StoreState::Memory | StoreState::CommitInFlight => None,
        }
    }

    fn active_index_height(
        &self,
        height: usize,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<usize> {
        (height <= self.connected_height() && self.header_heights.get(&hash) == Some(&height))
            .then_some(height)
    }

    fn active_indexes(&self, store: &crate::storage::HeaderStore) -> ActiveIndexHeights {
        ActiveIndexHeights {
            blockfilter: store
                .filter_tip()
                .and_then(|tip| self.active_index_height(tip.height, tip.block_hash)),
            txpos: store
                .txpos_tip()
                .and_then(|tip| self.active_index_height(tip.height, tip.block_hash)),
            txid: store
                .txid_tip()
                .and_then(|tip| self.active_index_height(tip.height, tip.block_hash)),
            electrum: store
                .electrum_tip()
                .and_then(|tip| self.active_index_height(tip.height, tip.block_hash)),
        }
    }

    pub(crate) fn filter_read_epoch(&self) -> Option<crate::storage::FilterReadEpoch> {
        let StoreState::Persistent(store) = &self.store else {
            return None;
        };
        Some(lock_header_store(store).filter_read_epoch())
    }

    pub(crate) fn filter_read_plan_by_height(&self, height: usize) -> Option<FilterReadPlan> {
        let StoreState::Persistent(store) = &self.store else {
            return None;
        };
        let store = lock_header_store(store);
        if height > self.connected_height() || height >= store.filter_count() {
            return None;
        }
        let expected_hash = self.header_at(height).hash();
        let epoch = store.filter_read_epoch();
        let plan = store.filter_read_plan(height);
        Some(FilterReadPlan {
            height,
            expected_hash,
            epoch,
            plan,
        })
    }

    pub(crate) fn filter_read_plan_by_hash(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<FilterReadPlan, ReadIndexError> {
        if self.is_commit_in_flight() {
            return Err(ReadIndexError::CommitInFlight);
        }
        let height = self
            .header_height(hash)
            .ok_or(ReadIndexError::BlockNotFound)?;
        if height > self.connected_height() {
            return Err(ReadIndexError::BlockNotConnected);
        }
        let StoreState::Persistent(store) = &self.store else {
            return Err(ReadIndexError::FilterNotFound);
        };
        let store = lock_header_store(store);
        if height >= store.filter_count() {
            return Err(ReadIndexError::FilterNotFound);
        }
        let epoch = store.filter_read_epoch();
        let plan = store.filter_read_plan(height);
        Ok(FilterReadPlan {
            height,
            expected_hash: hash,
            epoch,
            plan,
        })
    }

    pub(crate) fn filter_height(&self) -> Option<usize> {
        let StoreState::Persistent(store) = &self.store else {
            return None;
        };
        let tip = lock_header_store(store).filter_tip()?;
        self.active_index_height(tip.height, tip.block_hash)
    }

    fn active_filter_height(&self, store: &crate::storage::HeaderStore) -> Option<usize> {
        let tip = store.filter_tip()?;
        let height = self.active_index_height(tip.height, tip.block_hash)?;
        assert!(height < store.filter_count());
        Some(height)
    }

    fn lock_active_filter_store(&self, stop_height: usize) -> Option<ActiveFilterStore<'_>> {
        assert!(stop_height <= self.connected_height());
        let StoreState::Persistent(store) = &self.store else {
            return None;
        };
        let store = lock_header_store(store);
        let filter_height = self.active_filter_height(&store)?;
        if stop_height > filter_height {
            return None;
        }
        assert!(stop_height < store.filter_count());
        let epoch = store.filter_read_epoch();
        Some(ActiveFilterStore {
            chain: self,
            store,
            epoch,
            stop_height,
        })
    }

    fn resolve_filter_range(
        &self,
        start_height: u32,
        stop_hash: bitcoin_hashes::sha256d::Hash,
        max_count: usize,
    ) -> Result<Option<(usize, usize)>, FilterRangeError> {
        assert!(max_count >= 1);
        let Some(stop_height) = self.header_height(stop_hash) else {
            return Ok(None);
        };
        if stop_height > self.connected_height() {
            return Ok(None);
        }
        let start = usize::try_from(start_height).expect("start height fits in usize");
        if start > stop_height {
            return Err(FilterRangeError::StartAfterStop {
                start_height,
                stop_height: u32::try_from(stop_height).expect("stop height fits in u32"),
            });
        }
        let count = (stop_height - start)
            .checked_add(1)
            .expect("filter range count fits in usize");
        if count > max_count {
            return Err(FilterRangeError::TooMany { count });
        }
        assert!(start <= stop_height);
        assert!(count <= max_count);
        Ok(Some((start, stop_height)))
    }

    pub(crate) fn filter_read_plans_range(
        &self,
        start_height: u32,
        stop_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<FilterRangeReadPlan>, FilterRangeError> {
        let Some((start, stop_height)) = self.resolve_filter_range(
            start_height,
            stop_hash,
            crate::p2p_bounds::CFILTERS_COUNT_MAX,
        )?
        else {
            return Ok(None);
        };
        let Some(active) = self.lock_active_filter_store(stop_height) else {
            return Ok(None);
        };
        let count = (stop_height - start) + 1;
        assert!(count >= 1);
        assert!(crate::p2p_bounds::check_cfilters_count(count).is_ok());
        let mut plans = Vec::with_capacity(count);
        for height in start..=stop_height {
            plans.push(active.filter_read_plan(height));
        }
        assert_eq!(plans.len(), count);
        Ok(Some(FilterRangeReadPlan { plans }))
    }

    pub(crate) fn filter_headers_read_plan(
        &self,
        start_height: u32,
        stop_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<FilterHeadersReadPlan>, FilterRangeError> {
        let Some((start, stop_height)) = self.resolve_filter_range(
            start_height,
            stop_hash,
            crate::p2p_bounds::CFHEADERS_COUNT_MAX,
        )?
        else {
            return Ok(None);
        };
        let Some(active) = self.lock_active_filter_store(stop_height) else {
            return Ok(None);
        };
        let prev_plan = (start > 0).then(|| active.filter_meta_read_plan(start - 1));
        let count = (stop_height - start) + 1;
        assert!(count >= 1);
        assert!(crate::p2p_bounds::check_cfheaders_count(count).is_ok());
        let mut plans = Vec::with_capacity(count);
        for height in start..=stop_height {
            plans.push(active.filter_meta_read_plan(height));
        }
        assert_eq!(plans.len(), count);
        Ok(Some(FilterHeadersReadPlan {
            epoch: active.epoch,
            prev_plan,
            plans,
        }))
    }

    pub(crate) fn connected_filter_headers_read_plan(
        &self,
        first: bitcoin_hashes::sha256d::Hash,
        count_max: usize,
    ) -> Result<Option<ConnectedFilterHeadersReadPlan>, ReadIndexError> {
        assert!(count_max >= 1);
        assert!(count_max <= crate::p2p_bounds::CFHEADERS_COUNT_MAX);
        if self.is_commit_in_flight() {
            return Err(ReadIndexError::CommitInFlight);
        }
        let Some(start) = self.header_height(first) else {
            return Ok(None);
        };
        if start > self.connected_height() {
            return Ok(None);
        }
        let target_end = (self.connected_height() + 1).min(start.saturating_add(count_max));
        let stop_height = target_end - 1;
        let Some(active) = self.lock_active_filter_store(stop_height) else {
            return Err(ReadIndexError::FilterNotFound);
        };
        let count = target_end - start;
        assert!(count >= 1);
        assert!(count <= count_max);
        let mut plans = Vec::with_capacity(count);
        for height in start..=stop_height {
            plans.push(active.filter_meta_read_plan(height));
        }
        assert_eq!(plans.len(), count);
        Ok(Some(ConnectedFilterHeadersReadPlan {
            epoch: active.epoch,
            plans,
        }))
    }

    pub(crate) fn filter_checkpoints_read_plan(
        &self,
        stop_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<FilterCheckpointsReadPlan> {
        let stop_height = self.header_height(stop_hash)?;
        if stop_height > self.connected_height() {
            return None;
        }
        let active = self.lock_active_filter_store(stop_height)?;
        let count = stop_height / crate::p2p_bounds::CFCHECKPT_INTERVAL;
        assert!(count * crate::p2p_bounds::CFCHECKPT_INTERVAL <= stop_height);
        assert!(
            stop_height - count * crate::p2p_bounds::CFCHECKPT_INTERVAL
                < crate::p2p_bounds::CFCHECKPT_INTERVAL
        );
        if crate::p2p_bounds::check_cfcheckpt_count(count).is_err() {
            return None;
        }
        let mut plans = Vec::with_capacity(count);
        for index in 1..=count {
            let height = index * crate::p2p_bounds::CFCHECKPT_INTERVAL;
            assert!(height <= stop_height);
            plans.push(active.filter_meta_read_plan(height));
        }
        assert_eq!(plans.len(), count);
        Some(FilterCheckpointsReadPlan {
            epoch: active.epoch,
            plans,
        })
    }

    #[cfg(test)]
    pub(crate) fn read_block_filter(
        &self,
        height: usize,
    ) -> Result<Option<crate::index::StoredFilter>, crate::index::IndexError> {
        let StoreState::Persistent(store) = &self.store else {
            return Ok(None);
        };
        let store = lock_header_store(store);
        if height > self.connected_height() || height >= store.filter_count() {
            return Ok(None);
        }
        let meta = match store.filter_meta(height) {
            Ok(meta) => meta,
            Err(crate::storage::ReadBlockError::Io(error)) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::Storage(error),
                ));
            }
            Err(crate::storage::ReadBlockError::Corrupt) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::CorruptFilterMeta { height },
                ));
            }
        };
        let expected_hash = self.header_at(height).hash();
        if meta.block_hash != *expected_hash.as_byte_array() {
            return Ok(None);
        }
        let bytes = match store.read_filter_payload(&meta) {
            Ok(bytes) => bytes,
            Err(crate::storage::ReadBlockError::Io(error)) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::Storage(error),
                ));
            }
            Err(crate::storage::ReadBlockError::Corrupt) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::CorruptFilter { height },
                ));
            }
        };
        Ok(Some(crate::index::StoredFilter {
            block_hash: expected_hash,
            filter_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(meta.filter_hash),
            filter_header: bitcoin_hashes::sha256d::Hash::from_byte_array(meta.filter_header),
            bytes,
        }))
    }

    pub(crate) fn txpos_height(&self) -> Option<usize> {
        let StoreState::Persistent(store) = &self.store else {
            return None;
        };
        let tip = lock_header_store(store).txpos_tip()?;
        self.active_index_height(tip.height, tip.block_hash)
    }

    pub(crate) fn txid_height(&self) -> Option<usize> {
        let StoreState::Persistent(store) = &self.store else {
            return None;
        };
        let tip = lock_header_store(store).txid_tip()?;
        self.active_index_height(tip.height, tip.block_hash)
    }

    #[cfg(test)]
    pub(crate) fn electrum_height(&self) -> Option<usize> {
        let StoreState::Persistent(store) = &self.store else {
            return None;
        };
        let tip = lock_header_store(store).electrum_tip()?;
        self.active_index_height(tip.height, tip.block_hash)
    }

    pub(crate) fn tx_index_read_epoch(&self) -> Option<crate::storage::TxIndexReadEpoch> {
        let StoreState::Persistent(store) = &self.store else {
            return None;
        };
        Some(lock_header_store(store).tx_index_read_epoch())
    }

    pub(crate) fn tx_index_lookup_plan(
        &self,
        target_txid: bitcoin_hashes::sha256d::Hash,
    ) -> Result<TxIndexLookupPlan, ReadIndexError> {
        if self.is_commit_in_flight() {
            return Err(ReadIndexError::CommitInFlight);
        }
        let StoreState::Persistent(store) = &self.store else {
            return Err(ReadIndexError::TransactionNotFound);
        };
        TxIndexLookupPlan::new(&lock_header_store(store), target_txid)
    }

    pub(crate) fn electrum_lookup_plan(
        &self,
        target_script_hash: bitcoin_hashes::sha256::Hash,
        candidates_max: usize,
    ) -> Result<Option<ElectrumLookupPlan>, ReadIndexError> {
        assert!(candidates_max >= 1);
        if self.is_commit_in_flight() {
            return Err(ReadIndexError::CommitInFlight);
        }
        let StoreState::Persistent(store) = &self.store else {
            return Ok(None);
        };
        let connected_height = self.connected_height();
        let expected_tip = crate::storage::IndexTipTarget {
            height: connected_height,
            block_hash: self.header_at(connected_height).hash(),
        };
        ElectrumLookupPlan::new(
            &lock_header_store(store),
            expected_tip,
            target_script_hash,
            candidates_max,
        )
        .map(Some)
    }

    pub(crate) fn connected_tip_header(&self) -> (usize, crate::block::BlockHeader) {
        let height = self.connected_height();
        (height, *self.header_at(height))
    }

    fn headers_take_count(&self, start_height: usize, count: usize) -> usize {
        let tip_height = self.connected_height();
        if start_height > tip_height || count == 0 {
            return 0;
        }
        let available = tip_height - start_height + 1;
        let take = count.min(available);
        assert!(take >= 1);
        assert!(take <= count);
        assert!(take <= available);
        take
    }

    fn collect_headers(&self, start_height: usize, take: usize) -> Vec<crate::block::BlockHeader> {
        let mut headers = Vec::with_capacity(take);
        for height in start_height..start_height + take {
            headers.push(*self.header_at(height));
        }
        assert_eq!(headers.len(), take);
        headers
    }

    pub(crate) fn headers_range(
        &self,
        start_height: usize,
        count: usize,
    ) -> Vec<crate::block::BlockHeader> {
        let take = self.headers_take_count(start_height, count);
        let headers = self.collect_headers(start_height, take);
        assert!(headers.len() <= count);
        headers
    }

    fn validate_checkpoint_range(
        &self,
        start_height: usize,
        count: usize,
        checkpoint_height: std::num::NonZeroUsize,
    ) -> Result<(usize, usize), CheckpointHeadersError> {
        let tip_height = self.connected_height();
        if checkpoint_height.get() > tip_height {
            return Err(CheckpointHeadersError::ExceedsTip);
        }
        let take = self.headers_take_count(start_height, count);
        if take == 0 {
            return Err(CheckpointHeadersError::RequiresHeaders);
        }
        let last_height = start_height + (take - 1);
        assert!(last_height <= tip_height);
        if last_height > checkpoint_height.get() {
            return Err(CheckpointHeadersError::BelowRange);
        }
        assert!(take <= count);
        assert!(checkpoint_height.get() <= tip_height);
        Ok((take, last_height))
    }

    pub(crate) fn checkpoint_headers_probe(
        &self,
        start_height: usize,
        count: usize,
        checkpoint_height: std::num::NonZeroUsize,
    ) -> Result<CheckpointProbe, CheckpointHeadersError> {
        let (take, last_height) =
            self.validate_checkpoint_range(start_height, count, checkpoint_height)?;
        let headers = self.collect_headers(start_height, take);
        assert!(!headers.is_empty());
        let checkpoint_hash = self
            .header_at(checkpoint_height.get())
            .hash()
            .to_byte_array();
        Ok(CheckpointProbe {
            headers,
            checkpoint_hash,
            last_height,
        })
    }

    pub(crate) fn checkpoint_headers_with_hashes(
        &self,
        start_height: usize,
        count: usize,
        checkpoint_height: std::num::NonZeroUsize,
    ) -> Result<CheckpointHashes, CheckpointHeadersError> {
        let (take, last_height) =
            self.validate_checkpoint_range(start_height, count, checkpoint_height)?;
        let headers = self.collect_headers(start_height, take);
        assert!(!headers.is_empty());
        let checkpoint_height = checkpoint_height.get();
        let hash_count = checkpoint_height + 1;
        let mut hashes = Vec::with_capacity(hash_count);
        for height in 0..checkpoint_height {
            hashes.push(self.header_at(height + 1).prev.to_byte_array());
        }
        let checkpoint_hash = self.header_at(checkpoint_height).hash().to_byte_array();
        hashes.push(checkpoint_hash);
        assert_eq!(hashes.len(), hash_count);
        assert_eq!(hashes[checkpoint_height], checkpoint_hash);
        Ok(CheckpointHashes {
            headers,
            checkpoint_hash,
            last_height,
            hashes,
        })
    }

    pub(crate) fn block_read_plan_by_height(
        &self,
        height: usize,
    ) -> Result<BlockReadPlan, ReadStoredBlockError> {
        if height > self.connected_height() {
            return Err(ReadStoredBlockError::NotFound);
        }
        let hash = self.header_at(height).hash();
        self.block_read_plan(hash)
    }

    pub(crate) fn block_tx_index_lookup_plan(
        &self,
        block_hash: bitcoin_hashes::sha256d::Hash,
        target_txid: bitcoin_hashes::sha256d::Hash,
    ) -> Option<TxIndexLookupPlan> {
        let height = self.header_height(block_hash)?;
        let StoreState::Persistent(store) = &self.store else {
            return None;
        };
        let store = lock_header_store(store);
        let indexes = self.active_indexes(&store);
        if height > indexes.txpos?.min(indexes.txid?) {
            return None;
        }
        assert!(height <= self.connected_height());
        TxIndexLookupPlan::new(&store, target_txid).ok()
    }

    pub(crate) fn resolve_tx_candidates(
        &self,
        epoch: crate::storage::TxIndexReadEpoch,
        candidates: &[crate::storage::TxCandidatePos],
    ) -> Result<TxCandidatesResolution, ReadIndexError> {
        if self.is_commit_in_flight() {
            return Err(ReadIndexError::CommitInFlight);
        }
        let StoreState::Persistent(store) = &self.store else {
            return Ok(TxCandidatesResolution::Ready(Vec::new()));
        };
        let store = lock_header_store(store);
        if store.tx_index_read_epoch() != epoch {
            return Ok(TxCandidatesResolution::Stale);
        }
        let connected_height = self.connected_height();
        let txpos_count = store.txpos_count();
        let mut resolved = Vec::with_capacity(candidates.len());
        for &candidate in candidates {
            let (tx_num, pos) = match candidate {
                crate::storage::TxCandidatePos::Persisted { tx_num, pos } => (tx_num, pos),
                crate::storage::TxCandidatePos::Buffered { tx_num } => {
                    let pos = match store.buffered_tx_pos(tx_num) {
                        Ok(pos) => pos,
                        Err(crate::storage::ReadBlockError::Io(error)) => {
                            return Err(ReadIndexError::Index(crate::index::IndexError::new(
                                crate::index::IndexErrorKind::Storage(error),
                            )));
                        }
                        Err(crate::storage::ReadBlockError::Corrupt) => {
                            return Err(ReadIndexError::Index(crate::index::IndexError::new(
                                crate::index::IndexErrorKind::CorruptTxpos { tx_num },
                            )));
                        }
                    };
                    (tx_num, pos)
                }
            };
            let height = usize::try_from(pos.block_height).expect("block height fits in usize");
            assert!(height < txpos_count);
            if height > connected_height || store.is_height_pruned(height) {
                continue;
            }
            let header = self.header_at(height);
            let expected_hash = header.hash();
            let block_time = header.time;
            let confirmations = self.confirmations(height);
            let txpos_meta_plan = store.txpos_meta_read_plan(height);
            let block_source = match std::num::NonZeroUsize::new(height) {
                None => BlockReadSource::Genesis(self.network()),
                Some(height_nz) => {
                    if self.mode.is_snapshot_backed() {
                        if height_nz.get() > store.staged_blocks_height() {
                            continue;
                        }
                    } else {
                        assert_eq!(store.staged_blocks_height(), connected_height);
                    }
                    BlockReadSource::Stored(store.block_read_plan(height_nz))
                }
            };
            resolved.push(ResolvedTxCandidate {
                location: TxCandidateLocation {
                    tx_num,
                    pos,
                    expected_hash,
                },
                block_time,
                confirmations,
                txpos_meta_plan,
                block_source,
            });
        }
        Ok(TxCandidatesResolution::Ready(resolved))
    }

    pub(crate) fn lookup_transaction(
        &self,
        target_txid: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<crate::index::StoredTransaction>, crate::index::IndexError> {
        let StoreState::Persistent(store) = &self.store else {
            return Ok(None);
        };
        let store = lock_header_store(store);
        let Some(txpos_tip) = store.txpos_tip() else {
            return Ok(None);
        };
        if store.txid_tip().is_none() {
            return Ok(None);
        }
        let txid = target_txid.as_byte_array();
        let mut prefix = [0u8; crate::txindex::TXID_PREFIX_BYTES];
        prefix.copy_from_slice(&txid[..crate::txindex::TXID_PREFIX_BYTES]);
        let candidates = match store.find_txid_candidates(prefix) {
            Ok(candidates) => candidates,
            Err(crate::storage::ReadBlockError::Io(error)) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::Storage(error),
                ));
            }
            Err(crate::storage::ReadBlockError::Corrupt) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::CorruptTxid,
                ));
            }
        };
        for candidate in candidates {
            let tx_num = candidate.get();
            if tx_num >= txpos_tip.tx_count {
                continue;
            }
            let pos = match store.read_tx_pos(tx_num) {
                Ok(pos) => pos,
                Err(crate::storage::ReadBlockError::Io(error)) => {
                    return Err(crate::index::IndexError::new(
                        crate::index::IndexErrorKind::Storage(error),
                    ));
                }
                Err(crate::storage::ReadBlockError::Corrupt) => {
                    return Err(crate::index::IndexError::new(
                        crate::index::IndexErrorKind::CorruptTxpos { tx_num },
                    ));
                }
            };
            let height = usize::try_from(pos.block_height).expect("block height fits in usize");
            assert!(height < store.txpos_count());
            if height > self.connected_height() || store.is_height_pruned(height) {
                continue;
            }
            let expected_hash = self.header_at(height).hash();
            let store_ref = &*store;
            let block_source = match std::num::NonZeroUsize::new(height) {
                None => TxBlockBytesSource::Genesis(self.network()),
                Some(height_nz) => TxBlockBytesSource::Stored(move |offset, len| {
                    store_ref.read_block_part(height_nz, offset, len)
                }),
            };
            if let Some((stored, _)) = verify_tx_candidate(
                target_txid,
                TxCandidateLocation {
                    tx_num,
                    pos,
                    expected_hash,
                },
                || store.txpos_meta(height),
                block_source,
            )? {
                return Ok(Some(stored));
            }
        }
        Ok(None)
    }

    #[cfg(test)]
    pub(crate) fn lookup_script_hash(
        &self,
        target_script_hash: bitcoin_hashes::sha256::Hash,
        candidates_max: usize,
    ) -> Result<Vec<crate::index::StoredTransaction>, crate::index::IndexError> {
        let candidates_max = ElectrumCandidatesMax::new(candidates_max);
        let StoreState::Persistent(store) = &self.store else {
            return Ok(Vec::new());
        };
        let store = lock_header_store(store);
        let Some(txpos_tip) = store.txpos_tip() else {
            return Ok(Vec::new());
        };
        if store.electrum_tip().is_none() {
            return Ok(Vec::new());
        }
        let prefix = crate::txindex::script_hash_prefix(target_script_hash);
        let candidates = store
            .find_electrum_candidates(prefix, candidates_max.get())
            .map_err(|error| {
                map_candidate_lookup_error(
                    error,
                    CandidateLookupErrorMode::Electrum { candidates_max },
                )
            })?;
        let mut results = Vec::new();
        let mut block_prevouts: Option<BlockPrevoutScriptHashes> = None;
        for candidate in candidates {
            let tx_num = candidate.get();
            if tx_num >= txpos_tip.tx_count {
                continue;
            }
            let pos = match store.read_tx_pos(tx_num) {
                Ok(pos) => pos,
                Err(crate::storage::ReadBlockError::Io(error)) => {
                    return Err(crate::index::IndexError::new(
                        crate::index::IndexErrorKind::Storage(error),
                    ));
                }
                Err(crate::storage::ReadBlockError::Corrupt) => {
                    return Err(crate::index::IndexError::new(
                        crate::index::IndexErrorKind::CorruptTxpos { tx_num },
                    ));
                }
            };
            let height = usize::try_from(pos.block_height).expect("block height fits in usize");
            assert!(height < store.txpos_count());
            if height > self.connected_height() || store.is_height_pruned(height) {
                continue;
            }
            let expected_hash = self.header_at(height).hash();
            let store_ref = &*store;
            let block_source = match std::num::NonZeroUsize::new(height) {
                None => TxBlockBytesSource::Genesis(self.network()),
                Some(height_nz) => TxBlockBytesSource::Stored(move |offset, len| {
                    store_ref.read_block_part(height_nz, offset, len)
                }),
            };
            let Some((raw_tx, transaction)) = decode_tx_candidate(
                TxCandidateLocation {
                    tx_num,
                    pos,
                    expected_hash,
                },
                || store.txpos_meta(height),
                block_source,
            )?
            else {
                continue;
            };
            let tx = transaction.transaction();
            let mut matched = tx.outputs().iter().any(|output| {
                crate::txindex::script_hash(&output.script_pubkey) == target_script_hash
            });
            if !matched
                && tx.inputs().iter().any(|input| {
                    crate::transaction::NonNullOutPoint::new(input.previous_output).is_some()
                })
                && let Some(height_nz) = std::num::NonZeroUsize::new(height)
            {
                let prevouts = match block_prevouts.take() {
                    Some(prevouts) if prevouts.height == height_nz => prevouts,
                    _ => BlockPrevoutScriptHashes::load(store_ref, height_nz)?,
                };
                matched = tx.inputs().iter().any(|input| {
                    prevouts.script_hashes.get(&input.previous_output) == Some(&target_script_hash)
                });
                block_prevouts = Some(prevouts);
            }
            if matched {
                results.push(crate::index::StoredTransaction {
                    txid: transaction.txid(),
                    block_hash: expected_hash,
                    block_height: height,
                    bytes: raw_tx,
                });
            }
        }
        Ok(results)
    }

    pub(crate) fn prepare_restart_if_below(
        &mut self,
        work_min: crate::pow::Work,
    ) -> Result<Option<StoreCommit>, crate::storage::StorageError> {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        if self.work < work_min && self.blocks_connected > 0 {
            self.drop_unconnected_headers()?;
            assert_eq!(self.work, self.connected_work);
            return Ok(None);
        }
        if self.work < work_min && !self.mode.is_snapshot_backed() {
            assert_eq!(self.utxo.height(), 0);
            assert_eq!(self.blocks_connected, 0);
            let network = self.network();
            let genesis = network.genesis();
            let Some((genesis_hash, genesis_work)) = crate::pow::proven(&genesis, network) else {
                panic!("the genesis of {network:?} has no proof of work");
            };
            if !self.below_tip.is_empty()
                && let StoreState::Persistent(header_store) = &self.store
            {
                let plan = {
                    let mut guard = lock_header_store(header_store);
                    let plan = guard.prepare_commit(
                        0,
                        &self.below_tip,
                        &self.tip,
                        &[],
                        genesis_hash,
                        genesis_work,
                    )?;
                    guard.set_commit_in_flight(true);
                    plan
                };
                let header_store = self.store.take_for_commit();
                return Ok(Some(StoreCommit::new(
                    self.id,
                    CommitKind::Restart,
                    header_store,
                    plan,
                )));
            }
            self.reset_headers_to_genesis(genesis, genesis_hash, genesis_work);
            self.connected_work = genesis_work;
            self.truncate_connected_tx_counts(1);
            self.blocks_connected = 0;
            self.publish_snapshot();
        }
        Ok(None)
    }

    pub(crate) fn finish_restart(
        &mut self,
        completed: CompletedStoreCommit,
    ) -> Result<(), crate::storage::StorageError> {
        assert!(matches!(self.store, StoreState::CommitInFlight));
        assert_eq!(completed.chain_id, self.id);
        assert_eq!(completed.kind, CommitKind::Restart);
        let blocks_height = {
            let mut guard = lock_header_store(&completed.store);
            guard.set_commit_in_flight(false);
            guard.blocks_height()
        };
        match completed.result {
            Ok(()) => {
                assert_eq!(self.utxo.height(), 0);
                assert_eq!(self.blocks_connected, 0);
                assert_eq!(blocks_height, 0);
                let network = self.network();
                let genesis = network.genesis();
                let Some((genesis_hash, genesis_work)) = crate::pow::proven(&genesis, network)
                else {
                    panic!("the genesis of {network:?} has no proof of work");
                };
                self.reset_headers_to_genesis(genesis, genesis_hash, genesis_work);
                self.connected_work = genesis_work;
                self.truncate_connected_tx_counts(1);
                self.blocks_connected = 0;
                self.store = StoreState::Persistent(completed.store);
                self.publish_snapshot();
                assert!(self.below_tip.is_empty());
                Ok(())
            }
            Err(error) => {
                self.store = StoreState::Persistent(completed.store);
                self.publish_snapshot();
                Err(error)
            }
        }
    }

    fn prepare_extend(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
    ) -> Result<ChainStep<()>, ExtendError> {
        self.prepare_extend_headers(headers.into_vec(), clock)
    }

    fn prepare_extend_headers(
        &mut self,
        headers: Vec<crate::block::BlockHeader>,
        clock: u64,
    ) -> Result<ChainStep<()>, ExtendError> {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        let Some(first) = headers.first() else {
            return Ok(ChainStep::Done(()));
        };
        if self.is_block_invalid(first.prev) {
            return Err(ExtendError::Invalidated);
        }
        if first.prev != self.tip.hash() {
            return Err(ExtendError::NotOnTip);
        }
        self.prepare_extend_tip(headers, time_max(clock))
    }

    pub(crate) fn prepare_extend_on_locator(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<Option<ExtendStep>, ExtendError> {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        let Some(first) = headers.first() else {
            return Ok(Some(ExtendStep::Done(Extended::Kept)));
        };
        let tip_height = self.below_tip.len();
        let first_prev = first.prev;
        if self.is_block_invalid(first_prev) {
            return Err(ExtendError::Invalidated);
        }
        let Some(fork_height) =
            locator_heights(tip_height).find(|height| self.header_at(*height).hash() == first_prev)
        else {
            return Ok(None);
        };
        if fork_height == tip_height {
            let full = headers.is_full();
            return self
                .prepare_extend_tip(headers.into_vec(), time_max(clock))
                .map(|step| Some(step.into_extend_tip(full)));
        }
        assert!(fork_height < tip_height);
        let branch = self.branch_on_fork(fork_height);
        self.prepare_extend_above(branch, Batch::Answer(headers), clock, work_min)
            .map(Some)
    }

    pub(crate) fn prepare_extend_branch(
        &mut self,
        branch: Branch,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<ExtendStep, ExtendError> {
        self.prepare_extend_on_branch(branch, Batch::Answer(headers), clock, work_min)
    }

    pub(crate) fn prepare_extend_low_work_branch(
        &mut self,
        start: SyncStart,
        headers: Vec<crate::block::BlockHeader>,
        full: bool,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<ExtendStep, ExtendError> {
        assert!(!headers.is_empty());
        if let Some(first) = headers.first() {
            assert_eq!(first.prev, start.hash);
        }
        let branch = Branch {
            fork_height: start.height,
            above_fork: AboveFork::Empty {
                fork_hash: start.hash,
            },
            chain_work: start.chain_work,
        };
        self.prepare_extend_on_branch(branch, Batch::Released { headers, full }, clock, work_min)
    }

    fn prepare_extend_on_branch(
        &mut self,
        branch: Branch,
        batch: Batch,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<ExtendStep, ExtendError> {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        assert!(branch.fork_height < self.below_tip.len());
        let fork_hash = self.header_at(branch.fork_height).hash();
        match &branch.above_fork {
            AboveFork::Empty { fork_hash: hash } => assert_eq!(*hash, fork_hash),
            AboveFork::Headers { headers, .. } => {
                assert_eq!(headers.first().map(|first| first.prev), Some(fork_hash));
            }
        }
        assert_eq!(self.work, branch.chain_work);
        let branch_last = match &branch.above_fork {
            AboveFork::Empty { fork_hash } => *fork_hash,
            AboveFork::Headers { last_hash, .. } => *last_hash,
        };
        if let Some(first) = batch.headers().first()
            && first.prev != branch_last
        {
            return Err(ExtendError::NotOnBranch);
        }
        if batch.headers().is_empty() {
            return Ok(ExtendStep::Done(match branch.above_fork {
                AboveFork::Empty { .. } => Extended::Kept,
                AboveFork::Headers {
                    work, last_hash, ..
                } => Extended::KeptOver(self.branch_tip(
                    self.work_at(branch.fork_height),
                    work,
                    last_hash,
                )),
            }));
        }
        self.prepare_extend_above(branch, batch, clock, work_min)
    }

    fn prepare_extend_above(
        &mut self,
        branch: Branch,
        batch: Batch,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<ExtendStep, ExtendError> {
        let full = batch.is_full();
        let Branch {
            mut fork_height,
            above_fork,
            chain_work: _,
        } = branch;
        let tip_height = self.below_tip.len();
        assert!(!batch.headers().is_empty());
        assert!(fork_height < tip_height);
        let time_max = time_max(clock);

        let (branch_headers, work_branch_before, time_max_before, shared_count) = match above_fork {
            AboveFork::Headers {
                headers,
                work,
                last_hash: _,
                time_max: time_max_before,
            } => (headers, work, time_max_before, 0),
            AboveFork::Empty { fork_hash: _ } => {
                let ours = self.below_tip[fork_height + 1..]
                    .iter()
                    .chain(std::iter::once(&self.tip));
                let shared_count = batch
                    .headers()
                    .iter()
                    .zip(ours)
                    .take_while(|(theirs, ours)| theirs == ours)
                    .count();
                fork_height += shared_count;
                let rest = &batch.headers()[shared_count..];
                if fork_height == tip_height {
                    if !rest.is_empty() {
                        return self
                            .prepare_extend_tip(rest.to_vec(), time_max)
                            .map(|step| step.into_extend_tip(full));
                    }
                    return Ok(ExtendStep::Done(Extended::Tip { full }));
                }
                if rest.is_empty() {
                    if full {
                        let branch = self.branch_on_fork(fork_height);
                        return Ok(ExtendStep::Done(Extended::Branch(branch)));
                    }
                    return Ok(ExtendStep::Done(Extended::Kept));
                }
                (Vec::new(), crate::pow::Work::ZERO, time_max, shared_count)
            }
        };

        let branch_count = branch_headers.len();
        let mut headers = branch_headers;
        headers.extend_from_slice(&batch.headers()[shared_count..]);
        let mut work_cache = crate::pow::WorkCache::new(self.network());
        let (last_hash, work_batch) = self.check(
            fork_height,
            &headers,
            branch_count,
            time_max,
            &mut work_cache,
        )?;
        let work_branch = work_branch_before.saturating_add(work_batch);
        let work_stop = if self.work < work_min {
            assert!(matches!(batch, Batch::Released { .. }));
            assert!(self.work_at(fork_height).saturating_add(work_branch) >= work_min);
            work_branch
        } else {
            work_branch.saturating_add(self.branch_margin(work_min))
        };
        let mut work_above_fork = crate::pow::Work::ZERO;
        for height in fork_height + 1..=tip_height {
            let header_work = stored_work_cached(&mut work_cache, self.header_at(height));
            work_above_fork = work_above_fork.saturating_add(header_work);
            if work_above_fork > work_stop {
                assert_eq!(branch_count, 0);
                return Ok(ExtendStep::Done(match (full, shared_count) {
                    (false, _) => {
                        let work_at_fork_max = self.work.minus(work_above_fork);
                        Extended::KeptOver(self.branch_tip(
                            work_at_fork_max,
                            work_branch,
                            last_hash,
                        ))
                    }
                    (true, 0) => match batch {
                        Batch::Answer(answer) => Extended::BelowMargin {
                            start: self.sync_start(fork_height),
                            branch_work_min: self.branch_work_min(work_min),
                            headers: answer,
                        },
                        Batch::Released { .. } => {
                            panic!("a low-work sync of a branch ended below the margin")
                        }
                    },
                    (true, _) => Extended::Branch(self.branch_on_fork(fork_height)),
                }));
            }
        }
        assert!(work_above_fork > crate::pow::Work::ZERO);
        let time_max = time_max.max(time_max_before);
        let work_at_fork = self.work.minus(work_above_fork);
        let precious_wins_tie = work_branch == work_above_fork
            && self.precious_block.is_some_and(|precious| {
                self.tip.hash() != precious
                    && (last_hash == precious
                        || headers.iter().any(|header| header.hash() == precious))
            });
        if work_branch < work_above_fork || (work_branch == work_above_fork && !precious_wins_tie) {
            if full {
                return Ok(ExtendStep::Done(Extended::Branch(Branch {
                    fork_height,
                    above_fork: AboveFork::Headers {
                        headers,
                        work: work_branch,
                        last_hash,
                        time_max,
                    },
                    chain_work: self.work,
                })));
            }
            return Ok(ExtendStep::Done(Extended::KeptOver(self.branch_tip(
                work_at_fork,
                work_branch,
                last_hash,
            ))));
        }

        let new_work = work_at_fork.saturating_add(work_branch);
        let count = headers.len();
        let expected_len = fork_height + count;
        if let Some(store) = self.shared_store() {
            let (action, checkpoint) = self
                .plan_persistent_reorg(fork_height)
                .map_err(|error| ExtendError::Storage(error.into_storage(&self.mode)))?;

            let validated = ValidatedReorg {
                fork_height,
                work_at_fork,
                headers,
                time_max,
                new_work,
                last_hash,
                expected_len,
                action,
            };
            let plan = {
                let mut guard = lock_header_store(&store);
                match guard.prepare_commit_with_utxo(
                    fork_height,
                    &self.below_tip,
                    &self.tip,
                    &validated.headers,
                    last_hash,
                    new_work,
                    checkpoint,
                ) {
                    Ok(plan) => {
                        guard.set_commit_in_flight(true);
                        plan
                    }
                    Err(error) => {
                        drop(guard);
                        if matches!(
                            validated.action,
                            ReorgAction::ResetToGenesis { .. }
                                | ReorgAction::FlushBelowCommitted { .. }
                        ) && let Some(forest) = self.utxo.forest_mut()
                        {
                            forest.mark_needs_recovery();
                        }
                        return Err(ExtendError::Storage(error));
                    }
                }
            };
            let store = self.store.take_for_commit();
            return Ok(ExtendStep::Pending(
                PendingCommitToken {
                    chain_id: self.id,
                    update: Box::new(ValidatedUpdate::Reorg(validated)),
                    outcome: CommittedExtended::Reorged { full, fork_height },
                },
                StoreCommit::new(self.id, CommitKind::Headers, store, plan),
            ));
        }

        if let ChainStateMode::SnapshotBacked {
            snapshot_height, ..
        } = &self.mode
            && fork_height < snapshot_height.get()
        {
            let io = std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "cannot reorg below assumeutxo snapshot base height",
            );
            return Err(ExtendError::Storage(crate::storage::StorageError::from_io(
                self.mode.active_grid_file(),
                crate::storage::Operation::Read,
                &io,
            )));
        }
        let validated = ValidatedReorg {
            fork_height,
            work_at_fork,
            headers,
            time_max,
            new_work,
            last_hash,
            expected_len,
            action: ReorgAction::Memory,
        };
        let should_compact_after_reorg =
            self.apply_validated(ValidatedUpdate::Reorg(validated), &mut work_cache);
        assert!(!should_compact_after_reorg);
        Ok(ExtendStep::Done(Extended::Reorged { full, fork_height }))
    }

    fn prepare_extend_tip(
        &mut self,
        headers: Vec<crate::block::BlockHeader>,
        time_max: u64,
    ) -> Result<ChainStep<()>, ExtendError> {
        let tip_height = self.below_tip.len();
        let count = headers.len();
        let mut work_cache = crate::pow::WorkCache::new(self.network());
        let (last_hash, work_batch) =
            self.check(tip_height, &headers, 0, time_max, &mut work_cache)?;
        let new_work = self.work.saturating_add(work_batch);
        let validated = ValidatedTip {
            headers,
            time_max,
            new_work,
            last_hash,
            expected_len: tip_height + count,
        };
        match &self.store {
            StoreState::Persistent(store) => {
                let plan = {
                    let mut guard = lock_header_store(store);
                    let plan = guard
                        .prepare_commit(
                            tip_height,
                            &self.below_tip,
                            &self.tip,
                            &validated.headers,
                            last_hash,
                            new_work,
                        )
                        .map_err(ExtendError::Storage)?;
                    guard.set_commit_in_flight(true);
                    plan
                };
                let store = self.store.take_for_commit();
                Ok(ChainStep::Pending(
                    PendingCommitToken {
                        chain_id: self.id,
                        update: Box::new(ValidatedUpdate::Tip(validated)),
                        outcome: (),
                    },
                    StoreCommit::new(self.id, CommitKind::Headers, store, plan),
                ))
            }
            StoreState::Memory => {
                self.apply_validated(ValidatedUpdate::Tip(validated), &mut work_cache);
                Ok(ChainStep::Done(()))
            }
            StoreState::CommitInFlight => {
                unreachable!("storage commit state checked at entry")
            }
        }
    }

    pub(crate) fn finish_header_commit<T>(
        &mut self,
        token: PendingCommitToken<T>,
        completed: CompletedStoreCommit,
    ) -> Result<T, ExtendError> {
        assert!(matches!(self.store, StoreState::CommitInFlight));
        assert_eq!(token.chain_id, self.id);
        assert_eq!(completed.chain_id, self.id);
        assert_eq!(completed.kind, CommitKind::Headers);
        assert!(self.can_change());
        lock_header_store(&completed.store).set_commit_in_flight(false);
        self.store = StoreState::Persistent(completed.store);
        if let Err(error) = completed.result {
            if matches!(
                *token.update,
                ValidatedUpdate::Reorg(ValidatedReorg {
                    action: ReorgAction::ResetToGenesis { .. }
                        | ReorgAction::FlushBelowCommitted { .. },
                    ..
                })
            ) && let Some(forest) = self.utxo.forest_mut()
            {
                forest.mark_needs_recovery();
            }
            self.publish_snapshot();
            return Err(ExtendError::Storage(error));
        }
        let is_tip = matches!(*token.update, ValidatedUpdate::Tip(_));
        let mut work_cache = crate::pow::WorkCache::new(self.network());
        let should_compact_after_reorg = self.apply_validated(*token.update, &mut work_cache);
        if is_tip {
            self.publish_snapshot();
        }
        if should_compact_after_reorg {
            self.utxo_io = UtxoIo::CompactionReady;
        }
        Ok(token.outcome)
    }

    fn apply_validated(
        &mut self,
        update: ValidatedUpdate,
        work_cache: &mut crate::pow::WorkCache,
    ) -> bool {
        match update {
            ValidatedUpdate::Tip(validated) => {
                self.extend_store(
                    &validated.headers,
                    validated.last_hash,
                    validated.time_max,
                    validated.new_work,
                    work_cache,
                );
                assert_eq!(self.tip.hash(), validated.last_hash);
                assert_eq!(self.below_tip.len(), validated.expected_len);
                false
            }
            ValidatedUpdate::Reorg(validated) => {
                let connected_before = self.utxo.height();
                let was_initial_download = self.zmq_sender.as_ref().is_some_and(|sender| {
                    let best_block = self.header_at(connected_before);
                    is_initial_download(
                        self.connected_work,
                        self.work_min,
                        best_block.time,
                        sender.clock(),
                    )
                });
                let mut should_compact_after_reorg = false;
                match validated.action {
                    ReorgAction::Memory => {
                        self.disconnect_to(validated.fork_height);
                    }
                    ReorgAction::None => {}
                    ReorgAction::ToCommitted {
                        committed_coins,
                        committed_next_out,
                        #[cfg(any(test, fuzzing))]
                        bitset_reorg,
                    } => {
                        self.utxo.clear_forest_nursery();
                        let fork_hash = self.header_at(validated.fork_height).hash();
                        self.utxo.set_tip_after_reorg(
                            validated.fork_height,
                            fork_hash,
                            committed_coins,
                            committed_next_out,
                            #[cfg(any(test, fuzzing))]
                            bitset_reorg,
                        );
                        self.connected_work = validated.work_at_fork;
                        self.restore_committed_tx_counts(validated.fork_height);
                    }
                    ReorgAction::Staged { steps } => {
                        self.apply_staged_disconnects(&steps);
                    }
                    ReorgAction::ResetToGenesis { prepared_reset } => {
                        if let Some(reset) = prepared_reset
                            && let Some(forest) = self.utxo.forest_mut()
                        {
                            forest.finish_reset_empty(*reset);
                        } else {
                            self.utxo.clear_forest_nursery();
                        }
                        let genesis_hash = self.network().genesis().hash();
                        self.utxo.set_tip_after_reorg(
                            0,
                            genesis_hash,
                            0,
                            0,
                            #[cfg(any(test, fuzzing))]
                            crate::utxo::BitsetReorg::ResetToGenesis,
                        );
                        self.connected_work = self.work_at(0);
                        self.truncate_connected_tx_counts(1);
                    }
                    ReorgAction::FlushBelowCommitted {
                        prepared_flush,
                        new_coins_count,
                        new_next_out_num,
                        disconnected_work,
                        #[cfg(any(test, fuzzing))]
                        bitset_reorg,
                    } => {
                        if let Some(flush) = prepared_flush
                            && let Some(forest) = self.utxo.forest_mut()
                        {
                            let TimedForestFlush { prepared, elapsed } = *flush;
                            let (flushes, flush_bytes) = forest.finish_flush(prepared);
                            self.utxo.record_flush(flushes, flush_bytes, elapsed);
                        } else {
                            self.utxo.clear_forest_nursery();
                        }
                        assert!(self.utxo.nursery().is_empty());
                        let fork_hash = self.header_at(validated.fork_height).hash();
                        self.utxo.set_tip_after_reorg(
                            validated.fork_height,
                            fork_hash,
                            new_coins_count,
                            new_next_out_num,
                            #[cfg(any(test, fuzzing))]
                            bitset_reorg,
                        );
                        self.connected_work = self.connected_work.minus(disconnected_work);
                        self.restore_committed_tx_counts(validated.fork_height);
                        should_compact_after_reorg = true;
                    }
                }
                match &self.store {
                    StoreState::Persistent(store) => {
                        if self.mode.is_snapshot_backed() {
                            if let Some(undo) = lock_header_store(store).staged_snapshot_undo() {
                                assert_eq!(self.utxo.height() as u64, undo.height.get());
                                assert_eq!(self.utxo.next_out_num(), undo.next_out_num);
                            }
                        } else {
                            let guard = lock_header_store(store);
                            assert_eq!(self.utxo.height(), guard.staged_blocks_height());
                            assert_eq!(self.utxo.next_out_num(), guard.staged_next_out_num());
                        }
                    }
                    StoreState::Memory => {}
                    StoreState::CommitInFlight => {
                        unreachable!("apply_validated runs after commit finishes")
                    }
                }
                assert_eq!(
                    self.utxo.best_block(),
                    self.header_at(self.utxo.height()).hash()
                );
                let connected_after = self.utxo.height();
                assert!(connected_after <= connected_before);
                let should_publish_disconnects = connected_after < connected_before
                    && self.zmq_sender.as_mut().is_some_and(|sender| {
                        sender.wants_sequence_publication(was_initial_download)
                    });
                let disconnected_hashes: Vec<_> = if should_publish_disconnects {
                    ((connected_after + 1)..=connected_before)
                        .rev()
                        .map(|height| self.header_at(height).hash())
                        .collect()
                } else {
                    Vec::new()
                };
                self.truncate_headers_to(validated.fork_height);
                assert_eq!(self.work, validated.work_at_fork);
                self.extend_store(
                    &validated.headers,
                    validated.last_hash,
                    validated.time_max,
                    validated.new_work,
                    work_cache,
                );
                assert_eq!(self.tip.hash(), validated.last_hash);
                assert_eq!(self.below_tip.len(), validated.expected_len);
                assert_eq!(self.header_heights.len(), self.below_tip.len() + 1);
                assert_eq!(
                    self.utxo.best_block(),
                    self.header_at(self.utxo.height()).hash()
                );
                self.publish_snapshot();
                if !disconnected_hashes.is_empty() {
                    self.publish_zmq_block_disconnects(&disconnected_hashes, was_initial_download);
                }
                should_compact_after_reorg
            }
        }
    }

    fn branch_margin(&self, work_min: crate::pow::Work) -> crate::pow::Work {
        assert!(self.work >= work_min);
        let tip_work = self.stored_work(&self.tip);
        let behind_tip = (0..BRANCH_TIP_HEADERS_BEHIND_MAX)
            .fold(crate::pow::Work::ZERO, |sum, _| {
                sum.saturating_add(tip_work)
            });
        behind_tip.min(self.work.minus(work_min))
    }

    fn branch_work_min(&self, work_min: crate::pow::Work) -> crate::pow::Work {
        let branch_work_min = self.work.minus(self.branch_margin(work_min));
        assert!(branch_work_min >= work_min);
        branch_work_min
    }

    pub(crate) fn sync_start_on_tip(&self) -> SyncStart {
        self.sync_start(self.below_tip.len())
    }

    fn work_at(&self, height: usize) -> crate::pow::Work {
        assert_eq!(self.below_tip_work.len(), self.below_tip.len());
        let work = if let Some(&work) = self.below_tip_work.get(height) {
            work
        } else {
            assert_eq!(height, self.below_tip.len());
            self.work
        };
        assert!(work > crate::pow::Work::ZERO);
        assert!(work <= self.work);
        work
    }

    fn header_work_and_height(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<(crate::pow::Work, usize)> {
        let height = self.header_height(hash)?;
        Some((self.work_at(height), height))
    }

    fn sync_start(&self, height: usize) -> SyncStart {
        let header = self.header_at(height);
        let ancestors = Ancestors {
            below_tip: &self.below_tip[..height],
            tip: header,
            batch: &[],
        };
        SyncStart {
            network: self.network(),
            height,
            hash: header.hash(),
            bits: header.bits,
            work: self.work_at(height),
            median_time_past: ancestors.median_time_past(),
            chain_work: self.work,
        }
    }

    fn branch_tip(
        &self,
        work_at_fork: crate::pow::Work,
        work_branch: crate::pow::Work,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> BranchTip {
        assert!(work_at_fork <= self.work);
        let work_max = work_at_fork.saturating_add(work_branch);
        assert!(work_max <= self.work);
        BranchTip {
            hash,
            work_max,
            ours_height: self.below_tip.len(),
            ours_hash: self.tip.hash(),
        }
    }

    pub(crate) fn branch_tip_current(&self, tip: BranchTip) -> Option<BranchTip> {
        self.has_ours(tip).then_some(tip)
    }

    fn has_ours(&self, tip: BranchTip) -> bool {
        tip.ours_height <= self.below_tip.len()
            && self.header_at(tip.ours_height).hash() == tip.ours_hash
    }

    pub(crate) fn extend_branch_tip(
        &self,
        tip: BranchTip,
        headers: &crate::protocol::Headers,
    ) -> Result<Announced, ExtendError> {
        assert!(self.has_ours(tip));
        assert!(tip.work_max <= self.work);
        assert_ne!(tip.hash, self.tip.hash());
        if self.is_block_invalid(tip.hash) {
            return Err(ExtendError::Invalidated);
        }
        let mut work_cache = crate::pow::WorkCache::new(self.network());
        let (hash, work_max) = headers.as_slice().iter().try_fold(
            (tip.hash, tip.work_max),
            |(hash, work_max), header| {
                if header.prev != hash {
                    return Err(ExtendError::NotContinuous);
                }
                let (hash, work) = work_cache.proven(header).ok_or(ExtendError::ProofOfWork)?;
                if self.is_block_invalid(hash) {
                    return Err(ExtendError::Invalidated);
                }
                Ok((hash, work_max.saturating_add(work)))
            },
        )?;
        if headers.is_full() || work_max > self.work {
            return Ok(Announced::Ask);
        }
        Ok(Announced::Kept(BranchTip {
            hash,
            work_max,
            ours_height: self.below_tip.len(),
            ours_hash: self.tip.hash(),
        }))
    }

    fn branch_on_fork(&self, fork_height: usize) -> Branch {
        assert!(fork_height < self.below_tip.len());
        Branch {
            fork_height,
            above_fork: AboveFork::Empty {
                fork_hash: self.header_at(fork_height).hash(),
            },
            chain_work: self.work,
        }
    }

    pub(crate) fn locator(&self) -> Vec<bitcoin_hashes::sha256d::Hash> {
        let locator: Vec<_> = locator_heights(self.below_tip.len())
            .map(|height| self.header_at(height).hash())
            .collect();
        assert!(locator.len() <= crate::protocol::LOCATOR_HASHES_COUNT_MAX);
        assert_eq!(locator.last(), Some(&self.network().genesis().hash()));
        locator
    }

    fn check(
        &self,
        base_height: usize,
        headers: &[crate::block::BlockHeader],
        from: usize,
        time_max: u64,
        work_cache: &mut crate::pow::WorkCache,
    ) -> Result<(bitcoin_hashes::sha256d::Hash, crate::pow::Work), ExtendError> {
        let network = self.network();
        let base = self.header_at(base_height);
        let below_base = &self.below_tip[..base_height];
        assert!(from < headers.len());
        let below_batch = match from.checked_sub(1) {
            Some(index) => &headers[index],
            None => base,
        };
        let mut prev = below_batch.hash();
        if self.has_invalidated_blocks() {
            if self.is_block_invalid(prev) {
                return Err(ExtendError::Invalidated);
            }
            for header in &headers[..from] {
                if self.is_block_invalid(header.hash()) {
                    return Err(ExtendError::Invalidated);
                }
            }
        }
        let mut work = crate::pow::Work::ZERO;
        for (index, header) in headers.iter().enumerate().skip(from) {
            if header.prev != prev {
                return Err(ExtendError::NotContinuous);
            }
            let (hash, header_work) = work_cache.proven(header).ok_or(ExtendError::ProofOfWork)?;
            if self.is_block_invalid(hash) {
                return Err(ExtendError::Invalidated);
            }
            prev = hash;
            work = work.saturating_add(header_work);
            let ancestors = Ancestors {
                below_tip: below_base,
                tip: base,
                batch: &headers[..index],
            };
            if crate::pow::required_bits(network, ancestors, header.time) != Some(header.bits) {
                return Err(ExtendError::WrongBits);
            }
            if header.time <= ancestors.median_time_past() {
                return Err(ExtendError::TimeTooOld);
            }
            if header.time < crate::pow::timewarp_time_min(network, ancestors) {
                return Err(ExtendError::TimeTimewarpAttack);
            }
            if u64::from(header.time) > time_max {
                return Err(ExtendError::TimeTooNew);
            }
            if header.version < network.version_min(ancestors.height_above()) {
                return Err(ExtendError::VersionTooLow);
            }
        }
        assert!(work > crate::pow::Work::ZERO);
        Ok((prev, work))
    }

    fn header_at(&self, height: usize) -> &crate::block::BlockHeader {
        header_at(&self.below_tip, &self.tip, height)
    }

    fn header_height(&self, hash: bitcoin_hashes::sha256d::Hash) -> Option<usize> {
        let &height = self.header_heights.get(&hash)?;
        assert!(height <= self.below_tip.len());
        assert_eq!(self.header_at(height).hash(), hash);
        Some(height)
    }

    fn reset_headers_to_genesis(
        &mut self,
        genesis: crate::block::BlockHeader,
        genesis_hash: bitcoin_hashes::sha256d::Hash,
        genesis_work: crate::pow::Work,
    ) {
        assert_eq!(genesis.hash(), genesis_hash);
        assert_eq!(self.stored_work(&genesis), genesis_work);
        self.below_tip.clear();
        self.below_tip_work.clear();
        self.tip = genesis;
        self.work = genesis_work;
        self.header_heights.clear();
        assert_eq!(self.header_heights.insert(genesis_hash, 0), None);
        assert!(self.below_tip.is_empty());
        assert!(self.below_tip_work.is_empty());
        assert_eq!(self.header_heights.len(), 1);
        assert_eq!(self.work, genesis_work);
    }

    fn truncate_headers_to(&mut self, fork_height: usize) {
        assert!(fork_height < self.below_tip.len());
        assert_eq!(self.below_tip_work.len(), self.below_tip.len());
        assert_eq!(self.header_heights.len(), self.below_tip.len() + 1);
        assert_eq!(
            self.header_heights.remove(&self.tip.hash()),
            Some(self.below_tip.len())
        );
        for (offset, header) in self.below_tip[fork_height + 1..].iter().enumerate() {
            assert_eq!(
                self.header_heights.remove(&header.hash()),
                Some(fork_height + 1 + offset)
            );
        }
        let work_before = self.work;
        self.tip = self.below_tip[fork_height];
        self.work = self.below_tip_work[fork_height];
        self.below_tip.truncate(fork_height);
        self.below_tip_work.truncate(fork_height);
        assert!(self.work > crate::pow::Work::ZERO);
        assert!(self.work <= work_before);
        assert_eq!(self.below_tip_work.len(), self.below_tip.len());
        assert_eq!(self.header_heights.len(), self.below_tip.len() + 1);
        assert_eq!(
            self.header_heights.get(&self.tip.hash()),
            Some(&fork_height)
        );
    }

    fn stored_work(&self, header: &crate::block::BlockHeader) -> crate::pow::Work {
        header_work(header, self.network())
    }

    fn extend_store(
        &mut self,
        headers: &[crate::block::BlockHeader],
        last_hash: bitcoin_hashes::sha256d::Hash,
        time_max: u64,
        work: crate::pow::Work,
        work_cache: &mut crate::pow::WorkCache,
    ) {
        let network = self.network();
        let headers_count = headers.len();
        assert!(headers_count > 0);
        assert!(work > self.work);
        assert_eq!(self.below_tip_work.len(), self.below_tip.len());
        let index_len_before = self.header_heights.len();
        self.below_tip.reserve(headers_count);
        self.below_tip_work.reserve(headers_count);
        self.header_heights.reserve(headers_count);
        let mut stored_work = self.work;
        let genesis_time = network.genesis().time;
        for (index, &header) in headers.iter().enumerate() {
            self.below_tip
                .push(std::mem::replace(&mut self.tip, header));
            self.below_tip_work.push(stored_work);
            let tip_height = std::num::NonZeroUsize::new(self.below_tip.len())
                .expect("pushed header makes height nonzero");
            let tip_hash = headers.get(index + 1).map_or(last_hash, |next| next.prev);
            assert_eq!(self.header_heights.insert(tip_hash, tip_height.get()), None);
            stored_work = stored_work.saturating_add(stored_work_cached(work_cache, &self.tip));
            assert!(self.tip.time > genesis_time);
            assert!(u64::from(self.tip.time) <= time_max);
            assert!(self.tip.version >= network.version_min(self.below_tip.len()));
            assert!(
                self.tip.time >= crate::pow::timewarp_time_min(network, self.ancestors_of_tip())
            );
        }
        assert_eq!(stored_work, work);
        self.work = work;
        assert_eq!(self.below_tip_work.len(), self.below_tip.len());
        assert_eq!(self.header_heights.len(), index_len_before + headers_count);
        let ancestors = self.ancestors_of_tip();
        assert_eq!(self.tip.prev, ancestors.tip.hash());
        assert!(crate::pow::proven(&self.tip, network).is_some());
        assert_eq!(
            crate::pow::required_bits(network, ancestors, self.tip.time),
            Some(self.tip.bits)
        );
        assert!(self.tip.time > ancestors.median_time_past());
    }

    fn ancestors_of_tip(&self) -> Ancestors<'_> {
        assert!(!self.below_tip.is_empty());
        let last_index = self.below_tip.len() - 1;
        Ancestors {
            below_tip: &self.below_tip[..last_index],
            tip: &self.below_tip[last_index],
            batch: &[],
        }
    }

    pub(crate) fn network(&self) -> crate::chainparams::Network {
        self.utxo.network()
    }

    pub(crate) fn block_position(&self, height: std::num::NonZeroUsize) -> Option<BlockPosition> {
        block_position_from_headers(self.network(), &self.below_tip, &self.tip, height)
    }

    pub(crate) fn block_position_by_hash(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<BlockPosition> {
        let height = self.header_height(hash)?;
        let height_nz = std::num::NonZeroUsize::new(height)?;
        self.block_position(height_nz)
    }

    pub(crate) fn invalidation_epoch(&self) -> u64 {
        self.invalidation_epoch
    }

    pub(crate) fn id(&self) -> ChainId {
        self.id
    }

    pub(crate) fn connected_height(&self) -> usize {
        let height = self.utxo.height();
        assert!(height <= self.below_tip.len());
        assert_eq!(self.utxo.best_block(), self.header_at(height).hash());
        height
    }

    pub(crate) fn utxo_summary(&self) -> crate::utxo::UtxoSummary {
        let summary = self.utxo.summary();
        assert!(summary.height() <= self.below_tip.len());
        summary
    }

    pub(crate) fn forest_metrics(&self) -> crate::utxo::UtxoForestMetrics {
        self.utxo.forest_metrics()
    }

    pub(crate) fn connected_tx_total(&self) -> u64 {
        self.connected_tx_total
    }

    fn tx_count_through(&self, height: usize) -> Option<u64> {
        let connected_height = self.connected_height();
        assert!(height <= connected_height);
        if height == connected_height {
            return Some(self.connected_tx_total);
        }
        let tx_counts = self.connected_tx_counts.get(..=height)?;
        Some(
            tx_counts
                .iter()
                .map(|tx_count| u64::from(tx_count.get()))
                .sum(),
        )
    }

    pub(crate) fn chain_tx_stats(
        &self,
        block_hash: Option<bitcoin_hashes::sha256d::Hash>,
        blocks_count: Option<i32>,
    ) -> Result<ChainTxStats, ChainTxStatsError> {
        const WINDOW_BLOCKS_DEFAULT: usize = 30 * 24 * 60 * 60 / 600;
        const { assert!(WINDOW_BLOCKS_DEFAULT == 4_320) };
        let connected_height = self.connected_height();
        let final_height = match block_hash {
            None => connected_height,
            Some(hash) => self
                .header_height(hash)
                .ok_or(ChainTxStatsError::BlockNotFound)?,
        };
        if final_height > connected_height {
            return Err(ChainTxStatsError::NotInMainChain);
        }
        let blocks_count = match blocks_count {
            None => WINDOW_BLOCKS_DEFAULT.min(final_height.saturating_sub(1)),
            Some(blocks_count) => usize::try_from(blocks_count)
                .ok()
                .filter(|&count| count == 0 || count < final_height)
                .ok_or(ChainTxStatsError::InvalidBlockCount)?,
        };
        let tx_count = self.tx_count_through(final_height);
        let window = std::num::NonZeroUsize::new(blocks_count).map(|blocks_count| {
            assert!(blocks_count.get() < final_height);
            let start_height = final_height - blocks_count.get();
            let start_tx_count = self.tx_count_through(start_height);
            ChainTxWindow {
                blocks_count,
                interval_seconds: i64::from(self.median_time_past(final_height))
                    - i64::from(self.median_time_past(start_height)),
                tx_count: tx_count
                    .zip(start_tx_count)
                    .and_then(|(end, start)| end.checked_sub(start)),
            }
        });
        let header = self.header_at(final_height);
        Ok(ChainTxStats {
            time: header.time,
            tx_count,
            final_hash: header.hash(),
            final_height,
            window,
        })
    }

    pub(crate) fn deployment_info(
        &self,
        block_hash: Option<bitcoin_hashes::sha256d::Hash>,
    ) -> Option<DeploymentInfo> {
        let height = match block_hash {
            None => self.connected_height(),
            Some(hash) => self.header_height(hash)?,
        };
        let signalled = self
            .network()
            .signalled_deployments()
            .into_iter()
            .map(|deployment| (deployment, deployment.status(self, height)))
            .collect();
        Some(DeploymentInfo {
            hash: self.header_at(height).hash(),
            height,
            signalled,
        })
    }

    pub(crate) fn utxo_scan(
        &self,
        stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<crate::utxo::UtxoScan, ReadUtxoError> {
        if self.is_commit_in_flight() {
            return Err(ReadUtxoError::CommitInFlight);
        }
        Ok(self.utxo.scan(
            self.store
                .utxo_grid_reader_for(self.mode.active_grid_slot()),
            stop,
        )?)
    }

    pub(crate) fn hints_scan(
        &self,
        stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<HintsScan, HintsScanError> {
        let store_ref = match &self.store {
            StoreState::CommitInFlight => {
                return Err(HintsScanError::ReadUtxo(ReadUtxoError::CommitInFlight));
            }
            StoreState::Memory => None,
            StoreState::Persistent(store) => Some(store),
        };
        match &self.mode {
            ChainStateMode::Standard => {}
            ChainStateMode::SnapshotBacked {
                background: Some(_),
                ..
            } => return Err(HintsScanError::SnapshotValidationIncomplete),
            ChainStateMode::SnapshotBacked {
                background: None, ..
            } => return Err(HintsScanError::SnapshotBackedUnsupported),
        }
        let connected = self.connected_height();
        crate::swiftsync::check_hintsfile_height(connected).map_err(HintsScanError::Hintsfile)?;
        let block_ranges = match store_ref {
            None => {
                let ranges = self
                    .utxo
                    .nursery_out_ranges()
                    .expect("in-memory chain uses NurseryOnly backend");
                assert_eq!(ranges.len(), connected);
                crate::utxo::BlockOutRangeSource::InMemory(ranges)
            }
            Some(store) => {
                let store = lock_header_store(store);
                if store.needs_recovery() {
                    return Err(HintsScanError::ReadUtxo(ReadUtxoError::Storage(
                        crate::storage::StorageError::needs_recovery(),
                    )));
                }
                assert_eq!(store.staged_blocks_height(), connected);
                assert_eq!(store.staged_next_out_num(), self.utxo.next_out_num());
                crate::utxo::BlockOutRangeSource::Persistent(store.block_out_range_scan(connected))
            }
        };
        let utxo = self.utxo_scan(stop).map_err(HintsScanError::ReadUtxo)?;
        assert_eq!(block_ranges.stop_height(), connected);
        Ok(HintsScan {
            network: self.network(),
            utxo,
            block_ranges,
        })
    }

    pub(crate) fn hints_scan_version(&self) -> HintsScanVersion {
        let reorg_epoch = match &self.store {
            StoreState::Persistent(store) => Some(lock_header_store(store).reorg_epoch()),
            StoreState::Memory | StoreState::CommitInFlight => None,
        };
        HintsScanVersion {
            forest: self.forest_version(),
            reorg_epoch,
        }
    }

    pub(crate) fn chain_states(&self, clock: u64) -> ChainStatesInfo {
        let headers = self.below_tip.len();
        let network = self.network();
        let build_info = |utxo: &crate::utxo::UtxoSet,
                          tx_total: u64,
                          snapshot_blockhash: Option<bitcoin_hashes::sha256d::Hash>,
                          validated: bool|
         -> ChainStateInfo {
            let blocks = utxo.height();
            let header = *self.header_at(blocks);
            let Some(target) = crate::pow::target_bytes(header.bits, network) else {
                unreachable!("a header of the chain has bits with no target");
            };
            let difficulty = crate::pow::difficulty(header.bits);
            let progress = verification_progress(
                network.chain_tx_data(),
                tx_total,
                header.time,
                headers.saturating_sub(blocks),
                clock,
            );
            ChainStateInfo {
                blocks,
                best_block_hash: header.hash(),
                bits: header.bits,
                target,
                difficulty,
                verification_progress: progress,
                coins_tip_cache_bytes: utxo.coins_tip_cache_bytes(),
                snapshot_blockhash,
                validated,
            }
        };
        let background = self.mode.background();
        let mut chainstates = Vec::with_capacity(if background.is_some() { 2 } else { 1 });
        if let Some(bg) = background {
            chainstates.push(build_info(&bg.utxo, bg.tx_total.get(), None, true));
            chainstates.push(build_info(
                &self.utxo,
                self.connected_tx_total,
                Some(bg.snapshot_block_hash),
                false,
            ));
        } else {
            chainstates.push(build_info(&self.utxo, self.connected_tx_total, None, true));
        }
        ChainStatesInfo {
            headers,
            chainstates,
        }
    }

    #[cfg(test)]
    pub(crate) fn load_utxo_snapshot(
        &mut self,
        path: &std::path::Path,
    ) -> Result<LoadTxOutSetInfo, LoadSnapshotError> {
        if self.is_commit_in_flight() {
            return Err(LoadSnapshotError::CommitInFlight);
        }
        if self.mode.is_snapshot_backed() {
            return Err(LoadSnapshotError::SnapshotAlreadyActive);
        }
        let file = SnapshotFile::open(path).map_err(LoadSnapshotError::Io)?;
        self.load_utxo_snapshot_file(path, file)
    }

    pub(crate) fn load_utxo_snapshot_file(
        &mut self,
        path: &std::path::Path,
        file: SnapshotFile,
    ) -> Result<LoadTxOutSetInfo, LoadSnapshotError> {
        if self.is_commit_in_flight() || self.is_swiftsync_active() {
            return Err(LoadSnapshotError::CommitInFlight);
        }
        if self.mode.is_snapshot_backed() {
            return Err(LoadSnapshotError::SnapshotAlreadyActive);
        }
        let reader = std::io::BufReader::with_capacity(64 * 1024, file.into_file());
        let mut snapshot_reader = crate::swiftsync::SnapshotFileReader::open(reader)
            .map_err(LoadSnapshotError::Snapshot)?;
        let header = snapshot_reader.header();
        let network = self.network();
        if header.network() != network {
            return Err(LoadSnapshotError::NetworkMismatch {
                expected: network,
                found: header.network(),
            });
        }
        let base_hash = header.base_blockhash();
        let Some(&snapshot_height) = self.header_heights.get(&base_hash) else {
            return Err(LoadSnapshotError::BlockNotInHeaderChain(base_hash));
        };
        let connected_height = self.utxo.height();
        if snapshot_height <= connected_height {
            return Err(LoadSnapshotError::BlockNotAheadOfTip {
                snapshot_height,
                connected_height,
            });
        }
        let Some(snapshot_height_usize_nz) = std::num::NonZeroUsize::new(snapshot_height) else {
            return Err(LoadSnapshotError::BlockNotAheadOfTip {
                snapshot_height,
                connected_height,
            });
        };
        let snapshot_height_u64 = u64::try_from(snapshot_height).map_err(|_| {
            LoadSnapshotError::UnknownSnapshotBlock {
                network,
                height: snapshot_height,
                hash: base_hash,
            }
        })?;
        let Some(expected) = network
            .assumeutxo_for_height(snapshot_height)
            .filter(|data| data.block_hash == *base_hash.as_byte_array())
        else {
            return Err(LoadSnapshotError::UnknownSnapshotBlock {
                network,
                height: snapshot_height,
                hash: base_hash,
            });
        };
        let expected_utxo_hash =
            bitcoin_hashes::sha256d::Hash::from_byte_array(expected.hash_serialized_3);
        let snapshot_height_nz =
            std::num::NonZeroU64::new(snapshot_height_u64).expect("snapshot_height is non-zero");
        let snapshot_tx_count_nz = std::num::NonZeroU64::new(expected.chain_tx_count)
            .expect("assumeutxo chain_tx_count is non-zero");
        let bg_tx_count_nz = std::num::NonZeroU64::new(self.connected_tx_total)
            .expect("connected_tx_total is non-zero");

        let mut tally = crate::utxo::UtxoSetTally::new(crate::utxo::UtxoSetHash::Serialized3);
        let mut coins_loaded = 0u64;
        let mut connected_work = self.connected_work;
        for height in (connected_height + 1)..=snapshot_height {
            connected_work =
                connected_work.saturating_add(self.stored_work(self.header_at(height)));
        }

        let (active_grid_slot, new_utxo) = match &self.store {
            StoreState::Persistent(store_locks) => {
                let mut store = lock_header_store(store_locks);
                let target_slot = store.assumeutxo().active_grid_slot().other();
                let target_file = target_slot.file();
                if store
                    .storage()
                    .file_bytes(target_file)
                    .map_err(LoadSnapshotError::Storage)?
                    != 0
                {
                    store
                        .storage_mut()
                        .truncate_sectors(target_file, 0)
                        .map_err(LoadSnapshotError::Storage)?;
                    store
                        .storage_mut()
                        .sync(target_file)
                        .map_err(LoadSnapshotError::Storage)?;
                }
                let forest_config = self
                    .utxo
                    .forest()
                    .map(crate::utxo_forest::ExternalCoinForest::config)
                    .unwrap_or_else(|| {
                        crate::utxo_forest::ForestConfig::for_chain(DEFAULT_NURSERY_BYTES_BUDGET)
                    });
                let ingest_result =
                    crate::utxo_forest::ExternalCoinForest::ingest_snapshot_bottom_level(
                        store.storage_mut(),
                        target_file,
                        UTXO_GRID_BLOCKS_MAX,
                        forest_config,
                        |push| -> Result<(), LoadSnapshotError> {
                            while let Some(mut group) = snapshot_reader
                                .next_txid_group()
                                .map_err(LoadSnapshotError::Snapshot)?
                            {
                                group.sort_unstable_by_key(crate::swiftsync::SnapshotCoin::vout);
                                for coin in group {
                                    let (outpoint, forest_coin) = snapshot_coin_to_forest_entry(
                                        coin,
                                        snapshot_height,
                                        coins_loaded,
                                    )?;
                                    tally.visit(outpoint, &forest_coin);
                                    coins_loaded += 1;
                                    push(crate::utxo_forest::TableEntry::new(
                                        outpoint,
                                        crate::utxo_forest::TableValue::Coin(forest_coin),
                                    ))
                                    .map_err(|error| {
                                        LoadSnapshotError::Storage(error.to_storage_error())
                                    })?;
                                }
                            }
                            Ok(())
                        },
                    );
                let (new_forest, grid_checkpoint) = match ingest_result {
                    Ok(ok) => ok,
                    Err(error) => {
                        let _ = store.storage_mut().truncate_sectors(target_file, 0);
                        let _ = store.storage_mut().sync(target_file);
                        return Err(match error {
                            crate::utxo_forest::SnapshotIngestError::Feed(feed) => feed,
                            crate::utxo_forest::SnapshotIngestError::Forest(forest) => {
                                LoadSnapshotError::Storage(forest.to_storage_error())
                            }
                        });
                    }
                };
                assert_eq!(coins_loaded, header.coins_count());
                let computed_hash = tally
                    .finish_hash()
                    .expect("Serialized3 tally produces a hash");
                if computed_hash != expected_utxo_hash {
                    let _ = store.storage_mut().truncate_sectors(target_file, 0);
                    let _ = store.storage_mut().sync(target_file);
                    return Err(LoadSnapshotError::UtxoHashMismatch {
                        expected: expected_utxo_hash,
                        actual: computed_hash,
                    });
                }
                let mut bg_grid_checkpoint = store.utxo_checkpoint().grid.clone();
                let prepared_bg_flush = if let Some(bg_forest) = self.utxo.forest_mut()
                    && !bg_forest.nursery().is_empty()
                {
                    let flush_started = std::time::Instant::now();
                    match bg_forest.prepare_flush_all(store.storage_mut(), true) {
                        Ok(prepared) => {
                            let elapsed = flush_started.elapsed();
                            if let Some(flush) = &prepared {
                                bg_grid_checkpoint = Some(flush.grid_checkpoint().clone());
                            }
                            prepared.map(|prepared| TimedForestFlush { prepared, elapsed })
                        }
                        Err(error) => {
                            let _ = store.storage_mut().truncate_sectors(target_file, 0);
                            let _ = store.storage_mut().sync(target_file);
                            return Err(LoadSnapshotError::Storage(error.to_storage_error()));
                        }
                    }
                } else {
                    None
                };
                let bg_checkpoint = crate::storage::UtxoCheckpoint {
                    coins_count: self.utxo.coins_count(),
                    grid: bg_grid_checkpoint,
                };
                let active_checkpoint = crate::storage::UtxoCheckpoint {
                    coins_count: coins_loaded,
                    grid: Some(grid_checkpoint),
                };
                let bg_height_u64 =
                    u64::try_from(connected_height).expect("connected height fits in u64");
                let snapshot_superblock = crate::storage::SnapshotBackedSuperblock {
                    active_grid_slot: target_slot,
                    active_utxo_height: snapshot_height_nz,
                    active_tx_count: snapshot_tx_count_nz,
                    undo: Some(crate::storage::SnapshotUndoCursor::empty(
                        snapshot_height_nz,
                        coins_loaded,
                    )),
                    pending: Some(crate::storage::PendingAssumeUtxo {
                        snapshot_height: snapshot_height_nz,
                        snapshot_block_hash: *base_hash.as_byte_array(),
                        snapshot_utxo_hash: expected.hash_serialized_3,
                        snapshot_tx_count: snapshot_tx_count_nz,
                        bg_height: bg_height_u64,
                        bg_best_block: *self.utxo.best_block().as_byte_array(),
                        bg_tx_count: bg_tx_count_nz,
                        bg_utxo: bg_checkpoint,
                    }),
                };
                if let Err(error) =
                    store.commit_assumeutxo_load(active_checkpoint, snapshot_superblock)
                {
                    if prepared_bg_flush.is_some()
                        && let Some(bg_forest) = self.utxo.forest_mut()
                    {
                        bg_forest.mark_needs_recovery();
                    }
                    let _ = store.storage_mut().truncate_sectors(target_file, 0);
                    let _ = store.storage_mut().sync(target_file);
                    return Err(LoadSnapshotError::Storage(error));
                }
                if let Some(TimedForestFlush { prepared, elapsed }) = prepared_bg_flush
                    && let Some(bg_forest) = self.utxo.forest_mut()
                {
                    let (flushes, flush_bytes) = bg_forest.finish_flush(prepared);
                    self.utxo.record_flush(flushes, flush_bytes, elapsed);
                }
                (
                    target_slot,
                    crate::utxo::UtxoSet::from_snapshot_forest(
                        network,
                        snapshot_height,
                        base_hash,
                        coins_loaded,
                        coins_loaded,
                        new_forest,
                    ),
                )
            }
            StoreState::Memory => {
                let mut nursery =
                    crate::utxo_forest::Nursery::new(DEFAULT_NURSERY_BYTES_BUDGET.get());
                while let Some(mut group) = snapshot_reader
                    .next_txid_group()
                    .map_err(LoadSnapshotError::Snapshot)?
                {
                    group.sort_unstable_by_key(crate::swiftsync::SnapshotCoin::vout);
                    let mut created = Vec::with_capacity(group.len());
                    for coin in group {
                        let (outpoint, forest_coin) =
                            snapshot_coin_to_forest_entry(coin, snapshot_height, coins_loaded)?;
                        tally.visit(outpoint, &forest_coin);
                        coins_loaded += 1;
                        created.push((outpoint, forest_coin));
                    }
                    let _ = nursery.apply_block(crate::utxo_forest::BlockChanges {
                        created,
                        spent: Vec::new(),
                        overwritten: Vec::new(),
                    });
                }
                assert_eq!(coins_loaded, header.coins_count());
                let computed_hash = tally
                    .finish_hash()
                    .expect("Serialized3 tally produces a hash");
                if computed_hash != expected_utxo_hash {
                    return Err(LoadSnapshotError::UtxoHashMismatch {
                        expected: expected_utxo_hash,
                        actual: computed_hash,
                    });
                }
                (
                    crate::storage::UtxoGridSlot::Snapshot,
                    crate::utxo::UtxoSet::from_snapshot_nursery(
                        network,
                        snapshot_height,
                        base_hash,
                        coins_loaded,
                        nursery,
                    ),
                )
            }
            StoreState::CommitInFlight => return Err(LoadSnapshotError::CommitInFlight),
        };

        let prior_counters = self.utxo.forest_metrics().counters;
        let mut new_utxo = new_utxo;
        new_utxo.carry_over_counters(prior_counters);
        let old_utxo = std::mem::replace(&mut self.utxo, new_utxo);
        self.connected_work = connected_work;
        self.connected_tx_total = expected.chain_tx_count;
        self.blocks_connected = snapshot_height_u64;
        self.mode = ChainStateMode::SnapshotBacked {
            active_grid_slot,
            snapshot_height: snapshot_height_usize_nz,
            background: Some(Box::new(BackgroundChainState {
                snapshot_height: snapshot_height_usize_nz,
                snapshot_block_hash: base_hash,
                snapshot_utxo_hash: expected_utxo_hash,
                snapshot_tx_count: snapshot_tx_count_nz,
                utxo: old_utxo,
                tx_total: bg_tx_count_nz,
                dirty_blocks: 0,
                status: BackgroundStatus::Validating,
            })),
        };
        self.publish_snapshot();
        Ok(LoadTxOutSetInfo {
            coins_loaded,
            tip_hash: base_hash,
            base_height: snapshot_height,
            path: path.to_path_buf(),
        })
    }

    pub(crate) fn is_swiftsync_active(&self) -> bool {
        self.swiftsync_session.is_some()
    }

    pub(crate) fn check_swiftsync_empty(
        &self,
    ) -> Result<(), crate::swiftsync_ingest::SwiftSyncIngestError> {
        use crate::swiftsync_ingest::SwiftSyncIngestErrorKind;
        if self.is_commit_in_flight() || !matches!(self.utxo_io, UtxoIo::Idle) {
            return Err(SwiftSyncIngestErrorKind::CommitInFlight.into());
        }
        if self.mode.is_snapshot_backed() {
            return Err(SwiftSyncIngestErrorKind::SnapshotAlreadyActive.into());
        }
        self.ensure_healthy()?;
        let StoreState::Persistent(store_locks) = &self.store else {
            return Err(SwiftSyncIngestErrorKind::RequiresPersistentStore.into());
        };
        let store = lock_header_store(store_locks);
        if self.utxo.height() != 0
            || store.blocks_height() != 0
            || store.staged_blocks_height() != 0
            || self.utxo.coins_count() != 0
            || self.utxo.next_out_num() != 0
            || !self.utxo.nursery().is_empty()
            || store.utxo_checkpoint().coins_count != 0
            || store.utxo_checkpoint().grid.is_some()
        {
            return Err(SwiftSyncIngestErrorKind::ChainNotEmpty {
                height: self
                    .utxo
                    .height()
                    .max(store.blocks_height())
                    .max(store.staged_blocks_height()),
            }
            .into());
        }
        Ok(())
    }

    pub(crate) fn swiftsync_begin(
        &mut self,
        target_height: usize,
        config: crate::swiftsync_ingest::SwiftSyncIngestConfig,
    ) -> Result<(), crate::swiftsync_ingest::SwiftSyncIngestError> {
        use crate::swiftsync_ingest::{SwiftSyncIngestErrorKind, SwiftSyncRunSession};
        if !config.is_valid() {
            return Err(SwiftSyncIngestErrorKind::InvalidConfig.into());
        }
        if self.swiftsync_session.is_some() {
            self.swiftsync_abort();
        }
        self.check_swiftsync_empty()?;
        if self.work < self.work_min {
            return Err(SwiftSyncIngestErrorKind::InsufficientHeaderWork.into());
        }
        if target_height == 0 {
            return Err(SwiftSyncIngestErrorKind::ZeroTargetHeight.into());
        }
        let header_height = self.below_tip.len();
        if target_height > header_height {
            return Err(SwiftSyncIngestErrorKind::MissingHeaders {
                target_height,
                header_height,
            }
            .into());
        }
        let StoreState::Persistent(store_locks) = &self.store else {
            return Err(SwiftSyncIngestErrorKind::RequiresPersistentStore.into());
        };
        {
            let mut store = lock_header_store(store_locks);
            store.remove_swiftsync_runs()?;
        }
        let session = SwiftSyncRunSession::start(target_height, config)?;
        self.swiftsync_session = Some(ActiveSwiftSyncSession {
            session,
            absorbed_hashes: Vec::with_capacity(target_height),
        });
        Ok(())
    }

    pub(crate) fn swiftsync_absorb_block(
        &mut self,
        height: std::num::NonZeroUsize,
        expected_hash: bitcoin_hashes::sha256d::Hash,
        raw_block: Vec<u8>,
        spent_coins: Vec<crate::swiftsync::SpentCoin>,
        hints: &crate::swiftsync::EliasFano,
    ) -> Result<(), SwiftSyncAbsorbFailure> {
        use crate::swiftsync_ingest::{SwiftSyncAbsorbBlame, SwiftSyncIngestErrorKind};
        let StoreState::Persistent(store_locks) = &self.store else {
            return Err(SwiftSyncAbsorbFailure::Fatal(
                SwiftSyncIngestErrorKind::RequiresPersistentStore.into(),
            ));
        };
        let Some(active) = self.swiftsync_session.as_ref() else {
            return Err(SwiftSyncAbsorbFailure::Fatal(
                SwiftSyncIngestErrorKind::InvalidConfig.into(),
            ));
        };
        assert_eq!(height.get(), active.session.next_height());
        assert!(height.get() <= active.session.target_height());
        let header_height = self.below_tip.len();
        if height.get() > header_height || self.header_at(height.get()).hash() != expected_hash {
            return Err(SwiftSyncAbsorbFailure::Fatal(
                SwiftSyncIngestErrorKind::MissingHeaders {
                    target_height: height.get(),
                    header_height,
                }
                .into(),
            ));
        }
        let position = self
            .block_position(height)
            .expect("validated height is in header chain");
        assert_eq!(position.hash(), expected_hash);
        let Some(checked_block) = crate::block::CheckedBlock::decode_raw(position, &raw_block)
        else {
            return Err(SwiftSyncAbsorbFailure::BlockPeer { spent_coins });
        };
        let active = self
            .swiftsync_session
            .as_mut()
            .expect("swiftsync session checked active");
        let absorb_result = {
            let mut store = lock_header_store(store_locks);
            active.session.absorb_block_retaining_on_err(
                &mut store,
                &checked_block,
                raw_block,
                spent_coins,
                hints,
                |h| median_time_past_at(&self.below_tip, &self.tip, h),
                &mut self.script_pool,
            )
        };
        match absorb_result {
            Ok(()) => {
                active.absorbed_hashes.push(expected_hash);
                assert_eq!(active.absorbed_hashes.len(), height.get());
                Ok(())
            }
            Err((error, raw_block, spent_coins)) => match error.absorb_blame() {
                SwiftSyncAbsorbBlame::BlockPeer => {
                    Err(SwiftSyncAbsorbFailure::BlockPeer { spent_coins })
                }
                SwiftSyncAbsorbBlame::SpentPeer => {
                    Err(SwiftSyncAbsorbFailure::SpentPeer { raw_block })
                }
                SwiftSyncAbsorbBlame::Fatal => {
                    self.swiftsync_abort();
                    Err(SwiftSyncAbsorbFailure::Fatal(error))
                }
            },
        }
    }
    pub(crate) fn swiftsync_finish(
        &mut self,
    ) -> Result<
        crate::swiftsync_ingest::SwiftSyncIngestInfo,
        crate::swiftsync_ingest::SwiftSyncIngestError,
    > {
        use crate::swiftsync_ingest::{SwiftSyncIngestErrorKind, SwiftSyncIngestInfo};
        let Some(active) = self.swiftsync_session.take() else {
            return Err(SwiftSyncIngestErrorKind::InvalidConfig.into());
        };
        let target_height = active.session.target_height();
        assert_eq!(active.session.next_height(), target_height + 1);
        assert_eq!(active.absorbed_hashes.len(), target_height);
        if self.below_tip.len() < target_height {
            self.swiftsync_cleanup_store();
            return Err(SwiftSyncIngestErrorKind::MissingHeaders {
                target_height,
                header_height: self.below_tip.len(),
            }
            .into());
        }
        for (index, &hash) in active.absorbed_hashes.iter().enumerate() {
            if self.header_at(index + 1).hash() != hash {
                self.swiftsync_cleanup_store();
                return Err(SwiftSyncIngestErrorKind::MissingHeaders {
                    target_height,
                    header_height: self.below_tip.len(),
                }
                .into());
            }
        }
        let forest_config = self
            .utxo
            .forest()
            .map(crate::utxo_forest::ExternalCoinForest::config)
            .unwrap_or_else(|| {
                crate::utxo_forest::ForestConfig::for_chain(DEFAULT_NURSERY_BYTES_BUDGET)
            });
        #[cfg(any(test, fuzzing))]
        let track_spent_bitset = self.utxo.spent_bitset().is_some();

        let mut connected_work = self.connected_work;
        for height in 1..=target_height {
            connected_work =
                connected_work.saturating_add(self.stored_work(self.header_at(height)));
        }

        let StoreState::Persistent(store_locks) = &self.store else {
            return Err(SwiftSyncIngestErrorKind::RequiresPersistentStore.into());
        };
        let outcome = {
            let mut store = lock_header_store(store_locks);
            let outcome = match active.session.finish_and_ingest(
                &mut store,
                UTXO_GRID_BLOCKS_MAX,
                forest_config,
                #[cfg(any(test, fuzzing))]
                track_spent_bitset,
            ) {
                Ok(outcome) => outcome,
                Err(error) => {
                    store.cleanup_aborted_swiftsync();
                    return Err(error);
                }
            };
            let prepared_blocks = match store.prepare_staged_blocks_for_commit() {
                Ok(prepared) => prepared,
                Err(error) => {
                    store.cleanup_aborted_swiftsync();
                    return Err(SwiftSyncIngestErrorKind::Storage(error).into());
                }
            };
            let utxo_checkpoint = crate::storage::UtxoCheckpoint {
                coins_count: outcome.coins_count,
                grid: Some(outcome.grid_checkpoint.clone()),
            };
            if let Err(error) =
                store.commit_swiftsync_blocks_and_utxo(prepared_blocks, utxo_checkpoint)
            {
                if store.blocks_height() == 0 && store.utxo_checkpoint().grid.is_none() {
                    store.cleanup_aborted_swiftsync();
                }
                return Err(SwiftSyncIngestErrorKind::Storage(error).into());
            }
            assert_eq!(store.blocks_height(), target_height);
            assert_eq!(store.staged_blocks_height(), target_height);
            assert_eq!(store.next_out_num(), outcome.next_out_num);
            outcome
        };

        let tip_hash = self.header_at(target_height).hash();
        let prior_counters = self.utxo.forest_metrics().counters;
        let mut new_utxo = crate::utxo::UtxoSet::from_forest(
            self.network(),
            target_height,
            tip_hash,
            outcome.coins_count,
            outcome.next_out_num,
            #[cfg(any(test, fuzzing))]
            outcome.spent_bitset,
            outcome.forest,
        );
        new_utxo.carry_over_counters(prior_counters);
        self.utxo = new_utxo;
        self.connected_work = connected_work;
        for tx_count in outcome.block_tx_counts {
            self.push_connected_tx_count(tx_count);
        }
        self.blocks_connected = self
            .blocks_connected
            .saturating_add(u64::try_from(target_height).expect("target height fits in u64"));
        assert_eq!(self.connected_tx_counts.len(), target_height + 1);
        assert_eq!(self.utxo.height(), target_height);
        assert_eq!(self.utxo.best_block(), tip_hash);
        assert!(self.utxo.nursery().is_empty());
        self.publish_snapshot();

        Ok(SwiftSyncIngestInfo {
            height: target_height,
            tip_hash,
            coins_loaded: outcome.coins_count,
            next_out_num: outcome.next_out_num,
            runs_written: outcome.runs_written,
            recovery_mode: outcome.recovery_mode,
        })
    }

    pub(crate) fn swiftsync_abort(&mut self) {
        self.swiftsync_session = None;
        self.swiftsync_cleanup_store();
    }

    fn swiftsync_cleanup_store(&self) {
        if let StoreState::Persistent(store_locks) = &self.store {
            let mut store = lock_header_store(store_locks);
            if store.blocks_height() == 0 && store.utxo_checkpoint().grid.is_none() {
                store.cleanup_aborted_swiftsync();
            }
        }
    }

    pub(crate) fn swiftsync_from_local_files(
        &mut self,
        blocks_path: &std::path::Path,
        spent_path: &std::path::Path,
        hints_path: &std::path::Path,
        config: crate::swiftsync_ingest::SwiftSyncIngestConfig,
    ) -> Result<
        crate::swiftsync_ingest::SwiftSyncIngestInfo,
        crate::swiftsync_ingest::SwiftSyncIngestError,
    > {
        if !config.is_valid() {
            return Err(crate::swiftsync_ingest::SwiftSyncIngestErrorKind::InvalidConfig.into());
        }
        let source = crate::swiftsync_ingest::LocalSwiftSyncFiles::open_paths(
            blocks_path,
            spent_path,
            hints_path,
        )?;
        self.swiftsync_ingest(source, config)
    }

    pub(crate) fn swiftsync_ingest(
        &mut self,
        mut source: impl crate::swiftsync_ingest::SwiftSyncInputSource,
        config: crate::swiftsync_ingest::SwiftSyncIngestConfig,
    ) -> Result<
        crate::swiftsync_ingest::SwiftSyncIngestInfo,
        crate::swiftsync_ingest::SwiftSyncIngestError,
    > {
        use crate::swiftsync_ingest::{
            SwiftSyncIngestErrorKind, SwiftSyncIngestInfo, SwiftSyncRunSession,
        };

        if !config.is_valid() {
            return Err(SwiftSyncIngestErrorKind::InvalidConfig.into());
        }
        if self.is_commit_in_flight() || !matches!(self.utxo_io, UtxoIo::Idle) {
            return Err(SwiftSyncIngestErrorKind::CommitInFlight.into());
        }
        if self.mode.is_snapshot_backed() {
            return Err(SwiftSyncIngestErrorKind::SnapshotAlreadyActive.into());
        }
        self.ensure_healthy()?;
        let StoreState::Persistent(store_locks) = &self.store else {
            return Err(SwiftSyncIngestErrorKind::RequiresPersistentStore.into());
        };
        if self.work < self.work_min {
            return Err(SwiftSyncIngestErrorKind::InsufficientHeaderWork.into());
        }
        let target_height = usize::try_from(source.stop_height()).expect("u32 fits in usize");
        if target_height == 0 {
            return Err(SwiftSyncIngestErrorKind::ZeroTargetHeight.into());
        }
        let header_height = self.below_tip.len();
        if target_height > header_height {
            return Err(SwiftSyncIngestErrorKind::MissingHeaders {
                target_height,
                header_height,
            }
            .into());
        }

        let forest_config = self
            .utxo
            .forest()
            .map(crate::utxo_forest::ExternalCoinForest::config)
            .unwrap_or_else(|| {
                crate::utxo_forest::ForestConfig::for_chain(DEFAULT_NURSERY_BYTES_BUDGET)
            });
        #[cfg(any(test, fuzzing))]
        let track_spent_bitset = self.utxo.spent_bitset().is_some();

        let mut connected_work = self.connected_work;
        for height in 1..=target_height {
            connected_work =
                connected_work.saturating_add(self.stored_work(self.header_at(height)));
        }

        let outcome = {
            let mut store = lock_header_store(store_locks);
            if self.utxo.height() != 0
                || store.blocks_height() != 0
                || store.staged_blocks_height() != 0
                || self.utxo.coins_count() != 0
                || self.utxo.next_out_num() != 0
                || !self.utxo.nursery().is_empty()
                || store.utxo_checkpoint().coins_count != 0
                || store.utxo_checkpoint().grid.is_some()
            {
                return Err(SwiftSyncIngestErrorKind::ChainNotEmpty {
                    height: self
                        .utxo
                        .height()
                        .max(store.blocks_height())
                        .max(store.staged_blocks_height()),
                }
                .into());
            }

            store.remove_swiftsync_runs()?;
            let mut session = SwiftSyncRunSession::start(target_height, config)?;

            for height in 1..=target_height {
                let height_nz = std::num::NonZeroUsize::new(height).expect("height >= 1");
                let height_u32 =
                    std::num::NonZeroU32::try_from(height_nz).expect("height fits in NonZeroU32");
                let expected_hash = self.header_at(height).hash();
                let (raw_block, spent_coins, hints) =
                    match source.next_block(height_u32, expected_hash) {
                        Ok(values) => values,
                        Err(error) => {
                            store.cleanup_aborted_swiftsync();
                            return Err(error.into());
                        }
                    };
                let position = self
                    .block_position(height_nz)
                    .expect("validated height is in header chain");
                let Some(checked_block) =
                    crate::block::CheckedBlock::decode_raw(position, &raw_block)
                else {
                    store.cleanup_aborted_swiftsync();
                    return Err(SwiftSyncIngestErrorKind::InvalidBlock { height }.into());
                };
                if let Err(error) = session.absorb_block(
                    &mut store,
                    &checked_block,
                    raw_block,
                    spent_coins,
                    &hints,
                    |h| median_time_past_at(&self.below_tip, &self.tip, h),
                    &mut self.script_pool,
                ) {
                    store.cleanup_aborted_swiftsync();
                    return Err(error);
                }
            }

            if let Err(error) = source.finish_eof() {
                store.cleanup_aborted_swiftsync();
                return Err(error.into());
            }

            let outcome = match session.finish_and_ingest(
                &mut store,
                UTXO_GRID_BLOCKS_MAX,
                forest_config,
                #[cfg(any(test, fuzzing))]
                track_spent_bitset,
            ) {
                Ok(outcome) => outcome,
                Err(error) => {
                    store.cleanup_aborted_swiftsync();
                    return Err(error);
                }
            };

            let prepared_blocks = match store.prepare_staged_blocks_for_commit() {
                Ok(prepared) => prepared,
                Err(error) => {
                    store.cleanup_aborted_swiftsync();
                    return Err(SwiftSyncIngestErrorKind::Storage(error).into());
                }
            };

            let utxo_checkpoint = crate::storage::UtxoCheckpoint {
                coins_count: outcome.coins_count,
                grid: Some(outcome.grid_checkpoint.clone()),
            };
            store.commit_swiftsync_blocks_and_utxo(prepared_blocks, utxo_checkpoint)?;
            assert_eq!(store.blocks_height(), target_height);
            assert_eq!(store.staged_blocks_height(), target_height);
            assert_eq!(store.next_out_num(), outcome.next_out_num);
            outcome
        };

        let tip_hash = self.header_at(target_height).hash();
        let prior_counters = self.utxo.forest_metrics().counters;
        let mut new_utxo = crate::utxo::UtxoSet::from_forest(
            self.network(),
            target_height,
            tip_hash,
            outcome.coins_count,
            outcome.next_out_num,
            #[cfg(any(test, fuzzing))]
            outcome.spent_bitset,
            outcome.forest,
        );
        new_utxo.carry_over_counters(prior_counters);
        self.utxo = new_utxo;
        self.connected_work = connected_work;
        for tx_count in outcome.block_tx_counts {
            self.push_connected_tx_count(tx_count);
        }
        self.blocks_connected = self
            .blocks_connected
            .saturating_add(u64::try_from(target_height).expect("target height fits in u64"));
        assert_eq!(self.connected_tx_counts.len(), target_height + 1);
        assert_eq!(self.utxo.height(), target_height);
        assert_eq!(self.utxo.best_block(), tip_hash);
        assert!(self.utxo.nursery().is_empty());
        self.publish_snapshot();

        Ok(SwiftSyncIngestInfo {
            height: target_height,
            tip_hash,
            coins_loaded: outcome.coins_count,
            next_out_num: outcome.next_out_num,
            runs_written: outcome.runs_written,
            recovery_mode: outcome.recovery_mode,
        })
    }

    pub(crate) fn connect_background_block(
        &mut self,
        block: &crate::block::CheckedBlock,
    ) -> Result<BackgroundValidationStep, ConnectBlocksError> {
        let Some(bg) = self.mode.background() else {
            return Ok(BackgroundValidationStep::NoBackground);
        };
        if let BackgroundStatus::HashMismatch { expected, actual } = bg.status {
            return Ok(BackgroundValidationStep::HashMismatch { expected, actual });
        }
        let target = bg.snapshot_height.get();
        let expected_height = bg.utxo.height() + 1;
        if expected_height > target {
            return Ok(BackgroundValidationStep::NoBackground);
        }
        let block_height = block.position().height().get();
        if block_height != expected_height
            || block.position().hash() != self.header_at(expected_height).hash()
        {
            return Ok(BackgroundValidationStep::NoBackground);
        }
        let height_nz = block.position().height();
        let bip30 = self.bip30_check(height_nz);
        let bg_slot = self.mode.active_grid_slot().other();
        let below_tip = &self.below_tip;
        let tip = &self.tip;
        let bg = self
            .mode
            .background_mut()
            .expect("background state verified present");
        {
            let guard = self.store.lock_if_persistent();
            let storage = guard.as_deref().map(crate::storage::HeaderStore::storage);
            bg.utxo
                .connect_block_with_storage(
                    storage,
                    block,
                    bip30,
                    |h| median_time_past_at(below_tip, tip, h),
                    &mut self.script_pool,
                )
                .map_err(|error| ConnectBlocksError::from_block(0, error))?;
        }
        let block_tx_count = u64::try_from(block.transactions_count().get())
            .expect("block transaction count fits in u64");
        bg.tx_total = std::num::NonZeroU64::new(bg.tx_total.get().saturating_add(block_tx_count))
            .expect("non-zero plus non-negative is non-zero");
        bg.dirty_blocks += 1;

        let new_height = bg.utxo.height();
        if new_height == target {
            let bg_reader = self.store.utxo_grid_reader_for(bg_slot);
            let actual_hash = bg
                .utxo
                .compute_hash_serialized_3(bg_reader)
                .map_err(ConnectBlocksError::Storage)?;
            let expected_hash = bg.snapshot_utxo_hash;
            if actual_hash != expected_hash {
                bg.status = BackgroundStatus::HashMismatch {
                    expected: expected_hash,
                    actual: actual_hash,
                };
                self.publish_snapshot();
                return Ok(BackgroundValidationStep::HashMismatch {
                    expected: expected_hash,
                    actual: actual_hash,
                });
            }
            if let StoreState::Persistent(store) = &self.store {
                lock_header_store(store)
                    .commit_assumeutxo_background(None, true)
                    .map_err(ConnectBlocksError::Storage)?;
            }
            if let ChainStateMode::SnapshotBacked { background, .. } = &mut self.mode {
                *background = None;
            }
            self.publish_snapshot();
            return Ok(BackgroundValidationStep::Completed {
                snapshot_height: target,
            });
        }

        if bg.utxo.needs_flush() || bg.dirty_blocks >= BACKGROUND_CHECKPOINT_INTERVAL {
            self.flush_background()
                .map_err(ConnectBlocksError::Storage)?;
        }
        self.publish_snapshot();
        Ok(BackgroundValidationStep::Progress {
            height: new_height,
            target,
        })
    }

    pub(crate) fn flush_background(&mut self) -> Result<(), crate::storage::StorageError> {
        let Some(bg) = self.mode.background_mut() else {
            return Ok(());
        };
        if bg.status != BackgroundStatus::Validating {
            return Ok(());
        }
        if let StoreState::Persistent(store_locks) = &self.store {
            let mut store = lock_header_store(store_locks);
            let mut grid_checkpoint = store
                .assumeutxo()
                .pending()
                .and_then(|pending| pending.bg_utxo.grid.clone());
            let prepared_flush = if let Some(forest) = bg.utxo.forest_mut()
                && !forest.nursery().is_empty()
            {
                let flush_started = std::time::Instant::now();
                let prepared = forest
                    .prepare_flush_all(store.storage_mut(), true)
                    .map_err(crate::utxo_forest::ForestError::to_storage_error)?;
                let elapsed = flush_started.elapsed();
                if let Some(flush) = &prepared {
                    grid_checkpoint = Some(flush.grid_checkpoint().clone());
                }
                prepared.map(|prepared| TimedForestFlush { prepared, elapsed })
            } else {
                None
            };
            let snapshot_height_u64 =
                u64::try_from(bg.snapshot_height.get()).expect("usize fits in u64");
            let snapshot_height_nz = std::num::NonZeroU64::new(snapshot_height_u64)
                .expect("snapshot_height is non-zero");
            let bg_height_u64 = u64::try_from(bg.utxo.height()).expect("usize fits in u64");
            let pending = crate::storage::PendingAssumeUtxo {
                snapshot_height: snapshot_height_nz,
                snapshot_block_hash: *bg.snapshot_block_hash.as_byte_array(),
                snapshot_utxo_hash: *bg.snapshot_utxo_hash.as_byte_array(),
                snapshot_tx_count: bg.snapshot_tx_count,
                bg_height: bg_height_u64,
                bg_best_block: *bg.utxo.best_block().as_byte_array(),
                bg_tx_count: bg.tx_total,
                bg_utxo: crate::storage::UtxoCheckpoint {
                    coins_count: bg.utxo.coins_count(),
                    grid: grid_checkpoint,
                },
            };
            if let Err(error) = store.commit_assumeutxo_background(Some(pending), false) {
                if prepared_flush.is_some()
                    && let Some(forest) = bg.utxo.forest_mut()
                {
                    forest.mark_needs_recovery();
                }
                return Err(error);
            }
            if let Some(TimedForestFlush { prepared, elapsed }) = prepared_flush
                && let Some(forest) = bg.utxo.forest_mut()
            {
                let (flushes, flush_bytes) = forest.finish_flush(prepared);
                bg.utxo.record_flush(flushes, flush_bytes, elapsed);
            }
            bg.dirty_blocks = 0;
        }
        Ok(())
    }

    pub(crate) fn forest_version(&self) -> Option<crate::utxo_forest::ForestVersion> {
        self.utxo
            .forest()
            .map(crate::utxo_forest::ExternalCoinForest::version)
    }

    pub(crate) fn unspent_coin(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> Result<Option<crate::utxo_forest::ForestCoin>, ReadUtxoError> {
        if self.is_commit_in_flight() {
            return Err(ReadUtxoError::CommitInFlight);
        }
        Ok(self.coins(&[outpoint])?.and_then(|mut coins| coins.pop()))
    }

    #[cfg(test)]
    pub(crate) fn utxo_stats(
        &self,
    ) -> Result<crate::utxo::UtxoSetStats, crate::storage::StorageError> {
        let guard = self.store.lock_if_persistent();
        let storage = guard.as_deref().map(crate::storage::HeaderStore::storage);
        self.utxo.stats(storage)
    }

    #[cfg(test)]
    fn produce_hintsfile(
        &self,
        height: usize,
    ) -> Result<crate::swiftsync::Hintsfile, ProduceHintsError> {
        match &self.mode {
            ChainStateMode::Standard => {}
            ChainStateMode::SnapshotBacked {
                background: Some(_),
                ..
            } => return Err(ProduceHintsError::SnapshotValidationIncomplete),
            ChainStateMode::SnapshotBacked {
                background: None, ..
            } => return Err(ProduceHintsError::SnapshotBackedUnsupported),
        }
        let connected = self.connected_height();
        if height != connected {
            return Err(ProduceHintsError::HeightMismatch {
                requested: height,
                connected,
            });
        }
        crate::swiftsync::check_hintsfile_height(height).map_err(ProduceHintsError::Hintsfile)?;
        match &self.store {
            StoreState::Memory => {
                let ranges = self
                    .utxo
                    .nursery_out_ranges()
                    .expect("in-memory chain uses NurseryOnly backend");
                assert_eq!(ranges.len(), height);
                match self.utxo.spent_bitset() {
                    Some(bitset) => crate::swiftsync::Hintsfile::from_spent_bitset(bitset, &ranges)
                        .map_err(ProduceHintsError::Hintsfile),
                    None => {
                        let rebuilt = self.utxo.rebuild_nursery_spent_bitset();
                        crate::swiftsync::Hintsfile::from_spent_bitset(&rebuilt, &ranges)
                            .map_err(ProduceHintsError::Hintsfile)
                    }
                }
            }
            StoreState::Persistent(store) => {
                let store = lock_header_store(store);
                assert_eq!(store.staged_blocks_height(), connected);
                assert_eq!(store.staged_next_out_num(), self.utxo.next_out_num());
                let ranges = store
                    .block_out_ranges(height)
                    .map_err(|error| match error {
                        crate::storage::ReadBlockError::Io(io) => ProduceHintsError::Storage(io),
                        crate::storage::ReadBlockError::Corrupt => {
                            ProduceHintsError::CorruptBlockMeta
                        }
                    })?;
                assert_eq!(ranges.len(), height);
                match self.utxo.spent_bitset() {
                    Some(bitset) => crate::swiftsync::Hintsfile::from_spent_bitset(bitset, &ranges)
                        .map_err(ProduceHintsError::Hintsfile),
                    None => {
                        let rebuilt = self
                            .utxo
                            .rebuild_spent_bitset(store.storage())
                            .map_err(ProduceHintsError::Storage)?;
                        crate::swiftsync::Hintsfile::from_spent_bitset(&rebuilt, &ranges)
                            .map_err(ProduceHintsError::Hintsfile)
                    }
                }
            }
            StoreState::CommitInFlight => unreachable!("storage commit already in flight"),
        }
    }

    #[cfg(test)]
    fn next_out_num(&self) -> u64 {
        self.utxo.next_out_num()
    }

    #[cfg(test)]
    pub(crate) fn coin(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> Result<Option<crate::utxo_forest::ForestCoin>, crate::storage::StorageError> {
        let guard = self.store.lock_if_persistent();
        let storage = guard.as_deref().map(crate::storage::HeaderStore::storage);
        self.utxo.coin(storage, outpoint)
    }

    pub(crate) fn coins(
        &self,
        outpoints: &[crate::transaction::NonNullOutPoint],
    ) -> Result<Option<Vec<crate::utxo_forest::ForestCoin>>, crate::storage::StorageError> {
        let batch = self.utxo.coin_batch(outpoints);
        if batch.has_spent() {
            return Ok(None);
        }
        let coins = batch.resolve(|read| {
            let guard = self.store.lock_if_persistent();
            let storage = guard.as_deref().map(crate::storage::HeaderStore::storage);
            read(storage)
        })?;
        assert_eq!(coins.len(), outpoints.len());
        Ok(coins.collect())
    }

    #[cfg(test)]
    pub(crate) fn persistent_lock_count(&self) -> u64 {
        match &self.store {
            StoreState::Persistent(store) => {
                store.lock_count.load(std::sync::atomic::Ordering::Relaxed)
            }
            StoreState::Memory | StoreState::CommitInFlight => 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn forest_prefetch_calls(&self) -> u64 {
        self.utxo.forest_prefetch_calls()
    }

    #[cfg(test)]
    pub(crate) fn last_forest_prefetch_in_flight_max(&self) -> usize {
        self.utxo.last_forest_prefetch_in_flight_max()
    }

    pub(crate) fn has_nursery_coin(&self, outpoint: crate::transaction::NonNullOutPoint) -> bool {
        self.utxo.nursery_coin(outpoint).is_some()
    }

    pub(crate) fn median_time_past(&self, height: usize) -> u32 {
        median_time_past_at(&self.below_tip, &self.tip, height)
    }

    pub(crate) fn script_pool(&mut self) -> &mut crate::script_pool::ScriptPool {
        &mut self.script_pool
    }

    #[cfg(any(test, fuzzing))]
    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn with_coins(
        network: crate::chainparams::Network,
        headers: &[crate::block::BlockHeader],
        coins: Vec<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )>,
    ) -> ChainInner {
        let mut chain =
            ChainInner::new_with_config(network, crate::script_pool::ScriptPool::single_thread());
        for header in headers {
            assert_eq!(header.prev, chain.tip.hash());
            chain.below_tip.push(chain.tip);
            chain.below_tip_work.push(chain.work);
            chain.tip = *header;
            chain
                .header_heights
                .insert(header.hash(), chain.below_tip.len());
            chain.work = chain.work.saturating_add(chain.stored_work(header));
            chain.push_connected_tx_count(std::num::NonZeroU32::MIN);
        }
        chain.connected_work = chain.work;
        chain.utxo =
            crate::utxo::UtxoSet::with_coins(network, headers.len(), chain.tip.hash(), coins);
        chain.blocks_connected = chain.utxo.coins_count().max(headers.len() as u64);
        chain
    }

    #[cfg(test)]
    pub(crate) fn with_forest_coins(
        network: crate::chainparams::Network,
        headers: &[crate::block::BlockHeader],
        storage: crate::storage::test_support::SharedSimStorage,
        flushed_coins: Vec<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )>,
        nursery_coins: Vec<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )>,
        nursery_spent: Vec<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )>,
    ) -> ChainInner {
        let mut chain = Self::with_coins(network, headers, Vec::new());
        let (mut header_store, _) =
            crate::storage::HeaderStore::open(Box::new(storage), network).unwrap();
        let mut forest = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            1024,
            crate::utxo_forest::ForestConfig::for_chain(
                std::num::NonZeroUsize::new(1 << 20).unwrap(),
            ),
        )
        .unwrap();
        let flushed_count = u64::try_from(flushed_coins.len()).unwrap();
        if !flushed_coins.is_empty() {
            let _ = forest
                .nursery_mut()
                .apply_block(crate::utxo_forest::BlockChanges {
                    created: flushed_coins,
                    spent: Vec::new(),
                    overwritten: Vec::new(),
                });
            let prep = forest
                .prepare_flush_all(header_store.storage_mut(), true)
                .unwrap()
                .unwrap();
            forest.finish_flush(prep);
        }
        let nursery_created_count = u64::try_from(nursery_coins.len()).unwrap();
        let nursery_spent_count = u64::try_from(nursery_spent.len()).unwrap();
        if !nursery_coins.is_empty() || !nursery_spent.is_empty() {
            let _ = forest
                .nursery_mut()
                .apply_block(crate::utxo_forest::BlockChanges {
                    created: nursery_coins,
                    spent: nursery_spent,
                    overwritten: Vec::new(),
                });
        }
        let live_count = flushed_count + nursery_created_count - nursery_spent_count;
        let next_out_num = flushed_count + nursery_created_count;
        chain.utxo = crate::utxo::UtxoSet::from_forest(
            network,
            headers.len(),
            chain.tip.hash(),
            live_count,
            next_out_num,
            None,
            forest,
        );
        chain.store = StoreState::Persistent(std::sync::Arc::new(StoreLocks::new(header_store)));
        chain.blocks_connected = live_count.max(headers.len() as u64);
        chain
    }

    pub(crate) fn blocks_connected(&self) -> u64 {
        assert!(
            self.blocks_connected >= u64::try_from(self.utxo.height()).expect("usize fits in u64")
        );
        self.blocks_connected
    }

    fn bip30_check(&self, height: std::num::NonZeroUsize) -> crate::utxo::Bip30Check {
        bip30_check_from_headers(self.network(), &self.below_tip, &self.tip, height)
    }

    fn needs_recovery(&self) -> bool {
        matches!(&self.store, StoreState::Persistent(store) if lock_header_store(store).needs_recovery())
            || self
                .utxo
                .forest()
                .is_some_and(crate::utxo_forest::ExternalCoinForest::needs_recovery)
    }

    fn can_change(&self) -> bool {
        matches!(self.utxo_io, UtxoIo::Idle | UtxoIo::CompactionReady)
    }

    pub(crate) fn has_uncommitted_batch(&self) -> bool {
        matches!(
            self.utxo_io,
            UtxoIo::CheckpointReady(Some(_)) | UtxoIo::CheckpointRunning(Some(_))
        )
    }

    pub(crate) fn is_compacting(&self) -> bool {
        matches!(self.utxo_io, UtxoIo::CompactionRunning)
    }

    pub(crate) fn request_checkpoint(&mut self) {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        self.utxo_io = UtxoIo::CheckpointReady(None);
    }

    pub(crate) fn flush_indexes(&self) -> Result<(), crate::storage::StorageError> {
        match &self.store {
            StoreState::Persistent(store) => crate::index::flush_indexes(store),
            StoreState::Memory | StoreState::CommitInFlight => Ok(()),
        }
    }

    pub(crate) fn start_utxo_job(
        &mut self,
    ) -> Result<Option<UtxoJob>, crate::storage::StorageError> {
        match std::mem::take(&mut self.utxo_io) {
            UtxoIo::Idle => Ok(None),
            UtxoIo::CheckpointReady(batch) => match self.begin_checkpoint() {
                Ok(Some(job)) => {
                    self.utxo_io = UtxoIo::CheckpointRunning(batch);
                    Ok(Some(job))
                }
                Ok(None) => {
                    self.publish_batch(batch);
                    self.begin_compaction()
                }
                Err(error) => {
                    self.drop_batch(batch);
                    Err(error)
                }
            },
            UtxoIo::CompactionReady => self.begin_compaction(),
            UtxoIo::CheckpointRunning(_) | UtxoIo::CompactionRunning => {
                unreachable!("the chain runs one UTXO job at a time")
            }
        }
    }

    pub(crate) fn finish_utxo_job(
        &mut self,
        completed: CompletedUtxoJob,
    ) -> Result<Option<PruneEvent>, crate::storage::StorageError> {
        assert_eq!(completed.chain_id, self.id);
        match (std::mem::take(&mut self.utxo_io), completed.result) {
            (UtxoIo::CheckpointRunning(batch), UtxoWorkResult::Checkpoint(prepared)) => {
                if let Err(error) = self.commit_checkpoint(prepared) {
                    self.drop_batch(batch);
                    return Err(error);
                }
                self.publish_batch(batch);
                let pruned = self.maybe_auto_prune()?;
                self.utxo_io = UtxoIo::CompactionReady;
                Ok(pruned)
            }
            (UtxoIo::CheckpointRunning(batch), UtxoWorkResult::SnapshotCheckpoint(prepared)) => {
                if let Err(error) = self.commit_snapshot_checkpoint(prepared) {
                    self.drop_batch(batch);
                    return Err(error);
                }
                self.publish_batch(batch);
                self.utxo_io = UtxoIo::CompactionReady;
                Ok(None)
            }
            (UtxoIo::CompactionRunning, UtxoWorkResult::Compaction(prepared)) => {
                self.commit_compaction(prepared)?;
                Ok(None)
            }
            (state, result) => unreachable!("{result:?} does not complete {state:?}"),
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn run_utxo_jobs(&mut self) -> Result<(), crate::storage::StorageError> {
        while let Some(job) = self.start_utxo_job()? {
            let _ = self.finish_utxo_job(job.run())?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn flush(&mut self) -> Result<(), crate::storage::StorageError> {
        self.request_checkpoint();
        self.run_utxo_jobs()?;
        self.flush_indexes()
    }

    #[cfg(test)]
    pub(crate) fn checkpoint_utxo(&mut self) -> Result<(), crate::storage::StorageError> {
        assert!(self.can_change());
        match self.begin_checkpoint()? {
            Some(job) => {
                self.utxo_io = UtxoIo::CheckpointRunning(None);
                let result = self.finish_utxo_job(job.run()).map(|_| ());
                self.utxo_io = UtxoIo::Idle;
                result
            }
            None => Ok(()),
        }
    }

    #[cfg(test)]
    pub(crate) fn maybe_compact(&mut self) -> Result<(), crate::storage::StorageError> {
        assert!(self.can_change());
        self.utxo_io = UtxoIo::CompactionReady;
        self.run_utxo_jobs()
    }

    fn ensure_healthy(&self) -> Result<(), crate::storage::StorageError> {
        if self.needs_recovery() {
            return Err(crate::utxo_forest::ForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            )
            .to_storage_error());
        }
        Ok(())
    }

    fn begin_checkpoint(&mut self) -> Result<Option<UtxoJob>, crate::storage::StorageError> {
        self.ensure_healthy()?;
        let StoreState::Persistent(store) = &self.store else {
            return Ok(None);
        };
        if self.mode.is_snapshot_backed() {
            let active_height = u64::try_from(self.utxo.height()).expect("usize fits in u64");
            let needs_commit = {
                let guard = lock_header_store(store);
                let persisted_height = guard
                    .assumeutxo()
                    .snapshot_backed()
                    .expect("snapshot-backed chain has snapshot-backed store")
                    .active_utxo_height
                    .get();
                !self.utxo.nursery().is_empty() || persisted_height != active_height
            };
            if !needs_commit {
                return Ok(None);
            }
            let detached = lock_header_store(store).storage().utxo_grid_storage();
            let storage = UtxoJobStorage::new(detached, store);
            let forest = self
                .utxo
                .forest_mut()
                .expect("persistent store has a forest")
                .begin_flush(true)
                .map_err(crate::utxo_forest::ForestError::to_storage_error)?;
            return Ok(Some(UtxoJob {
                chain_id: self.id,
                storage,
                work: UtxoWork::SnapshotCheckpoint { forest },
            }));
        }
        let crate::storage::StagedBlocksPreparePlan { snapshot, storage } = {
            let store = lock_header_store(store);
            assert_eq!(store.staged_blocks_height(), self.utxo.height());
            assert_eq!(store.staged_next_out_num(), self.utxo.next_out_num());
            if store.staged_blocks_height() == store.blocks_height() {
                assert!(self.utxo.nursery().is_empty());
                return Ok(None);
            }
            assert!(store.staged_blocks_height() > store.blocks_height());
            store.begin_prepare_staged_blocks_for_commit()?
        };
        let storage = UtxoJobStorage::new(storage, store);
        let forest = self
            .utxo
            .forest_mut()
            .expect("persistent store has a forest")
            .begin_flush(true)
            .map_err(crate::utxo_forest::ForestError::to_storage_error)?;
        Ok(Some(UtxoJob {
            chain_id: self.id,
            storage,
            work: UtxoWork::Checkpoint {
                blocks: Box::new(snapshot),
                forest,
            },
        }))
    }

    fn commit_snapshot_checkpoint(
        &mut self,
        prepared: Result<Box<PreparedSnapshotCheckpoint>, crate::storage::StorageError>,
    ) -> Result<(), crate::storage::StorageError> {
        let StoreState::Persistent(store) = &self.store else {
            unreachable!("a checkpoint runs with a persistent store");
        };
        let coins_count = self.utxo.coins_count();
        let active_height = std::num::NonZeroU64::new(
            u64::try_from(self.utxo.height()).expect("usize fits in u64"),
        )
        .expect("snapshot-backed active height is non-zero");
        let active_tx_count = std::num::NonZeroU64::new(self.connected_tx_total)
            .expect("connected_tx_total is non-zero");
        let forest = self
            .utxo
            .forest_mut()
            .expect("persistent store has a forest");
        let PreparedSnapshotCheckpoint {
            forest: prepared_forest,
            checkpoint_started,
        } = match prepared {
            Ok(prepared) => *prepared,
            Err(error) => {
                forest.cancel_checkpoint();
                return Err(error);
            }
        };
        let mut store = lock_header_store(store);
        let utxo_checkpoint = crate::storage::UtxoCheckpoint {
            coins_count,
            grid: prepared_forest
                .as_ref()
                .map(|flush| flush.prepared.grid_checkpoint().clone())
                .or_else(|| store.utxo_checkpoint().grid.clone()),
        };
        if let Err(error) =
            store.commit_snapshot_active_utxo(active_height, active_tx_count, utxo_checkpoint)
        {
            forest.mark_needs_recovery();
            return Err(error);
        }
        let checkpoint_elapsed = checkpoint_started.elapsed();
        if let Some(TimedForestFlush { prepared, elapsed }) = prepared_forest {
            let (flushes, flush_bytes) = forest.finish_flush(prepared);
            self.utxo.record_flush(flushes, flush_bytes, elapsed);
        } else {
            forest.cancel_checkpoint();
        }
        self.utxo.record_checkpoint(checkpoint_elapsed);
        assert!(self.utxo.nursery().is_empty());
        Ok(())
    }

    fn commit_checkpoint(
        &mut self,
        prepared: Result<Box<PreparedCheckpoint>, crate::storage::StorageError>,
    ) -> Result<(), crate::storage::StorageError> {
        let StoreState::Persistent(store) = &self.store else {
            unreachable!("a checkpoint runs with a persistent store");
        };
        let coins_count = self.utxo.coins_count();
        let forest = self
            .utxo
            .forest_mut()
            .expect("persistent store has a forest");
        let PreparedCheckpoint {
            blocks,
            forest: prepared_forest,
            checkpoint_started,
        } = match prepared {
            Ok(prepared) => *prepared,
            Err(error) => {
                forest.cancel_checkpoint();
                return Err(error);
            }
        };
        let mut store = lock_header_store(store);
        let utxo_checkpoint = crate::storage::UtxoCheckpoint {
            coins_count,
            grid: prepared_forest
                .as_ref()
                .map(|flush| flush.prepared.grid_checkpoint().clone())
                .or_else(|| store.utxo_checkpoint().grid.clone()),
        };
        if let Err(error) = store.commit_prepared_blocks_and_utxo(blocks, utxo_checkpoint) {
            forest.mark_needs_recovery();
            return Err(error);
        }
        let checkpoint_elapsed = checkpoint_started.elapsed();
        if let Some(TimedForestFlush { prepared, elapsed }) = prepared_forest {
            let (flushes, flush_bytes) = forest.finish_flush(prepared);
            self.utxo.record_flush(flushes, flush_bytes, elapsed);
        } else {
            forest.cancel_checkpoint();
        }
        self.utxo.record_checkpoint(checkpoint_elapsed);
        assert_eq!(store.blocks_height(), self.utxo.height());
        assert!(self.utxo.nursery().is_empty());
        Ok(())
    }

    fn publish_batch(&mut self, mut batch: Option<UncommittedBatch>) {
        let zmq_batch = match &mut batch {
            Some(batch) => std::mem::take(&mut batch.zmq_batch),
            None => crate::zmq::BlockBatch::empty(),
        };
        self.accept_batch(batch);
        self.publish_snapshot();
        if let Some(sender) = &mut self.zmq_sender {
            sender.send_batch(zmq_batch);
        }
    }

    fn accept_batch(&mut self, batch: Option<UncommittedBatch>) {
        let Some(batch) = batch else {
            return;
        };
        assert_eq!(
            batch.connected_before + batch.rollbacks.len(),
            self.utxo.height()
        );
        self.log_connected(batch.logged);
        self.blocks_connected = self
            .blocks_connected
            .saturating_add(u64::try_from(batch.rollbacks.len()).expect("usize fits in u64"));
        assert!(
            self.blocks_connected >= u64::try_from(self.utxo.height()).expect("usize fits in u64")
        );
    }

    fn drop_batch(&mut self, batch: Option<UncommittedBatch>) {
        if self.needs_recovery() {
            self.accept_batch(batch);
            return;
        }
        let Some(batch) = batch else {
            return;
        };
        if let StoreState::Persistent(store) = &self.store {
            if self.mode.is_snapshot_backed() {
                lock_header_store(store).discard_staged_snapshot_undo_to(batch.connected_before);
            } else {
                lock_header_store(store).discard_staged_blocks_to(batch.connected_before);
            }
        }
        self.rollback_batch(batch.rollbacks);
        if self.mode.is_snapshot_backed() {
            self.connected_tx_total = batch.connected_tx_total_before;
        }
        assert_eq!(self.connected_tx_total, batch.connected_tx_total_before);
        assert_eq!(self.utxo.height(), batch.connected_before);
    }

    fn begin_compaction(&mut self) -> Result<Option<UtxoJob>, crate::storage::StorageError> {
        let StoreState::Persistent(store) = &self.store else {
            return Ok(None);
        };
        let forest = self
            .utxo
            .forest_mut()
            .expect("persistent store has a forest");
        if forest.needs_compaction().is_none() {
            return Ok(None);
        }
        let detached = lock_header_store(store).storage().utxo_grid_storage();
        let storage = UtxoJobStorage::new(detached, store);
        let work = forest
            .begin_compaction(COMPACTION_STEPS_PER_CHECKPOINT_MAX)
            .map_err(crate::utxo_forest::ForestError::to_storage_error)?;
        self.utxo_io = UtxoIo::CompactionRunning;
        Ok(Some(UtxoJob {
            chain_id: self.id,
            storage,
            work: UtxoWork::Compaction(work),
        }))
    }

    fn commit_compaction(
        &mut self,
        prepared: Result<Option<Box<PreparedCompactionWork>>, crate::storage::StorageError>,
    ) -> Result<(), crate::storage::StorageError> {
        let StoreState::Persistent(store) = &self.store else {
            unreachable!("a compaction runs with a persistent store");
        };
        let forest = self
            .utxo
            .forest_mut()
            .expect("persistent store has a forest");
        let PreparedCompactionWork { prepared, started } = match prepared {
            Ok(Some(prepared)) => *prepared,
            Ok(None) => {
                forest.cancel_checkpoint();
                return Ok(());
            }
            Err(error) => {
                forest.cancel_checkpoint();
                return Err(error);
            }
        };
        let result = {
            let mut store = lock_header_store(store);
            let utxo_checkpoint = crate::storage::UtxoCheckpoint {
                coins_count: store.utxo_checkpoint().coins_count,
                grid: Some(prepared.grid_checkpoint().clone()),
            };
            store.commit_utxo_only(utxo_checkpoint)
        };
        if let Err(error) = result {
            forest.mark_needs_recovery();
            return Err(error);
        }
        let compaction_elapsed = started.elapsed();
        let report = forest.finish_compact_step(prepared);
        let steps = std::num::NonZeroU64::new(report.steps)
            .expect("completed compaction ran at least one step");
        self.utxo
            .record_compaction(steps, report.output_bytes, compaction_elapsed);
        self.publish_snapshot();
        Ok(())
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn connect_blocks(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
    ) -> Result<
        (
            crate::utxo::ConnectedBlock,
            Vec<crate::utxo::ConnectedBlock>,
        ),
        crate::utxo::ConnectError,
    > {
        self.connect_blocks_indexed(first, rest)
            .map_err(ConnectBlocksError::into_connect_error)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn connect_blocks_indexed(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
    ) -> Result<
        (
            crate::utxo::ConnectedBlock,
            Vec<crate::utxo::ConnectedBlock>,
        ),
        ConnectBlocksError,
    > {
        let connected = self.connect_whole_batch(first, rest)?;
        self.run_utxo_jobs().map_err(ConnectBlocksError::Storage)?;
        Ok(connected)
    }

    pub(crate) fn connect_whole_batch(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
    ) -> Result<
        (
            crate::utxo::ConnectedBlock,
            Vec<crate::utxo::ConnectedBlock>,
        ),
        ConnectBlocksError,
    > {
        self.connect_blocks_indexed_inner(first, rest, false)
    }

    pub(crate) fn connect_blocks_indexed_up_to_flush(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
    ) -> Result<
        (
            crate::utxo::ConnectedBlock,
            Vec<crate::utxo::ConnectedBlock>,
        ),
        ConnectBlocksError,
    > {
        self.connect_blocks_indexed_inner(first, rest, true)
    }

    pub(crate) fn is_work_min_reached(&self) -> bool {
        self.work >= self.work_min
    }

    pub(crate) fn height_of(&self, hash: bitcoin_hashes::sha256d::Hash) -> Option<usize> {
        self.header_height(hash)
    }

    pub(crate) fn check_branch_tip(
        &self,
        fork_height: usize,
        branch: &[crate::block::BlockHeader],
        clock: u64,
    ) -> Result<BlockPosition, ExtendError> {
        assert!(!branch.is_empty());
        let last_index = branch.len() - 1;
        let mut work_cache = crate::pow::WorkCache::new(self.network());
        let (hash, _) = self.check(
            fork_height,
            branch,
            last_index,
            time_max(clock),
            &mut work_cache,
        )?;
        let ancestors = Ancestors {
            below_tip: &self.below_tip[..fork_height],
            tip: self.header_at(fork_height),
            batch: &branch[..last_index],
        };
        Ok(BlockPosition {
            network: self.network(),
            height: std::num::NonZeroUsize::MIN.saturating_add(fork_height + last_index),
            hash,
            prev_median_time_past: ancestors.median_time_past(),
        })
    }

    pub(crate) fn is_branch_heavier(
        &self,
        fork_height: usize,
        branch: &[crate::block::BlockHeader],
    ) -> bool {
        let mut work_cache = crate::pow::WorkCache::new(self.network());
        let work = branch
            .iter()
            .fold(self.work_at(fork_height), |work, header| {
                work.saturating_add(stored_work_cached(&mut work_cache, header))
            });
        work > self.work
    }

    pub(crate) fn commit_branch(
        &mut self,
        fork_height: usize,
        branch: Vec<crate::block::BlockHeader>,
    ) -> Result<(), ExtendError> {
        assert!(self.is_branch_heavier(fork_height, &branch));
        let clock = branch
            .iter()
            .map(|header| u64::from(header.time))
            .max()
            .expect("a heavier branch has a header");
        let last_hash = branch.last().map(crate::block::BlockHeader::hash);
        if fork_height == self.below_tip.len() {
            match self.prepare_extend_headers(branch, clock)? {
                ChainStep::Done(()) => {}
                ChainStep::Pending(token, commit) => {
                    self.finish_header_commit(token, commit.run())?;
                }
            }
        } else {
            let start = self.sync_start(fork_height);
            let step =
                self.prepare_extend_low_work_branch(start, branch, false, clock, self.work_min)?;
            match step {
                ExtendStep::Done(extended) => {
                    assert!(matches!(extended, Extended::Reorged { .. }));
                }
                ExtendStep::Pending(token, commit) => {
                    let committed = self.finish_header_commit(token, commit.run())?;
                    assert!(matches!(committed, CommittedExtended::Reorged { .. }));
                }
            }
        }
        assert_eq!(Some(self.tip.hash()), last_hash);
        Ok(())
    }

    pub(crate) fn drop_unconnected_headers(
        &mut self,
    ) -> Result<usize, crate::storage::StorageError> {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        let connected_height = self.connected_height();
        let dropped = self.below_tip.len() - connected_height;
        if dropped == 0 {
            return Ok(0);
        }
        if let StoreState::Persistent(store) = &self.store {
            self.commit_header_truncation(&mut lock_header_store(store), connected_height)?;
        }
        self.truncate_headers_to(connected_height);
        assert_eq!(self.connected_height(), self.below_tip.len());
        self.publish_snapshot();
        Ok(dropped)
    }

    fn commit_header_truncation(
        &self,
        store: &mut crate::storage::HeaderStore,
        height: usize,
    ) -> Result<(), crate::storage::StorageError> {
        assert!(height >= self.connected_height());
        assert!(height < self.below_tip.len());
        let plan = store.prepare_commit(
            height,
            &self.below_tip,
            &self.tip,
            &[],
            self.header_at(height).hash(),
            self.work_at(height),
        )?;
        store.execute_commit(plan)
    }

    fn has_invalidated_blocks(&self) -> bool {
        !self.invalidated_blocks.is_empty() || !self.invalidated.entries.is_empty()
    }

    fn is_block_invalid(&self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        (!self.invalidated_blocks.is_empty() && self.invalidated_blocks.contains(&hash))
            || self.invalidated.contains(hash)
    }

    pub(crate) fn record_invalid_block_and_rollback(
        &mut self,
    ) -> Result<(), crate::storage::StorageError> {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        let connected_height = self.connected_height();
        assert!(connected_height < self.below_tip.len());
        let invalid_hash = self.header_at(connected_height + 1).hash();
        assert!(!self.is_block_invalid(invalid_hash));
        let mut next_order = self.invalidated_order.clone();
        let evicted = if next_order.len() == INVALIDATED_BLOCKS_MAX {
            next_order.pop_front()
        } else {
            None
        };
        next_order.push_back(invalid_hash);
        if let StoreState::Persistent(store) = &self.store {
            let mut store = lock_header_store(store);
            store.write_invalid_blocks(next_order.make_contiguous())?;
            self.commit_header_truncation(&mut store, connected_height)?;
        }
        self.truncate_headers_to(connected_height);
        self.invalidation_epoch = self
            .invalidation_epoch
            .checked_add(1)
            .expect("invalidation epoch fits in u64");
        self.invalidated_order = next_order;
        if let Some(hash) = evicted {
            assert!(self.invalidated_blocks.remove(&hash));
        }
        assert!(self.invalidated_blocks.insert(invalid_hash));
        if self
            .precious_block
            .is_some_and(|precious| self.is_block_invalid(precious))
        {
            self.precious_block = None;
        }
        assert_eq!(self.invalidated_blocks.len(), self.invalidated_order.len());
        assert!(self.invalidated_blocks.len() <= INVALIDATED_BLOCKS_MAX);
        assert_eq!(self.connected_height(), self.below_tip.len());
        self.publish_snapshot();
        Ok(())
    }

    pub(crate) fn record_invalid_unconnected_block_and_rollback(
        &mut self,
        position: BlockPosition,
    ) -> Result<Option<usize>, crate::storage::StorageError> {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        let invalid_hash = position.hash();
        let height = position.height().get();
        let connected_height = self.connected_height();
        assert!(height > connected_height || self.header_at(height).hash() != invalid_hash);
        let on_active_chain = height > connected_height
            && height <= self.below_tip.len()
            && self.header_at(height).hash() == invalid_hash;
        let adding_invalid_hash = !self.invalidated_blocks.contains(&invalid_hash);
        if !on_active_chain && !adding_invalid_hash {
            return Ok(None);
        }
        let (mut next_order, evicted) = if adding_invalid_hash {
            let mut next_order = self.invalidated_order.clone();
            let evicted = if next_order.len() == INVALIDATED_BLOCKS_MAX {
                next_order.pop_front()
            } else {
                None
            };
            next_order.push_back(invalid_hash);
            (Some(next_order), evicted)
        } else {
            (None, None)
        };
        let fork_height = on_active_chain.then(|| height - 1);
        if let StoreState::Persistent(store) = &self.store {
            let mut store = lock_header_store(store);
            if let Some(order) = next_order.as_mut() {
                store.write_invalid_blocks(order.make_contiguous())?;
            }
            if let Some(fork_height) = fork_height {
                self.commit_header_truncation(&mut store, fork_height)?;
            }
        }
        if let Some(fork_height) = fork_height {
            self.truncate_headers_to(fork_height);
            self.invalidation_epoch = self
                .invalidation_epoch
                .checked_add(1)
                .expect("invalidation epoch fits in u64");
        }
        if let Some(next_order) = next_order {
            self.invalidated_order = next_order;
            if let Some(hash) = evicted {
                assert!(self.invalidated_blocks.remove(&hash));
            }
            assert!(self.invalidated_blocks.insert(invalid_hash));
            if self
                .precious_block
                .is_some_and(|precious| self.is_block_invalid(precious))
            {
                self.precious_block = None;
            }
        }
        assert_eq!(self.invalidated_blocks.len(), self.invalidated_order.len());
        assert!(self.invalidated_blocks.len() <= INVALIDATED_BLOCKS_MAX);
        if let Some(fork_height) = fork_height {
            assert_eq!(self.below_tip.len(), fork_height);
            assert!(self.below_tip.len() >= self.connected_height());
            self.publish_snapshot();
        }
        Ok(fork_height)
    }

    pub(crate) fn invalidate_block(
        &mut self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<usize>, InvalidateBlockError> {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        if self.invalidated.contains(hash) {
            return Ok(None);
        }
        let Some(height) = self.header_height(hash) else {
            return Err(InvalidateBlockError::NotFound);
        };
        if height == 0 {
            return Err(InvalidateBlockError::Genesis);
        }
        let fork_height = height - 1;
        let tip_height = self.below_tip.len();
        assert!(height <= tip_height);
        let fork_hash = self.header_at(fork_height).hash();
        let fork_work = self.work_at(fork_height);
        if self.work >= self.work_min && fork_work < self.work_min {
            return Err(InvalidateBlockError::BelowMinimumChainWork);
        }
        let branch_len = std::num::NonZeroUsize::new(tip_height - fork_height)
            .expect("invalidated branch has at least one header");
        let tip_hash = self.tip.hash();
        if !self
            .invalidated
            .can_insert_branch(branch_len.get(), tip_hash)
        {
            return Err(InvalidateBlockError::CapacityReached);
        }
        self.ensure_healthy()
            .map_err(InvalidateBlockError::Storage)?;

        let connected_before = self.utxo.height();
        let was_initial_download = self.zmq_sender.as_ref().is_some_and(|sender| {
            let best_block = self.header_at(connected_before);
            is_initial_download(
                self.connected_work,
                self.work_min,
                best_block.time,
                sender.clock(),
            )
        });

        let action = if let Some(store) = self.shared_store() {
            let (action, checkpoint) =
                self.plan_persistent_reorg(fork_height)
                    .map_err(|error| match error {
                        PersistentReorgError::SnapshotBacked => {
                            InvalidateBlockError::SnapshotBacked
                        }
                        PersistentReorgError::Pruned { .. } => InvalidateBlockError::Pruned,
                        PersistentReorgError::Storage(error) => {
                            InvalidateBlockError::Storage(error)
                        }
                    })?;
            let mut guard = lock_header_store(&store);
            let commit_result = guard
                .prepare_commit_with_utxo(
                    fork_height,
                    &self.below_tip,
                    &self.tip,
                    &[],
                    fork_hash,
                    fork_work,
                    checkpoint,
                )
                .and_then(|plan| guard.execute_commit(plan));
            if let Err(error) = commit_result {
                drop(guard);
                if matches!(
                    action,
                    ReorgAction::ResetToGenesis { .. } | ReorgAction::FlushBelowCommitted { .. }
                ) && let Some(forest) = self.utxo.forest_mut()
                {
                    forest.mark_needs_recovery();
                }
                return Err(InvalidateBlockError::Storage(error));
            }
            action
        } else {
            if let ChainStateMode::SnapshotBacked {
                snapshot_height, ..
            } = &self.mode
                && fork_height < snapshot_height.get()
            {
                return Err(InvalidateBlockError::SnapshotBacked);
            }
            if fork_height < connected_before {
                ReorgAction::Memory
            } else {
                ReorgAction::None
            }
        };

        let branch_entries: Vec<(bitcoin_hashes::sha256d::Hash, InvalidatedHeader)> = (height
            ..=tip_height)
            .map(|h| {
                let header = self.header_at(h);
                (
                    header.hash(),
                    InvalidatedHeader {
                        prev: header.prev,
                        height: h,
                    },
                )
            })
            .collect();

        let mut should_compact_after_reorg = false;
        match action {
            ReorgAction::Memory => self.disconnect_to(fork_height),
            ReorgAction::None => {}
            ReorgAction::ToCommitted {
                committed_coins,
                committed_next_out,
                #[cfg(any(test, fuzzing))]
                bitset_reorg,
            } => {
                self.utxo.clear_forest_nursery();
                self.utxo.set_tip_after_reorg(
                    fork_height,
                    fork_hash,
                    committed_coins,
                    committed_next_out,
                    #[cfg(any(test, fuzzing))]
                    bitset_reorg,
                );
                self.connected_work = fork_work;
                self.restore_committed_tx_counts(fork_height);
            }
            ReorgAction::Staged { steps } => {
                self.apply_staged_disconnects(&steps);
            }
            ReorgAction::ResetToGenesis { prepared_reset } => {
                if let Some(reset) = prepared_reset
                    && let Some(forest) = self.utxo.forest_mut()
                {
                    forest.finish_reset_empty(*reset);
                } else {
                    self.utxo.clear_forest_nursery();
                }
                let genesis_hash = self.network().genesis().hash();
                self.utxo.set_tip_after_reorg(
                    0,
                    genesis_hash,
                    0,
                    0,
                    #[cfg(any(test, fuzzing))]
                    crate::utxo::BitsetReorg::ResetToGenesis,
                );
                self.connected_work = self.work_at(0);
                self.truncate_connected_tx_counts(1);
            }
            ReorgAction::FlushBelowCommitted {
                prepared_flush,
                new_coins_count,
                new_next_out_num,
                disconnected_work,
                #[cfg(any(test, fuzzing))]
                bitset_reorg,
            } => {
                if let Some(flush) = prepared_flush
                    && let Some(forest) = self.utxo.forest_mut()
                {
                    let TimedForestFlush { prepared, elapsed } = *flush;
                    let (flushes, flush_bytes) = forest.finish_flush(prepared);
                    self.utxo.record_flush(flushes, flush_bytes, elapsed);
                } else {
                    self.utxo.clear_forest_nursery();
                }
                assert!(self.utxo.nursery().is_empty());
                self.utxo.set_tip_after_reorg(
                    fork_height,
                    fork_hash,
                    new_coins_count,
                    new_next_out_num,
                    #[cfg(any(test, fuzzing))]
                    bitset_reorg,
                );
                self.connected_work = self.connected_work.minus(disconnected_work);
                self.restore_committed_tx_counts(fork_height);
                should_compact_after_reorg = true;
            }
        }

        if let StoreState::Persistent(store) = &self.store {
            if self.mode.is_snapshot_backed() {
                if let Some(undo) = lock_header_store(store).staged_snapshot_undo() {
                    assert_eq!(self.utxo.height() as u64, undo.height.get());
                    assert_eq!(self.utxo.next_out_num(), undo.next_out_num);
                }
            } else {
                let guard = lock_header_store(store);
                assert_eq!(self.utxo.height(), guard.staged_blocks_height());
                assert_eq!(self.utxo.next_out_num(), guard.staged_next_out_num());
            }
        }

        if self.swiftsync_session.is_some() {
            self.swiftsync_abort();
        }

        let connected_after = self.utxo.height();
        assert!(connected_after <= connected_before);
        let should_publish_disconnects = connected_after < connected_before
            && self
                .zmq_sender
                .as_mut()
                .is_some_and(|sender| sender.wants_sequence_publication(was_initial_download));
        let disconnected_hashes: Vec<_> = if should_publish_disconnects {
            ((connected_after + 1)..=connected_before)
                .rev()
                .map(|h| self.header_at(h).hash())
                .collect()
        } else {
            Vec::new()
        };

        self.invalidated.insert_branch(&branch_entries);
        if self
            .precious_block
            .is_some_and(|precious| self.invalidated.contains(precious))
        {
            self.precious_block = None;
        }
        self.invalidation_epoch = self
            .invalidation_epoch
            .checked_add(1)
            .expect("invalidation epoch overflow");

        self.truncate_headers_to(fork_height);
        if should_compact_after_reorg {
            self.utxo_io = UtxoIo::CompactionReady;
        }
        assert!(self.invalidated.contains(hash));
        assert_eq!(self.tip.hash(), fork_hash);
        assert_eq!(self.work, fork_work);
        assert_eq!(
            self.utxo.best_block(),
            self.header_at(self.utxo.height()).hash()
        );
        self.publish_snapshot();
        if !disconnected_hashes.is_empty() {
            self.publish_zmq_block_disconnects(&disconnected_hashes, was_initial_download);
        }
        Ok(Some(fork_height))
    }

    pub(crate) fn reconsider_block(
        &mut self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<(), ReconsiderBlockError> {
        let known_active = self.header_height(hash).is_some();
        let known_invalid = self.invalidated.contains(hash);
        if !known_active && !known_invalid {
            return Err(ReconsiderBlockError::NotFound);
        }
        let _removed = self.invalidated.reconsider(hash);
        assert!(!self.invalidated.contains(hash));
        assert!(!self.invalidated.has_descendant(hash));
        self.publish_snapshot();
        Ok(())
    }

    pub(crate) fn precious_block(&mut self, hash: bitcoin_hashes::sha256d::Hash) {
        if !self.is_block_invalid(hash) {
            self.precious_block = Some(hash);
            assert_eq!(self.precious_block, Some(hash));
        }
    }

    pub(crate) fn verify_chain(
        &self,
        check_level: VerifyChainLevel,
        num_blocks: VerifyChainBlocks,
    ) -> bool {
        let connected_height = self.connected_height();
        if connected_height == 0 {
            return true;
        }
        let stop_height = match num_blocks {
            VerifyChainBlocks::All => 1,
            VerifyChainBlocks::Last(count) => connected_height
                .saturating_sub(count.get())
                .saturating_add(1)
                .max(1),
        };
        assert!(stop_height >= 1);
        assert!(stop_height <= connected_height);

        let StoreState::Persistent(store) = &self.store else {
            for height in (stop_height..=connected_height).rev() {
                let header = self.header_at(height);
                if header.prev != self.header_at(height - 1).hash() {
                    return false;
                }
            }
            return true;
        };

        let guard = lock_header_store(store);
        let prune_height = guard.prune_state().prune_height();
        let is_snapshot_backed = self.mode.is_snapshot_backed();
        let staged_blocks_height = guard.staged_blocks_height();
        let mut expected_end_out_num = if check_level.get() >= 4 && !is_snapshot_backed {
            if self.utxo.next_out_num() != guard.staged_next_out_num() {
                return false;
            }
            Some(self.utxo.next_out_num())
        } else {
            None
        };

        for height in (stop_height..=connected_height).rev() {
            const { assert!(usize::BITS <= u64::BITS) };
            if (height as u64) <= prune_height {
                break;
            }
            let Some(height_nz) = std::num::NonZeroUsize::new(height) else {
                break;
            };
            let header = *self.header_at(height);
            if header.prev != self.header_at(height - 1).hash() {
                return false;
            }
            if is_snapshot_backed && height > staged_blocks_height {
                continue;
            }
            let Some(position) = self.block_position(height_nz) else {
                return false;
            };
            let Ok((meta, raw_block, raw_undo)) = guard.read_block_and_undo(height_nz) else {
                return false;
            };

            let Some(block) = crate::block::Block::decode_exact(&raw_block) else {
                return false;
            };
            if block.header != header || block.header.hash() != position.hash() {
                return false;
            }
            if check_level.get() == 0 {
                continue;
            }

            let Some(checked) = crate::block::CheckedBlock::decode_raw(position, &raw_block) else {
                return false;
            };
            if check_level.get() == 1 {
                continue;
            }

            if meta.out_count != checked.outputs_count() {
                return false;
            }
            let Some(decoded) = crate::utxo::decode_block_disconnect(&checked, &raw_undo) else {
                return false;
            };
            if check_level.get() == 2 {
                continue;
            }

            let script_flags = crate::chainparams::script_flags(position);
            let mut available: std::collections::BTreeMap<
                crate::transaction::NonNullOutPoint,
                crate::transaction::SpendableOutput,
            > = decoded
                .spent
                .iter()
                .map(|(outpoint, coin)| (*outpoint, coin.output().clone()))
                .collect();
            for transaction in checked.rest() {
                let Some(resolved) =
                    transaction.resolve_inputs(|outpoint| available.get(&outpoint))
                else {
                    return false;
                };
                let precomputed = resolved.precompute(|output| output);
                for spending in precomputed.spending_inputs() {
                    if crate::script::verify_script(spending, script_flags).is_err() {
                        return false;
                    }
                }
                for tx_in in transaction.inputs() {
                    available.remove(&tx_in.previous_output());
                }
                let txid = transaction.txid();
                for (vout, output) in (0u32..).zip(transaction.outputs().iter()) {
                    if let crate::transaction::CheckedOutput::Spendable(spendable) = output {
                        let outpoint =
                            crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout);
                        available.insert(outpoint, spendable.clone());
                    }
                }
            }

            if check_level.get() >= 4 {
                let out_range = meta.out_range();
                if let Some(expected_end) = expected_end_out_num
                    && out_range.end_out_num() != expected_end
                {
                    return false;
                }
                if height == 1 && out_range.first_out_num() != 0 {
                    return false;
                }
                expected_end_out_num = Some(out_range.first_out_num());
            }
        }
        true
    }

    pub(crate) fn mining_base(&self, clock: u64) -> MiningBase {
        let connected_height = self.connected_height();
        let prev = self.header_at(connected_height);
        let ancestors = Ancestors {
            below_tip: &self.below_tip[..connected_height],
            tip: prev,
            batch: &[],
        };
        let height = std::num::NonZeroUsize::MIN.saturating_add(connected_height);
        let recent_times = ancestors.recent_times();
        let time_min = recent_times
            .median_time_past()
            .saturating_add(1)
            .max(crate::pow::timewarp_time_min(self.network(), ancestors));
        let time = time_min.max(u32::try_from(clock).unwrap_or(u32::MAX));
        let bits = crate::pow::required_bits(self.network(), ancestors, time)
            .expect("a valid header is followed by a target");
        MiningBase {
            network: self.network(),
            height,
            prev_hash: prev.hash(),
            time,
            time_min,
            bits,
            recent_times,
        }
    }

    pub(crate) fn check_proposal_header(
        &self,
        header: crate::block::BlockHeader,
        clock: u64,
    ) -> Result<BlockPosition, ExtendError> {
        let network = self.network();
        let connected_height = self.connected_height();
        let base = self.header_at(connected_height);
        if header.prev != base.hash() {
            return Err(ExtendError::NotOnTip);
        }
        if self.is_block_invalid(header.hash()) {
            return Err(ExtendError::Invalidated);
        }
        let ancestors = Ancestors {
            below_tip: &self.below_tip[..connected_height],
            tip: base,
            batch: &[],
        };
        if crate::pow::required_bits(network, ancestors, header.time) != Some(header.bits) {
            return Err(ExtendError::WrongBits);
        }
        if header.time <= ancestors.median_time_past() {
            return Err(ExtendError::TimeTooOld);
        }
        if header.time < crate::pow::timewarp_time_min(network, ancestors) {
            return Err(ExtendError::TimeTimewarpAttack);
        }
        if u64::from(header.time) > time_max(clock) {
            return Err(ExtendError::TimeTooNew);
        }
        if header.version < network.version_min(ancestors.height_above()) {
            return Err(ExtendError::VersionTooLow);
        }
        let position = BlockPosition {
            network,
            height: std::num::NonZeroUsize::MIN.saturating_add(connected_height),
            hash: header.hash(),
            prev_median_time_past: ancestors.median_time_past(),
        };
        assert_eq!(position.height().get(), connected_height + 1);
        assert_eq!(position.hash(), header.hash());
        Ok(position)
    }

    pub(crate) fn mining_info(&self, clock: u64, window: HashRateWindow) -> MiningInfo {
        let network = self.network();
        let blocks = self.connected_height();
        let tip = self.header_at(blocks);
        let target =
            crate::pow::target_bytes(tip.bits, network).expect("connected tip has a valid target");
        let next = self.mining_base(clock);
        assert_eq!(next.height.get(), blocks + 1);
        assert_eq!(next.prev_hash, tip.hash());
        let network_hash_ps = self.network_hash_ps_at(window, blocks);
        MiningInfo {
            network,
            blocks,
            bits: tip.bits,
            target,
            network_hash_ps,
            next,
        }
    }

    pub(crate) fn network_hash_ps(
        &self,
        window: HashRateWindow,
        height: HashRateHeight,
    ) -> Option<f64> {
        let tip_height = self.connected_height();
        let height = match height {
            HashRateHeight::Tip => tip_height,
            HashRateHeight::At(target) if target <= tip_height => target,
            HashRateHeight::At(_) => return None,
        };
        Some(self.network_hash_ps_at(window, height))
    }

    fn network_hash_ps_at(&self, window: HashRateWindow, height: usize) -> f64 {
        assert!(height <= self.utxo.height());
        if height == 0 {
            return 0.0;
        }
        let lookup = match window {
            HashRateWindow::SinceRetarget => (height % crate::pow::PERIOD_HEADERS_COUNT) + 1,
            HashRateWindow::Blocks(blocks) => blocks.get(),
        }
        .min(height);
        assert!(lookup >= 1);
        assert!(lookup <= height);

        let mut min_time = i64::from(self.header_at(height).time);
        let mut max_time = min_time;
        for step in 1..=lookup {
            let block_time = i64::from(self.header_at(height - step).time);
            min_time = min_time.min(block_time);
            max_time = max_time.max(block_time);
        }
        if min_time == max_time {
            return 0.0;
        }
        let work_diff = self.work_at(height).minus(self.work_at(height - lookup));
        let time_diff = (max_time - min_time) as f64;
        assert!(time_diff > 0.0);
        let hash_ps = work_diff.to_f64() / time_diff;
        assert!(hash_ps.is_finite());
        assert!(hash_ps >= 0.0);
        hash_ps
    }

    pub(crate) fn trial_connect(
        &mut self,
        fork_height: usize,
        headers: &[crate::block::BlockHeader],
        blocks: &[&crate::block::CheckedBlock],
    ) -> Result<crate::transaction::Amount, ConnectBlocksError> {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        assert_eq!(headers.len(), blocks.len());
        self.ensure_healthy().map_err(ConnectBlocksError::Storage)?;
        let connected_before = self.utxo.height();
        let tip_before = self.tip();
        let connected_work_before = self.connected_work;
        let connected_tx_total_before = self.connected_tx_total;
        assert!(fork_height <= connected_before);
        let Some((first, rest)) = blocks.split_first() else {
            unreachable!("a trial connects at least one block");
        };
        let last_hash = headers.last().map(crate::block::BlockHeader::hash);
        assert_eq!(
            last_hash,
            blocks.last().map(|block| block.position().hash())
        );

        let steps = if fork_height < connected_before {
            if let ChainStateMode::SnapshotBacked {
                snapshot_height, ..
            } = &self.mode
                && fork_height < snapshot_height.get()
            {
                let io = std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "cannot trial-connect fork below assumeutxo snapshot base height",
                );
                return Err(ConnectBlocksError::Storage(
                    crate::storage::StorageError::from_io(
                        self.mode.active_grid_file(),
                        crate::storage::Operation::Read,
                        &io,
                    ),
                ));
            }
            if let StoreState::Persistent(store) = &self.store {
                let mut snapshot = self
                    .snapshot_disconnect(&lock_header_store(store), fork_height)
                    .map_err(|error| ConnectBlocksError::Storage(error.into_storage(&self.mode)))?;
                self.read_disconnect_steps(fork_height, snapshot.as_mut())
                    .map_err(ConnectBlocksError::Storage)?
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        let tx_counts_above = if !self.mode.is_snapshot_backed() {
            self.connected_tx_counts[fork_height + 1..].to_vec()
        } else {
            Vec::new()
        };
        let checkpoint =
            (fork_height < connected_before).then(|| self.utxo.checkpoint_above(fork_height));
        if checkpoint.is_some() {
            match self.store {
                StoreState::Persistent(_) => self.apply_staged_disconnects(&steps),
                StoreState::Memory => self.disconnect_to(fork_height),
                StoreState::CommitInFlight => unreachable!("storage commit state checked at entry"),
            }
        }
        assert_eq!(self.utxo.height(), fork_height);

        let headers_above = self.swap_headers_above(fork_height, headers);
        let result = self
            .connect_batch_in_memory(first, rest, ConnectBatchMode::Trial)
            .map(|batch| {
                self.rollback_batch(batch.rollbacks);
                batch
                    .fees
                    .last()
                    .copied()
                    .expect("a trial connects its last block")
            });
        assert_eq!(self.utxo.height(), fork_height);
        let headers_trial = self.swap_headers_above(fork_height, &headers_above);
        assert_eq!(headers_trial, headers);

        if let Some(checkpoint) = checkpoint {
            self.utxo.restore_checkpoint(checkpoint);
        }
        if !self.mode.is_snapshot_backed() {
            for tx_count in tx_counts_above {
                self.push_connected_tx_count(tx_count);
            }
        } else {
            self.connected_tx_total = connected_tx_total_before;
        }
        self.connected_work = connected_work_before;
        assert_eq!(self.connected_height(), connected_before);
        assert_eq!(self.connected_tx_total, connected_tx_total_before);
        assert_eq!(self.connected_work, self.work_at(connected_before));
        assert_eq!(self.tip(), tip_before);
        result
    }

    pub(crate) fn trial_connect_proposal(
        &mut self,
        header: crate::block::BlockHeader,
        block: &crate::block::CheckedBlock,
    ) -> Result<crate::transaction::Amount, ConnectBlocksError> {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        self.ensure_healthy().map_err(ConnectBlocksError::Storage)?;
        let connected_before = self.utxo.height();
        let tip_before = self.tip();
        let connected_work_before = self.connected_work;
        let connected_tx_total_before = self.connected_tx_total;
        assert_eq!(header.prev, self.header_hash_at(connected_before));
        assert_eq!(header.hash(), block.position().hash());

        let headers_above = self.swap_proposal_header_above(connected_before, header);
        let result = self
            .connect_batch_in_memory(block, &[], ConnectBatchMode::Trial)
            .map(|batch| {
                self.rollback_batch(batch.rollbacks);
                batch
                    .fees
                    .last()
                    .copied()
                    .expect("a trial connects its last block")
            });
        assert_eq!(self.utxo.height(), connected_before);
        let headers_trial = self.swap_headers_above(connected_before, &headers_above);
        assert_eq!(headers_trial, [header]);

        self.connected_work = connected_work_before;
        assert_eq!(self.connected_height(), connected_before);
        assert_eq!(self.connected_tx_total, connected_tx_total_before);
        assert_eq!(self.connected_work, self.work_at(connected_before));
        assert_eq!(self.tip(), tip_before);
        result
    }

    fn swap_proposal_header_above(
        &mut self,
        fork_height: usize,
        header: crate::block::BlockHeader,
    ) -> Vec<crate::block::BlockHeader> {
        let tip_height = self.below_tip.len();
        assert!(fork_height <= tip_height);
        let replaced = if fork_height < tip_height {
            let above = self.below_tip[fork_height + 1..]
                .iter()
                .copied()
                .chain(std::iter::once(self.tip))
                .collect();
            self.truncate_headers_to(fork_height);
            above
        } else {
            Vec::new()
        };
        let mut work_cache = crate::pow::WorkCache::new(self.network());
        let header_work = stored_work_cached(&mut work_cache, &header);
        let prev_work = self.work;
        self.below_tip
            .push(std::mem::replace(&mut self.tip, header));
        self.below_tip_work.push(prev_work);
        let tip_height = self.below_tip.len();
        assert_eq!(self.header_heights.insert(header.hash(), tip_height), None);
        self.work = prev_work.saturating_add(header_work);
        assert_eq!(self.below_tip_work.len(), self.below_tip.len());
        replaced
    }

    fn swap_headers_above(
        &mut self,
        fork_height: usize,
        headers: &[crate::block::BlockHeader],
    ) -> Vec<crate::block::BlockHeader> {
        let tip_height = self.below_tip.len();
        assert!(fork_height <= tip_height);
        let replaced = if fork_height < tip_height {
            let above = self.below_tip[fork_height + 1..]
                .iter()
                .copied()
                .chain(std::iter::once(self.tip))
                .collect();
            self.truncate_headers_to(fork_height);
            above
        } else {
            Vec::new()
        };
        if let Some(last) = headers.last() {
            let mut work_cache = crate::pow::WorkCache::new(self.network());
            let work = headers.iter().fold(self.work, |work, header| {
                work.saturating_add(stored_work_cached(&mut work_cache, header))
            });
            self.extend_store(headers, last.hash(), u64::MAX, work, &mut work_cache);
        }
        assert_eq!(self.below_tip.len(), fork_height + headers.len());
        replaced
    }

    fn connect_batch_in_memory(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
        mode: ConnectBatchMode,
    ) -> Result<ConnectedBatch, ConnectBlocksError> {
        let (stop_on_flush, record_metrics) = match mode {
            ConnectBatchMode::Trial => (false, false),
            ConnectBatchMode::Commit { stop_on_flush } => (stop_on_flush, true),
        };
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        let connected_before = self.utxo.height();
        let has_store = matches!(self.store, StoreState::Persistent(_));
        let total_blocks = 1 + rest.len();
        let mut undos = if has_store {
            Vec::with_capacity(total_blocks)
        } else {
            Vec::new()
        };
        let mut rollbacks = Vec::with_capacity(total_blocks);
        let mut tx_counts = Vec::with_capacity(total_blocks);
        let mut fees = Vec::with_capacity(total_blocks);
        let mut first_connected = None;
        let mut rest_connected = Vec::with_capacity(rest.len());
        let (script_result, non_script_error) = {
            let mut session = self.script_pool.begin_session();
            let mut non_script_error = None;
            let mut stopped_on_script_failure = false;
            let blocks: Vec<&crate::block::CheckedBlock> =
                std::iter::once(first).chain(rest.iter().copied()).collect();
            let mut prefetch_blocks_max = crate::utxo::PREFETCH_BATCH_BLOCKS_MAX;
            'connect: while rollbacks.len() < total_blocks {
                let batch_start = rollbacks.len();
                if session.has_failure_before(batch_start) {
                    stopped_on_script_failure = true;
                    break;
                }
                let batch_end = total_blocks.min(batch_start + prefetch_blocks_max);
                let candidates = linked_prefetch_candidates(
                    &self.utxo,
                    &self.below_tip,
                    &self.tip,
                    &blocks[batch_start..batch_end],
                );
                let prefetch_started =
                    (record_metrics && self.utxo.forest().is_some()).then(std::time::Instant::now);
                let prefetched = if let Some(reader) = self
                    .store
                    .utxo_grid_reader_for(self.mode.active_grid_slot())
                {
                    self.utxo.prefetch_blocks(
                        Some(crate::utxo_forest::PrefetchSource::SectorReader(reader)),
                        &candidates,
                    )
                } else {
                    let guard = self.store.lock_if_persistent();
                    let storage = guard
                        .as_deref()
                        .map(crate::storage::HeaderStore::storage)
                        .map(crate::utxo_forest::PrefetchSource::Storage);
                    self.utxo.prefetch_blocks(storage, &candidates)
                };
                if let Some(started) = prefetch_started {
                    let lookup_stats = prefetched
                        .as_ref()
                        .map(crate::utxo::PrefetchedBlocks::lookup_stats)
                        .unwrap_or_default();
                    self.utxo.record_prefetch(started.elapsed(), lookup_stats);
                }
                let prefetched = match prefetched {
                    Ok(prefetched) => prefetched,
                    Err(_) if candidates.len() > 1 => {
                        prefetch_blocks_max = 1;
                        continue;
                    }
                    Err(error) => {
                        non_script_error = Some((batch_start, error));
                        break;
                    }
                };

                for prefetched_block in prefetched.iter() {
                    let block_index = rollbacks.len();
                    if session.has_failure_before(block_index) {
                        stopped_on_script_failure = true;
                        break 'connect;
                    }
                    let block = prefetched_block.block();
                    let Ok(tx_count) = std::num::NonZeroU32::try_from(block.transactions_count())
                    else {
                        non_script_error =
                            Some((block_index, crate::utxo::ConnectError::OutNumOverflow));
                        break 'connect;
                    };
                    let position = block.position();
                    let height = block.height();
                    let block_work = header_work(
                        header_at(&self.below_tip, &self.tip, height.get()),
                        self.utxo.network(),
                    );
                    let block_chain_work = self.connected_work.saturating_add(block_work);
                    assert!(block_chain_work <= self.work);

                    let below_tip = &self.below_tip;
                    let tip = &self.tip;
                    let connect_started = record_metrics.then(std::time::Instant::now);
                    let outcome = self.utxo.connect_prefetched_block(
                        &prefetched_block,
                        |ancestor_height| median_time_past_at(below_tip, tip, ancestor_height),
                        &mut session,
                    );
                    if let Some(started) = connect_started {
                        self.utxo.record_block_connect(started.elapsed());
                    }
                    let outcome = match outcome {
                        Ok(outcome) => outcome,
                        Err(error) => {
                            non_script_error = Some((block_index, error));
                            break 'connect;
                        }
                    };

                    assert_eq!(self.utxo.height(), height.get());
                    assert_eq!(self.utxo.best_block(), position.hash());
                    self.connected_work = block_chain_work;
                    tx_counts.push(tx_count);
                    fees.push(outcome.fees);
                    if has_store {
                        undos.push(outcome.raw_undo);
                    }
                    rollbacks.push((outcome.batch_rollback, block_work));
                    if block_index == 0 {
                        first_connected = Some(outcome.connected);
                    } else {
                        rest_connected.push(outcome.connected);
                    }
                    if stop_on_flush && self.utxo.needs_flush() {
                        break 'connect;
                    }
                }
                assert!(rollbacks.len() > batch_start);
            }
            let script_wait_started = record_metrics.then(std::time::Instant::now);
            let script_result = match &non_script_error {
                Some((failed_block, _)) => session.finish_before(*failed_block),
                None => session.finish(),
            };
            if let Some(started) = script_wait_started {
                self.utxo.record_script_wait(started.elapsed());
            }
            if stopped_on_script_failure {
                assert!(script_result.is_err());
            }
            (script_result, non_script_error)
        };

        let batch_error = match script_result {
            Err(failure) => {
                if let Some((failed_block, _)) = &non_script_error {
                    assert!(failure.block_index < *failed_block);
                }
                Some((
                    failure.block_index,
                    crate::utxo::ConnectError::Script(failure.error),
                ))
            }
            Ok(()) => non_script_error,
        };
        if let Some((failed_index, error)) = batch_error {
            self.rollback_batch(rollbacks);
            assert_eq!(self.utxo.height(), connected_before);
            return Err(ConnectBlocksError::from_block(failed_index, error));
        }

        let first = first_connected.expect("first block connected");
        let connected_blocks = 1 + rest_connected.len();
        if stop_on_flush {
            assert!(connected_blocks <= total_blocks);
            if connected_blocks < total_blocks {
                assert!(self.utxo.needs_flush());
            }
        } else {
            assert_eq!(connected_blocks, total_blocks);
        }
        assert_eq!(tx_counts.len(), connected_blocks);
        assert_eq!(fees.len(), connected_blocks);
        assert_eq!(rollbacks.len(), connected_blocks);
        Ok(ConnectedBatch {
            first,
            rest: rest_connected,
            undos,
            rollbacks,
            tx_counts,
            fees,
        })
    }

    fn connect_blocks_indexed_inner(
        &mut self,
        first: &crate::block::CheckedBlock,
        rest: &[&crate::block::CheckedBlock],
        stop_on_flush: bool,
    ) -> Result<
        (
            crate::utxo::ConnectedBlock,
            Vec<crate::utxo::ConnectedBlock>,
        ),
        ConnectBlocksError,
    > {
        assert!(!matches!(self.store, StoreState::CommitInFlight));
        assert!(self.can_change());
        self.ensure_healthy().map_err(ConnectBlocksError::Storage)?;
        let connected_before = self.utxo.height();
        let connected_tx_total_before = self.connected_tx_total;
        let ConnectedBatch {
            first: first_connected,
            rest: rest_connected,
            undos,
            rollbacks,
            tx_counts,
            fees: _,
        } = match self.connect_batch_in_memory(
            first,
            rest,
            ConnectBatchMode::Commit { stop_on_flush },
        ) {
            Ok(batch) => batch,
            Err(error) => {
                if let StoreState::Persistent(store) = &self.store {
                    if self.mode.is_snapshot_backed() {
                        if let Some(undo) = lock_header_store(store).staged_snapshot_undo() {
                            assert_eq!(self.utxo.height() as u64, undo.height.get());
                            assert_eq!(self.utxo.next_out_num(), undo.next_out_num);
                        }
                    } else {
                        assert_eq!(
                            self.utxo.next_out_num(),
                            lock_header_store(store).staged_next_out_num()
                        );
                    }
                }
                return Err(error);
            }
        };
        let connected_rest_len = rest_connected.len();
        let connected_blocks = 1 + connected_rest_len;
        if self.mode.is_snapshot_backed() {
            for tx_count in tx_counts {
                self.connected_tx_total = self
                    .connected_tx_total
                    .saturating_add(u64::from(tx_count.get()));
            }
        } else {
            for tx_count in tx_counts {
                self.push_connected_tx_count(tx_count);
            }
            assert_eq!(self.connected_tx_counts.len(), self.utxo.height() + 1);
        }
        if let StoreState::Persistent(store) = &self.store {
            assert_eq!(undos.len(), connected_blocks);
            let mut records = Vec::with_capacity(undos.len());
            for (block, undo) in std::iter::once(first)
                .chain(rest[..connected_rest_len].iter().copied())
                .zip(&undos)
            {
                let tx_count = u32::try_from(block.transactions_count().get())
                    .unwrap_or_else(|_| panic!("checked block transaction count fits in u32"));
                records.push(crate::storage::BlockRecord {
                    raw_block: block.raw(),
                    raw_undo: undo,
                    tx_count,
                    out_count: block.outputs_count(),
                });
            }
            assert_eq!(self.utxo.height() - connected_before, records.len());
            assert_eq!(
                self.utxo.best_block(),
                rest[..connected_rest_len]
                    .last()
                    .copied()
                    .unwrap_or(first)
                    .position()
                    .hash()
            );
            if self.mode.is_snapshot_backed() {
                let mut guard = lock_header_store(store);
                if let Some(undo) = guard.staged_snapshot_undo() {
                    assert_eq!(undo.height.get(), connected_before as u64);
                    if let Err(error) = guard.stage_snapshot_undo(&records) {
                        assert_eq!(guard.staged_snapshot_undo(), Some(undo));
                        drop(guard);
                        self.rollback_batch(rollbacks);
                        self.connected_tx_total = connected_tx_total_before;
                        assert_eq!(self.utxo.height(), connected_before);
                        assert_eq!(self.utxo.next_out_num(), undo.next_out_num);
                        return Err(ConnectBlocksError::Storage(error));
                    }
                    let staged = guard
                        .staged_snapshot_undo()
                        .expect("snapshot undo cursor present");
                    assert_eq!(self.utxo.height() as u64, staged.height.get());
                    assert_eq!(self.utxo.next_out_num(), staged.next_out_num);
                }
            } else {
                assert_eq!(
                    lock_header_store(store).staged_blocks_height(),
                    connected_before
                );
                let stage_result = stage_blocks(store, &records);
                let staged_next_out_num = lock_header_store(store).staged_next_out_num();
                if let Err(error) = stage_result {
                    self.rollback_batch(rollbacks);
                    assert_eq!(self.utxo.height(), connected_before);
                    assert_eq!(self.utxo.next_out_num(), staged_next_out_num);
                    return Err(ConnectBlocksError::Storage(error));
                }
                assert_eq!(self.utxo.next_out_num(), staged_next_out_num);
            }
        }
        let batch = UncommittedBatch {
            connected_before,
            connected_tx_total_before,
            rollbacks,
            logged: if self.connect_log.is_some() {
                std::iter::once(first)
                    .chain(rest[..connected_rest_len].iter().copied())
                    .map(LoggedBlock::new)
                    .collect()
            } else {
                Vec::new()
            },
            zmq_batch: self.zmq_batch(first, &rest[..connected_rest_len]),
        };
        if self.utxo.needs_flush() {
            self.utxo_io = UtxoIo::CheckpointReady(Some(batch));
        } else {
            self.publish_batch(Some(batch));
        }
        Ok((first_connected, rest_connected))
    }

    fn log_connected(&mut self, connected: Vec<LoggedBlock>) {
        if let Some(log) = &mut self.connect_log
            && let Some(first) = connected.first()
        {
            while log.pop_if(|block| block.height >= first.height).is_some() {}
            log.extend(connected);
        }
    }

    pub(crate) fn start_connect_log(&mut self) {
        self.connect_log = Some(Vec::new());
    }

    pub(crate) fn take_connected(&mut self) -> Vec<LoggedBlock> {
        let mut connected = self
            .connect_log
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default();
        connected.retain(|block| {
            block.height <= self.connected_height()
                && self.header_hash_at(block.height) == block.hash
        });
        connected
    }

    fn push_connected_tx_count(&mut self, tx_count: std::num::NonZeroU32) {
        self.connected_tx_counts.push(tx_count);
        self.connected_tx_total = self
            .connected_tx_total
            .checked_add(u64::from(tx_count.get()))
            .expect("connected tx total fits in u64");
    }

    fn restore_committed_tx_counts(&mut self, height: usize) {
        assert_eq!(height, self.utxo.height());
        if self.mode.is_snapshot_backed() {
            let store = self.store.lock_if_persistent().expect("persistent reorg");
            let snapshot = store
                .assumeutxo()
                .snapshot_backed()
                .expect("snapshot-backed store");
            assert_eq!(snapshot.active_utxo_height.get(), height as u64);
            self.connected_tx_total = snapshot.active_tx_count.get();
        } else {
            self.truncate_connected_tx_counts(height + 1);
        }
    }

    fn truncate_connected_tx_counts(&mut self, len: usize) {
        assert!(len >= 1);
        assert!(len <= self.connected_tx_counts.len());
        for tx_count in self.connected_tx_counts.drain(len..) {
            self.connected_tx_total = self
                .connected_tx_total
                .checked_sub(u64::from(tx_count.get()))
                .expect("connected tx total underflow");
        }
        assert!(self.connected_tx_total >= 1);
    }

    fn rollback_batch(
        &mut self,
        rollbacks: Vec<(crate::utxo::BatchBlockRollback, crate::pow::Work)>,
    ) {
        for (rollback, block_work) in rollbacks.into_iter().rev() {
            self.utxo.rollback_batch_block(rollback);
            self.connected_work = self.connected_work.minus(block_work);
        }
        if !self.mode.is_snapshot_backed() {
            self.truncate_connected_tx_counts(self.utxo.height() + 1);
            assert_eq!(self.connected_tx_counts.len(), self.utxo.height() + 1);
        }
        assert!(self.connected_work <= self.work);
    }

    fn read_disconnect_step(
        &self,
        height_nz: std::num::NonZeroUsize,
    ) -> Result<DisconnectStep, crate::storage::StorageError> {
        let StoreState::Persistent(store) = &self.store else {
            panic!("read_disconnect_step requires persistent store");
        };
        let height = height_nz.get();
        let (meta, raw_block, raw_undo) = {
            let guard = lock_header_store(store);
            if guard.is_height_pruned(height) {
                let io = std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "cannot disconnect pruned block",
                );
                return Err(crate::storage::StorageError::from_io(
                    crate::storage::FileId::BlockSegment(guard.prune_state().blk_min_segment()),
                    crate::storage::Operation::Read,
                    &io,
                ));
            }
            match guard.read_block_and_undo(height_nz) {
                Ok(data) => data,
                Err(crate::storage::ReadBlockError::Io(error)) => return Err(error),
                Err(crate::storage::ReadBlockError::Corrupt) => {
                    let io = std::io::Error::from(std::io::ErrorKind::InvalidData);
                    return Err(crate::storage::StorageError::from_io(
                        crate::storage::FileId::BlockMeta,
                        crate::storage::Operation::Read,
                        &io,
                    ));
                }
            }
        };
        let Some(position) = self.block_position(height_nz) else {
            let io = std::io::Error::from(std::io::ErrorKind::InvalidData);
            return Err(crate::storage::StorageError::from_io(
                crate::storage::FileId::Headers,
                crate::storage::Operation::Read,
                &io,
            ));
        };
        let Some(checked) = crate::block::CheckedBlock::decode_raw(position, &raw_block) else {
            let io = std::io::Error::from(std::io::ErrorKind::InvalidData);
            return Err(crate::storage::StorageError::from_io(
                crate::storage::FileId::BlockSegment(meta.blk_segment),
                crate::storage::Operation::Read,
                &io,
            ));
        };
        let Some(decoded) = crate::utxo::decode_block_disconnect(&checked, &raw_undo) else {
            let io = std::io::Error::from(std::io::ErrorKind::InvalidData);
            return Err(crate::storage::StorageError::from_io(
                crate::storage::FileId::UndoSegment(meta.undo_segment),
                crate::storage::Operation::Read,
                &io,
            ));
        };
        assert_eq!(meta.out_count, checked.outputs_count());
        let prev_hash = self.header_at(height - 1).hash();
        let block_work = self.stored_work(self.header_at(height));
        Ok(DisconnectStep {
            decoded,
            prev_hash,
            out_range: meta.out_range(),
            block_work,
            tx_count: meta.tx_count,
        })
    }

    fn plan_persistent_reorg(
        &mut self,
        fork_height: usize,
    ) -> Result<(ReorgAction, Option<crate::storage::ReorgCheckpoint>), PersistentReorgError> {
        const { assert!(usize::BITS <= u64::BITS) };
        let current_height = self.utxo.height();
        if fork_height >= current_height {
            return Ok((ReorgAction::None, None));
        }
        let store = self.store.lock_if_persistent().expect("persistent reorg");
        let mut snapshot = self.snapshot_disconnect(&store, fork_height)?;
        if store.is_height_pruned(fork_height) {
            return Err(PersistentReorgError::Pruned {
                blk_min_segment: store.prune_state().blk_min_segment(),
            });
        }
        let committed_undo = store.snapshot_committed_undo();
        let committed_height = committed_undo.map_or_else(
            || store.blocks_height(),
            |undo| usize::try_from(undo.height.get()).expect("snapshot height fits in usize"),
        );
        let committed_next_out =
            committed_undo.map_or_else(|| store.next_out_num(), |undo| undo.next_out_num);
        let committed_coins = store.utxo_checkpoint().coins_count;
        drop(store);
        assert!(committed_height <= current_height);
        assert_eq!(snapshot.is_some(), committed_undo.is_some());
        match fork_height.cmp(&committed_height) {
            std::cmp::Ordering::Equal => {
                if let Some(undo) = committed_undo {
                    self.verify_retained_snapshot_undo(fork_height, undo)?;
                }
                #[cfg(any(test, fuzzing))]
                let bitset_reorg = if fork_height == 0 {
                    crate::utxo::BitsetReorg::ResetToGenesis
                } else if self.utxo.spent_bitset().is_some() {
                    let steps = self
                        .read_disconnect_steps(fork_height, snapshot.as_mut())
                        .map_err(PersistentReorgError::Storage)?
                        .iter()
                        .map(DisconnectStep::to_bitset_disconnect)
                        .collect();
                    crate::utxo::BitsetReorg::Disconnect(steps)
                } else {
                    crate::utxo::BitsetReorg::Untracked
                };
                Ok((
                    ReorgAction::ToCommitted {
                        committed_coins,
                        committed_next_out,
                        #[cfg(any(test, fuzzing))]
                        bitset_reorg,
                    },
                    None,
                ))
            }
            std::cmp::Ordering::Greater => {
                let steps = self
                    .read_disconnect_steps(fork_height, snapshot.as_mut())
                    .map_err(PersistentReorgError::Storage)?;
                if let Some(target) = snapshot {
                    self.verify_retained_snapshot_undo(fork_height, target.undo)?;
                }
                Ok((ReorgAction::Staged { steps }, None))
            }
            std::cmp::Ordering::Less => {
                if fork_height == 0 {
                    let prepared_reset = {
                        let mut store = self.store.lock_if_persistent().expect("persistent reorg");
                        self.utxo
                            .forest_mut()
                            .expect("persistent store has a forest")
                            .prepare_reset_empty(store.storage_mut())
                            .map_err(|error| {
                                PersistentReorgError::Storage(error.to_storage_error())
                            })?
                    };
                    let new_utxo = crate::storage::UtxoCheckpoint {
                        coins_count: 0,
                        grid: prepared_reset
                            .as_ref()
                            .map(|reset| reset.grid_checkpoint().clone()),
                    };
                    Ok((
                        ReorgAction::ResetToGenesis {
                            prepared_reset: prepared_reset.map(Box::new),
                        },
                        Some(crate::storage::ReorgCheckpoint::Standard(new_utxo)),
                    ))
                } else {
                    let mut temp_nursery = self.utxo.nursery().clone();
                    let mut new_coins_count = self.utxo.coins_count();
                    let mut new_next_out_num = self.utxo.next_out_num();
                    let mut disconnected_work = crate::pow::Work::ZERO;
                    #[cfg(any(test, fuzzing))]
                    let mut bitset_reorg = if self.utxo.spent_bitset().is_some() {
                        crate::utxo::BitsetReorg::Disconnect(Vec::with_capacity(
                            current_height - fork_height,
                        ))
                    } else {
                        crate::utxo::BitsetReorg::Untracked
                    };
                    for prev_height in (fork_height..current_height).rev() {
                        let height_nz = std::num::NonZeroUsize::MIN.saturating_add(prev_height);
                        let step = self
                            .read_disconnect_step_from(height_nz, snapshot.as_mut())
                            .map_err(PersistentReorgError::Storage)?;
                        assert_eq!(step.out_range.end_out_num(), new_next_out_num);
                        let created_count = step.decoded.created.len() as u64;
                        let spent_count = step.decoded.spent.len() as u64;
                        let Some(updated) = new_coins_count
                            .checked_add(spent_count)
                            .and_then(|total| total.checked_sub(created_count))
                        else {
                            let io = std::io::Error::from(std::io::ErrorKind::InvalidData);
                            return Err(PersistentReorgError::Storage(
                                crate::storage::StorageError::from_io(
                                    self.mode.active_grid_file(),
                                    crate::storage::Operation::Write,
                                    &io,
                                ),
                            ));
                        };
                        new_coins_count = updated;
                        new_next_out_num = step.out_range.first_out_num();
                        disconnected_work = disconnected_work.saturating_add(step.block_work);
                        #[cfg(any(test, fuzzing))]
                        if let crate::utxo::BitsetReorg::Disconnect(steps) = &mut bitset_reorg {
                            steps.push(step.to_bitset_disconnect());
                        }
                        temp_nursery.disconnect_undo_delta(
                            &step.decoded.created,
                            &step.decoded.spent,
                            &step.decoded.overwritten,
                        );
                    }
                    if let Some(target) = &snapshot {
                        assert_eq!(target.undo.next_out_num, new_next_out_num);
                        self.verify_retained_snapshot_undo(fork_height, target.undo)?;
                    }
                    let mut store = self.store.lock_if_persistent().expect("persistent reorg");
                    let forest = self
                        .utxo
                        .forest_mut()
                        .expect("persistent store has a forest");
                    let flush_started = std::time::Instant::now();
                    let prepared = forest
                        .prepare_flush_with_nursery(store.storage_mut(), &temp_nursery, true)
                        .map_err(|error| PersistentReorgError::Storage(error.to_storage_error()))?;
                    let elapsed = flush_started.elapsed();
                    let prepared_flush =
                        prepared.map(|prepared| Box::new(TimedForestFlush { prepared, elapsed }));
                    let new_utxo = crate::storage::UtxoCheckpoint {
                        coins_count: new_coins_count,
                        grid: prepared_flush
                            .as_ref()
                            .map(|flush| flush.prepared.grid_checkpoint().clone())
                            .or_else(|| store.utxo_checkpoint().grid.clone()),
                    };
                    let checkpoint = match snapshot {
                        Some(target) => crate::storage::ReorgCheckpoint::Snapshot {
                            utxo: new_utxo,
                            active_tx_count: target.tx_total,
                            undo: target.undo,
                        },
                        None => crate::storage::ReorgCheckpoint::Standard(new_utxo),
                    };
                    Ok((
                        ReorgAction::FlushBelowCommitted {
                            prepared_flush,
                            new_coins_count,
                            new_next_out_num,
                            disconnected_work,
                            #[cfg(any(test, fuzzing))]
                            bitset_reorg,
                        },
                        Some(checkpoint),
                    ))
                }
            }
        }
    }

    fn snapshot_disconnect(
        &self,
        store: &crate::storage::HeaderStore,
        fork_height: usize,
    ) -> Result<Option<SnapshotDisconnect>, PersistentReorgError> {
        assert!(fork_height < self.utxo.height());
        let ChainStateMode::SnapshotBacked {
            snapshot_height, ..
        } = &self.mode
        else {
            return Ok(None);
        };
        let undo = store
            .staged_snapshot_undo()
            .filter(|_| fork_height >= snapshot_height.get())
            .ok_or(PersistentReorgError::SnapshotBacked)?;
        assert_eq!(undo.height.get(), self.utxo.height() as u64);
        assert_eq!(undo.base_height.get(), snapshot_height.get() as u64);
        let tx_total = std::num::NonZeroU64::new(self.connected_tx_total)
            .expect("connected chain contains genesis");
        Ok(Some(SnapshotDisconnect { undo, tx_total }))
    }

    fn verify_retained_snapshot_undo(
        &self,
        fork_height: usize,
        mut undo: crate::storage::SnapshotUndoCursor,
    ) -> Result<(), PersistentReorgError> {
        assert_eq!(undo.height.get(), fork_height as u64);
        assert!(undo.height >= undo.base_height);
        if undo.height > undo.base_height {
            self.read_snapshot_record(&mut undo)
                .map_err(PersistentReorgError::Storage)?;
        }
        Ok(())
    }

    fn read_snapshot_record(
        &self,
        cursor: &mut crate::storage::SnapshotUndoCursor,
    ) -> Result<crate::storage::SnapshotUndoRecord, crate::storage::StorageError> {
        let store = self
            .store
            .lock_if_persistent()
            .expect("persistent disconnect");
        store
            .read_snapshot_undo(cursor)
            .map_err(|error| match error {
                crate::storage::ReadBlockError::Io(error) => error,
                crate::storage::ReadBlockError::Corrupt => {
                    snapshot_undo_corrupt(cursor.tip_segment)
                }
            })
    }

    fn read_disconnect_step_from(
        &self,
        height: std::num::NonZeroUsize,
        snapshot: Option<&mut SnapshotDisconnect>,
    ) -> Result<DisconnectStep, crate::storage::StorageError> {
        let Some(snapshot) = snapshot else {
            return self.read_disconnect_step(height);
        };
        assert_eq!(height.get() as u64, snapshot.undo.height.get());
        let segment = snapshot.undo.tip_segment;
        let corrupt = || snapshot_undo_corrupt(segment);
        let record = self.read_snapshot_record(&mut snapshot.undo)?;
        let position = self.block_position(height).ok_or_else(corrupt)?;
        let checked = crate::block::CheckedBlock::decode_raw(position, record.raw_block())
            .ok_or_else(corrupt)?;
        if record.out_range.out_count().get() != checked.outputs_count()
            || record.tx_count.get() as usize != checked.transactions_count().get()
        {
            return Err(corrupt());
        }
        let decoded = crate::utxo::decode_block_disconnect(&checked, record.raw_undo())
            .ok_or_else(corrupt)?;
        snapshot.tx_total = snapshot
            .tx_total
            .get()
            .checked_sub(u64::from(record.tx_count.get()))
            .and_then(std::num::NonZeroU64::new)
            .ok_or_else(corrupt)?;
        Ok(DisconnectStep {
            decoded,
            prev_hash: self.header_at(height.get() - 1).hash(),
            out_range: record.out_range,
            block_work: self.stored_work(self.header_at(height.get())),
            tx_count: record.tx_count.get(),
        })
    }

    fn read_disconnect_steps(
        &self,
        to_height: usize,
        mut snapshot: Option<&mut SnapshotDisconnect>,
    ) -> Result<Vec<DisconnectStep>, crate::storage::StorageError> {
        let from_height = self.utxo.height();
        assert!(to_height < from_height);
        assert_eq!(snapshot.is_some(), self.mode.is_snapshot_backed());
        let mut steps = Vec::with_capacity(from_height - to_height);
        for prev_height in (to_height..from_height).rev() {
            let height_nz = std::num::NonZeroUsize::MIN.saturating_add(prev_height);
            steps.push(self.read_disconnect_step_from(height_nz, snapshot.as_deref_mut())?);
        }
        Ok(steps)
    }

    fn apply_staged_disconnects(&mut self, steps: &[DisconnectStep]) {
        for step in steps {
            self.utxo
                .disconnect_decoded_in_nursery(&step.decoded, step.prev_hash, step.out_range);
            self.connected_work = self.connected_work.minus(step.block_work);
            if self.mode.is_snapshot_backed() {
                self.connected_tx_total = self
                    .connected_tx_total
                    .checked_sub(u64::from(step.tx_count))
                    .expect("connected tx total underflow");
            }
        }
        if self.mode.is_snapshot_backed() {
            assert!(self.connected_tx_total >= 1);
        } else {
            self.truncate_connected_tx_counts(self.utxo.height() + 1);
            assert_eq!(self.connected_tx_counts.len(), self.utxo.height() + 1);
        }
        assert!(self.connected_work <= self.work);
    }

    fn disconnect_to(&mut self, target_height: usize) {
        assert!(target_height <= self.below_tip.len());
        let height_before = self.utxo.height();
        let disconnect_count = height_before.saturating_sub(target_height);
        for _ in 0..disconnect_count {
            let height = self.utxo.height();
            let block_header = self.header_at(height);
            let block_hash = block_header.hash();
            let block_work = self.stored_work(block_header);
            let prev_hash = self.header_at(height - 1).hash();
            self.utxo.disconnect_tip(crate::utxo::DisconnectTip {
                block_hash,
                prev_hash,
            });
            self.connected_work = self.connected_work.minus(block_work);
            assert_eq!(self.utxo.height(), height - 1);
        }
        if !self.mode.is_snapshot_backed() {
            self.truncate_connected_tx_counts(self.utxo.height() + 1);
            assert_eq!(self.connected_tx_counts.len(), self.utxo.height() + 1);
        }
        assert!(self.connected_work <= self.work);
        if self.utxo.height() == self.below_tip.len() {
            assert_eq!(self.connected_work, self.work);
        }
        assert_eq!(self.utxo.height(), height_before.min(target_height));
        assert_eq!(
            self.utxo.best_block(),
            self.header_at(self.utxo.height()).hash()
        );
    }

    fn tip(&self) -> Tip {
        Tip {
            height: self.below_tip.len(),
            hash: self.tip.hash(),
            work: self.work,
        }
    }

    pub(crate) fn block_hash(&self, height: usize) -> Option<bitcoin_hashes::sha256d::Hash> {
        (height <= self.connected_height()).then(|| self.header_at(height).hash())
    }

    pub(crate) fn header(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<crate::block::BlockHeader> {
        let height = self.header_height(hash)?;
        Some(*self.header_at(height))
    }

    fn confirmations(&self, height: usize) -> std::num::NonZeroU64 {
        let connected_height = self.connected_height();
        assert!(height <= connected_height);
        let count = u64::try_from(connected_height - height + 1).expect("confirmations fit in u64");
        std::num::NonZeroU64::new(count).expect("connected block has at least one confirmation")
    }

    pub(crate) fn header_info(&self, hash: bitcoin_hashes::sha256d::Hash) -> Option<HeaderInfo> {
        Some(self.header_info_at(self.header_height(hash)?))
    }

    pub(crate) fn connected_header_info_by_height(&self, height: usize) -> Option<HeaderInfo> {
        if height <= self.connected_height() {
            let info = self.header_info_at(height);
            assert!(matches!(info.status, HeaderStatus::Connected { .. }));
            assert_eq!(info.height, height);
            Some(info)
        } else {
            None
        }
    }

    pub(crate) fn headers_for_locator(
        &self,
        locator: &[bitcoin_hashes::sha256d::Hash],
        hash_stop: bitcoin_hashes::sha256d::Hash,
        count_max: usize,
    ) -> Vec<crate::block::BlockHeader> {
        self.headers_for_locator_capped(locator, hash_stop, count_max, None)
    }

    pub(crate) fn headers_for_locator_capped(
        &self,
        locator: &[bitcoin_hashes::sha256d::Hash],
        hash_stop: bitcoin_hashes::sha256d::Hash,
        count_max: usize,
        committed_tip: Option<(u32, bitcoin_hashes::sha256d::Hash)>,
    ) -> Vec<crate::block::BlockHeader> {
        let limit = count_max.min(crate::p2p_bounds::HEADERS_COUNT_MAX);
        if limit == 0 {
            return Vec::new();
        }
        let stop_enabled = hash_stop != bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]);
        let tip_height = self.tip().height();
        let last_height = match committed_tip {
            Some((height, hash)) => {
                let height = usize::try_from(height).expect("height fits in usize");
                if height == 0
                    || height > self.connected_height()
                    || self.header_height(hash) != Some(height)
                {
                    return Vec::new();
                }
                height
            }
            None => tip_height,
        };
        assert!(last_height <= tip_height);
        if locator.is_empty() {
            if !stop_enabled {
                return Vec::new();
            }
            return self
                .header_height(hash_stop)
                .filter(|&height| height <= last_height)
                .filter(|&height| height > 0 || committed_tip.is_none())
                .map(|height| vec![*self.header_at(height)])
                .unwrap_or_default();
        }
        let start = locator
            .iter()
            .find_map(|hash| {
                self.header_height(*hash)
                    .filter(|&height| height <= tip_height)
            })
            .unwrap_or(0);
        assert!(start <= tip_height);
        let first = start.saturating_add(1);
        if first > last_height {
            return Vec::new();
        }
        let end = last_height
            .saturating_add(1)
            .min(first.saturating_add(limit));
        assert!(first < end);
        assert!(end - 1 <= last_height);
        let mut headers = Vec::with_capacity(end - first);
        for height in first..end {
            let header = *self.header_at(height);
            headers.push(header);
            if stop_enabled && header.hash() == hash_stop {
                break;
            }
        }
        assert!(headers.len() <= limit);
        assert!(headers.len() <= crate::p2p_bounds::HEADERS_COUNT_MAX);
        headers
    }

    pub(crate) fn connected_headers(
        &self,
        first: bitcoin_hashes::sha256d::Hash,
        count_max: usize,
    ) -> Vec<HeaderInfo> {
        let Some(start) = self.header_height(first) else {
            return Vec::new();
        };
        let end = (self.connected_height() + 1).min(start.saturating_add(count_max));
        let headers: Vec<HeaderInfo> = (start..end)
            .map(|height| self.header_info_at(height))
            .collect();
        assert!(headers.len() <= count_max);
        headers
    }

    fn header_info_at(&self, height: usize) -> HeaderInfo {
        let header = *self.header_at(height);
        let hash = header.hash();
        let connected_height = self.connected_height();
        if !self.mode.is_snapshot_backed() {
            assert_eq!(self.connected_tx_counts.len(), connected_height + 1);
        }
        let status = if height <= connected_height {
            let confirmations = self.confirmations(height);
            let next_hash = (height < connected_height).then(|| self.header_at(height + 1).hash());
            let tx_count = self.connected_tx_counts.get(height).copied();
            HeaderStatus::Connected {
                confirmations,
                tx_count,
                next_hash,
            }
        } else {
            HeaderStatus::Unconnected
        };
        let median_time = median_time_past_at(&self.below_tip, &self.tip, height);
        let target = crate::pow::target_bytes(header.bits, self.network())
            .expect("a header of the chain has bits with no target");
        let chain_work = self.work_at(height);
        if height == connected_height {
            assert_eq!(chain_work, self.connected_work);
        }
        let prev_hash = height
            .checked_sub(1)
            .map(|prev| self.header_at(prev).hash());
        HeaderInfo {
            header,
            hash,
            status,
            height,
            median_time,
            target,
            chain_work,
            prev_hash,
        }
    }

    fn block_read_source_at(&self, height: usize) -> Result<BlockReadSource, ReadStoredBlockError> {
        let Some(height) = std::num::NonZeroUsize::new(height) else {
            assert_eq!(*self.header_at(0), self.network().genesis());
            return Ok(BlockReadSource::Genesis(self.network()));
        };
        let store = match &self.store {
            StoreState::Memory => return Err(ReadStoredBlockError::NoDatadir),
            StoreState::CommitInFlight => {
                if height.get() <= self.connected_height() {
                    return Err(ReadStoredBlockError::ReadFailed);
                }
                return Err(ReadStoredBlockError::NotStored);
            }
            StoreState::Persistent(store) => {
                let connected_height = self.connected_height();
                if height.get() <= connected_height {
                    let guard = lock_header_store(store);
                    if self.mode.is_snapshot_backed() {
                        if height.get() > guard.staged_blocks_height() {
                            return Err(ReadStoredBlockError::NotStored);
                        }
                    } else {
                        assert_eq!(guard.staged_blocks_height(), connected_height);
                    }
                    if guard.is_height_pruned(height.get()) {
                        return Err(ReadStoredBlockError::Pruned);
                    }
                    guard
                } else {
                    return Err(ReadStoredBlockError::NotStored);
                }
            }
        };
        Ok(BlockReadSource::Stored(store.block_read_plan(height)))
    }

    pub(crate) fn block_read_plan(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<BlockReadPlan, ReadStoredBlockError> {
        let info = self
            .header_info(hash)
            .ok_or(ReadStoredBlockError::NotFound)?;
        assert_eq!(info.hash, hash);
        let source = self.block_read_source_at(info.height)?;
        assert!(matches!(info.status, HeaderStatus::Connected { .. }));
        Ok(BlockReadPlan { info, source })
    }

    #[cfg(test)]
    fn read_raw_block(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Vec<u8>, ReadStoredBlockError> {
        self.block_read_plan(hash)?.read_raw()
    }

    #[cfg(test)]
    fn read_block(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<(HeaderInfo, Vec<u8>), ReadStoredBlockError> {
        let plan = self.block_read_plan(hash)?;
        let raw = plan.read_raw()?;
        Ok((plan.info(), raw))
    }
}

fn block_position_from_headers(
    network: crate::chainparams::Network,
    below_tip: &[crate::block::BlockHeader],
    tip: &crate::block::BlockHeader,
    height: std::num::NonZeroUsize,
) -> Option<BlockPosition> {
    let block_height = height.get();
    if block_height <= below_tip.len() {
        let header = header_at(below_tip, tip, block_height);
        let prev_median_time_past = median_time_past_at(below_tip, tip, block_height - 1);
        assert!(header.time > prev_median_time_past);
        Some(BlockPosition {
            network,
            height,
            hash: header.hash(),
            prev_median_time_past,
        })
    } else {
        None
    }
}

fn linked_prefetch_candidates<'block>(
    utxo: &crate::utxo::UtxoSet,
    below_tip: &[crate::block::BlockHeader],
    tip: &crate::block::BlockHeader,
    blocks: &[&'block crate::block::CheckedBlock],
) -> Vec<(&'block crate::block::CheckedBlock, crate::utxo::Bip30Check)> {
    assert!(blocks.len() <= crate::utxo::PREFETCH_BATCH_BLOCKS_MAX);
    let network = utxo.network();
    let mut candidates = Vec::with_capacity(blocks.len());
    for (offset, &block) in blocks.iter().enumerate() {
        let height = std::num::NonZeroUsize::MIN.saturating_add(utxo.height() + offset);
        if block_position_from_headers(network, below_tip, tip, height) != Some(block.position()) {
            break;
        }
        candidates.push((
            block,
            bip30_check_from_headers(network, below_tip, tip, height),
        ));
    }
    assert!(
        !candidates.is_empty(),
        "the next block does not extend the connected chain"
    );
    candidates
}

fn bip30_check_from_headers(
    network: crate::chainparams::Network,
    below_tip: &[crate::block::BlockHeader],
    tip: &crate::block::BlockHeader,
    height: std::num::NonZeroUsize,
) -> crate::utxo::Bip30Check {
    assert!(height.get() <= below_tip.len());
    if network.bip34_implies_bip30(height, |ancestor| {
        header_at(below_tip, tip, ancestor.get()).hash()
    }) {
        crate::utxo::Bip30Check::SkipPostBip34
    } else {
        crate::utxo::Bip30Check::Enforce
    }
}

#[derive(Debug)]
enum BlockReadSource {
    Genesis(crate::chainparams::Network),
    Stored(crate::storage::StoredBlockReadPlan),
}

#[derive(Debug)]
pub(crate) struct BlockReadPlan {
    info: HeaderInfo,
    source: BlockReadSource,
}

impl BlockReadPlan {
    pub(crate) fn info(&self) -> HeaderInfo {
        self.info
    }

    pub(crate) fn read_raw(&self) -> Result<Vec<u8>, ReadStoredBlockError> {
        match &self.source {
            BlockReadSource::Genesis(network) => {
                let raw = network.genesis_block_bytes();
                assert_eq!(
                    raw.first_chunk::<{ crate::block::BLOCK_HEADER_SIZE }>(),
                    Some(&self.info.header.to_bytes())
                );
                Ok(raw)
            }
            BlockReadSource::Stored(plan) => {
                let raw = plan.read().map_err(|_| ReadStoredBlockError::ReadFailed)?;
                self.check_header(&raw)?;
                Ok(raw)
            }
        }
    }

    pub(crate) fn read_raw_and_spent(
        &self,
        undo_len_max: u32,
    ) -> Result<Option<(Vec<u8>, crate::undo::UndoCoins)>, ReadStoredBlockError> {
        let BlockReadSource::Stored(plan) = &self.source else {
            return Ok(Some((self.read_raw()?, Vec::new())));
        };
        let Some(stored) = plan
            .read_with_undo(undo_len_max)
            .map_err(|_| ReadStoredBlockError::ReadFailed)?
        else {
            return Ok(None);
        };
        self.check_header(&stored.block)?;
        let undo = self
            .decode_undo(&stored)
            .ok_or(ReadStoredBlockError::ReadFailed)?;
        Ok(Some((stored.block, undo.spent)))
    }

    fn decode_undo(
        &self,
        stored: &crate::storage::RawBlockWithUndo,
    ) -> Option<crate::undo::DecodedUndo> {
        let mut input = stored.block.as_slice();
        let block = <crate::block::Block as crate::serialize::Decode>::decode(&mut input).ok()?;
        if !input.is_empty() {
            return None;
        }
        let height = std::num::NonZeroU32::new(u32::try_from(self.info.height).ok()?)?;
        let spends = crate::undo::BlockSpends::from_block(height, &block).ok()?;
        crate::undo::decode_undo(&spends, &stored.undo).ok()
    }

    fn check_header(&self, raw: &[u8]) -> Result<(), ReadStoredBlockError> {
        if raw.first_chunk::<{ crate::block::BLOCK_HEADER_SIZE }>()
            != Some(&self.info.header.to_bytes())
        {
            return Err(ReadStoredBlockError::ReadFailed);
        }
        Ok(())
    }
}

struct ActiveFilterStore<'a> {
    chain: &'a ChainInner,
    store: std::sync::MutexGuard<'a, crate::storage::HeaderStore>,
    epoch: crate::storage::FilterReadEpoch,
    stop_height: usize,
}

impl ActiveFilterStore<'_> {
    fn filter_read_plan(&self, height: usize) -> FilterReadPlan {
        assert!(height <= self.stop_height);
        assert!(height < self.store.filter_count());
        FilterReadPlan {
            height,
            expected_hash: self.chain.header_at(height).hash(),
            epoch: self.epoch,
            plan: self.store.filter_read_plan(height),
        }
    }

    fn filter_meta_read_plan(&self, height: usize) -> FilterMetaReadPlan {
        assert!(height <= self.stop_height);
        assert!(height < self.store.filter_count());
        FilterMetaReadPlan {
            height,
            expected_hash: self.chain.header_at(height).hash(),
            plan: self.store.filter_meta_read_plan(height),
        }
    }
}

#[derive(Debug)]
pub(crate) struct FilterReadPlan {
    height: usize,
    expected_hash: bitcoin_hashes::sha256d::Hash,
    epoch: crate::storage::FilterReadEpoch,
    plan: crate::storage::StoredFilterReadPlan,
}

impl FilterReadPlan {
    pub(crate) fn epoch(&self) -> crate::storage::FilterReadEpoch {
        self.epoch
    }

    pub(crate) fn expected_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.expected_hash
    }

    pub(crate) fn read(
        &self,
    ) -> Result<Option<crate::index::StoredFilter>, crate::index::IndexError> {
        let mut cache = crate::storage::StoredFilterMetaSectorCache::default();
        self.read_cached(&mut cache)
    }

    pub(crate) fn read_cached(
        &self,
        cache: &mut crate::storage::StoredFilterMetaSectorCache,
    ) -> Result<Option<crate::index::StoredFilter>, crate::index::IndexError> {
        let data = match self
            .plan
            .read_cached(*self.expected_hash.as_byte_array(), cache)
        {
            Ok(Some(data)) => data,
            Ok(None) => return Ok(None),
            Err(crate::storage::StoredFilterReadError::Io(error)) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::Storage(error),
                ));
            }
            Err(crate::storage::StoredFilterReadError::CorruptMeta) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::CorruptFilterMeta {
                        height: self.height,
                    },
                ));
            }
            Err(crate::storage::StoredFilterReadError::CorruptPayload) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::CorruptFilter {
                        height: self.height,
                    },
                ));
            }
        };
        Ok(Some(crate::index::StoredFilter {
            block_hash: self.expected_hash,
            filter_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(data.filter_hash),
            filter_header: bitcoin_hashes::sha256d::Hash::from_byte_array(data.filter_header),
            bytes: data.bytes,
        }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FilterRangeError {
    StartAfterStop { start_height: u32, stop_height: u32 },
    TooMany { count: usize },
}

#[derive(Debug)]
pub(crate) struct FilterRangeReadPlan {
    plans: Vec<FilterReadPlan>,
}

impl FilterRangeReadPlan {
    pub(crate) fn into_plans(self) -> Vec<FilterReadPlan> {
        assert!(!self.plans.is_empty());
        assert!(crate::p2p_bounds::check_cfilters_count(self.plans.len()).is_ok());
        self.plans
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FilterMetaHashes {
    filter_hash: bitcoin_hashes::sha256d::Hash,
    filter_header: bitcoin_hashes::sha256d::Hash,
}

#[derive(Debug)]
struct FilterMetaReadPlan {
    height: usize,
    expected_hash: bitcoin_hashes::sha256d::Hash,
    plan: crate::storage::StoredFilterMetaReadPlan,
}

impl FilterMetaReadPlan {
    fn read(
        &self,
        cache: &mut crate::storage::StoredFilterMetaSectorCache,
    ) -> Result<Option<FilterMetaHashes>, crate::index::IndexError> {
        let meta = match self
            .plan
            .read_cached(*self.expected_hash.as_byte_array(), cache)
        {
            Ok(Some(meta)) => meta,
            Ok(None) => return Ok(None),
            Err(crate::storage::StoredFilterMetaReadError::Io(error)) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::Storage(error),
                ));
            }
            Err(crate::storage::StoredFilterMetaReadError::CorruptMeta) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::CorruptFilterMeta {
                        height: self.height,
                    },
                ));
            }
        };
        Ok(Some(FilterMetaHashes {
            filter_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(meta.filter_hash),
            filter_header: bitcoin_hashes::sha256d::Hash::from_byte_array(meta.filter_header),
        }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FilterHeadersResult {
    pub(crate) previous_filter_header: bitcoin_hashes::sha256d::Hash,
    pub(crate) filter_hashes: Vec<bitcoin_hashes::sha256d::Hash>,
}

#[derive(Debug)]
pub(crate) struct FilterHeadersReadPlan {
    epoch: crate::storage::FilterReadEpoch,
    prev_plan: Option<FilterMetaReadPlan>,
    plans: Vec<FilterMetaReadPlan>,
}

impl FilterHeadersReadPlan {
    pub(crate) fn epoch(&self) -> crate::storage::FilterReadEpoch {
        self.epoch
    }

    #[cfg(test)]
    pub(crate) fn into_checkpoints_plan_for_test(self) -> FilterCheckpointsReadPlan {
        FilterCheckpointsReadPlan {
            epoch: self.epoch,
            plans: self.plans,
        }
    }

    pub(crate) fn read(&self) -> Result<Option<FilterHeadersResult>, crate::index::IndexError> {
        assert!(!self.plans.is_empty());
        assert!(crate::p2p_bounds::check_cfheaders_count(self.plans.len()).is_ok());
        let mut cache = crate::storage::StoredFilterMetaSectorCache::default();
        let previous_filter_header = match &self.prev_plan {
            None => crate::blockfilter::GENESIS_PREV_FILTER_HEADER,
            Some(prev) => {
                let Some(meta) = prev.read(&mut cache)? else {
                    return Ok(None);
                };
                meta.filter_header
            }
        };
        let mut filter_hashes = Vec::with_capacity(self.plans.len());
        for plan in &self.plans {
            let Some(meta) = plan.read(&mut cache)? else {
                return Ok(None);
            };
            filter_hashes.push(meta.filter_hash);
        }
        assert_eq!(filter_hashes.len(), self.plans.len());
        Ok(Some(FilterHeadersResult {
            previous_filter_header,
            filter_hashes,
        }))
    }
}

#[derive(Debug)]
pub(crate) struct ConnectedFilterHeadersReadPlan {
    epoch: crate::storage::FilterReadEpoch,
    plans: Vec<FilterMetaReadPlan>,
}

impl ConnectedFilterHeadersReadPlan {
    pub(crate) fn epoch(&self) -> crate::storage::FilterReadEpoch {
        self.epoch
    }

    pub(crate) fn read(
        &self,
    ) -> Result<Option<Vec<bitcoin_hashes::sha256d::Hash>>, crate::index::IndexError> {
        assert!(!self.plans.is_empty());
        assert!(self.plans.len() <= crate::p2p_bounds::CFHEADERS_COUNT_MAX);
        let mut cache = crate::storage::StoredFilterMetaSectorCache::default();
        let mut headers = Vec::with_capacity(self.plans.len());
        for plan in &self.plans {
            let Some(meta) = plan.read(&mut cache)? else {
                return Ok(None);
            };
            headers.push(meta.filter_header);
        }
        assert_eq!(headers.len(), self.plans.len());
        Ok(Some(headers))
    }
}

#[derive(Debug)]
pub(crate) struct FilterCheckpointsReadPlan {
    epoch: crate::storage::FilterReadEpoch,
    plans: Vec<FilterMetaReadPlan>,
}

impl FilterCheckpointsReadPlan {
    pub(crate) fn epoch(&self) -> crate::storage::FilterReadEpoch {
        self.epoch
    }

    pub(crate) fn read(
        &self,
    ) -> Result<Option<Vec<bitcoin_hashes::sha256d::Hash>>, crate::index::IndexError> {
        assert!(crate::p2p_bounds::check_cfcheckpt_count(self.plans.len()).is_ok());
        let mut cache = crate::storage::StoredFilterMetaSectorCache::default();
        let mut filter_headers = Vec::with_capacity(self.plans.len());
        for plan in &self.plans {
            let Some(meta) = plan.read(&mut cache)? else {
                return Ok(None);
            };
            filter_headers.push(meta.filter_header);
        }
        assert_eq!(filter_headers.len(), self.plans.len());
        Ok(Some(filter_headers))
    }
}

mod electrum_candidates_max {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct ElectrumCandidatesMax(std::num::NonZeroUsize);

    impl ElectrumCandidatesMax {
        pub(super) fn new(value: usize) -> ElectrumCandidatesMax {
            let value = std::num::NonZeroUsize::new(value)
                .expect("electrum candidates_max must be at least 1");
            assert!(value.get() <= crate::txindex::ELECTRUM_PREFIX_CANDIDATES_MAX);
            ElectrumCandidatesMax(value)
        }

        pub(super) const fn get(self) -> usize {
            self.0.get()
        }
    }
}

use electrum_candidates_max::ElectrumCandidatesMax;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CandidateLookupErrorMode {
    Txid,
    Electrum {
        candidates_max: ElectrumCandidatesMax,
    },
}

fn map_candidate_lookup_error(
    error: crate::storage::CandidateLookupError,
    mode: CandidateLookupErrorMode,
) -> crate::index::IndexError {
    match (error, mode) {
        (crate::storage::CandidateLookupError::Io(error), _) => {
            crate::index::IndexError::new(crate::index::IndexErrorKind::Storage(error))
        }
        (
            crate::storage::CandidateLookupError::Corrupt
            | crate::storage::CandidateLookupError::TooMany,
            CandidateLookupErrorMode::Txid,
        ) => crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptTxid),
        (
            crate::storage::CandidateLookupError::Corrupt,
            CandidateLookupErrorMode::Electrum { .. },
        ) => crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptElectrum),
        (
            crate::storage::CandidateLookupError::TooMany,
            CandidateLookupErrorMode::Electrum { candidates_max },
        ) => crate::index::IndexError::new(crate::index::IndexErrorKind::ScriptHistoryTooLong {
            candidates_max: candidates_max.get(),
        }),
    }
}

fn map_tx_candidate_lookup_error(
    error: crate::storage::TxCandidateLookupError,
    mode: CandidateLookupErrorMode,
) -> crate::index::IndexError {
    match error {
        crate::storage::TxCandidateLookupError::Candidates(error) => {
            map_candidate_lookup_error(error, mode)
        }
        crate::storage::TxCandidateLookupError::Txpos {
            error: crate::storage::ReadBlockError::Io(error),
            ..
        } => crate::index::IndexError::new(crate::index::IndexErrorKind::Storage(error)),
        crate::storage::TxCandidateLookupError::Txpos {
            tx_num,
            error: crate::storage::ReadBlockError::Corrupt,
        } => crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptTxpos { tx_num }),
    }
}

fn find_lookup_candidates(
    plan: &crate::storage::StoredTxIndexLookupPlan,
    mode: CandidateLookupErrorMode,
) -> Result<Vec<crate::storage::TxCandidatePos>, crate::index::IndexError> {
    let candidates = plan
        .find_candidate_positions()
        .map_err(|error| map_tx_candidate_lookup_error(error, mode))?;
    let candidates_max = match mode {
        CandidateLookupErrorMode::Txid => crate::txindex::TXID_PREFIX_CANDIDATES_MAX,
        CandidateLookupErrorMode::Electrum { candidates_max } => candidates_max.get(),
    };
    assert!(candidates.len() <= candidates_max);
    Ok(candidates)
}

#[derive(Debug)]
pub(crate) struct TxIndexLookupPlan {
    plan: crate::storage::StoredTxIndexLookupPlan,
}

impl TxIndexLookupPlan {
    fn new(
        store: &crate::storage::HeaderStore,
        target_txid: bitcoin_hashes::sha256d::Hash,
    ) -> Result<TxIndexLookupPlan, ReadIndexError> {
        let txid = target_txid.as_byte_array();
        let mut prefix = [0u8; crate::txindex::TXID_PREFIX_BYTES];
        prefix.copy_from_slice(&txid[..crate::txindex::TXID_PREFIX_BYTES]);
        match store.tx_index_lookup_plan(prefix) {
            Ok(Some(plan)) => Ok(TxIndexLookupPlan { plan }),
            Ok(None) => Err(ReadIndexError::TransactionNotFound),
            Err(crate::storage::ReadBlockError::Io(error)) => Err(ReadIndexError::Index(
                crate::index::IndexError::new(crate::index::IndexErrorKind::Storage(error)),
            )),
            Err(crate::storage::ReadBlockError::Corrupt) => Err(ReadIndexError::Index(
                crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptTxid),
            )),
        }
    }

    pub(crate) fn epoch(&self) -> crate::storage::TxIndexReadEpoch {
        self.plan.epoch()
    }

    pub(crate) fn find_candidates(
        &self,
    ) -> Result<Vec<crate::storage::TxCandidatePos>, crate::index::IndexError> {
        find_lookup_candidates(&self.plan, CandidateLookupErrorMode::Txid)
    }
}

#[derive(Debug)]
pub(crate) struct ElectrumLookupPlan {
    plan: Box<crate::storage::StoredTxIndexLookupPlan>,
    candidates_max: ElectrumCandidatesMax,
}

impl ElectrumLookupPlan {
    fn new(
        store: &crate::storage::HeaderStore,
        expected_tip: crate::storage::IndexTipTarget,
        target_script_hash: bitcoin_hashes::sha256::Hash,
        candidates_max: usize,
    ) -> Result<ElectrumLookupPlan, ReadIndexError> {
        let candidates_max = ElectrumCandidatesMax::new(candidates_max);
        let prefix = crate::txindex::script_hash_prefix(target_script_hash);
        match store.electrum_lookup_plan_at(prefix, candidates_max.get(), expected_tip) {
            Ok(crate::storage::StoredElectrumLookup::Ready(plan)) => Ok(ElectrumLookupPlan {
                plan,
                candidates_max,
            }),
            Ok(crate::storage::StoredElectrumLookup::Syncing) => {
                Err(ReadIndexError::ElectrumIndexSyncing)
            }
            Err(error) => Err(ReadIndexError::Index(map_candidate_lookup_error(
                error,
                CandidateLookupErrorMode::Electrum { candidates_max },
            ))),
        }
    }

    pub(crate) fn epoch(&self) -> crate::storage::TxIndexReadEpoch {
        self.plan.epoch()
    }

    pub(crate) fn find_candidates(
        &self,
    ) -> Result<Vec<crate::storage::TxCandidatePos>, crate::index::IndexError> {
        find_lookup_candidates(
            &self.plan,
            CandidateLookupErrorMode::Electrum {
                candidates_max: self.candidates_max,
            },
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckpointHeadersError {
    ExceedsTip,
    RequiresHeaders,
    BelowRange,
}

#[derive(Debug)]
pub(crate) struct CheckpointProbe {
    pub(crate) headers: Vec<crate::block::BlockHeader>,
    pub(crate) checkpoint_hash: [u8; 32],
    pub(crate) last_height: usize,
}

#[derive(Debug)]
pub(crate) struct CheckpointHashes {
    pub(crate) headers: Vec<crate::block::BlockHeader>,
    pub(crate) checkpoint_hash: [u8; 32],
    pub(crate) last_height: usize,
    pub(crate) hashes: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConfirmedHistoryTx {
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) txid: bitcoin_hashes::sha256d::Hash,
    pub(crate) height: usize,
    pub(crate) tx_num: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConfirmedScriptOutput {
    pub(crate) outpoint: crate::transaction::OutPoint,
    funding_index: usize,
    pub(crate) value_sats: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ConfirmedScriptHashState {
    pub(crate) history: Vec<ConfirmedHistoryTx>,
    pub(crate) outputs: Vec<ConfirmedScriptOutput>,
    spent_outpoints: std::collections::HashMap<crate::transaction::OutPoint, usize>,
}

impl ConfirmedScriptHashState {
    pub(crate) fn funder(&self, output: &ConfirmedScriptOutput) -> &ConfirmedHistoryTx {
        let tx = &self.history[output.funding_index];
        assert_eq!(tx.txid, output.outpoint.txid);
        tx
    }

    pub(crate) fn spender(&self, output: &ConfirmedScriptOutput) -> Option<&ConfirmedHistoryTx> {
        self.spent_outpoints
            .get(&output.outpoint)
            .filter(|&&index| index > output.funding_index)
            .map(|&index| &self.history[index])
    }
}

#[derive(Debug)]
pub(crate) struct ResolvedTxCandidate {
    location: TxCandidateLocation,
    block_time: u32,
    confirmations: std::num::NonZeroU64,
    txpos_meta_plan: crate::storage::StoredTxposMetaReadPlan,
    block_source: BlockReadSource,
}

impl ResolvedTxCandidate {
    pub(crate) fn block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.location.expected_hash
    }
}

#[derive(Debug)]
pub(crate) enum TxCandidatesResolution {
    Stale,
    Ready(Vec<ResolvedTxCandidate>),
}

#[derive(Clone, Copy, Debug)]
struct TxCandidateLocation {
    tx_num: u64,
    pos: crate::txindex::TxPos,
    expected_hash: bitcoin_hashes::sha256d::Hash,
}

impl TxCandidateLocation {
    fn height(self) -> usize {
        usize::try_from(self.pos.block_height).expect("block height fits in usize")
    }
}

enum TxBlockBytesSource<F> {
    Genesis(crate::chainparams::Network),
    Stored(F),
}

struct BlockPrevoutScriptHashes {
    height: std::num::NonZeroUsize,
    script_hashes:
        std::collections::HashMap<crate::transaction::OutPoint, bitcoin_hashes::sha256::Hash>,
}

impl BlockPrevoutScriptHashes {
    #[cfg(test)]
    fn load(
        store: &crate::storage::HeaderStore,
        height: std::num::NonZeroUsize,
    ) -> Result<BlockPrevoutScriptHashes, crate::index::IndexError> {
        let height_usize = height.get();
        let (_, raw_block, raw_undo) = match store.read_block_and_undo(height) {
            Ok(pair) => pair,
            Err(crate::storage::ReadBlockError::Io(error)) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::Storage(error),
                ));
            }
            Err(crate::storage::ReadBlockError::Corrupt) => {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::CorruptBlock {
                        height: height_usize,
                    },
                ));
            }
        };
        Self::from_raw(height, &raw_block, &raw_undo)
    }

    fn from_raw(
        height: std::num::NonZeroUsize,
        raw_block: &[u8],
        raw_undo: &[u8],
    ) -> Result<BlockPrevoutScriptHashes, crate::index::IndexError> {
        let height_usize = height.get();
        let mut slice = raw_block;
        let Ok(block) = <crate::block::Block as crate::serialize::Decode>::decode(&mut slice)
        else {
            return Err(crate::index::IndexError::new(
                crate::index::IndexErrorKind::CorruptBlock {
                    height: height_usize,
                },
            ));
        };
        if !slice.is_empty() {
            return Err(crate::index::IndexError::new(
                crate::index::IndexErrorKind::CorruptBlock {
                    height: height_usize,
                },
            ));
        }
        let block_height =
            std::num::NonZeroU32::try_from(height).expect("a stored block height fits in u32");
        let spends =
            crate::undo::BlockSpends::from_block(block_height, &block).map_err(|error| {
                crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptUndo {
                    height: height_usize,
                    error,
                })
            })?;
        let undo = crate::undo::decode_undo(&spends, raw_undo).map_err(|error| {
            crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptUndo {
                height: height_usize,
                error,
            })
        })?;
        let transactions = block
            .transactions
            .as_ref()
            .expect("connected block has transactions");
        let mut script_hashes = std::collections::HashMap::with_capacity(undo.spent.len());
        for (outpoint, coin) in undo.spent {
            script_hashes.insert(
                outpoint.outpoint(),
                crate::txindex::script_hash(coin.script_pubkey().as_slice()),
            );
        }
        for tx in transactions.iter() {
            let txid = tx.txid();
            for (index, output) in tx.outputs().iter().enumerate() {
                let vout = u32::try_from(index).expect("transaction output index fits in u32");
                script_hashes.insert(
                    crate::transaction::OutPoint { txid, vout },
                    crate::txindex::script_hash(&output.script_pubkey),
                );
            }
        }
        Ok(BlockPrevoutScriptHashes {
            height,
            script_hashes,
        })
    }
}

fn decode_tx_candidate<R, B>(
    location: TxCandidateLocation,
    read_txpos_meta: R,
    block_source: TxBlockBytesSource<B>,
) -> Result<Option<(Vec<u8>, crate::transaction::HashedTransaction)>, crate::index::IndexError>
where
    R: FnOnce() -> Result<crate::storage::TxIndexHeightMeta, crate::storage::ReadBlockError>,
    B: FnOnce(u32, u32) -> Result<Vec<u8>, crate::storage::ReadBlockError>,
{
    let height = location.height();
    match &block_source {
        TxBlockBytesSource::Genesis(_) => assert_eq!(height, 0),
        TxBlockBytesSource::Stored(_) => assert!(height > 0),
    }
    let txpos_meta = match read_txpos_meta() {
        Ok(meta) => meta,
        Err(crate::storage::ReadBlockError::Io(error)) => {
            return Err(crate::index::IndexError::new(
                crate::index::IndexErrorKind::Storage(error),
            ));
        }
        Err(crate::storage::ReadBlockError::Corrupt) => {
            return Err(crate::index::IndexError::new(
                crate::index::IndexErrorKind::CorruptTxposMeta { height },
            ));
        }
    };
    if location.tx_num >= txpos_meta.end_tx_num {
        return Err(crate::index::IndexError::new(
            crate::index::IndexErrorKind::CorruptTxpos {
                tx_num: location.tx_num,
            },
        ));
    }
    if txpos_meta.block_hash != *location.expected_hash.as_byte_array() {
        return Ok(None);
    }
    let raw_tx = match block_source {
        TxBlockBytesSource::Genesis(network) => {
            let genesis = network.genesis_block_bytes();
            let start = usize::try_from(location.pos.offset).expect("offset fits in usize");
            let end =
                start.checked_add(usize::try_from(location.pos.len).expect("len fits in usize"));
            let Some(slice) = end.and_then(|end| genesis.get(start..end)) else {
                return Err(crate::index::IndexError::new(
                    crate::index::IndexErrorKind::CorruptTxpos {
                        tx_num: location.tx_num,
                    },
                ));
            };
            slice.to_vec()
        }
        TxBlockBytesSource::Stored(read_part) => {
            match read_part(location.pos.offset, location.pos.len) {
                Ok(bytes) => bytes,
                Err(crate::storage::ReadBlockError::Io(error)) => {
                    return Err(crate::index::IndexError::new(
                        crate::index::IndexErrorKind::Storage(error),
                    ));
                }
                Err(crate::storage::ReadBlockError::Corrupt) => {
                    return Err(crate::index::IndexError::new(
                        crate::index::IndexErrorKind::CorruptBlock { height },
                    ));
                }
            }
        }
    };
    let mut slice = raw_tx.as_slice();
    let Ok(tx) = <crate::transaction::Transaction as crate::serialize::Decode>::decode(&mut slice)
    else {
        return Err(crate::index::IndexError::new(
            crate::index::IndexErrorKind::CorruptBlock { height },
        ));
    };
    if !slice.is_empty() {
        return Err(crate::index::IndexError::new(
            crate::index::IndexErrorKind::CorruptBlock { height },
        ));
    }
    Ok(Some((
        raw_tx,
        crate::transaction::HashedTransaction::new(tx),
    )))
}

fn verify_tx_candidate<R, B>(
    target_txid: bitcoin_hashes::sha256d::Hash,
    location: TxCandidateLocation,
    read_txpos_meta: R,
    block_source: TxBlockBytesSource<B>,
) -> Result<
    Option<(
        crate::index::StoredTransaction,
        crate::transaction::HashedTransaction,
    )>,
    crate::index::IndexError,
>
where
    R: FnOnce() -> Result<crate::storage::TxIndexHeightMeta, crate::storage::ReadBlockError>,
    B: FnOnce(u32, u32) -> Result<Vec<u8>, crate::storage::ReadBlockError>,
{
    let height = location.height();
    let Some((raw_tx, transaction)) = decode_tx_candidate(location, read_txpos_meta, block_source)?
    else {
        return Ok(None);
    };
    if transaction.txid() == target_txid {
        return Ok(Some((
            crate::index::StoredTransaction {
                txid: target_txid,
                block_hash: location.expected_hash,
                block_height: height,
                bytes: raw_tx,
            },
            transaction,
        )));
    }
    Ok(None)
}

pub(crate) fn resolve_and_verify_tx_candidates(
    target_txid: bitcoin_hashes::sha256d::Hash,
    candidates: &[ResolvedTxCandidate],
) -> Result<Option<IndexedTransaction>, crate::index::IndexError> {
    for candidate in candidates {
        let block_source = match &candidate.block_source {
            BlockReadSource::Genesis(network) => TxBlockBytesSource::Genesis(*network),
            BlockReadSource::Stored(plan) => {
                TxBlockBytesSource::Stored(|offset, len| plan.read_part(offset, len))
            }
        };
        if let Some((stored, transaction)) = verify_tx_candidate(
            target_txid,
            candidate.location,
            || candidate.txpos_meta_plan.read(),
            block_source,
        )? {
            return Ok(Some(IndexedTransaction {
                stored,
                transaction,
                confirmations: candidate.confirmations,
                block_time: candidate.block_time,
            }));
        }
    }
    Ok(None)
}

pub(crate) fn resolve_and_verify_electrum_candidates(
    target_script_hash: bitcoin_hashes::sha256::Hash,
    candidates: &[ResolvedTxCandidate],
) -> Result<ConfirmedScriptHashState, crate::index::IndexError> {
    let mut state = ConfirmedScriptHashState::default();
    let mut block_prevouts: Option<BlockPrevoutScriptHashes> = None;
    let mut previous_tx_num: Option<u64> = None;
    for candidate in candidates {
        if let Some(prev) = previous_tx_num {
            assert!(prev < candidate.location.tx_num);
        }
        previous_tx_num = Some(candidate.location.tx_num);
        let block_source = match &candidate.block_source {
            BlockReadSource::Genesis(network) => TxBlockBytesSource::Genesis(*network),
            BlockReadSource::Stored(plan) => {
                TxBlockBytesSource::Stored(|offset, len| plan.read_part(offset, len))
            }
        };
        let Some((_, transaction)) = decode_tx_candidate(
            candidate.location,
            || candidate.txpos_meta_plan.read(),
            block_source,
        )?
        else {
            continue;
        };
        let tx = transaction.transaction();
        let txid = transaction.txid();
        let height = candidate.location.height();
        let mut matched = false;
        for (index, output) in tx.outputs().iter().enumerate() {
            if crate::txindex::script_hash(&output.script_pubkey) == target_script_hash {
                matched = true;
                let vout = u32::try_from(index).expect("transaction output index fits in u32");
                let value_sats = u64::try_from(output.value).expect("confirmed output value >= 0");
                state.outputs.push(ConfirmedScriptOutput {
                    outpoint: crate::transaction::OutPoint { txid, vout },
                    funding_index: state.history.len(),
                    value_sats,
                });
            }
        }
        let has_regular_input = tx
            .inputs()
            .iter()
            .any(|input| crate::transaction::NonNullOutPoint::new(input.previous_output).is_some());
        if has_regular_input
            && let Some(height_nz) = std::num::NonZeroUsize::new(height)
            && let BlockReadSource::Stored(plan) = &candidate.block_source
        {
            let prevouts = match block_prevouts.take() {
                Some(prevouts) if prevouts.height == height_nz => prevouts,
                _ => {
                    let stored = match plan.read_with_undo(crate::storage::UNDO_RAW_SIZE_MAX_U32) {
                        Ok(Some(stored)) => stored,
                        Ok(None) => {
                            return Err(crate::index::IndexError::new(
                                crate::index::IndexErrorKind::CorruptBlock { height },
                            ));
                        }
                        Err(crate::storage::ReadBlockError::Io(error)) => {
                            return Err(crate::index::IndexError::new(
                                crate::index::IndexErrorKind::Storage(error),
                            ));
                        }
                        Err(crate::storage::ReadBlockError::Corrupt) => {
                            return Err(crate::index::IndexError::new(
                                crate::index::IndexErrorKind::CorruptBlock { height },
                            ));
                        }
                    };
                    BlockPrevoutScriptHashes::from_raw(height_nz, &stored.block, &stored.undo)?
                }
            };
            for input in tx.inputs() {
                if prevouts.script_hashes.get(&input.previous_output) == Some(&target_script_hash) {
                    matched = true;
                    state
                        .spent_outpoints
                        .insert(input.previous_output, state.history.len());
                }
            }
            block_prevouts = Some(prevouts);
        }
        if matched {
            state.history.push(ConfirmedHistoryTx {
                block_hash: candidate.block_hash(),
                txid,
                height,
                tx_num: candidate.location.tx_num,
            });
        }
    }
    assert!(state.history.len() <= candidates.len());
    Ok(state)
}

fn is_initial_download(
    connected_work: crate::pow::Work,
    work_min: crate::pow::Work,
    best_block_time: u32,
    clock: u64,
) -> bool {
    connected_work < work_min
        || u64::from(best_block_time) < clock.saturating_sub(IBD_TIP_AGE_SECONDS_MAX)
}

impl crate::versionbits::Headers for ChainInner {
    fn version(&self, height: usize) -> i32 {
        self.header_at(height).version
    }

    fn median_time_past(&self, height: usize) -> u32 {
        ChainInner::median_time_past(self, height)
    }
}

fn header_at<'a>(
    below_tip: &'a [crate::block::BlockHeader],
    tip: &'a crate::block::BlockHeader,
    height: usize,
) -> &'a crate::block::BlockHeader {
    if let Some(header) = below_tip.get(height) {
        header
    } else {
        assert_eq!(height, below_tip.len());
        tip
    }
}

fn header_work(
    header: &crate::block::BlockHeader,
    network: crate::chainparams::Network,
) -> crate::pow::Work {
    match crate::pow::work(header.bits, network) {
        Some(work) => work,
        None => panic!("a header of the chain has bits with no target"),
    }
}

fn stored_work_cached(
    work_cache: &mut crate::pow::WorkCache,
    header: &crate::block::BlockHeader,
) -> crate::pow::Work {
    match work_cache.work(header.bits) {
        Some(work) => work,
        None => panic!("a header of the chain has bits with no target"),
    }
}

fn median_time_past_at(
    below_tip: &[crate::block::BlockHeader],
    tip: &crate::block::BlockHeader,
    height: usize,
) -> u32 {
    let header = header_at(below_tip, tip, height);
    let ancestors = Ancestors {
        below_tip: &below_tip[..height],
        tip: header,
        batch: &[],
    };
    assert_eq!(ancestors.height_above(), height + 1);
    ancestors.median_time_past()
}

fn time_max(clock: u64) -> u64 {
    clock.saturating_add(TIME_AHEAD_SECONDS_MAX)
}

fn locator_heights(tip_height: usize) -> impl Iterator<Item = usize> {
    let mut next = Some(tip_height);
    let mut step: usize = 1;
    let mut count = 0;
    std::iter::from_fn(move || {
        let height = next?;
        count += 1;
        assert!(count <= crate::protocol::LOCATOR_HASHES_COUNT_MAX);
        next = (height > 0).then(|| height.saturating_sub(step));
        if let Some(next) = next {
            assert!(next < height);
        }
        if count >= LOCATOR_DENSE_COUNT - 1 {
            step = step.saturating_mul(2);
        }
        Some(height)
    })
}

impl<'a> Ancestors<'a> {
    #[cfg(any(test, fuzzing))]
    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn on_tip(
        tip: &'a crate::block::BlockHeader,
        batch: &'a [crate::block::BlockHeader],
    ) -> Ancestors<'a> {
        Ancestors {
            below_tip: &[],
            tip,
            batch,
        }
    }

    pub(crate) fn height_above(self) -> usize {
        self.below_tip.len() + 1 + self.batch.len()
    }

    pub(crate) fn last(self) -> &'a crate::block::BlockHeader {
        match self.batch {
            [.., last] => last,
            [] => self.tip,
        }
    }

    pub(crate) fn at(self, height: usize) -> &'a crate::block::BlockHeader {
        match height.checked_sub(self.below_tip.len()) {
            None => &self.below_tip[height],
            Some(0) => self.tip,
            Some(above_tip) => &self.batch[above_tip - 1],
        }
    }

    fn recent_times(self) -> RecentTimes {
        let height_above = self.height_above();
        let count = height_above.min(MEDIAN_TIME_HEADERS_COUNT_MAX);
        assert!(count >= 1);
        let height_first = height_above - count;
        let mut times = [0; MEDIAN_TIME_HEADERS_COUNT_MAX];
        for (index, time) in times[..count].iter_mut().enumerate() {
            *time = self.at(height_first + index).time;
        }
        RecentTimes { times, count }
    }

    fn median_time_past(self) -> u32 {
        self.recent_times().median_time_past()
    }
}

pub(crate) fn hash_display(hash: bitcoin_hashes::sha256d::Hash) -> impl std::fmt::Display {
    std::fmt::from_fn(move |f| {
        hash.as_byte_array()
            .iter()
            .rev()
            .try_for_each(|byte| write!(f, "{byte:02x}"))
    })
}

impl Tip {
    pub(crate) fn hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.hash
    }

    pub(crate) fn hash_display(&self) -> impl std::fmt::Display {
        hash_display(self.hash)
    }

    pub fn height(&self) -> usize {
        self.height
    }

    pub(crate) fn work(&self) -> crate::pow::Work {
        self.work
    }
}

#[cfg(any(test, fuzzing))]
impl Position {
    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn genesis(
        network: crate::chainparams::Network,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Position {
        Position::Genesis { network, hash }
    }

    pub(crate) fn network(self) -> crate::chainparams::Network {
        match self {
            Position::Genesis { network, .. } => network,
            Position::Block(block) => block.network,
        }
    }

    pub(crate) fn height(self) -> usize {
        match self {
            Position::Genesis { .. } => 0,
            Position::Block(block) => block.height.get(),
        }
    }

    pub(crate) fn hash(self) -> bitcoin_hashes::sha256d::Hash {
        match self {
            Position::Genesis { hash, .. } => hash,
            Position::Block(block) => block.hash,
        }
    }
}

impl BlockPosition {
    #[cfg(any(test, fuzzing))]
    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn new(
        network: crate::chainparams::Network,
        height: std::num::NonZeroUsize,
        hash: bitcoin_hashes::sha256d::Hash,
        prev_median_time_past: u32,
    ) -> BlockPosition {
        BlockPosition {
            network,
            height,
            hash,
            prev_median_time_past,
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn position(self) -> Position {
        Position::Block(self)
    }

    pub(crate) fn network(&self) -> crate::chainparams::Network {
        self.network
    }

    pub(crate) fn height(&self) -> std::num::NonZeroUsize {
        self.height
    }

    pub(crate) fn hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.hash
    }

    pub(crate) fn prev_median_time_past(&self) -> u32 {
        self.prev_median_time_past
    }

    pub(crate) fn hash_display(&self) -> impl std::fmt::Display {
        hash_display(self.hash)
    }
}

impl SyncStart {
    pub(crate) fn network(&self) -> crate::chainparams::Network {
        self.network
    }

    pub(crate) fn height(&self) -> usize {
        self.height
    }

    pub(crate) fn hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.hash
    }

    pub(crate) fn bits(&self) -> u32 {
        self.bits
    }

    pub(crate) fn work(&self) -> crate::pow::Work {
        self.work
    }

    pub(crate) fn median_time_past(&self) -> u32 {
        self.median_time_past
    }
}

impl Batch {
    fn headers(&self) -> &[crate::block::BlockHeader] {
        match self {
            Batch::Answer(answer) => answer.as_slice(),
            Batch::Released { headers, full: _ } => headers,
        }
    }

    fn is_full(&self) -> bool {
        match self {
            Batch::Answer(answer) => answer.is_full(),
            Batch::Released { headers: _, full } => *full,
        }
    }
}

impl Branch {
    pub(crate) fn last_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        match &self.above_fork {
            AboveFork::Empty { fork_hash } => *fork_hash,
            AboveFork::Headers { last_hash, .. } => *last_hash,
        }
    }
}

impl BranchTip {
    pub(crate) fn hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.hash
    }

    #[cfg(any(test, fuzzing))]
    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn work_max(&self) -> crate::pow::Work {
        self.work_max
    }
}

impl std::fmt::Display for ExtendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExtendError::NotOnTip => write!(f, "headers do not start at our tip"),
            ExtendError::NotOnBranch => {
                write!(f, "headers do not start at the last header of the branch")
            }
            ExtendError::NotContinuous => write!(f, "headers do not form a chain"),
            ExtendError::ProofOfWork => write!(f, "a header fails proof of work"),
            ExtendError::WrongBits => write!(f, "a header has the wrong bits"),
            ExtendError::TimeTooOld => write!(f, "a header has a time at or below the median"),
            ExtendError::TimeTimewarpAttack => {
                write!(f, "the first header of a period has a time too far back")
            }
            ExtendError::TimeTooNew => write!(
                f,
                "a header has a time more than {TIME_AHEAD_SECONDS_MAX} s after our clock"
            ),
            ExtendError::VersionTooLow => {
                write!(f, "a header has a version below the lowest of its height")
            }
            ExtendError::Invalidated => write!(f, "a header was invalidated"),
            ExtendError::Storage(error) => write!(f, "storage: {error}"),
        }
    }
}

impl std::error::Error for ExtendError {}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const MEDIAN_CHECK_HEADERS_COUNT_MAX: usize = 4 * super::MEDIAN_TIME_HEADERS_COUNT_MAX;

    static BELOW_TIP: [crate::block::BlockHeader; 2016] =
        [crate::chainparams::Network::Testnet4.genesis(); 2016];

    pub(crate) fn timewarp_time_min_check(header: &crate::block::BlockHeader) {
        let ancestors = |height_above: usize| super::Ancestors {
            below_tip: &BELOW_TIP[..height_above - 1],
            tip: header,
            batch: &[],
        };
        for network in [
            crate::chainparams::Network::Mainnet,
            crate::chainparams::Network::Testnet4,
            crate::chainparams::Network::Signet,
            crate::chainparams::Network::Regtest,
        ] {
            assert_eq!(crate::pow::timewarp_time_min(network, ancestors(2015)), 0);
            assert_eq!(crate::pow::timewarp_time_min(network, ancestors(2017)), 0);
            let expected = match network {
                crate::chainparams::Network::Testnet4 => (i64::from(header.time) - 600).max(0),
                crate::chainparams::Network::Mainnet
                | crate::chainparams::Network::Signet
                | crate::chainparams::Network::Regtest
                | crate::chainparams::Network::CustomSignet(_) => 0,
            };
            assert_eq!(
                i64::from(crate::pow::timewarp_time_min(network, ancestors(2016))),
                expected
            );
        }
    }

    pub(crate) fn period_end_bits_check(header: &crate::block::BlockHeader) {
        let ancestors = super::Ancestors {
            below_tip: &BELOW_TIP[..2015],
            tip: header,
            batch: &[],
        };
        for network in [
            crate::chainparams::Network::Mainnet,
            crate::chainparams::Network::Testnet4,
            crate::chainparams::Network::Signet,
        ] {
            crate::pow::fuzz::period_end_bits_check(network, ancestors, &BELOW_TIP[0]);
        }
    }

    pub(crate) fn median_time_past_check(headers: &[crate::block::BlockHeader]) {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        for index in 0..headers.len().min(MEDIAN_CHECK_HEADERS_COUNT_MAX) {
            let batch = &headers[..index];
            let median = super::Ancestors::on_tip(&genesis, batch).median_time_past();
            let times = || {
                std::iter::once(&genesis)
                    .chain(batch)
                    .rev()
                    .take(super::MEDIAN_TIME_HEADERS_COUNT_MAX)
                    .map(|header| header.time)
            };
            let times_count = times().count();
            let at_or_below_count = times().filter(|time| *time <= median).count();
            let at_or_above_count = times().filter(|time| *time >= median).count();
            assert!(at_or_below_count > times_count / 2);
            assert!(at_or_above_count >= times_count - times_count / 2);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn block_position_is_a_non_genesis_header_of_the_chain() {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let headers = crate::fixtures::headers_on_genesis(13);
        let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);
        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK
            ),
            Ok(())
        );

        let all: Vec<_> = std::iter::once(genesis)
            .chain(headers.iter().copied())
            .collect();
        for (index, header) in headers.iter().enumerate() {
            let height = std::num::NonZeroUsize::MIN.saturating_add(index);
            let window_start = (index + 1).saturating_sub(super::MEDIAN_TIME_HEADERS_COUNT_MAX);
            let mut times: Vec<u32> = all[window_start..=index]
                .iter()
                .map(|header| header.time)
                .collect();
            times.sort_unstable();
            let prev_median_time_past = times[times.len() / 2];
            let expected = super::BlockPosition {
                network: crate::chainparams::Network::Regtest,
                height,
                hash: header.hash(),
                prev_median_time_past,
            };
            assert_eq!(chain.block_position(height), Some(expected));
            assert_eq!(expected.prev_median_time_past(), prev_median_time_past);
            assert_eq!(expected.position(), super::Position::Block(expected));
        }
        assert_eq!(
            chain.block_position(std::num::NonZeroUsize::new(14).unwrap()),
            None
        );
        let genesis_position =
            super::Position::genesis(crate::chainparams::Network::Regtest, genesis.hash());
        assert_eq!(genesis_position.height(), 0);
        assert_eq!(genesis_position.hash(), genesis.hash());
    }

    #[test]
    fn extend_puts_each_batch_on_the_tip() {
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);

        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&headers[..2]),
                crate::fixtures::CLOCK
            ),
            Ok(())
        );
        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&headers[2..]),
                crate::fixtures::CLOCK
            ),
            Ok(())
        );

        assert_eq!(chain.tip().height(), 3);
        assert_eq!(chain.tip().hash, headers[2].hash());
    }

    #[test]
    fn extend_refuses_a_batch_off_the_tip() {
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);
        let before = chain.tip();

        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&headers[1..]),
                crate::fixtures::CLOCK
            ),
            Err(super::ExtendError::NotOnTip)
        );
        assert_eq!(chain.tip(), before);
    }

    #[test]
    fn extend_refuses_a_batch_with_a_break() {
        let mut headers = crate::fixtures::headers_on_genesis(4);
        headers.remove(2);
        let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);
        let before = chain.tip();

        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK
            ),
            Err(super::ExtendError::NotContinuous)
        );
        assert_eq!(chain.tip(), before);
    }

    fn unproven(header: crate::block::BlockHeader) -> crate::block::BlockHeader {
        let nonce = (0..=u32::MAX)
            .find(|nonce| {
                let header = crate::block::BlockHeader {
                    nonce: *nonce,
                    ..header
                };
                header.hash().as_byte_array()[31] >= 0x80
            })
            .unwrap();
        crate::block::BlockHeader { nonce, ..header }
    }

    #[test]
    fn extend_refuses_a_batch_with_a_hash_above_its_target() {
        let mut headers = crate::fixtures::headers_on_genesis(2);
        headers[1] = unproven(headers[1]);
        let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);
        let before = chain.tip();

        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK
            ),
            Err(super::ExtendError::ProofOfWork)
        );
        assert_eq!(chain.tip(), before);
    }

    #[test]
    fn extend_refuses_a_target_above_the_limit_of_the_network() {
        let network = crate::chainparams::Network::Mainnet;
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            prev: network.genesis().hash(),
            ..crate::chainparams::Network::Regtest.genesis()
        });
        let mut chain = super::Chain::new(network);

        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&[header]),
                crate::fixtures::CLOCK
            ),
            Err(super::ExtendError::ProofOfWork)
        );
    }

    #[test]
    fn extend_checks_the_prev_of_a_header_before_its_proof_of_work() {
        let bad = crate::block::BlockHeader {
            prev: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
            bits: 0,
            ..crate::chainparams::Network::Regtest.genesis()
        };
        let good = crate::fixtures::headers_on_genesis(1)[0];
        for (headers, expected) in [
            (vec![bad], super::ExtendError::NotOnTip),
            (vec![good, bad], super::ExtendError::NotContinuous),
        ] {
            let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);
            assert_eq!(
                chain.extend(
                    crate::fixtures::headers_batch(&headers),
                    crate::fixtures::CLOCK
                ),
                Err(expected)
            );
        }
    }

    #[test]
    fn extend_refuses_a_batch_with_bits_that_are_not_required() {
        let mut headers = crate::fixtures::headers_on_genesis(2);
        headers[1] = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            bits: 0x207f_fffe,
            ..headers[1]
        });
        let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);
        let before = chain.tip();

        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK
            ),
            Err(super::ExtendError::WrongBits)
        );
        assert_eq!(chain.tip(), before);
    }

    fn mined_on(below: crate::block::BlockHeader, times: &[u32]) -> Vec<crate::block::BlockHeader> {
        let mut headers = Vec::with_capacity(times.len());
        let mut prev = below.hash();
        for time in times {
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev,
                time: *time,
                ..below
            });
            prev = header.hash();
            headers.push(header);
        }
        headers
    }

    #[test]
    fn extend_takes_a_time_only_above_the_median_time_of_the_headers_below() {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let cases: [(&str, &[u32], u32); 7] = [
            ("only genesis", &[], 0),
            ("two times", &[100], 100),
            ("three times", &[100, 200], 100),
            ("four times that go back", &[100, 200, 150], 150),
            (
                "eleven times that go back",
                &[100, 200, 150, 160, 155, 300, 156, 400, 157, 158],
                157,
            ),
            (
                "more than eleven times",
                &[
                    10, 20, 30, 5000, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140,
                ],
                90,
            ),
            (
                "more than thirteen times",
                &[
                    10, 20, 6000, 5000, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140,
                ],
                90,
            ),
        ];
        for (name, seconds, median_seconds) in cases {
            let times: Vec<_> = seconds.iter().map(|second| genesis.time + second).collect();
            let below = mined_on(genesis, &times);
            let top = *below.last().unwrap_or(&genesis);
            let median_time = genesis.time + median_seconds;
            let refused = [median_time, median_time - 1]
                .map(|time| mined_on(top, &[time, genesis.time + 9000]));
            let taken = mined_on(top, &[median_time + 1]);
            for chain_count in [0, below.len() / 2, below.len()] {
                let (on_chain, in_batch) = below.split_at(chain_count);
                let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);
                assert_eq!(
                    chain.extend(
                        crate::fixtures::headers_batch(on_chain),
                        crate::fixtures::CLOCK
                    ),
                    Ok(())
                );
                let before = chain.tip();

                for refused in &refused {
                    let time = refused[0].time;
                    assert_eq!(
                        chain.extend(
                            crate::fixtures::headers_batch(
                                &[in_batch, refused.as_slice()].concat()
                            ),
                            crate::fixtures::CLOCK
                        ),
                        Err(super::ExtendError::TimeTooOld),
                        "{name} {chain_count} {time}"
                    );
                    assert_eq!(chain.tip(), before, "{name} {chain_count} {time}");
                }

                assert_eq!(
                    chain.extend(
                        crate::fixtures::headers_batch(&[in_batch, &taken].concat()),
                        crate::fixtures::CLOCK
                    ),
                    Ok(()),
                    "{name} {chain_count}"
                );
                assert_eq!(chain.tip().hash, taken[0].hash(), "{name} {chain_count}");
            }
        }
    }

    #[test]
    fn extend_checks_the_bits_of_a_header_before_its_time() {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            prev: genesis.hash(),
            bits: 0x207f_fffe,
            ..genesis
        });
        let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);

        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&[header]),
                crate::fixtures::CLOCK
            ),
            Err(super::ExtendError::WrongBits)
        );
    }

    fn chain_with(
        network: crate::chainparams::Network,
        real: &[(usize, crate::block::BlockHeader)],
    ) -> super::Chain {
        let (tip_height, tip) = *real.last().unwrap();
        let mut below_tip = vec![network.genesis(); tip_height];
        for (height, header) in &real[..real.len() - 1] {
            below_tip[*height] = *header;
        }
        let mut header_heights =
            std::collections::HashMap::with_hasher(super::HeaderHashBuildHasher);
        header_heights.insert(network.genesis().hash(), 0);
        for &(height, header) in real {
            header_heights.insert(header.hash(), height);
        }
        let work = super::Chain::new(network).tip().work();
        let below_tip_work = vec![work; tip_height];
        super::Chain::wrap(super::ChainInner {
            id: super::ChainId::next(),
            below_tip,
            below_tip_work,
            tip,
            header_heights,
            work,
            utxo: crate::utxo::UtxoSet::new(network),
            script_pool: crate::script_pool::ScriptPool::single_thread(),
            connected_work: work,
            connected_tx_counts: vec![std::num::NonZeroU32::MIN],
            connected_tx_total: 1,
            blocks_connected: 0,
            work_min: crate::pow::chain_work_min(network),
            store: super::StoreState::Memory,
            prune_mode: crate::storage::PruneMode::Disabled,
            index_config: crate::index::IndexConfig::default(),
            utxo_io: super::UtxoIo::Idle,
            mode: super::ChainStateMode::Standard,
            snapshot_tx: None,
            zmq_sender: None,
            connect_log: None,
            invalidated_blocks: std::collections::HashSet::with_hasher(
                super::HeaderHashBuildHasher,
            ),
            invalidated_order: std::collections::VecDeque::new(),
            invalidated: super::InvalidatedHeaders::new(),
            invalidation_epoch: 0,
            precious_block: None,
            swiftsync_session: None,
        })
    }

    #[test]
    fn extend_takes_a_real_change_of_the_target() {
        for (network, first_height, [first, last, next]) in [
            (
                crate::chainparams::Network::Mainnet,
                30240,
                crate::fixtures::MAINNET_RETARGET,
            ),
            (
                crate::chainparams::Network::Signet,
                199584,
                crate::fixtures::SIGNET_RETARGET,
            ),
            (
                crate::chainparams::Network::Testnet4,
                38304,
                crate::fixtures::TESTNET4_RETARGET,
            ),
        ] {
            let first = crate::fixtures::header(first);
            let last = crate::fixtures::header(last);
            let next = crate::fixtures::header(next);
            let last_height = first_height + 2015;
            let mut chain = chain_with(network, &[(first_height, first), (last_height, last)]);
            assert_eq!(
                chain.extend(
                    crate::fixtures::headers_batch(&[next]),
                    crate::fixtures::CLOCK
                ),
                Ok(()),
                "{network:?}"
            );
            assert_eq!(chain.tip().height, last_height + 1, "{network:?}");

            let other_first = crate::block::BlockHeader {
                time: first.time - 600,
                ..first
            };
            let mut chain =
                chain_with(network, &[(first_height, other_first), (last_height, last)]);
            assert_eq!(
                chain.extend(
                    crate::fixtures::headers_batch(&[next]),
                    crate::fixtures::CLOCK
                ),
                Err(super::ExtendError::WrongBits),
                "{network:?}"
            );
        }
    }

    #[test]
    fn extend_refuses_a_batch_when_no_bits_can_pass() {
        let [first, last, next] = crate::fixtures::TESTNET4_RETARGET.map(crate::fixtures::header);
        for bits in [0, 0x0103_0000] {
            let first = crate::block::BlockHeader {
                bits,
                time: last.time,
                ..first
            };
            let mut chain = chain_with(
                crate::chainparams::Network::Testnet4,
                &[(38304, first), (40319, last)],
            );
            assert_eq!(
                chain.extend(
                    crate::fixtures::headers_batch(&[next]),
                    crate::fixtures::CLOCK
                ),
                Err(super::ExtendError::WrongBits),
                "{bits:#x}"
            );
        }
    }

    #[test]
    fn extend_takes_a_real_run_at_the_limit_of_testnet4() {
        let network = crate::chainparams::Network::Testnet4;
        let [real, late_1, late_2, late_3, back] =
            crate::fixtures::TESTNET4_RUN.map(crate::fixtures::header);
        let on_real = || chain_with(network, &[(40025, real)]);

        let batches: [&[&[crate::block::BlockHeader]]; 3] = [
            &[&[late_1, late_2, late_3, back]],
            &[&[late_1, late_2], &[late_3, back]],
            &[&[late_1], &[late_2], &[late_3], &[back]],
        ];
        for batches in batches {
            let mut chain = on_real();
            for batch in batches {
                assert_eq!(
                    chain.extend(
                        crate::fixtures::headers_batch(batch),
                        crate::fixtures::CLOCK
                    ),
                    Ok(())
                );
            }
            assert_eq!(chain.tip().hash, back.hash());
            assert_eq!(
                chain.tip().work.to_string(),
                "000000000000000000000000000000000000000000000000030339533015bcbf"
            );
        }
    }

    fn timewarp_first(last: crate::block::BlockHeader) -> crate::block::BlockHeader {
        crate::block::BlockHeader {
            time: last.time - 14 * 24 * 60 * 60,
            ..last
        }
    }

    #[test]
    fn extend_on_testnet4_bounds_the_time_of_the_first_header_of_a_period() {
        let [
            below_last,
            last,
            at_bound,
            one_below,
            far_below,
            on_one_below,
        ] = crate::fixtures::TESTNET4_TIMEWARP.map(crate::fixtures::header);
        let network = crate::chainparams::Network::Testnet4;
        assert_eq!(last.time - at_bound.time, 600);
        assert_eq!(last.time - one_below.time, 601);
        assert!(last.time - far_below.time > 1_000_000);
        assert!(below_last.time < one_below.time - 600);

        let first = timewarp_first(last);
        let splits = [
            (vec![(0, first), (2015, last)], vec![]),
            (vec![(0, first), (2014, below_last)], vec![last]),
        ];
        for (real, in_batch) in &splits {
            let height_tip = real.last().unwrap().0;
            for refused in [vec![one_below, on_one_below], vec![far_below]] {
                let time = refused[0].time;
                let mut chain = chain_with(network, real);
                let before = chain.tip();
                assert_eq!(
                    chain.extend(
                        crate::fixtures::headers_batch(
                            &[in_batch.as_slice(), refused.as_slice()].concat()
                        ),
                        crate::fixtures::CLOCK
                    ),
                    Err(super::ExtendError::TimeTimewarpAttack),
                    "{height_tip} {time}"
                );
                assert_eq!(chain.tip(), before, "{height_tip} {time}");
            }

            let mut chain = chain_with(network, real);
            assert_eq!(
                chain.extend(
                    crate::fixtures::headers_batch(&[in_batch.as_slice(), &[at_bound]].concat()),
                    crate::fixtures::CLOCK
                ),
                Ok(()),
                "{height_tip}"
            );
            assert_eq!(chain.tip().hash, at_bound.hash(), "{height_tip}");
        }
    }

    #[test]
    fn extend_refuses_a_time_far_back_only_at_the_start_of_a_period_on_testnet4() {
        let [_, last, _, one_below, ..] =
            crate::fixtures::TESTNET4_TIMEWARP.map(crate::fixtures::header);
        let first = timewarp_first(last);
        let regtest_genesis = crate::chainparams::Network::Regtest.genesis();
        let regtest_last = crate::block::BlockHeader {
            time: regtest_genesis.time + 9000,
            ..regtest_genesis
        };
        let regtest_one_below = mined_on(regtest_last, &[regtest_last.time - 601])[0];

        for (network, real, header, expected) in [
            (
                crate::chainparams::Network::Testnet4,
                vec![(2014, last)],
                one_below,
                Ok(()),
            ),
            (
                crate::chainparams::Network::Testnet4,
                vec![(2016, last)],
                one_below,
                Ok(()),
            ),
            (
                crate::chainparams::Network::Testnet4,
                vec![(2016, first), (4031, last)],
                one_below,
                Err(super::ExtendError::TimeTimewarpAttack),
            ),
            (
                crate::chainparams::Network::Mainnet,
                vec![(0, first), (2015, last)],
                one_below,
                Ok(()),
            ),
            (
                crate::chainparams::Network::Signet,
                vec![(0, first), (2015, last)],
                one_below,
                Ok(()),
            ),
            (
                crate::chainparams::Network::Regtest,
                vec![(2015, regtest_last)],
                regtest_one_below,
                Ok(()),
            ),
        ] {
            let height_tip = real.last().unwrap().0;
            let mut chain = chain_with(network, &real);
            assert_eq!(
                chain.extend(
                    crate::fixtures::headers_batch(&[header]),
                    crate::fixtures::CLOCK
                ),
                expected,
                "{network:?} {height_tip}"
            );
        }
    }

    #[test]
    fn extend_checks_the_median_time_before_the_timewarp_rule() {
        let [_, last, _, one_below, ..] =
            crate::fixtures::TESTNET4_TIMEWARP.map(crate::fixtures::header);
        let mut real = vec![(0, timewarp_first(last))];
        real.extend((2005..=2015).map(|height| (height, last)));
        let mut chain = chain_with(crate::chainparams::Network::Testnet4, &real);

        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&[one_below]),
                crate::fixtures::CLOCK
            ),
            Err(super::ExtendError::TimeTooOld)
        );
    }

    #[test]
    fn extend_takes_a_time_only_up_to_two_hours_after_the_clock() {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let below = mined_on(
            genesis,
            &[genesis.time + 1, genesis.time + 2, genesis.time + 3],
        );
        let clock_after_genesis = 100;
        let clock = u64::from(genesis.time + clock_after_genesis);
        let at_bound = genesis.time + clock_after_genesis + 2 * 60 * 60;
        let cases: [(&str, u64, u32, Result<(), super::ExtendError>); 4] = [
            ("at the bound", clock, at_bound, Ok(())),
            (
                "one second above the bound",
                clock,
                at_bound + 1,
                Err(super::ExtendError::TimeTooNew),
            ),
            (
                "far above the bound",
                clock,
                u32::MAX,
                Err(super::ExtendError::TimeTooNew),
            ),
            ("the last clock", u64::MAX, u32::MAX, Ok(())),
        ];
        for (name, clock, time, expected) in cases {
            let header = mined_on(below[2], &[time])[0];
            let on_header = mined_on(header, &[genesis.time + 4])[0];
            for (on_chain, batch) in [
                (&below[..], vec![header, on_header]),
                (&below[..2], vec![below[2], header]),
            ] {
                let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);
                assert_eq!(
                    chain.extend(
                        crate::fixtures::headers_batch(on_chain),
                        crate::fixtures::CLOCK
                    ),
                    Ok(())
                );
                let before = chain.tip();
                let height_tip = on_chain.len();

                assert_eq!(
                    chain.extend(crate::fixtures::headers_batch(&batch), clock),
                    expected,
                    "{name} {height_tip}"
                );
                let tip = match expected {
                    Ok(()) => batch[batch.len() - 1].hash(),
                    Err(_) => before.hash,
                };
                assert_eq!(chain.tip().hash, tip, "{name} {height_tip}");
            }
        }
    }

    #[test]
    fn extend_checks_the_timewarp_rule_before_the_time_against_the_clock() {
        let [_, last, _, one_below, ..] =
            crate::fixtures::TESTNET4_TIMEWARP.map(crate::fixtures::header);
        let mut chain = chain_with(
            crate::chainparams::Network::Testnet4,
            &[(0, timewarp_first(last)), (2015, last)],
        );

        assert_eq!(
            chain.extend(crate::fixtures::headers_batch(&[one_below]), 0),
            Err(super::ExtendError::TimeTimewarpAttack)
        );
    }

    #[test]
    fn extend_takes_a_version_only_at_or_above_the_lowest_of_its_height() {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let block_1 = mined_on(genesis, &[genesis.time + 1])[0];
        let block_2 = mined_on(block_1, &[genesis.time + 2])[0];
        let cases: [(&str, i32, Result<(), super::ExtendError>); 3] = [
            ("at the bound", 4, Ok(())),
            (
                "one below the bound",
                3,
                Err(super::ExtendError::VersionTooLow),
            ),
            (
                "the lowest",
                i32::MIN,
                Err(super::ExtendError::VersionTooLow),
            ),
        ];
        for (name, version, expected) in cases {
            let with_version = |header: crate::block::BlockHeader| {
                crate::pow::mined_for_regtest(crate::block::BlockHeader { version, ..header })
            };
            let first = with_version(block_1);
            let on_first = mined_on(first, &[genesis.time + 2])[0];
            let last = with_version(mined_on(block_2, &[genesis.time + 3])[0]);
            for (on_chain, batch) in [
                (vec![], vec![first, on_first]),
                (vec![block_1], vec![block_2, last]),
            ] {
                let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);
                assert_eq!(
                    chain.extend(
                        crate::fixtures::headers_batch(&on_chain),
                        crate::fixtures::CLOCK
                    ),
                    Ok(())
                );
                let before = chain.tip();
                let height_tip = on_chain.len();

                assert_eq!(
                    chain.extend(
                        crate::fixtures::headers_batch(&batch),
                        crate::fixtures::CLOCK
                    ),
                    expected,
                    "{name} {height_tip}"
                );
                let tip = match expected {
                    Ok(()) => batch[batch.len() - 1].hash(),
                    Err(_) => before.hash,
                };
                assert_eq!(chain.tip().hash, tip, "{name} {height_tip}");
            }
        }
    }

    #[test]
    fn extend_on_mainnet_raises_the_lowest_version_at_each_height() {
        let network = crate::chainparams::Network::Mainnet;
        let tip = crate::fixtures::header(crate::fixtures::MAINNET_VERSION_TIP);
        let heights = [(227_931, 1), (363_725, 2), (388_381, 3)];
        for ((height, version), [below, at]) in heights
            .into_iter()
            .zip(crate::fixtures::MAINNET_VERSION_RISE)
        {
            let below = crate::fixtures::header(below);
            let at = crate::fixtures::header(at);
            assert_eq!(below.prev, tip.hash());
            assert_eq!(at.prev, below.hash());
            assert_eq!(below.version, version);
            assert_eq!(at.version, version);

            let mut chain = chain_with(network, &[(height - 2, tip)]);
            let before = chain.tip();
            assert_eq!(
                chain.extend(
                    crate::fixtures::headers_batch(&[below, at]),
                    crate::fixtures::CLOCK
                ),
                Err(super::ExtendError::VersionTooLow),
                "{height}"
            );
            assert_eq!(chain.tip(), before, "{height}");
            assert_eq!(
                chain.extend(
                    crate::fixtures::headers_batch(&[below]),
                    crate::fixtures::CLOCK
                ),
                Ok(()),
                "{height}"
            );
        }
    }

    #[test]
    fn extend_checks_the_time_against_the_clock_before_the_version() {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: 3,
            ..mined_on(genesis, &[genesis.time + 1])[0]
        });
        let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);

        assert_eq!(
            chain.extend(crate::fixtures::headers_batch(&[header]), 0),
            Err(super::ExtendError::TimeTooNew)
        );
    }

    #[test]
    fn extend_takes_an_empty_batch() {
        let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);
        let before = chain.tip();

        assert_eq!(
            chain.extend(crate::fixtures::headers_batch(&[]), crate::fixtures::CLOCK),
            Ok(())
        );
        assert_eq!(chain.tip(), before);
    }

    fn regtest_with(headers: &[crate::block::BlockHeader]) -> super::Chain {
        let mut chain = super::Chain::new(crate::chainparams::Network::Regtest);
        for batch in crate::protocol::Headers::batches(headers.to_vec()) {
            chain.extend(batch, crate::fixtures::CLOCK).unwrap();
        }
        chain
    }

    fn on_locator(
        chain: &mut super::Chain,
        headers: &[crate::block::BlockHeader],
    ) -> Result<super::Extended, super::ExtendError> {
        chain
            .extend_on_locator(
                crate::fixtures::headers_batch(headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .transpose()
            .unwrap()
    }

    fn on_branch(
        chain: &mut super::Chain,
        branch: super::Branch,
        headers: &[crate::block::BlockHeader],
    ) -> Result<super::Extended, super::ExtendError> {
        chain.extend_branch(
            branch,
            crate::fixtures::headers_batch(headers),
            crate::fixtures::CLOCK,
            crate::pow::Work::ZERO,
        )
    }

    fn tip_of_branch(
        headers: &[crate::block::BlockHeader],
        ours: &[crate::block::BlockHeader],
    ) -> super::BranchTip {
        let tip = regtest_with(headers).tip();
        super::BranchTip {
            hash: tip.hash(),
            work_max: tip.work(),
            ours_height: ours.len(),
            ours_hash: regtest_with(ours).tip().hash(),
        }
    }

    fn kept_over(
        headers: &[crate::block::BlockHeader],
        ours: &[crate::block::BlockHeader],
    ) -> super::Extended {
        super::Extended::KeptOver(tip_of_branch(headers, ours))
    }

    fn branch_of(extended: Result<super::Extended, super::ExtendError>) -> super::Branch {
        match extended {
            Ok(super::Extended::Branch(branch)) => branch,
            other => panic!("{other:?}"),
        }
    }

    fn below_margin_on_genesis(
        chain: &super::Chain,
        extended: Result<super::Extended, super::ExtendError>,
        batch: &[crate::block::BlockHeader],
    ) -> (super::SyncStart, crate::pow::Work) {
        let Ok(super::Extended::BelowMargin {
            start,
            branch_work_min,
            headers,
        }) = extended
        else {
            panic!("{extended:?}");
        };
        assert_eq!(start, chain.inner.borrow().sync_start(0));
        assert_eq!(headers, crate::fixtures::headers_batch(batch));
        (start, branch_work_min)
    }

    fn read_start(
        start: super::SyncStart,
    ) -> (
        usize,
        bitcoin_hashes::sha256d::Hash,
        u32,
        crate::pow::Work,
        u32,
    ) {
        (
            start.height(),
            start.hash(),
            start.bits(),
            start.work(),
            start.median_time_past(),
        )
    }

    #[test]
    fn locator_has_12_heights_one_apart_then_steps_that_double_then_genesis() {
        for (tip_height, expected) in [
            (0, &[0][..]),
            (1, &[1, 0][..]),
            (12, &[12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0][..]),
            (13, &[13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 0][..]),
            (
                30,
                &[30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 17, 13, 5, 0][..],
            ),
        ] {
            let heights: Vec<_> = super::locator_heights(tip_height).collect();
            assert_eq!(heights, expected, "{tip_height}");
        }
    }

    #[test]
    fn locator_of_the_highest_height_fits_in_a_getheaders() {
        let count = super::locator_heights(usize::MAX).count();
        assert!(
            count <= crate::protocol::LOCATOR_HASHES_COUNT_MAX,
            "{count}"
        );
        assert_eq!(super::locator_heights(usize::MAX).last(), Some(0));
    }

    #[test]
    fn locator_has_the_hash_of_each_of_its_heights() {
        let headers = crate::fixtures::headers_on_genesis(13);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let mut expected: Vec<_> = headers[1..]
            .iter()
            .rev()
            .map(|header| header.hash())
            .collect();
        expected.push(genesis.hash());
        assert_eq!(regtest_with(&headers).locator(), expected);
    }

    #[test]
    fn extend_on_locator_takes_a_batch_on_the_tip() {
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut chain = regtest_with(&headers[..1]);
        assert_eq!(
            on_locator(&mut chain, &headers[1..]),
            Ok(super::Extended::Tip { full: false })
        );
        assert_eq!(chain.tip(), regtest_with(&headers).tip());
    }

    #[test]
    fn extend_on_locator_keeps_the_chain_on_an_empty_batch() {
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut chain = regtest_with(&headers);
        assert_eq!(on_locator(&mut chain, &[]), Ok(super::Extended::Kept));
        assert_eq!(chain.tip(), regtest_with(&headers).tip());
    }

    #[test]
    fn extend_on_locator_takes_a_branch_only_with_more_work() {
        let headers = crate::fixtures::headers_on_genesis(3);
        for (count, taken) in [(1, false), (2, false), (3, true)] {
            let branch = crate::fixtures::branch_on(&headers[0], count);
            let mut chain = regtest_with(&headers);
            let (expected, ours) = if taken {
                (
                    super::Extended::Reorged {
                        full: false,
                        fork_height: 1,
                    },
                    [&headers[..1], &branch[..]].concat(),
                )
            } else {
                let theirs = [&headers[..1], &branch[..]].concat();
                (kept_over(&theirs, &headers), headers.to_vec())
            };
            assert_eq!(on_locator(&mut chain, &branch), Ok(expected), "{count}");
            assert_eq!(chain.tip(), regtest_with(&ours).tip(), "{count}");
        }
    }

    #[test]
    fn extend_on_locator_checks_a_branch_on_the_headers_below_its_first_header() {
        let headers = crate::fixtures::headers_on_genesis(3);
        let branch = crate::fixtures::branch_on(&headers[0], 3);
        let mut chain = regtest_with(&headers);
        assert_eq!(branch[0].time, chain.sync_start_on_tip().median_time_past());
        assert_eq!(
            on_locator(&mut chain, &branch),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height: 1,
            })
        );
    }

    #[test]
    fn extend_on_locator_takes_no_batch_on_a_header_that_is_not_in_the_locator() {
        let headers = crate::fixtures::headers_on_genesis(14);
        for (below, expected) in [
            (
                &headers[0],
                Some(super::Extended::Reorged {
                    full: false,
                    fork_height: 1,
                }),
            ),
            (&headers[1], None),
            (
                &headers[2],
                Some(super::Extended::Reorged {
                    full: false,
                    fork_height: 3,
                }),
            ),
        ] {
            let branch = crate::fixtures::branch_on(below, 20);
            let mut chain = regtest_with(&headers);
            let tip = chain.tip();
            let extended = chain.extend_on_locator(
                crate::fixtures::headers_batch(&branch),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            );
            let skipped = expected.is_none();
            assert_eq!(extended, Ok(expected));
            if skipped {
                assert_eq!(chain.tip(), tip);
            }
        }
    }

    #[test]
    fn extend_on_locator_refuses_a_branch_that_fails_a_check_and_keeps_the_chain() {
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut branch = crate::fixtures::branch_on(&headers[0], 3);
        branch.remove(1);
        let mut chain = regtest_with(&headers);
        assert_eq!(
            on_locator(&mut chain, &branch),
            Err(super::ExtendError::NotContinuous)
        );
        assert_eq!(chain.tip(), regtest_with(&headers).tip());
    }

    fn genesis() -> crate::block::BlockHeader {
        crate::chainparams::Network::Regtest.genesis()
    }

    #[test]
    fn extend_on_locator_goes_on_after_a_full_batch_of_our_headers_below_the_tip() {
        let headers = crate::fixtures::headers_on_genesis(2_001);
        let mut chain = regtest_with(&headers);
        let branch = branch_of(on_locator(&mut chain, &headers[..2_000]));
        assert_eq!(branch, chain.inner.borrow().branch_on_fork(2_000));
        assert_eq!(
            on_branch(&mut chain, branch, &headers[2_000..]),
            Ok(super::Extended::Tip { full: false })
        );
        assert_eq!(chain.tip(), regtest_with(&headers).tip());
    }

    #[test]
    fn extend_on_locator_keeps_none_of_our_headers_in_a_branch() {
        let headers = crate::fixtures::headers_on_genesis(2_100);
        let branch = crate::fixtures::branch_on(&headers[0], 1_999);
        let mut chain = regtest_with(&headers);
        let pending = branch_of(on_locator(
            &mut chain,
            &[&headers[..1], &branch[..]].concat(),
        ));
        assert_eq!(pending.fork_height, 1);
        let super::AboveFork::Headers { headers: kept, .. } = &pending.above_fork else {
            panic!("{pending:?}");
        };
        assert_eq!(*kept, branch);
        assert_eq!(pending.last_hash(), branch[1_998].hash());
        assert_eq!(chain.tip(), regtest_with(&headers).tip());
    }

    #[test]
    fn extend_branch_takes_a_branch_over_two_batches_whose_first_has_less_work_than_ours() {
        let headers = crate::fixtures::headers_on_genesis(2_100);
        let branch = crate::fixtures::branch_on(&genesis(), 2_200);
        let mut chain = regtest_with(&headers);
        let pending = branch_of(on_locator(&mut chain, &branch[..2_000]));
        assert_eq!(chain.tip(), regtest_with(&headers).tip());
        assert_eq!(
            on_branch(&mut chain, pending, &branch[2_000..]),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height: 0,
            })
        );
        assert_eq!(chain.tip(), regtest_with(&branch).tip());
    }

    #[test]
    fn extend_branch_keeps_the_chain_when_the_peer_ends_the_branch_with_no_more_work() {
        let headers = crate::fixtures::headers_on_genesis(2_100);
        let branch = crate::fixtures::branch_on(&genesis(), 2_100);
        for (rest, theirs) in [(&branch[2_000..], &branch[..]), (&[], &branch[..2_000])] {
            let mut chain = regtest_with(&headers);
            let pending = branch_of(on_locator(&mut chain, &branch[..2_000]));
            assert_eq!(
                on_branch(&mut chain, pending, rest),
                Ok(kept_over(theirs, &headers))
            );
            assert_eq!(chain.tip(), regtest_with(&headers).tip());
        }
    }

    #[test]
    fn extend_branch_checks_a_batch_on_the_headers_of_the_branch_and_keeps_the_chain() {
        let headers = crate::fixtures::headers_on_genesis(2_100);
        let branch = crate::fixtures::branch_on(&genesis(), 2_200);
        let median = mined_on(branch[1_999], &[branch[1_994].time]);
        for (batch, error) in [
            (&branch[2_001..], super::ExtendError::NotOnBranch),
            (&median[..], super::ExtendError::TimeTooOld),
        ] {
            let mut chain = regtest_with(&headers);
            let pending = branch_of(on_locator(&mut chain, &branch[..2_000]));
            assert_eq!(on_branch(&mut chain, pending, batch), Err(error));
            assert_eq!(chain.tip(), regtest_with(&headers).tip(), "{error:?}");
        }
    }

    #[test]
    fn extend_branch_takes_a_branch_whose_first_batch_passed_at_a_later_clock() {
        let headers = crate::fixtures::headers_on_genesis(2_001);
        let branch = crate::fixtures::branch_on(&genesis(), 2_000);
        let more = mined_on(branch[1_999], &[branch[1_996].time, branch[1_997].time]);
        let clock = u64::from(branch[1_997].time) - super::TIME_AHEAD_SECONDS_MAX;
        let mut chain = regtest_with(&headers);
        let pending = branch_of(on_locator(&mut chain, &branch));
        assert_eq!(
            chain.extend_branch(
                pending,
                crate::fixtures::headers_batch(&more),
                clock,
                crate::pow::Work::ZERO
            ),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height: 0,
            })
        );
        assert_eq!(
            chain.tip(),
            regtest_with(&[&branch[..], &more[..]].concat()).tip()
        );
    }

    #[test]
    fn extend_on_locator_goes_on_with_a_full_branch_only_up_to_144_headers_of_the_tip_below() {
        for (branch_count, count) in [(2_000, 2_144), (2_000, 2_145), (1_999, 2_145)] {
            let branch = crate::fixtures::branch_on(&genesis(), branch_count);
            let headers = crate::fixtures::headers_on_genesis(count);
            let mut chain = regtest_with(&headers);
            let extended = on_locator(&mut chain, &branch);
            match (branch_count, count) {
                (2_000, 2_144) => assert!(
                    matches!(extended, Ok(super::Extended::Branch(_))),
                    "{extended:?}"
                ),
                (2_000, _) => {
                    let (start, work_min) = below_margin_on_genesis(&chain, extended, &branch);
                    assert_eq!(
                        read_start(start),
                        read_start(regtest_with(&[]).sync_start_on_tip())
                    );
                    assert_eq!(work_min, regtest_with(&headers[..2_001]).tip().work());
                }
                _ => assert_eq!(
                    extended,
                    Ok(super::Extended::KeptOver(super::BranchTip {
                        hash: branch[1_998].hash(),
                        work_max: regtest_with(&headers[..2_000]).tip().work(),
                        ours_height: headers.len(),
                        ours_hash: regtest_with(&headers).tip().hash(),
                    }))
                ),
            }
            assert_eq!(chain.tip(), regtest_with(&headers).tip());
        }
    }

    #[test]
    fn extend_on_locator_goes_on_with_a_full_branch_only_at_the_minimum_work() {
        let headers = crate::fixtures::headers_on_genesis(2_100);
        let branch = crate::fixtures::branch_on(&genesis(), 2_000);
        for (count, goes_on) in [(2_000, true), (2_001, false)] {
            let work_min = regtest_with(&headers[..count]).tip().work();
            let mut chain = regtest_with(&headers);
            let extended = chain
                .extend_on_locator(
                    crate::fixtures::headers_batch(&branch),
                    crate::fixtures::CLOCK,
                    work_min,
                )
                .transpose()
                .unwrap();
            assert_eq!(
                matches!(extended, Ok(super::Extended::Branch(_))),
                goes_on,
                "{count}"
            );
            if !goes_on {
                let (_, branch_work_min) = below_margin_on_genesis(&chain, extended, &branch);
                assert_eq!(branch_work_min, work_min);
            }
        }
    }

    #[test]
    fn extend_on_locator_asks_again_from_the_fork_for_a_branch_below_the_margin_after_our_headers()
    {
        let headers = crate::fixtures::headers_on_genesis(2_300);
        let branch = crate::fixtures::branch_on(&headers[999], 2_000);
        let mut chain = regtest_with(&headers);
        let batch = [&headers[..1_000], &branch[..1_000]].concat();
        let pending = branch_of(on_locator(&mut chain, &batch));
        assert_eq!(pending, chain.inner.borrow().branch_on_fork(1_000));
        assert_eq!(
            on_branch(&mut chain, pending, &branch),
            Ok(super::Extended::Reorged {
                full: true,
                fork_height: 1_000,
            })
        );
        let ours = [&headers[..1_000], &branch[..]].concat();
        assert_eq!(chain.tip(), regtest_with(&ours).tip());
    }

    #[test]
    fn low_work_sync_of_a_branch_starts_as_on_the_tip_of_the_chain_up_to_the_fork() {
        let headers = crate::fixtures::headers_on_genesis(2_200);
        let branch = crate::fixtures::branch_on(&headers[49], 2_000);
        let mut chain = regtest_with(&headers);
        let batch = [&headers[..50], &branch[..1_950]].concat();
        let pending = branch_of(on_locator(&mut chain, &batch));
        let extended = on_branch(&mut chain, pending, &branch);
        let Ok(super::Extended::BelowMargin { start, .. }) = extended else {
            panic!("{extended:?}");
        };
        assert_eq!(
            read_start(start),
            read_start(regtest_with(&headers[..50]).sync_start_on_tip())
        );
    }

    #[test]
    fn branch_work_min_is_our_work_less_144_tip_headers_and_at_least_the_minimum() {
        let headers = crate::fixtures::headers_on_genesis(2_145);
        let chain = regtest_with(&headers);
        let work_at = |count: usize| regtest_with(&headers[..count]).tip().work();
        for (work_min, expected) in [
            (crate::pow::Work::ZERO, work_at(2_001)),
            (work_at(2_001), work_at(2_001)),
            (work_at(2_002), work_at(2_002)),
            (chain.tip().work(), chain.tip().work()),
        ] {
            assert_eq!(chain.inner.borrow().branch_work_min(work_min), expected);
        }
    }

    #[test]
    fn extend_low_work_branch_takes_the_headers_of_the_sync_only_with_more_work() {
        let headers = crate::fixtures::headers_on_genesis(2_145);
        for (count, full) in [
            (2_300, false),
            (2_145, false),
            (2_100, false),
            (2_100, true),
        ] {
            let branch = crate::fixtures::branch_on(&genesis(), count);
            let mut chain = regtest_with(&headers);
            let Ok(super::Extended::BelowMargin { start, .. }) =
                on_locator(&mut chain, &branch[..2_000])
            else {
                panic!("no branch below the margin");
            };
            let extended = chain.extend_low_work_branch(
                start,
                branch.clone(),
                full,
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            );
            match (count, full) {
                (2_300, _) => {
                    assert_eq!(
                        extended,
                        Ok(super::Extended::Reorged {
                            full,
                            fork_height: 0,
                        })
                    );
                    assert_eq!(chain.tip(), regtest_with(&branch).tip());
                }
                (_, false) => {
                    assert_eq!(extended, Ok(kept_over(&branch, &headers)), "{count}");
                    assert_eq!(chain.tip(), regtest_with(&headers).tip());
                }
                (_, true) => {
                    let pending = branch_of(extended);
                    assert_eq!(pending.last_hash(), branch[2_099].hash());
                    assert_eq!(chain.tip(), regtest_with(&headers).tip());
                }
            }
        }
    }

    #[test]
    fn extend_branch_tip_keeps_a_tip_with_no_more_work_and_asks_for_more_work_or_a_full_batch() {
        let headers = crate::fixtures::headers_on_genesis(2_100);
        let branch = crate::fixtures::branch_on(&genesis(), 2_001);
        let tip = tip_of_branch(&branch[..1], &headers[..3]);
        let extend = |count: usize, theirs: &[crate::block::BlockHeader]| {
            regtest_with(&headers[..count])
                .extend_branch_tip(tip, &crate::fixtures::headers_batch(theirs))
        };
        let kept = |count: usize, ours: usize| {
            Ok(super::Announced::Kept(tip_of_branch(
                &branch[..count],
                &headers[..ours],
            )))
        };
        assert_eq!(extend(3, &[]), kept(1, 3));
        assert_eq!(extend(3, &branch[1..3]), kept(3, 3));
        assert_eq!(extend(3, &branch[1..4]), Ok(super::Announced::Ask));
        assert_eq!(extend(2_100, &branch[1..2_000]), kept(2_000, 2_100));
        assert_eq!(extend(2_100, &branch[1..]), Ok(super::Announced::Ask));
        let unproven = unproven(branch[2]);
        for (theirs, error) in [
            (&branch[2..], super::ExtendError::NotContinuous),
            (
                &[branch[1], branch[1]][..],
                super::ExtendError::NotContinuous,
            ),
            (&[branch[1], unproven][..], super::ExtendError::ProofOfWork),
        ] {
            assert_eq!(extend(3, theirs), Err(error), "{theirs:?}");
        }
    }

    #[test]
    fn branch_tip_is_current_while_our_chain_has_our_tip_of_the_time_it_was_kept() {
        let headers = crate::fixtures::headers_on_genesis(4);
        let mut chain = regtest_with(&headers[..3]);
        let branch = crate::fixtures::branch_on(&headers[0], 1);
        let Ok(super::Extended::KeptOver(tip)) = on_locator(&mut chain, &branch) else {
            panic!("no branch tip");
        };
        assert_eq!(
            tip,
            tip_of_branch(&[&headers[..1], &branch[..]].concat(), &headers[..3])
        );
        assert_eq!(chain.branch_tip_current(tip), Some(tip));
        assert_eq!(
            on_locator(&mut chain, &headers[3..]),
            Ok(super::Extended::Tip { full: false })
        );
        assert_eq!(chain.branch_tip_current(tip), Some(tip));
        let above = crate::fixtures::branch_on(&headers[2], 2);
        assert_eq!(
            on_locator(&mut chain, &above),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height: 3,
            })
        );
        assert_eq!(chain.branch_tip_current(tip), Some(tip));
        let below = crate::fixtures::branch_on(&headers[1], 4);
        assert_eq!(
            on_locator(&mut chain, &below),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height: 2,
            })
        );
        assert_eq!(chain.branch_tip_current(tip), None);
        let mut chain = regtest_with(&headers[..3]);
        chain.restart_if_below(chain.tip().work()).unwrap();
        assert_eq!(chain.branch_tip_current(tip), Some(tip));
        chain
            .restart_if_below(crate::pow::chain_work_min(
                crate::chainparams::Network::Mainnet,
            ))
            .unwrap();
        assert_eq!(chain.branch_tip_current(tip), None);
    }

    #[test]
    fn median_time_past_at_matches_genesis_middle_and_tip() {
        let genesis = genesis();
        let times: Vec<u32> = [
            10, 20, 6000, 5000, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130,
        ]
        .into_iter()
        .map(|offset| genesis.time + offset)
        .collect();
        let headers = mined_on(genesis, &times);
        let chain = regtest_with(&headers);
        let inner = chain.inner.borrow();
        assert_eq!(
            super::median_time_past_at(&inner.below_tip, &inner.tip, 0),
            genesis.time
        );
        assert_eq!(
            super::median_time_past_at(&inner.below_tip, &inner.tip, 1),
            genesis.time + 10
        );
        assert_eq!(
            super::median_time_past_at(&inner.below_tip, &inner.tip, 3),
            genesis.time + 20
        );
        assert_eq!(
            super::median_time_past_at(&inner.below_tip, &inner.tip, 11),
            genesis.time + 70
        );
        assert_eq!(
            super::median_time_past_at(&inner.below_tip, &inner.tip, 14),
            genesis.time + 90
        );
    }

    #[test]
    fn connect_block_and_reorg_disconnects_old_branch_utxos_and_connects_new_branch() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let make_block = |height: usize,
                          prev: crate::block::BlockHeader,
                          tag: u32,
                          rest: Vec<crate::transaction::Transaction>| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&tag.to_le_bytes());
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
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let txids = std::iter::once(coinbase.txid().to_byte_array())
                .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
                .collect();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..genesis
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest,
                }),
            }
        };

        let block_1 = make_block(1, genesis, 1, Vec::new());
        let mut branch_a = vec![block_1.clone()];
        for height in 2..=101 {
            let prev = branch_a.last().unwrap().header;
            branch_a.push(make_block(height, prev, 10, Vec::new()));
        }
        let headers_a: Vec<_> = branch_a.iter().map(|block| block.header).collect();
        let mut chain = regtest_with(&headers_a);
        for (index, block) in branch_a.iter().enumerate() {
            let position = chain
                .block_position(std::num::NonZeroUsize::new(index + 1).unwrap())
                .unwrap();
            let checked = crate::block::CheckedBlock::from_checked(
                position,
                crate::block::PositionedBlock::new(block.clone(), position.position())
                    .unwrap()
                    .check()
                    .unwrap(),
            )
            .unwrap();
            let (connected, rest) = chain.connect_blocks(&checked, &[]).unwrap();
            assert!(rest.is_empty());
            assert_eq!(connected.height().get(), index + 1);
        }
        assert_eq!(chain.connected_height(), 101);
        assert_eq!(chain.blocks_connected(), 101);
        let old_block_2_cb = branch_a[1].transactions.as_ref().unwrap().first.txid();

        let mut branch_b = Vec::new();
        let mut prev = block_1.header;
        for height in 2..=102 {
            let block = make_block(height, prev, 20, Vec::new());
            prev = block.header;
            branch_b.push(block);
        }
        let new_block_2_cb = branch_b[0].transactions.as_ref().unwrap().first.txid();
        let spend_old = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: old_block_2_cb,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let spend_new = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: new_block_2_cb,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let block_103_bad = make_block(103, prev, 21, vec![spend_old]);
        let block_103_good = make_block(103, prev, 22, vec![spend_new]);

        let headers_b: Vec<_> = std::iter::once(block_1.header)
            .chain(branch_b.iter().map(|block| block.header))
            .chain(std::iter::once(block_103_bad.header))
            .collect();
        assert_eq!(
            on_locator(&mut chain, &headers_b),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height: 1,
            })
        );
        assert_eq!(chain.connected_height(), 1);
        assert_eq!(chain.blocks_connected(), 101);
        for (offset, block) in branch_b.iter().enumerate() {
            let position = chain
                .block_position(std::num::NonZeroUsize::new(offset + 2).unwrap())
                .unwrap();
            let checked = crate::block::CheckedBlock::from_checked(
                position,
                crate::block::PositionedBlock::new(block.clone(), position.position())
                    .unwrap()
                    .check()
                    .unwrap(),
            )
            .unwrap();
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        assert_eq!(chain.connected_height(), 102);
        assert_eq!(chain.blocks_connected(), 202);

        let pos_bad = chain
            .block_position(std::num::NonZeroUsize::new(103).unwrap())
            .unwrap();
        let checked_bad = crate::block::CheckedBlock::from_checked(
            pos_bad,
            crate::block::PositionedBlock::new(block_103_bad, pos_bad.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            chain.connect_blocks(&checked_bad, &[]),
            Err(crate::utxo::ConnectError::MissingInputs)
        );
        assert_eq!(chain.connected_height(), 102);
        assert_eq!(chain.blocks_connected(), 202);

        let block_104_good = make_block(104, block_103_good.header, 23, Vec::new());
        assert_eq!(
            on_locator(&mut chain, &[block_103_good.header, block_104_good.header]),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height: 102,
            })
        );
        let pos_good = chain
            .block_position(std::num::NonZeroUsize::new(103).unwrap())
            .unwrap();
        let checked_good = crate::block::CheckedBlock::from_checked(
            pos_good,
            crate::block::PositionedBlock::new(block_103_good, pos_good.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        let pos_104 = chain
            .block_position(std::num::NonZeroUsize::new(104).unwrap())
            .unwrap();
        let checked_104 = crate::block::CheckedBlock::from_checked(
            pos_104,
            crate::block::PositionedBlock::new(block_104_good, pos_104.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        let (connected_103, connected_rest) = chain
            .connect_blocks(&checked_good, &[&checked_104])
            .unwrap();
        assert_eq!(connected_103.height().get(), 103);
        assert_eq!(connected_rest.len(), 1);
        assert_eq!(connected_rest[0].height().get(), 104);
        assert_eq!(chain.connected_height(), 104);
        assert_eq!(chain.blocks_connected(), 204);
    }

    #[test]
    fn connect_blocks_rolls_back_and_keeps_blocks_connected_when_a_later_block_fails() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let make_block = |height: usize,
                          prev: crate::block::BlockHeader,
                          rest: Vec<crate::transaction::Transaction>| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0);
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
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let txids = std::iter::once(coinbase.txid().to_byte_array())
                .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
                .collect();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..genesis
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest,
                }),
            }
        };

        let block_1 = make_block(1, genesis, Vec::new());
        let missing_spend = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([7; 32]),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let block_2_bad = make_block(2, block_1.header, vec![missing_spend]);
        let headers = [block_1.header, block_2_bad.header];
        let mut memory = regtest_with(&headers);
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = super::Chain::open_with_storage(
            regtest,
            Box::new(storage.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let pos_1 = chain
            .block_position(std::num::NonZeroUsize::new(1).unwrap())
            .unwrap();
        let checked_1 = crate::block::CheckedBlock::from_checked(
            pos_1,
            crate::block::PositionedBlock::new(block_1, pos_1.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        let pos_2 = chain
            .block_position(std::num::NonZeroUsize::new(2).unwrap())
            .unwrap();
        let checked_2 = crate::block::CheckedBlock::from_checked(
            pos_2,
            crate::block::PositionedBlock::new(block_2_bad, pos_2.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        storage.disk().clear_trace();
        for chain in [&mut memory, &mut chain] {
            assert_eq!(
                chain.connect_blocks(&checked_1, &[&checked_2]),
                Err(crate::utxo::ConnectError::MissingInputs)
            );
            assert_eq!(chain.utxo_summary(), crate::utxo::UtxoSummary::Genesis);
            assert_eq!(chain.blocks_connected(), 0);
        }
        assert!(storage.disk().ops().is_empty());
        assert_eq!(chain.committed_blocks_height(), Some(0));
        drop(chain);
        let reopened =
            super::Chain::open_with_storage(regtest, Box::new(storage), crate::fixtures::CLOCK)
                .unwrap();
        assert_eq!(reopened.connected_height(), 0);
        assert_eq!(reopened.tip().height(), 2);
        assert_eq!(reopened.blocks_connected(), 0);
    }

    #[test]
    fn connect_blocks_indexed_rolls_back_batch_on_script_failure_and_deterministically_orders_errors()
     {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let make_block = |height: usize,
                          prev: crate::block::BlockHeader,
                          coinbase_script: Vec<u8>,
                          rest: Vec<crate::transaction::Transaction>| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0);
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
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: coinbase_script,
                }],
                0,
            )
            .unwrap();
            let txids = std::iter::once(coinbase.txid().to_byte_array())
                .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
                .collect();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..genesis
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest,
                }),
            }
        };

        let secret = secp256k1::SecretKey::from_secret_bytes([9; 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&secret).serialize();
        let mut p2pk_script = vec![u8::try_from(public_key.len()).unwrap()];
        p2pk_script.extend_from_slice(&public_key);
        p2pk_script.push(0xac);
        let mut bad_sig = secp256k1::ecdsa::sign(secp256k1::Message::from_digest([5; 32]), &secret)
            .serialize_der()
            .to_vec();
        bad_sig.push(0x01);
        let mut bad_p2pk_sig = vec![u8::try_from(bad_sig.len()).unwrap()];
        bad_p2pk_sig.extend_from_slice(&bad_sig);

        let mut base_blocks = Vec::new();
        let mut prev_header = genesis;
        for height in 1usize..=104 {
            let script_pubkey = if height == 2 {
                p2pk_script.clone()
            } else if height == 3 {
                vec![crate::script::OP_1, crate::script::OP_RETURN]
            } else {
                vec![crate::script::OP_1]
            };
            let block = make_block(height, prev_header, script_pubkey, Vec::new());
            prev_header = block.header;
            base_blocks.push(block);
        }

        let coinbase_1_txid = base_blocks[0].transactions.as_ref().unwrap().first.txid();
        let coinbase_2_txid = base_blocks[1].transactions.as_ref().unwrap().first.txid();
        let coinbase_3_txid = base_blocks[2].transactions.as_ref().unwrap().first.txid();
        let coinbase_4_txid = base_blocks[3].transactions.as_ref().unwrap().first.txid();

        let make_spend = |txid: bitcoin_hashes::sha256d::Hash, script_sig: Vec<u8>| {
            crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint { txid, vout: 0 },
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 4_999_999_000,
                    script_pubkey: vec![crate::script::OP_1],
                }],
                0,
            )
            .unwrap()
        };

        let block_105_ok = make_block(
            105,
            prev_header,
            vec![crate::script::OP_1],
            vec![make_spend(coinbase_1_txid, Vec::new())],
        );
        let block_106_bad_script = make_block(
            106,
            block_105_ok.header,
            vec![crate::script::OP_1],
            vec![make_spend(coinbase_2_txid, bad_p2pk_sig)],
        );
        let block_107_ok = make_block(
            107,
            block_106_bad_script.header,
            vec![crate::script::OP_1],
            vec![make_spend(coinbase_4_txid, Vec::new())],
        );
        let block_107_missing_input = make_block(
            107,
            block_106_bad_script.header,
            vec![crate::script::OP_1],
            vec![make_spend(
                bitcoin_hashes::sha256d::Hash::from_byte_array([0xee; 32]),
                Vec::new(),
            )],
        );
        let block_107_fast_bad_script = make_block(
            107,
            block_106_bad_script.header,
            vec![crate::script::OP_1],
            vec![make_spend(coinbase_3_txid, Vec::new())],
        );

        let check_block = |chain: &super::Chain, height: usize, block: &crate::block::Block| {
            use crate::serialize::Encode;
            let pos = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            let mut raw = Vec::new();
            block.encode(&mut raw);
            crate::block::CheckedBlock::decode_raw(pos, &raw).unwrap()
        };

        let base_headers: Vec<crate::block::BlockHeader> =
            base_blocks.iter().map(|b| b.header).collect();
        let scenarios = [
            &block_107_ok,
            &block_107_missing_input,
            &block_107_fast_bad_script,
        ];

        for threads in [1usize, 4] {
            for persistent in [false, true] {
                for block_107 in scenarios {
                    let pool = crate::script_pool::ScriptPool::new(
                        crate::script_pool::ScriptThreads::new(threads).unwrap(),
                    )
                    .unwrap();
                    let mut chain = if persistent {
                        let storage = crate::storage::test_support::SharedSimStorage::new(
                            crate::storage::test_support::SimDisk::new(),
                        );
                        super::Chain::open_with_storage_work_min(
                            regtest,
                            Box::new(storage),
                            crate::fixtures::CLOCK,
                            crate::pow::Work::ZERO,
                            pool,
                        )
                        .unwrap()
                    } else {
                        super::Chain::with_config(regtest, pool)
                    };

                    let mut all_headers = base_headers.clone();
                    all_headers.push(block_105_ok.header);
                    all_headers.push(block_106_bad_script.header);
                    all_headers.push(block_107.header);
                    chain
                        .extend(
                            crate::fixtures::headers_batch(&all_headers),
                            crate::fixtures::CLOCK,
                        )
                        .unwrap();
                    let checked_base: Vec<crate::block::CheckedBlock> = base_blocks
                        .iter()
                        .enumerate()
                        .map(|(offset, block)| check_block(&chain, offset + 1, block))
                        .collect();
                    let rest_base: Vec<&crate::block::CheckedBlock> =
                        checked_base[1..].iter().collect();
                    chain
                        .connect_blocks_indexed(&checked_base[0], &rest_base)
                        .unwrap();

                    let height_before = chain.connected_height();
                    let work_before = chain.inner.borrow().connected_work;
                    let summary_before = chain.utxo_summary();
                    assert_eq!(height_before, 104);

                    let c105 = check_block(&chain, 105, &block_105_ok);
                    let c106 = check_block(&chain, 106, &block_106_bad_script);
                    let c107 = check_block(&chain, 107, block_107);
                    for _ in 0..4 {
                        let result = chain.connect_blocks_indexed(&c105, &[&c106, &c107]);
                        assert!(
                            matches!(
                                result,
                                Err(super::ConnectBlocksError::Block {
                                    index: 1,
                                    error: crate::utxo::ConnectError::Script(
                                        crate::script::ScriptError::EvalFalse
                                    ),
                                })
                            ),
                            "threads={threads} persistent={persistent} result={result:?}"
                        );
                        assert_eq!(chain.connected_height(), height_before);
                        assert_eq!(chain.inner.borrow().connected_work, work_before);
                        assert_eq!(chain.utxo_summary(), summary_before);
                        assert_eq!(chain.blocks_connected(), 104);
                    }
                }
            }
        }
    }

    #[test]
    fn persisted_chain_reloads_reorgs_and_resets_across_restarts() {
        let network = crate::chainparams::Network::Regtest;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let headers = crate::fixtures::headers_on_genesis(65);
        let mut chain = super::Chain::open_with_storage(
            network,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(chain.tip().height(), 0);

        chain
            .extend(
                crate::fixtures::headers_batch(&headers[..65]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let tip_before_reorg = chain.tip();
        assert_eq!(tip_before_reorg.height(), 65);

        let reloaded = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(reloaded.tip(), tip_before_reorg);
        assert_eq!(reloaded.connected_height(), 0);
        assert_eq!(
            reloaded.header(network.genesis().hash()),
            Some(network.genesis())
        );
        assert_eq!(reloaded.header(headers[0].hash()), Some(headers[0]));
        assert_eq!(reloaded.header(headers[64].hash()), Some(headers[64]));
        assert_eq!(reloaded.header_info(headers[64].hash()).unwrap().height, 65);

        let branch = crate::fixtures::branch_on(&headers[23], 46);
        let reorged = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&branch),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            reorged,
            Some(super::Extended::Reorged {
                full: false,
                fork_height: 24,
            })
        );
        let tip_after_reorg = chain.tip();
        assert_eq!(tip_after_reorg.height(), 70);
        for disconnected in &headers[24..] {
            assert_eq!(chain.header(disconnected.hash()), None);
            assert_eq!(chain.header_info(disconnected.hash()), None);
        }
        assert_eq!(chain.header(headers[23].hash()), Some(headers[23]));
        assert_eq!(chain.header(branch[0].hash()), Some(branch[0]));
        assert_eq!(chain.header(branch[45].hash()), Some(branch[45]));
        assert_eq!(chain.header_info(branch[45].hash()).unwrap().height, 70);

        let reloaded_after_reorg = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(reloaded_after_reorg.tip(), tip_after_reorg);
        assert_eq!(reloaded_after_reorg.header(headers[24].hash()), None);
        assert_eq!(
            reloaded_after_reorg.header(branch[45].hash()),
            Some(branch[45])
        );

        chain
            .restart_if_below(crate::pow::chain_work_min(
                crate::chainparams::Network::Mainnet,
            ))
            .unwrap();
        assert_eq!(chain.tip().height(), 0);
        assert_eq!(
            chain.header(network.genesis().hash()),
            Some(network.genesis())
        );
        assert_eq!(
            chain.header_info(network.genesis().hash()).unwrap().height,
            0
        );
        assert_eq!(chain.header(headers[0].hash()), None);
        assert_eq!(chain.header_info(headers[0].hash()), None);
        assert_eq!(chain.header(branch[0].hash()), None);
        assert_eq!(chain.header(branch[45].hash()), None);

        let reloaded_after_reset = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(reloaded_after_reset.tip().height(), 0);
        assert_eq!(
            reloaded_after_reset.header(network.genesis().hash()),
            Some(network.genesis())
        );
        assert_eq!(reloaded_after_reset.header(branch[0].hash()), None);
    }

    #[test]
    fn open_rejects_stored_header_failing_consensus_checks_wrong_genesis_or_tip_work() {
        let network = crate::chainparams::Network::Regtest;
        let headers = crate::fixtures::headers_on_genesis(5);

        let mut bad_pow = headers[0];
        bad_pow.nonce = bad_pow.nonce.wrapping_add(1);
        while crate::pow::proven(&bad_pow, network).is_some() {
            bad_pow.nonce = bad_pow.nonce.wrapping_add(1);
        }
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let (mut store, _) =
            crate::storage::HeaderStore::open(Box::new(shared.clone()), network).unwrap();
        store
            .commit(
                0,
                &[],
                &network.genesis(),
                &[bad_pow],
                bad_pow.hash(),
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            super::Chain::open_with_storage(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    shared.disk().reboot(),
                )),
                crate::fixtures::CLOCK,
            )
            .unwrap_err(),
            crate::storage::OpenError::InvalidHeader(super::ExtendError::ProofOfWork)
        );

        let shared_work = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let (mut store, _) =
            crate::storage::HeaderStore::open(Box::new(shared_work.clone()), network).unwrap();
        store
            .commit(
                0,
                &[],
                &network.genesis(),
                &headers[..2],
                headers[1].hash(),
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            super::Chain::open_with_storage(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    shared_work.disk().reboot(),
                )),
                crate::fixtures::CLOCK,
            )
            .unwrap_err(),
            crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::TipMismatch)
        );

        let shared_genesis = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let (mut store, _) =
            crate::storage::HeaderStore::open(Box::new(shared_genesis.clone()), network).unwrap();
        let wrong_genesis = crate::chainparams::Network::Mainnet.genesis();
        store
            .commit(
                0,
                &[],
                &wrong_genesis,
                &[],
                wrong_genesis.hash(),
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            super::Chain::open_with_storage(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    shared_genesis.disk().reboot(),
                )),
                crate::fixtures::CLOCK,
            )
            .unwrap_err(),
            crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::GenesisMismatch)
        );

        let shared_genesis_work = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let (mut store, _) =
            crate::storage::HeaderStore::open(Box::new(shared_genesis_work.clone()), network)
                .unwrap();
        let genesis = network.genesis();
        store
            .commit(
                0,
                &[],
                &genesis,
                &[],
                genesis.hash(),
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            super::Chain::open_with_storage(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    shared_genesis_work.disk().reboot(),
                )),
                crate::fixtures::CLOCK,
            )
            .unwrap_err(),
            crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::TipMismatch)
        );
    }

    #[test]
    fn storage_write_failure_leaves_in_memory_chain_unchanged() {
        let network = crate::chainparams::Network::Regtest;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let headers = crate::fixtures::headers_on_genesis(10);
        let mut chain = super::Chain::open_with_storage(
            network,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers[..5]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let tip_before = chain.tip();

        shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::StorageFull);
        assert!(matches!(
            chain.extend(
                crate::fixtures::headers_batch(&headers[5..]),
                crate::fixtures::CLOCK,
            ),
            Err(super::ExtendError::Storage(_))
        ));
        assert_eq!(chain.tip(), tip_before);

        let branch = crate::fixtures::branch_on(&headers[1], 6);
        assert!(matches!(
            chain.extend_on_locator(
                crate::fixtures::headers_batch(&branch),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            ),
            Err(super::ExtendError::Storage(_))
        ));
        assert_eq!(chain.tip(), tip_before);

        assert!(
            chain
                .restart_if_below(crate::pow::chain_work_min(
                    crate::chainparams::Network::Mainnet,
                ))
                .is_err()
        );
        assert_eq!(chain.tip(), tip_before);
    }

    #[test]
    fn persisted_blocks_replay_on_open_rollback_on_io_error_and_repair_on_bitrot() {
        let network = crate::chainparams::Network::Regtest;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=5usize {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&(height as u32).to_le_bytes());
            let outputs = if height == 1 {
                vec![
                    crate::transaction::TxOut {
                        value: 2_500_000_000,
                        script_pubkey: vec![0x51],
                    },
                    crate::transaction::TxOut {
                        value: 2_500_000_000,
                        script_pubkey: vec![0x51],
                    },
                ]
            } else {
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }]
            };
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
                outputs,
                0,
            )
            .unwrap();
            let txids = vec![coinbase.txid().to_byte_array()];
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..network.genesis()
            });
            let block = crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            };
            prev = block.header;
            blocks.push(block);
        }
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();

        let mut chain = super::Chain::open_with_storage(
            network,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();

        let decode_checked = |chain: &super::Chain, height: usize, block: &crate::block::Block| {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
        };

        let c1 = decode_checked(&chain, 1, &blocks[0]);
        assert_eq!(c1.outputs_count(), 2);
        let c2 = decode_checked(&chain, 2, &blocks[1]);
        assert_eq!(c2.outputs_count(), 1);
        let c3 = decode_checked(&chain, 3, &blocks[2]);
        let c4 = decode_checked(&chain, 4, &blocks[3]);
        chain.connect_blocks(&c1, &[&c2, &c3]).unwrap();
        assert_eq!(chain.connected_height(), 3);
        assert_eq!(chain.blocks_connected(), 3);
        let summary_at_3 = chain.utxo_summary();

        let uncommitted_reboot = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(uncommitted_reboot.connected_height(), 0);
        assert_eq!(uncommitted_reboot.blocks_connected(), 0);

        chain.flush().unwrap();

        shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::StorageFull);
        assert!(matches!(
            chain.connect_blocks(&c4, &[]),
            Err(crate::utxo::ConnectError::Storage(_))
        ));
        assert_eq!(chain.connected_height(), 3);
        assert_eq!(chain.utxo_summary(), summary_at_3);

        let reopened = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(reopened.connected_height(), 3);
        assert_eq!(reopened.blocks_connected(), 3);
        assert_eq!(reopened.utxo_summary(), summary_at_3);

        let mut grid_bitrot_disk = shared.disk().reboot();
        grid_bitrot_disk.corrupt_bit(
            crate::storage::FileId::UtxoGrid,
            3 * crate::grid::BLOCK_SIZE + 10,
            0,
        );
        let grid_err = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                grid_bitrot_disk,
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap_err();
        assert_eq!(
            grid_err,
            crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::UtxoGrid)
        );

        let mut table_bitrot_disk = shared.disk().reboot();
        table_bitrot_disk.corrupt_bit(
            crate::storage::FileId::UtxoGrid,
            crate::grid::BLOCK_SIZE + 10,
            0,
        );
        let table_bitrot_chain = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                table_bitrot_disk,
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert!(table_bitrot_chain.utxo_stats().is_err());

        let at_exact_work_min = super::Chain::open_with_storage_work_min(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
            chain.tip().work(),
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(at_exact_work_min.connected_height(), 3);
        assert_eq!(at_exact_work_min.blocks_connected(), 3);

        let mainnet = crate::chainparams::Network::Mainnet;
        let mainnet_block_1_hex = concat!(
            "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000",
            "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e",
            "61bc6649ffff001d01e36299",
            "01",
            "01000000010000000000000000000000000000000000000000000000000000000000000000",
            "ffffffff0704ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a",
            "2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781",
            "e62294721166bf621e73a82cbf2342c858eeac00000000",
        );
        let mainnet_block_1 = crate::fixtures::block(mainnet_block_1_hex);
        let mut mainnet_raw_1 = Vec::new();
        crate::serialize::Encode::encode(&mainnet_block_1, &mut mainnet_raw_1);
        let mainnet_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        {
            let mut mainnet_writer = super::Chain::open_with_storage_work_min(
                mainnet,
                Box::new(mainnet_shared.clone()),
                u64::from(mainnet_block_1.header.time),
                crate::pow::Work::ZERO,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            mainnet_writer
                .extend(
                    crate::fixtures::headers_batch(&[mainnet_block_1.header]),
                    u64::from(mainnet_block_1.header.time),
                )
                .unwrap();
            let pos = mainnet_writer
                .block_position(std::num::NonZeroUsize::new(1).unwrap())
                .unwrap();
            let checked = crate::block::CheckedBlock::decode_raw(pos, &mainnet_raw_1).unwrap();
            mainnet_writer.connect_blocks(&checked, &[]).unwrap();
            mainnet_writer.flush().unwrap();
        }
        let mainnet_at_work = super::Chain::open_with_storage_work_min(
            mainnet,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                mainnet_shared.disk().reboot(),
            )),
            u64::from(mainnet_block_1.header.time),
            crate::pow::Work::ZERO,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(mainnet_at_work.connected_height(), 1);
        assert_eq!(mainnet_at_work.blocks_connected(), 1);

        let mut mainnet_chain = super::Chain::open_with_storage(
            mainnet,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                mainnet_shared.disk().reboot(),
            )),
            u64::from(mainnet_block_1.header.time),
        )
        .unwrap();
        assert_eq!(mainnet_chain.connected_height(), 0);
        assert_eq!(mainnet_chain.blocks_connected(), 0);
        assert_eq!(
            mainnet_chain.utxo_summary(),
            crate::utxo::UtxoSummary::Genesis
        );
        mainnet_chain
            .restart_if_below(crate::pow::chain_work_min(mainnet))
            .unwrap();
        assert_eq!(mainnet_chain.tip().height(), 0);
    }

    #[test]
    fn out_nums_persist_across_blocks_reorg_and_restart_and_reject_old_format() {
        let network = crate::chainparams::Network::Regtest;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );

        let key = |txid: bitcoin_hashes::sha256d::Hash, vout: u32| {
            crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout)
        };
        let make_block = |height: usize,
                          prev: crate::block::BlockHeader,
                          tag: u32,
                          coinbase_outputs: Vec<crate::transaction::TxOut>,
                          rest: Vec<crate::transaction::Transaction>| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&tag.to_le_bytes());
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
            let txids = std::iter::once(coinbase.txid().to_byte_array())
                .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
                .collect();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..network.genesis()
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest,
                }),
            }
        };
        let decode_checked = |chain: &super::Chain, height: usize, block: &crate::block::Block| {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
        };

        let mut blocks = Vec::new();
        let mut prev = network.genesis();
        let b1 = make_block(
            1,
            prev,
            1,
            vec![
                crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x6a, 0x02, 0xaa, 0xbb],
                },
            ],
            Vec::new(),
        );
        let cb1_txid = b1.transactions.as_ref().unwrap().first.txid();
        prev = b1.header;
        blocks.push(b1);

        let b2 = make_block(
            2,
            prev,
            2,
            vec![
                crate::transaction::TxOut {
                    value: 3_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 2_000_000_000,
                    script_pubkey: vec![0x51],
                },
            ],
            Vec::new(),
        );
        let cb2_txid = b2.transactions.as_ref().unwrap().first.txid();
        prev = b2.header;
        blocks.push(b2);

        for height in 3..=101 {
            let block = make_block(
                height,
                prev,
                u32::try_from(height).unwrap(),
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
                Vec::new(),
            );
            prev = block.header;
            blocks.push(block);
        }
        let header_101 = prev;

        let tx_102 = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: cb1_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 2_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 3_000_000_000,
                    script_pubkey: vec![0x51],
                },
            ],
            0,
        )
        .unwrap();
        let tx_102_txid = tx_102.txid();
        let b102 = make_block(
            102,
            header_101,
            102,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            vec![tx_102],
        );
        let cb102_txid = b102.transactions.as_ref().unwrap().first.txid();
        let tx_103 = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: cb2_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 3_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let tx_103_txid = tx_103.txid();
        let b103 = make_block(
            103,
            b102.header,
            103,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            vec![tx_103],
        );
        blocks.push(b102);
        blocks.push(b103);

        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let mut chain = super::Chain::open_with_storage(
            network,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let checked: Vec<_> = blocks
            .iter()
            .enumerate()
            .map(|(index, block)| decode_checked(&chain, index + 1, block))
            .collect();
        let rest_refs: Vec<_> = checked[1..].iter().collect();
        chain.connect_blocks(&checked[0], &rest_refs).unwrap();

        assert_eq!(chain.connected_height(), 103);
        assert_eq!(chain.next_out_num(), 108);
        assert_eq!(chain.coin_out_num(key(cb1_txid, 0)), None);
        assert_eq!(chain.coin_out_num(key(cb2_txid, 0)), None);
        assert_eq!(
            chain.coin_out_num(key(cb2_txid, 1)),
            Some(crate::utxo_forest::OutNum::new(3).unwrap())
        );
        assert_eq!(
            chain.coin_out_num(key(cb102_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(103).unwrap())
        );
        assert_eq!(
            chain.coin_out_num(key(tx_102_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(104).unwrap())
        );
        assert_eq!(
            chain.coin_out_num(key(tx_102_txid, 1)),
            Some(crate::utxo_forest::OutNum::new(105).unwrap())
        );
        assert_eq!(
            chain.coin_out_num(key(tx_103_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(107).unwrap())
        );

        chain.flush().unwrap();
        let restarted_shared =
            crate::storage::test_support::SharedSimStorage::new(shared.disk().reboot());
        let mut restarted = super::Chain::open_with_storage(
            network,
            Box::new(restarted_shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(restarted.connected_height(), 103);
        assert_eq!(restarted.next_out_num(), 108);
        assert_eq!(restarted.coin_out_num(key(cb1_txid, 0)), None);
        assert_eq!(restarted.coin_out_num(key(cb2_txid, 0)), None);
        assert_eq!(
            restarted.coin_out_num(key(cb2_txid, 1)),
            Some(crate::utxo_forest::OutNum::new(3).unwrap())
        );
        assert_eq!(
            restarted.coin_out_num(key(cb102_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(103).unwrap())
        );
        assert_eq!(
            restarted.coin_out_num(key(tx_102_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(104).unwrap())
        );
        assert_eq!(
            restarted.coin_out_num(key(tx_102_txid, 1)),
            Some(crate::utxo_forest::OutNum::new(105).unwrap())
        );
        assert_eq!(
            restarted.coin_out_num(key(tx_103_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(107).unwrap())
        );

        let fork_tx = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: cb2_txid,
                    vout: 1,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 2_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let fork_tx_txid = fork_tx.txid();
        let b102_alt = make_block(
            102,
            header_101,
            9102,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            vec![fork_tx],
        );
        let cb102_alt_txid = b102_alt.transactions.as_ref().unwrap().first.txid();
        let b103_alt = make_block(
            103,
            b102_alt.header,
            9103,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            Vec::new(),
        );
        let b104_alt = make_block(
            104,
            b103_alt.header,
            9104,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            Vec::new(),
        );
        let cb104_alt_txid = b104_alt.transactions.as_ref().unwrap().first.txid();

        assert_eq!(
            restarted
                .extend_on_locator(
                    crate::fixtures::headers_batch(&[
                        b102_alt.header,
                        b103_alt.header,
                        b104_alt.header,
                    ]),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .unwrap(),
            Some(super::Extended::Reorged {
                full: false,
                fork_height: 101,
            })
        );
        assert_eq!(restarted.connected_height(), 101);
        assert_eq!(restarted.next_out_num(), 103);
        assert_eq!(
            restarted.coin_out_num(key(cb1_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(0).unwrap())
        );
        assert_eq!(
            restarted.coin_out_num(key(cb2_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(2).unwrap())
        );
        assert_eq!(
            restarted.coin_out_num(key(cb2_txid, 1)),
            Some(crate::utxo_forest::OutNum::new(3).unwrap())
        );
        assert_eq!(restarted.coin_out_num(key(tx_102_txid, 0)), None);

        let c102_alt = decode_checked(&restarted, 102, &b102_alt);
        let c103_alt = decode_checked(&restarted, 103, &b103_alt);
        let c104_alt = decode_checked(&restarted, 104, &b104_alt);
        restarted
            .connect_blocks(&c102_alt, &[&c103_alt, &c104_alt])
            .unwrap();
        assert_eq!(restarted.connected_height(), 104);
        assert_eq!(restarted.next_out_num(), 107);
        assert_eq!(
            restarted.coin_out_num(key(cb1_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(0).unwrap())
        );
        assert_eq!(
            restarted.coin_out_num(key(cb2_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(2).unwrap())
        );
        assert_eq!(restarted.coin_out_num(key(cb2_txid, 1)), None);
        assert_eq!(
            restarted.coin_out_num(key(cb102_alt_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(103).unwrap())
        );
        assert_eq!(
            restarted.coin_out_num(key(fork_tx_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(104).unwrap())
        );
        assert_eq!(
            restarted.coin_out_num(key(cb104_alt_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(106).unwrap())
        );

        restarted.flush().unwrap();
        let post_reorg_disk = restarted_shared.disk().reboot();
        let after_reorg = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                post_reorg_disk.clone(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(after_reorg.connected_height(), 104);
        assert_eq!(after_reorg.next_out_num(), 107);
        assert_eq!(
            after_reorg.coin_out_num(key(cb1_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(0).unwrap())
        );
        assert_eq!(
            after_reorg.coin_out_num(key(cb2_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(2).unwrap())
        );
        assert_eq!(
            after_reorg.coin_out_num(key(fork_tx_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(104).unwrap())
        );
        assert_eq!(
            after_reorg.coin_out_num(key(cb104_alt_txid, 0)),
            Some(crate::utxo_forest::OutNum::new(106).unwrap())
        );

        for (found, guidance) in [
            (1u32, "; resync in a fresh data directory"),
            (2u32, "; resync in a fresh data directory"),
            (crate::storage::FORMAT_VERSION + 1, "; upgrade elo"),
        ] {
            let mut old_disk = post_reorg_disk.clone();
            let sb_bytes = old_disk.durable_bytes_mut(crate::storage::FileId::Superblock);
            let body_end = crate::storage::SECTOR_SIZE - 32;
            for copy in 0..4usize {
                let offset = copy
                    * (crate::storage::SUPERBLOCK_COPY_SECTORS as usize)
                    * crate::storage::SECTOR_SIZE;
                if sb_bytes.len() >= offset + crate::storage::SECTOR_SIZE {
                    let sector = &mut sb_bytes[offset..offset + crate::storage::SECTOR_SIZE];
                    if &sector[0..4] == b"ELOS" {
                        sector[4..8].copy_from_slice(&found.to_le_bytes());
                        let digest = bitcoin_hashes::sha256::Hash::hash(&sector[..body_end]);
                        sector[body_end..].copy_from_slice(digest.as_byte_array());
                    }
                }
            }
            let open_err = super::Chain::open_with_storage(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    old_disk,
                )),
                crate::fixtures::CLOCK,
            )
            .unwrap_err();
            assert_eq!(
                open_err,
                crate::storage::OpenError::UnsupportedFormatVersion {
                    expected: crate::storage::FORMAT_VERSION,
                    found,
                }
            );
            assert!(open_err.to_string().ends_with(guidance), "{open_err}");
        }
    }

    #[test]
    fn chain_view_tracks_connected_blocks_headers_and_header_info() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let make_block = |height: usize, prev: crate::block::BlockHeader| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0x00);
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
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: coinbase.txid().to_byte_array(),
                time: prev.time + 10,
                ..genesis
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            }
        };

        let block_1 = make_block(1, genesis);
        let block_2 = make_block(2, block_1.header);
        let mut chain = regtest_with(&[block_1.header, block_2.header]);

        assert_eq!(chain.block_count(), 0);
        assert_eq!(chain.best_block_hash(), genesis.hash());
        assert_eq!(chain.block_hash(0), Some(genesis.hash()));
        assert_eq!(chain.block_hash(1), None);

        let info_before = chain.blockchain_info(u64::from(genesis.time));
        assert_eq!(info_before.network, regtest);
        assert_eq!(info_before.blocks, 0);
        assert_eq!(info_before.headers, 2);
        assert_eq!(info_before.best_block_hash, genesis.hash());
        assert_eq!(info_before.time, genesis.time);
        assert_eq!(info_before.median_time, genesis.time);
        assert!(!info_before.initial_block_download);
        assert_eq!(
            info_before.verification_progress,
            1.0 / (1.0 + 1_200.0 * 0.001)
        );
        assert_eq!(info_before.size_on_disk, 0);

        let pos_1 = chain.block_position(std::num::NonZeroUsize::MIN).unwrap();
        let checked_1 = crate::block::CheckedBlock::from_checked(
            pos_1,
            crate::block::PositionedBlock::new(block_1.clone(), pos_1.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        chain.connect_blocks(&checked_1, &[]).unwrap();

        assert_eq!(chain.block_count(), 1);
        assert_eq!(chain.best_block_hash(), block_1.header.hash());
        assert_eq!(chain.block_hash(1), Some(block_1.header.hash()));
        assert_eq!(chain.block_hash(2), None);

        let genesis_info = chain.header_info(genesis.hash()).unwrap();
        assert_eq!(
            genesis_info.status,
            super::HeaderStatus::Connected {
                confirmations: std::num::NonZeroU64::new(2).unwrap(),
                tx_count: Some(std::num::NonZeroU32::MIN),
                next_hash: Some(block_1.header.hash()),
            }
        );
        assert_eq!(genesis_info.height, 0);
        assert_eq!(genesis_info.prev_hash, None);

        let header_1_info = chain.header_info(block_1.header.hash()).unwrap();
        assert_eq!(
            header_1_info.status,
            super::HeaderStatus::Connected {
                confirmations: std::num::NonZeroU64::MIN,
                tx_count: Some(std::num::NonZeroU32::MIN),
                next_hash: None,
            }
        );
        assert_eq!(header_1_info.height, 1);
        assert_eq!(header_1_info.prev_hash, Some(genesis.hash()));

        let header_2_info = chain.header_info(block_2.header.hash()).unwrap();
        assert_eq!(header_2_info.status, super::HeaderStatus::Unconnected);
        assert_eq!(header_2_info.height, 2);
        assert_eq!(header_2_info.prev_hash, Some(block_1.header.hash()));

        let unknown = bitcoin_hashes::sha256d::Hash::from_byte_array([0xab; 32]);
        assert_eq!(chain.header_info(unknown), None);
        assert_eq!(chain.header(genesis.hash()), Some(genesis));
        assert_eq!(chain.header(block_1.header.hash()), Some(block_1.header));
        assert_eq!(chain.header(block_2.header.hash()), Some(block_2.header));
        assert_eq!(chain.header(unknown), None);
        assert_eq!(
            chain.read_raw_block(genesis.hash()),
            Ok(regtest.genesis_block_bytes())
        );
        assert_eq!(
            chain.read_raw_block(block_1.header.hash()),
            Err(super::ReadStoredBlockError::NoDatadir)
        );
        assert_eq!(
            chain.read_raw_block(unknown),
            Err(super::ReadStoredBlockError::NotFound)
        );

        let info_after = chain.blockchain_info(u64::from(block_1.header.time));
        assert_eq!(info_after.blocks, 1);
        assert_eq!(info_after.headers, 2);
        assert_eq!(info_after.best_block_hash, block_1.header.hash());
        assert_eq!(info_after.bits, block_1.header.bits);
        assert_eq!(info_after.time, block_1.header.time);
        assert_eq!(info_after.median_time, block_1.header.time);
        assert_eq!(info_after.chain_work, header_1_info.chain_work);
        assert!(!info_after.initial_block_download);
        assert_eq!(
            info_after.verification_progress,
            2.0 / (2.0 + 600.0 * 0.001)
        );
        assert_eq!(info_after.size_on_disk, 0);

        let alt_1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: [0x11; 32],
            time: genesis.time + 10,
            ..genesis
        });
        let alt_2 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: alt_1.hash(),
            merkle_root: [0x22; 32],
            time: alt_1.time + 10,
            ..genesis
        });
        let alt_3 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: alt_2.hash(),
            merkle_root: [0x33; 32],
            time: alt_2.time + 10,
            ..genesis
        });
        let reorged = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&[alt_1, alt_2, alt_3]),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorged,
            Some(super::Extended::Reorged { fork_height: 0, .. })
        ));
        let info_reorg = chain.blockchain_info(u64::from(genesis.time));
        assert_eq!(info_reorg.blocks, 0);
        assert_eq!(info_reorg.headers, 3);
        assert_eq!(info_reorg.best_block_hash, genesis.hash());
        assert_eq!(info_reorg.chain_work, info_before.chain_work);
        assert!(!info_reorg.initial_block_download);
        assert_eq!(
            info_reorg.verification_progress,
            1.0 / (1.0 + 1_800.0 * 0.001)
        );
        assert_eq!(info_reorg.size_on_disk, 0);
        assert_eq!(chain.header(block_1.header.hash()), None);
        assert_eq!(chain.header_info(block_1.header.hash()), None);
        assert_eq!(
            chain.read_raw_block(block_1.header.hash()),
            Err(super::ReadStoredBlockError::NotFound)
        );
        assert_eq!(chain.header(block_2.header.hash()), None);
        assert_eq!(chain.header_info(block_2.header.hash()), None);
        assert_eq!(chain.header(genesis.hash()), Some(genesis));
        assert_eq!(chain.header(alt_1.hash()), Some(alt_1));
        assert_eq!(chain.header(alt_2.hash()), Some(alt_2));
        assert_eq!(chain.header(alt_3.hash()), Some(alt_3));
        assert_eq!(chain.header_info(alt_1.hash()).unwrap().height, 1);
        assert_eq!(chain.header_info(alt_2.hash()).unwrap().height, 2);
        assert_eq!(chain.header_info(alt_3.hash()).unwrap().height, 3);

        let mut restart_chain = regtest_with(&[alt_1, alt_2, alt_3]);
        assert_eq!(restart_chain.header(alt_3.hash()), Some(alt_3));
        restart_chain
            .restart_if_below(crate::pow::chain_work_min(
                crate::chainparams::Network::Mainnet,
            ))
            .unwrap();
        assert_eq!(restart_chain.header(genesis.hash()), Some(genesis));
        assert_eq!(restart_chain.header_info(genesis.hash()).unwrap().height, 0);
        assert_eq!(restart_chain.header(alt_1.hash()), None);
        assert_eq!(restart_chain.header_info(alt_1.hash()), None);
        assert_eq!(restart_chain.header(alt_2.hash()), None);
        assert_eq!(restart_chain.header(alt_3.hash()), None);
    }

    #[test]
    fn blockchain_info_ibd_verification_progress_and_size_on_disk() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let genesis_time = u64::from(genesis.time);
        let regtest_chain = super::Chain::new(regtest);

        let at_limit = regtest_chain.blockchain_info(genesis_time + super::IBD_TIP_AGE_SECONDS_MAX);
        assert!(!at_limit.initial_block_download);
        assert_eq!(
            at_limit.verification_progress,
            1.0 / (1.0 + 86_400.0 * 0.001)
        );
        assert_eq!(at_limit.size_on_disk, 0);

        let at_work_min_chain = super::Chain::with_work_min(regtest, at_limit.chain_work);
        assert!(
            !at_work_min_chain
                .blockchain_info(genesis_time)
                .initial_block_download
        );

        let past_limit =
            regtest_chain.blockchain_info(genesis_time + super::IBD_TIP_AGE_SECONDS_MAX + 1);
        assert!(past_limit.initial_block_download);
        assert_eq!(
            past_limit.verification_progress,
            1.0 / (1.0 + 86_401.0 * 0.001)
        );

        let mainnet = crate::chainparams::Network::Mainnet;
        let mainnet_chain = super::Chain::new(mainnet);
        let mainnet_data = mainnet.chain_tx_data();
        let mainnet_info = mainnet_chain.blockchain_info(u64::from(mainnet.genesis().time));
        assert!(mainnet_info.initial_block_download);
        assert_eq!(
            mainnet_info.verification_progress,
            1.0 / (mainnet_data.tx_count as f64)
        );

        let mainnet_current = mainnet_chain.blockchain_info(mainnet_data.time + 1_000);
        assert!(mainnet_current.initial_block_download);
        assert_eq!(
            mainnet_current.verification_progress,
            1.0 / ((mainnet_data.tx_count as f64) + 1_000.0 * mainnet_data.tx_rate)
        );

        let data = crate::chainparams::ChainTxData {
            time: 1_000,
            tx_count: 1_000,
            tx_rate: 2.0,
        };
        assert_eq!(
            super::verification_progress(data, 500, 1_000, 0, 1_000),
            0.5
        );
        assert_eq!(
            super::verification_progress(data, 500, 1_000, 0, 1_500),
            0.25
        );
        assert_eq!(super::verification_progress(data, 500, 1_000, 0, 0), 0.5);
        assert_eq!(
            super::verification_progress(data, 2_000, 1_000, 0, 8_200),
            1.0
        );
        assert_eq!(
            super::verification_progress(data, 2_000, 1_000, 3, 1_500),
            2_000.0 / (2_000.0 + 1_800.0 * 2.0)
        );
        assert_eq!(
            super::verification_progress(data, 2_000, 1_000, 0, 8_201),
            2_000.0 / (2_000.0 + 7_201.0 * 2.0)
        );
        assert_eq!(
            super::verification_progress(data, 2_000, 100_000, 0, 1_000),
            1.0
        );

        let dir = std::env::temp_dir().join(format!("elo-chain-info-disk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut persistent = super::Chain::open(
            regtest,
            &dir,
            crate::fixtures::CLOCK,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(persistent.blockchain_info(genesis_time).size_on_disk, 0);

        let block_1 = make_regtest_block(1, genesis, 1, vec![0x51], Vec::new());
        persistent
            .extend(
                crate::fixtures::headers_batch(&[block_1.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let pos_1 = persistent
            .block_position(std::num::NonZeroUsize::MIN)
            .unwrap();
        let mut raw_1 = Vec::new();
        crate::serialize::Encode::encode(&block_1, &mut raw_1);
        let checked_1 = crate::block::CheckedBlock::decode_raw(pos_1, &raw_1).unwrap();
        persistent.connect_blocks(&checked_1, &[]).unwrap();
        let info_stored = persistent.blockchain_info(u64::from(block_1.header.time));
        assert!(!info_stored.initial_block_download);
        assert_eq!(info_stored.verification_progress, 1.0);
        assert!(info_stored.size_on_disk > 0);
        drop(persistent);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_regtest_block(
        height: usize,
        prev: crate::block::BlockHeader,
        tag: u32,
        coinbase_script_pubkey: Vec<u8>,
        rest: Vec<crate::transaction::Transaction>,
    ) -> crate::block::Block {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.extend_from_slice(&tag.to_le_bytes());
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
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: coinbase_script_pubkey,
            }],
            0,
        )
        .unwrap();
        let txids = std::iter::once(coinbase.txid().to_byte_array())
            .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
            .collect();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev.hash(),
            merkle_root: crate::merkle::root(txids).hash,
            time: prev.time + 1,
            ..genesis
        });
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest,
            }),
        }
    }

    fn checked_block_in(
        chain: &super::Chain,
        height: usize,
        block: &crate::block::Block,
    ) -> crate::block::CheckedBlock {
        let position = chain
            .block_position(std::num::NonZeroUsize::new(height).unwrap())
            .unwrap();
        let mut raw = Vec::new();
        crate::serialize::Encode::encode(block, &mut raw);
        crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
    }

    fn extend_all(chain: &mut super::Chain, headers: &[crate::block::BlockHeader]) {
        for chunk in headers.chunks(2_000) {
            chain
                .extend(
                    crate::fixtures::headers_batch(chunk),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
        }
    }

    #[test]
    fn with_script_pool_preserves_threads_across_connect_restart_and_open() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let pool =
            crate::script_pool::ScriptPool::new(crate::script_pool::ScriptThreads::new(4).unwrap())
                .unwrap();
        let mut chain = super::Chain::with_config(network, pool);
        assert_eq!(chain.inner.borrow().script_pool.threads_count(), 4);

        let header_1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: [0x44; 32],
            time: genesis.time + 10,
            ..genesis
        });
        chain
            .extend(
                crate::fixtures::headers_batch(&[header_1]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let above_tip_work = chain.tip().work().saturating_add(chain.tip().work());
        chain.restart_if_below(above_tip_work).unwrap();
        assert_eq!(chain.tip().height(), 0);
        assert_eq!(chain.inner.borrow().script_pool.threads_count(), 4);

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let pool_open =
            crate::script_pool::ScriptPool::new(crate::script_pool::ScriptThreads::new(3).unwrap())
                .unwrap();
        let opened = super::Chain::open_with_storage_work_min(
            network,
            Box::new(shared),
            crate::fixtures::CLOCK,
            crate::pow::Work::ZERO,
            pool_open,
        )
        .unwrap();
        assert_eq!(opened.inner.borrow().script_pool.threads_count(), 3);
    }

    #[test]
    fn abandoned_commit_panics_instead_of_degrading_to_memory() {
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = super::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let headers = crate::fixtures::headers_on_genesis(2);
        let step = chain
            .prepare_extend(
                crate::fixtures::headers_batch(&headers[..1]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let super::ChainStep::Pending(_token, _commit) = step else {
            panic!("expected pending commit for persistent chain");
        };
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = chain.prepare_extend(
                crate::fixtures::headers_batch(&headers[..1]),
                crate::fixtures::CLOCK,
            );
        }));
        assert!(panic.is_err());
    }

    #[test]
    fn finish_commit_rejects_mismatched_chain_and_commit_kind() {
        let storage_a = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain_a = super::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(storage_a),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let headers = crate::fixtures::headers_on_genesis(2);
        let step_a = chain_a
            .prepare_extend(
                crate::fixtures::headers_batch(&headers[..1]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let super::ChainStep::Pending(token_a, commit_a) = step_a else {
            panic!("expected pending commit");
        };
        let completed_a = commit_a.run();
        let wrong_kind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = chain_a.finish_restart(completed_a);
        }));
        assert!(wrong_kind.is_err());

        let mut memory_chain = super::Chain::new(crate::chainparams::Network::Regtest);
        let storage_b = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain_b = super::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(storage_b),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let step_b = chain_b
            .prepare_extend(
                crate::fixtures::headers_batch(&headers[..1]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let super::ChainStep::Pending(_token_b, commit_b) = step_b else {
            panic!("expected pending commit");
        };
        let completed_b = commit_b.run();
        let wrong_chain = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = memory_chain.finish_header_commit(token_a, completed_b);
        }));
        assert!(wrong_chain.is_err());
    }

    #[test]
    fn read_block_during_commit_in_flight_checks_height_and_reports_read_failed() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let block_1 = make_regtest_block(1, genesis, 1, vec![0x51], Vec::new());
        let header_2 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: block_1.header.hash(),
            merkle_root: [0x22; 32],
            time: block_1.header.time + 1,
            ..genesis
        });
        let header_3 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: header_2.hash(),
            merkle_root: [0x33; 32],
            time: header_2.time + 1,
            ..genesis
        });
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain =
            super::Chain::open_with_storage(regtest, Box::new(shared), crate::fixtures::CLOCK)
                .unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header, header_2]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let checked_1 = checked_block_in(&chain, 1, &block_1);
        chain.connect_blocks(&checked_1, &[]).unwrap();

        let step = chain
            .prepare_extend(
                crate::fixtures::headers_batch(&[header_3]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let super::ChainStep::Pending(token, commit) = step else {
            panic!("expected pending commit for persistent chain");
        };

        let (genesis_info, genesis_raw) = chain.read_block(genesis.hash()).unwrap();
        assert_eq!(genesis_info.height, 0);
        assert_eq!(genesis_raw, regtest.genesis_block_bytes());
        assert_eq!(
            chain.read_raw_block(genesis.hash()),
            Ok(regtest.genesis_block_bytes())
        );
        assert_eq!(
            chain.read_block(block_1.header.hash()),
            Err(super::ReadStoredBlockError::ReadFailed)
        );
        assert_eq!(
            chain.read_raw_block(block_1.header.hash()),
            Err(super::ReadStoredBlockError::ReadFailed)
        );
        assert_eq!(
            chain.read_block(header_2.hash()),
            Err(super::ReadStoredBlockError::NotStored)
        );
        assert_eq!(
            chain.read_raw_block(header_2.hash()),
            Err(super::ReadStoredBlockError::NotStored)
        );

        let completed = commit.run();
        chain.finish_header_commit(token, completed).unwrap();
        let (info, raw) = chain.read_block(block_1.header.hash()).unwrap();
        assert_eq!(info.height, 1);
        assert_eq!(chain.read_raw_block(block_1.header.hash()), Ok(raw));
        assert_eq!(
            chain.read_raw_block(header_2.hash()),
            Err(super::ReadStoredBlockError::NotStored)
        );
    }

    #[test]
    fn forest_auto_flush_compaction_and_reorg_match_reference_chain() {
        let network = crate::chainparams::Network::Regtest;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let make_block = |height: usize,
                          prev: crate::block::BlockHeader,
                          tag: u32,
                          coinbase_outputs: Vec<crate::transaction::TxOut>,
                          rest: Vec<crate::transaction::Transaction>| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&tag.to_le_bytes());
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
            let txids = std::iter::once(coinbase.txid().to_byte_array())
                .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
                .collect();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..network.genesis()
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest,
                }),
            }
        };
        let decode_checked = |chain: &super::Chain, height: usize, block: &crate::block::Block| {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
        };

        let mut chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
            std::num::NonZeroUsize::new(256).unwrap(),
        )
        .unwrap();
        let mut reference = super::Chain::new(network);

        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        let mut coinbase_txids = Vec::new();
        for height in 1..=108usize {
            let mut rest = Vec::new();
            if height >= 101 {
                let mature_txid = coinbase_txids[height - 101];
                let tx = crate::transaction::Transaction::new(
                    1,
                    vec![crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: mature_txid,
                            vout: 0,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    }],
                    vec![
                        crate::transaction::TxOut {
                            value: 2_000_000_000,
                            script_pubkey: vec![0x51],
                        },
                        crate::transaction::TxOut {
                            value: 1_500_000_000,
                            script_pubkey: vec![0x51, 0x51],
                        },
                        crate::transaction::TxOut {
                            value: 0,
                            script_pubkey: vec![0x6a, 0x02, 0xca, 0xfe],
                        },
                    ],
                    0,
                )
                .unwrap();
                rest.push(tx);
            }
            let block = make_block(
                height,
                prev,
                height as u32,
                vec![
                    crate::transaction::TxOut {
                        value: 3_500_000_000,
                        script_pubkey: vec![0x51],
                    },
                    crate::transaction::TxOut {
                        value: 1_500_000_000,
                        script_pubkey: vec![0x51, 0x52],
                    },
                ],
                rest,
            );
            coinbase_txids.push(block.transactions.as_ref().unwrap().first.txid());
            prev = block.header;
            blocks.push(block);
        }

        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        reference
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();

        let (tx, snapshots) = tokio::sync::watch::channel(chain.inner.borrow().snapshot());
        chain.inner.borrow_mut().attach_snapshot_sender(tx);
        for (index, block) in blocks.iter().enumerate() {
            let height = index + 1;
            let c_disk = decode_checked(&chain, height, block);
            let c_ref = decode_checked(&reference, height, block);
            chain.connect_blocks(&c_disk, &[]).unwrap();
            let published = *snapshots.borrow();
            assert_eq!(published.block_count(), height);
            assert_eq!(published.blocks_connected(), height as u64);
            reference.connect_blocks(&c_ref, &[]).unwrap();
        }
        assert_eq!(chain.utxo_stats().unwrap(), reference.utxo_stats().unwrap());
        let metrics = chain.forest_metrics();
        assert!(metrics.counters.flushes_total > 10);
        assert!(metrics.counters.flush_bytes_total > 0);
        assert!(metrics.counters.compaction_bytes_total > 0);

        let fork_height = 102usize;
        let mut alt_prev = blocks[fork_height - 1].header;
        let mut alt_blocks = Vec::new();
        for offset in 0..8usize {
            let h = fork_height + 1 + offset;
            let mut rest = Vec::new();
            if offset == 0 {
                let spend_tx = crate::transaction::Transaction::new(
                    1,
                    vec![crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: coinbase_txids[2],
                            vout: 1,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    }],
                    vec![crate::transaction::TxOut {
                        value: 1_400_000_000,
                        script_pubkey: vec![0x51],
                    }],
                    0,
                )
                .unwrap();
                rest.push(spend_tx);
            }
            let block = make_block(
                h,
                alt_prev,
                7000 + h as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
                rest,
            );
            alt_prev = block.header;
            alt_blocks.push(block);
        }
        let alt_headers: Vec<_> = alt_blocks.iter().map(|b| b.header).collect();
        assert_eq!(
            chain
                .extend_on_locator(
                    crate::fixtures::headers_batch(&alt_headers),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .unwrap(),
            Some(super::Extended::Reorged {
                full: false,
                fork_height,
            })
        );
        assert_eq!(
            reference
                .extend_on_locator(
                    crate::fixtures::headers_batch(&alt_headers),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .unwrap(),
            Some(super::Extended::Reorged {
                full: false,
                fork_height,
            })
        );
        assert_eq!(chain.connected_height(), fork_height);
        assert_eq!(chain.utxo_stats().unwrap(), reference.utxo_stats().unwrap());

        for (index, block) in alt_blocks.iter().enumerate() {
            let h = fork_height + 1 + index;
            let c_disk = decode_checked(&chain, h, block);
            let c_ref = decode_checked(&reference, h, block);
            chain.connect_blocks(&c_disk, &[]).unwrap();
            reference.connect_blocks(&c_ref, &[]).unwrap();
        }
        chain.flush().unwrap();
        assert_eq!(chain.utxo_stats().unwrap(), reference.utxo_stats().unwrap());

        let reopened = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
            std::num::NonZeroUsize::new(256).unwrap(),
        )
        .unwrap();
        assert_eq!(reopened.connected_height(), 110);
        assert_eq!(
            reopened.utxo_stats().unwrap(),
            reference.utxo_stats().unwrap()
        );

        let mut genesis_alt_prev = network.genesis();
        let mut genesis_alt_headers = Vec::new();
        for h in 1..=112usize {
            let b = make_block(
                h,
                genesis_alt_prev,
                9000 + h as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
                Vec::new(),
            );
            genesis_alt_prev = b.header;
            genesis_alt_headers.push(b.header);
        }
        assert_eq!(
            chain
                .extend_on_locator(
                    crate::fixtures::headers_batch(&genesis_alt_headers),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .unwrap(),
            Some(super::Extended::Reorged {
                full: false,
                fork_height: 0,
            })
        );
        assert_eq!(chain.connected_height(), 0);
        assert_eq!(chain.utxo_stats().unwrap().txouts(), 0);
        let after_zero_reorg = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
            std::num::NonZeroUsize::new(256).unwrap(),
        )
        .unwrap();
        assert_eq!(after_zero_reorg.connected_height(), 0);
        assert_eq!(after_zero_reorg.utxo_stats().unwrap().txouts(), 0);
    }

    #[test]
    fn crash_at_every_write_step_preserves_consistent_headers_blocks_and_utxo() {
        let network = crate::chainparams::Network::Regtest;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let make_block = |height: usize, prev: crate::block::BlockHeader, tag: u32| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&tag.to_le_bytes());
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
                vec![
                    crate::transaction::TxOut {
                        value: 3_000_000_000,
                        script_pubkey: vec![0x51],
                    },
                    crate::transaction::TxOut {
                        value: 2_000_000_000,
                        script_pubkey: vec![0x51, 0x51],
                    },
                ],
                0,
            )
            .unwrap();
            let txids = vec![coinbase.txid().to_byte_array()];
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..network.genesis()
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            }
        };
        let decode_checked = |chain: &super::Chain, height: usize, block: &crate::block::Block| {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
        };

        let mut chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
            std::num::NonZeroUsize::new(512).unwrap(),
        )
        .unwrap();
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=5usize {
            let b = make_block(height, prev, height as u32);
            prev = b.header;
            blocks.push(b);
        }
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();

        let mut valid_states: Vec<crate::utxo::UtxoSetStats> = vec![chain.utxo_stats().unwrap()];

        let base_disk = shared.disk().reboot();
        shared.disk().clear_trace();

        for (index, block) in blocks.iter().enumerate() {
            let h = index + 1;
            let checked = decode_checked(&chain, h, block);
            chain.connect_blocks(&checked, &[]).unwrap();
            valid_states.push(chain.utxo_stats().unwrap());
        }
        chain.flush().unwrap();
        valid_states.push(chain.utxo_stats().unwrap());

        let mut alt_prev = blocks[1].header;
        let mut alt_blocks = Vec::new();
        for offset in 0..4usize {
            let h = 3 + offset;
            let b = make_block(h, alt_prev, 500 + h as u32);
            alt_prev = b.header;
            alt_blocks.push(b);
        }
        let alt_headers: Vec<_> = alt_blocks.iter().map(|b| b.header).collect();
        chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&alt_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        valid_states.push(chain.utxo_stats().unwrap());
        for (index, block) in alt_blocks[..2].iter().enumerate() {
            let h = 3 + index;
            let checked = decode_checked(&chain, h, block);
            chain.connect_blocks(&checked, &[]).unwrap();
            valid_states.push(chain.utxo_stats().unwrap());
        }
        chain.flush().unwrap();
        valid_states.push(chain.utxo_stats().unwrap());

        let ops = shared.disk().ops().to_vec();
        assert!(ops.len() > 20);
        for (op_index, op) in ops.iter().enumerate() {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                &base_disk, &ops, op_index, None,
            );
            let recovered = super::Chain::open_with_storage_and_nursery_bytes(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(crashed)),
                crate::fixtures::CLOCK,
                std::num::NonZeroUsize::new(512).unwrap(),
            )
            .unwrap();
            let stats = recovered.utxo_stats().unwrap();
            assert_eq!(recovered.connected_height(), stats.height());
            assert!(
                valid_states.contains(&stats),
                "unexpected state at op {op_index}: {stats:?}"
            );
            if matches!(op, crate::storage::test_support::RecordedOp::Write { .. }) {
                for limit in [0usize, 2048] {
                    let torn = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                        &base_disk,
                        &ops,
                        op_index,
                        Some(limit),
                    );
                    let recovered = super::Chain::open_with_storage_and_nursery_bytes(
                        network,
                        Box::new(crate::storage::test_support::SharedSimStorage::new(torn)),
                        crate::fixtures::CLOCK,
                        std::num::NonZeroUsize::new(512).unwrap(),
                    )
                    .unwrap();
                    let stats = recovered.utxo_stats().unwrap();
                    assert_eq!(recovered.connected_height(), stats.height());
                    assert!(
                        valid_states.contains(&stats),
                        "unexpected state at torn op {op_index} limit {limit}: {stats:?}"
                    );
                }
            }
        }
    }

    #[derive(Clone, Debug)]
    struct ToggleFailStorage {
        inner: crate::storage::test_support::SharedSimStorage,
        fail: std::sync::Arc<
            std::sync::Mutex<Option<(crate::storage::FileId, crate::storage::Operation)>>,
        >,
    }

    impl ToggleFailStorage {
        fn new(
            inner: crate::storage::test_support::SharedSimStorage,
            fail: std::sync::Arc<
                std::sync::Mutex<Option<(crate::storage::FileId, crate::storage::Operation)>>,
            >,
        ) -> ToggleFailStorage {
            ToggleFailStorage { inner, fail }
        }

        fn maybe_fail(
            &self,
            file: crate::storage::FileId,
            op: crate::storage::Operation,
        ) -> Result<(), crate::storage::StorageError> {
            if *self.fail.lock().unwrap() == Some((file, op)) {
                let io = std::io::Error::other("injected");
                return Err(crate::storage::StorageError::from_io(file, op, &io));
            }
            Ok(())
        }
    }

    impl crate::storage::Storage for ToggleFailStorage {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.maybe_fail(file, crate::storage::Operation::Read)?;
            crate::storage::Storage::read_sectors(&self.inner, file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.maybe_fail(file, crate::storage::Operation::Write)?;
            crate::storage::Storage::write_sectors(&mut self.inner, file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            self.maybe_fail(file, crate::storage::Operation::Sync)?;
            crate::storage::Storage::sync(&mut self.inner, file)
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            self.maybe_fail(file, crate::storage::Operation::Truncate)?;
            crate::storage::Storage::truncate_sectors(&mut self.inner, file, sector_count)
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            self.maybe_fail(file, crate::storage::Operation::Metadata)?;
            crate::storage::Storage::file_bytes(&self.inner, file)
        }

        fn remove_segments_above(
            &mut self,
            kind: crate::storage::SegmentKind,
            max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            crate::storage::Storage::remove_segments_above(&mut self.inner, kind, max_segment)
        }

        fn remove_segments_below(
            &mut self,
            kind: crate::storage::SegmentKind,
            min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            crate::storage::Storage::remove_segments_below(&mut self.inner, kind, min_segment)
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            std::sync::Arc::new(self.clone())
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            std::sync::Arc::new(self.clone())
        }
    }

    #[test]
    fn utxo_open_io_corrupt_work_min_clean_flush_and_auto_flush_error_paths() {
        assert_eq!(
            super::UTXO_GRID_BLOCKS_MAX,
            crate::grid::FREE_SET_CHUNK_BITS_MAX + crate::grid::FREE_SET_CHUNK_BITS_MAX
        );

        let network = crate::chainparams::Network::Regtest;
        let make_block = |height: usize,
                          prev: crate::block::BlockHeader,
                          tag: u32,
                          op_return_only: bool|
         -> crate::block::Block {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&tag.to_le_bytes());
            let script_pubkey = if op_return_only {
                vec![0x6a]
            } else {
                vec![0x51]
            };
            let coinbase = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey,
                }],
                0,
            )
            .unwrap();
            let txids = vec![coinbase.txid().to_byte_array()];
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..network.genesis()
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            }
        };
        let decode_checked = |chain: &super::Chain, height: usize, block: &crate::block::Block| {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
        };

        let corrupt_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let genesis = network.genesis();
        let genesis_work = crate::pow::proven(&genesis, network).unwrap().1;
        let block1_op_return = make_block(1, genesis, 10, true);
        let block1_work = genesis_work.saturating_add(
            crate::pow::proven(&block1_op_return.header, network)
                .unwrap()
                .1,
        );
        let mut raw_b1 = Vec::new();
        crate::serialize::Encode::encode(&block1_op_return, &mut raw_b1);
        {
            let (mut store, _) =
                crate::storage::HeaderStore::open(Box::new(corrupt_shared.clone()), network)
                    .unwrap();
            store
                .commit(
                    0,
                    &[],
                    &genesis,
                    &[block1_op_return.header],
                    block1_op_return.header.hash(),
                    block1_work,
                )
                .unwrap();
            let mut dummy_undo = 1_u32.to_le_bytes().to_vec();
            dummy_undo.extend_from_slice(block1_op_return.header.hash().as_byte_array());
            dummy_undo.push(0);
            dummy_undo.push(0);
            store
                .stage_blocks(&[crate::storage::BlockRecord {
                    raw_block: &raw_b1,
                    raw_undo: &dummy_undo,
                    tx_count: 1,
                    out_count: 1,
                }])
                .unwrap();
            let prepared = store.prepare_staged_blocks_for_commit().unwrap();
            store
                .commit_prepared_blocks_and_utxo(
                    prepared,
                    crate::storage::UtxoCheckpoint {
                        coins_count: 0,
                        grid: None,
                    },
                )
                .unwrap();
        }
        assert!(matches!(
            super::Chain::open_with_storage(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    corrupt_shared.disk().reboot()
                )),
                crate::fixtures::CLOCK,
            ),
            Err(crate::storage::OpenError::Corrupt(
                crate::storage::CorruptReason::UtxoGrid
            ))
        ));

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = super::Chain::open_with_storage(
            network,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        shared.disk().clear_trace();
        chain.flush().unwrap();
        assert!(shared.disk().ops().is_empty());

        chain
            .extend(
                crate::fixtures::headers_batch(&[block1_op_return.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();

        let headers_only_disk = shared.disk().reboot();
        let headers_only_shared =
            crate::storage::test_support::SharedSimStorage::new(headers_only_disk);
        let work_above = block1_work.saturating_add(genesis_work);
        let below_min = super::Chain::open_with_storage_work_min(
            network,
            Box::new(headers_only_shared.clone()),
            crate::fixtures::CLOCK,
            work_above,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(below_min.connected_height(), 0);
        assert!(!headers_only_shared.disk().ops().iter().any(|op| matches!(
            op,
            crate::storage::test_support::RecordedOp::Write {
                file: crate::storage::FileId::Superblock,
                ..
            }
        )));

        let checked_b1 = decode_checked(&chain, 1, &block1_op_return);
        chain.connect_blocks(&checked_b1, &[]).unwrap();
        assert_eq!(chain.forest_metrics().nursery_bytes, 0);
        chain.flush().unwrap();
        shared.disk().clear_trace();
        chain.flush().unwrap();
        assert!(shared.disk().ops().is_empty());

        let flushed_disk = shared.disk().reboot();
        let reopened = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                flushed_disk.reboot(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(reopened.connected_height(), 1);
        assert_eq!(reopened.utxo_stats().unwrap().txouts(), 0);

        let fail_read = std::sync::Arc::new(std::sync::Mutex::new(Some((
            crate::storage::FileId::UtxoGrid,
            crate::storage::Operation::Read,
        ))));
        let io_err = super::Chain::open_with_storage(
            network,
            Box::new(ToggleFailStorage::new(
                crate::storage::test_support::SharedSimStorage::new(flushed_disk.reboot()),
                fail_read,
            )),
            crate::fixtures::CLOCK,
        );
        assert!(matches!(io_err, Err(crate::storage::OpenError::Io(_))));

        let reset_shared =
            crate::storage::test_support::SharedSimStorage::new(flushed_disk.reboot());
        let reset_chain = super::Chain::open_with_storage_work_min(
            network,
            Box::new(reset_shared.clone()),
            crate::fixtures::CLOCK,
            work_above,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(reset_chain.connected_height(), 0);
        let after_reset = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                reset_shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(after_reset.connected_height(), 0);

        let auto_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let auto_fail = std::sync::Arc::new(std::sync::Mutex::new(None));
        let mut auto_chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(ToggleFailStorage::new(
                auto_shared.clone(),
                std::sync::Arc::clone(&auto_fail),
            )),
            crate::fixtures::CLOCK,
            std::num::NonZeroUsize::new(64).unwrap(),
        )
        .unwrap();
        let b1 = make_block(1, genesis, 100, false);
        let b2 = make_block(2, b1.header, 200, false);
        auto_chain
            .extend(
                crate::fixtures::headers_batch(&[b1.header, b2.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let c1 = decode_checked(&auto_chain, 1, &b1);
        *auto_fail.lock().unwrap() = Some((
            crate::storage::FileId::UtxoGrid,
            crate::storage::Operation::Write,
        ));
        assert!(matches!(
            auto_chain.connect_blocks(&c1, &[]),
            Err(crate::utxo::ConnectError::Storage(_))
        ));
        assert_eq!(auto_chain.connected_height(), 0);

        *auto_fail.lock().unwrap() = None;
        auto_chain.connect_blocks(&c1, &[]).unwrap();
        assert_eq!(auto_chain.connected_height(), 1);

        let c2 = decode_checked(&auto_chain, 2, &b2);
        *auto_fail.lock().unwrap() = Some((
            crate::storage::FileId::Superblock,
            crate::storage::Operation::Write,
        ));
        assert!(matches!(
            auto_chain.connect_blocks(&c2, &[]),
            Err(crate::utxo::ConnectError::Storage(_))
        ));
        assert_eq!(auto_chain.connected_height(), 2);
        assert_eq!(auto_chain.blocks_connected(), 2);
        *auto_fail.lock().unwrap() = None;
        assert!(auto_chain.flush().is_err());
        assert!(auto_chain.utxo_stats().is_err());
    }

    #[test]
    fn staged_reorg_disconnects_nursery_and_clears_at_committed_height() {
        let network = crate::chainparams::Network::Regtest;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let make_block = |height: usize,
                          prev: crate::block::BlockHeader,
                          tag: u32,
                          extra_txs: Vec<crate::transaction::Transaction>|
         -> crate::block::Block {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&tag.to_le_bytes());
            let coinbase = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let mut txids = Vec::with_capacity(1 + extra_txs.len());
            txids.push(coinbase.txid().to_byte_array());
            for tx in &extra_txs {
                txids.push(tx.txid().to_byte_array());
            }
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..network.genesis()
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: extra_txs,
                }),
            }
        };
        let decode_checked = |chain: &super::Chain, height: usize, block: &crate::block::Block| {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
        };

        let mut chain = super::Chain::open_with_storage(
            network,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();

        let mut prev = network.genesis();
        let mut initial_blocks = Vec::new();
        for height in 1..=3usize {
            let block = make_block(height, prev, height as u32, Vec::new());
            prev = block.header;
            initial_blocks.push(block);
        }
        let initial_headers: Vec<_> = initial_blocks.iter().map(|b| b.header).collect();
        chain
            .extend(
                crate::fixtures::headers_batch(&initial_headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();

        let c1 = decode_checked(&chain, 1, &initial_blocks[0]);
        chain.connect_blocks(&c1, &[]).unwrap();
        let stats_at_1 = chain.utxo_stats().unwrap();
        for (index, block) in initial_blocks[1..].iter().enumerate() {
            let checked = decode_checked(&chain, index + 2, block);
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        assert_eq!(chain.connected_height(), 3);

        let mut fork_prev = initial_blocks[0].header;
        let mut fork_blocks = Vec::new();
        for height in 2..=101usize {
            let block = make_block(height, fork_prev, 1000 + height as u32, Vec::new());
            fork_prev = block.header;
            fork_blocks.push(block);
        }
        let fork_headers: Vec<_> = fork_blocks.iter().map(|b| b.header).collect();
        let reorg_result = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            reorg_result,
            Some(super::Extended::Reorged {
                full: false,
                fork_height: 1,
            })
        );
        assert_eq!(chain.connected_height(), 1);
        assert_eq!(chain.utxo_stats().unwrap(), stats_at_1);
        assert!(chain.forest_metrics().nursery_bytes > 0);

        for (index, block) in fork_blocks[..99].iter().enumerate() {
            let height = index + 2;
            let checked = decode_checked(&chain, height, block);
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        assert_eq!(chain.connected_height(), 100);
        chain.flush().unwrap();
        let stats_at_100 = chain.utxo_stats().unwrap();
        assert_eq!(chain.forest_metrics().nursery_bytes, 0);

        let block1_txid = initial_blocks[0]
            .transactions
            .as_ref()
            .unwrap()
            .first
            .txid();
        let spend_tx = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: block1_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 4_999_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let block101_spend = make_block(101, fork_blocks[98].header, 5000, vec![spend_tx]);
        let mut alt_101_pair = Vec::new();
        let b101_a = make_block(101, fork_blocks[98].header, 6001, Vec::new());
        let b102_a = make_block(102, b101_a.header, 6002, Vec::new());
        alt_101_pair.push(b101_a.header);
        alt_101_pair.push(b102_a.header);

        let mut tail_reorg = vec![block101_spend.header];
        let b102_spend = make_block(102, block101_spend.header, 5002, Vec::new());
        tail_reorg.push(b102_spend.header);
        chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&tail_reorg),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        let checked_101 = decode_checked(&chain, 101, &block101_spend);
        chain.connect_blocks(&checked_101, &[]).unwrap();
        assert_eq!(chain.connected_height(), 101);
        assert!(chain.forest_metrics().nursery_bytes > 0);

        let mut longer_alt = alt_101_pair;
        let b103_a = make_block(103, b102_a.header, 6003, Vec::new());
        longer_alt.push(b103_a.header);
        let reorg_to_committed = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&longer_alt),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            reorg_to_committed,
            Some(super::Extended::Reorged {
                full: false,
                fork_height: 100,
            })
        );
        assert_eq!(chain.connected_height(), 100);
        assert_eq!(chain.forest_metrics().nursery_bytes, 0);
        assert_eq!(chain.utxo_stats().unwrap(), stats_at_100);
        let tip_100_info = chain
            .header_info(chain.block_hash(100).unwrap())
            .expect("committed tip header info");
        assert!(matches!(
            tip_100_info.status,
            super::HeaderStatus::Connected {
                confirmations,
                tx_count: Some(tx_count),
                next_hash: None,
            } if confirmations == std::num::NonZeroU64::MIN
                && tx_count == std::num::NonZeroU32::MIN
        ));
        shared.disk().clear_trace();
        chain.flush().unwrap();
        assert!(shared.disk().ops().is_empty());

        let b104_a = make_block(104, b103_a.header, 6004, Vec::new());
        shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::StorageFull);
        assert!(matches!(
            chain.extend(
                crate::fixtures::headers_batch(&[b104_a.header]),
                crate::fixtures::CLOCK,
            ),
            Err(super::ExtendError::Storage(_))
        ));
        shared.disk().clear_fail();
        assert!(chain.flush().is_err());
    }

    #[test]
    fn reorg_below_zero_delta_committed_block_clears_staged_nursery() {
        let network = crate::chainparams::Network::Regtest;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let make_block = |height: usize,
                          prev: crate::block::BlockHeader,
                          tag: u32,
                          op_return_only: bool|
         -> crate::block::Block {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&tag.to_le_bytes());
            let script_pubkey = if op_return_only {
                vec![0x6a, 0x01, 0x42]
            } else {
                vec![0x51]
            };
            let coinbase = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey,
                }],
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash,
                time: prev.time + 1,
                bits: network.genesis().bits,
                nonce: 0,
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            }
        };
        let decode_checked = |chain: &super::Chain,
                              height: usize,
                              block: &crate::block::Block|
         -> crate::block::CheckedBlock {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
        };

        let mut chain = super::Chain::open_with_storage(
            network,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let genesis = network.genesis();
        let b1 = make_block(1, genesis, 10, false);
        let b2 = make_block(2, b1.header, 20, true);
        let b3 = make_block(3, b2.header, 30, false);
        chain
            .extend(
                crate::fixtures::headers_batch(&[b1.header, b2.header, b3.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();

        let c1 = decode_checked(&chain, 1, &b1);
        chain.connect_blocks(&c1, &[]).unwrap();
        chain.flush().unwrap();
        let stats_at_1 = chain.utxo_stats().unwrap();

        let c2 = decode_checked(&chain, 2, &b2);
        chain.connect_blocks(&c2, &[]).unwrap();
        chain.flush().unwrap();

        let c3 = decode_checked(&chain, 3, &b3);
        chain.connect_blocks(&c3, &[]).unwrap();
        assert!(chain.forest_metrics().nursery_bytes > 0);

        let a2 = make_block(2, b1.header, 120, false);
        let a3 = make_block(3, a2.header, 130, false);
        let a4 = make_block(4, a3.header, 140, false);
        let reorged = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&[a2.header, a3.header, a4.header]),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            reorged,
            Some(super::Extended::Reorged {
                full: false,
                fork_height: 1,
            })
        );
        assert_eq!(chain.connected_height(), 1);
        assert_eq!(chain.forest_metrics().nursery_bytes, 0);
        assert_eq!(chain.utxo_stats().unwrap(), stats_at_1);
        chain.flush().unwrap();
    }

    #[test]
    fn swiftsync_hintsfile_tracks_spends_reorgs_and_restart() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();

        let make_block = |height: usize,
                          prev: crate::block::BlockHeader,
                          nonce_tag: u32,
                          coinbase_outputs: Vec<crate::transaction::TxOut>,
                          rest: Vec<crate::transaction::Transaction>|
         -> crate::block::Block {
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
                bits: network.genesis().bits,
                nonce: 0,
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest,
                }),
            }
        };
        let decode_checked = |chain: &super::Chain,
                              height: usize,
                              block: &crate::block::Block|
         -> crate::block::CheckedBlock {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
        };
        let spend_tx = |inputs: Vec<(bitcoin_hashes::sha256d::Hash, u32)>,
                        outputs: Vec<crate::transaction::TxOut>|
         -> crate::transaction::Transaction {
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
        };
        let op_true = |value: i64| crate::transaction::TxOut {
            value,
            script_pubkey: vec![0x51],
        };
        let op_return = |tag: u8| crate::transaction::TxOut {
            value: 0,
            script_pubkey: vec![crate::script::OP_RETURN, 0x01, tag],
        };

        let mut base_blocks: Vec<crate::block::Block> = Vec::with_capacity(101);
        let mut prev = genesis;
        for height in 1..=101usize {
            let outputs = match height {
                1 => vec![op_true(5_000_000_000), op_return(0x01)],
                2 => vec![op_true(3_000_000_000), op_true(2_000_000_000)],
                _ => vec![op_true(5_000_000_000)],
            };
            let block = make_block(height, prev, height as u32, outputs, Vec::new());
            prev = block.header;
            base_blocks.push(block);
        }
        let cb1_txid = base_blocks[0].transactions.as_ref().unwrap().first.txid();
        let cb2_txid = base_blocks[1].transactions.as_ref().unwrap().first.txid();
        let cb3_txid = base_blocks[2].transactions.as_ref().unwrap().first.txid();
        let cb4_txid = base_blocks[3].transactions.as_ref().unwrap().first.txid();

        let tx_102a = spend_tx(
            vec![(cb1_txid, 0)],
            vec![op_true(2_000_000_000), op_true(2_500_000_000)],
        );
        let tx_102b = spend_tx(
            vec![(tx_102a.txid(), 0)],
            vec![op_true(1_900_000_000), op_return(0x02)],
        );
        let b102 = make_block(
            102,
            base_blocks[100].header,
            102,
            vec![op_true(5_000_000_000)],
            vec![tx_102a.clone(), tx_102b.clone()],
        );
        let tx_103 = spend_tx(
            vec![(cb2_txid, 0), (tx_102a.txid(), 1)],
            vec![op_true(5_400_000_000)],
        );
        let b103 = make_block(
            103,
            b102.header,
            103,
            vec![op_true(5_000_000_000)],
            vec![tx_103],
        );
        let tx_104 = spend_tx(
            vec![(cb3_txid, 0), (tx_102b.txid(), 0)],
            vec![op_true(6_800_000_000)],
        );
        let b104 = make_block(
            104,
            b103.header,
            104,
            vec![op_true(5_000_000_000)],
            vec![tx_104],
        );
        let main_tail = [b102, b103, b104];

        let tx_102_alt = spend_tx(
            vec![(cb2_txid, 1)],
            vec![op_true(1_000_000_000), op_true(900_000_000)],
        );
        let b102_alt = make_block(
            102,
            base_blocks[100].header,
            202,
            vec![op_true(5_000_000_000)],
            vec![tx_102_alt.clone()],
        );
        let tx_103_alt = spend_tx(
            vec![(tx_102_alt.txid(), 0)],
            vec![op_true(950_000_000), op_return(0x03)],
        );
        let b103_alt = make_block(
            103,
            b102_alt.header,
            203,
            vec![op_true(5_000_000_000)],
            vec![tx_103_alt],
        );
        let tx_104_alt = spend_tx(vec![(cb4_txid, 0)], vec![op_true(4_900_000_000)]);
        let b104_alt = make_block(
            104,
            b103_alt.header,
            204,
            vec![op_true(5_000_000_000)],
            vec![tx_104_alt],
        );
        let tx_105_alt = spend_tx(vec![(cb1_txid, 0)], vec![op_true(4_950_000_000)]);
        let b105_alt = make_block(
            105,
            b104_alt.header,
            205,
            vec![op_true(5_000_000_000)],
            vec![tx_105_alt],
        );
        let fork_tail = [b102_alt, b103_alt, b104_alt, b105_alt];

        let sync_fresh = |tail: &[crate::block::Block]| -> super::Chain {
            let mut chain = super::Chain::new(network);
            let headers: Vec<_> = base_blocks
                .iter()
                .chain(tail)
                .map(|block| block.header)
                .collect();
            chain
                .extend(
                    crate::fixtures::headers_batch(&headers),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let checked: Vec<_> = base_blocks
                .iter()
                .chain(tail)
                .enumerate()
                .map(|(index, block)| decode_checked(&chain, index + 1, block))
                .collect();
            let rest: Vec<_> = checked[1..].iter().collect();
            chain.connect_blocks(&checked[0], &rest).unwrap();
            chain
        };

        let mut mem_chain = sync_fresh(&main_tail);
        assert_eq!(mem_chain.connected_height(), 104);
        assert_eq!(
            mem_chain.produce_hintsfile(103),
            Err(super::ProduceHintsError::HeightMismatch {
                requested: 103,
                connected: 104,
            })
        );
        assert_eq!(
            mem_chain.produce_hintsfile(105),
            Err(super::ProduceHintsError::HeightMismatch {
                requested: 105,
                connected: 104,
            })
        );

        let main_hints = mem_chain.produce_hintsfile(104).unwrap();
        assert_eq!(main_hints.stop_height(), 104);
        let mut main_hints_bytes = Vec::new();
        mem_chain
            .write_hintsfile(104, &mut main_hints_bytes)
            .unwrap();
        assert_eq!(
            crate::swiftsync::Hintsfile::decode(&main_hints_bytes),
            Ok(main_hints.clone())
        );

        let nz = |height: u32| std::num::NonZeroU32::new(height).unwrap();
        let collect = |hints: &crate::swiftsync::Hintsfile, height: u32| -> Vec<u64> {
            hints.block_hints(nz(height)).unwrap().iter().collect()
        };
        assert_eq!(collect(&main_hints, 1), Vec::<u64>::new());
        assert_eq!(collect(&main_hints, 2), vec![1]);
        assert_eq!(collect(&main_hints, 3), Vec::<u64>::new());
        for h in 4..=101u32 {
            assert_eq!(collect(&main_hints, h), vec![0]);
        }
        assert_eq!(collect(&main_hints, 102), vec![0]);
        assert_eq!(collect(&main_hints, 103), vec![0, 1]);
        assert_eq!(collect(&main_hints, 104), vec![0, 1]);

        let mut all_main_blocks: Vec<&crate::block::Block> = base_blocks.iter().collect();
        all_main_blocks.extend(main_tail.iter());
        let mut live_by_outpoint: std::collections::BTreeMap<
            (bitcoin_hashes::sha256d::Hash, u32),
            crate::swiftsync::SnapshotCoin,
        > = std::collections::BTreeMap::new();
        let mut per_block_created: Vec<Vec<(usize, crate::swiftsync::SnapshotCoin)>> = Vec::new();
        let mut per_block_spent: Vec<Vec<crate::swiftsync::SnapshotCoin>> = Vec::new();
        for (index, block) in all_main_blocks.iter().enumerate() {
            let height_u32 = nz((index + 1) as u32);
            let txs = block.transactions.as_ref().unwrap();
            let mut created = Vec::new();
            let mut spent = Vec::new();
            let mut local_idx = 0usize;
            for (tx_pos, tx) in std::iter::once(&txs.first).chain(&txs.rest).enumerate() {
                let is_coinbase = tx_pos == 0;
                if !is_coinbase {
                    for input in tx.inputs() {
                        let coin = live_by_outpoint
                            .remove(&(input.previous_output.txid, input.previous_output.vout))
                            .unwrap();
                        spent.push(coin);
                    }
                }
                let txid = tx.txid();
                for (vout, output) in (0u32..).zip(tx.outputs()) {
                    if !output
                        .script_pubkey
                        .starts_with(&[crate::script::OP_RETURN])
                    {
                        let coin = crate::swiftsync::SnapshotCoin::new(
                            txid,
                            vout,
                            height_u32,
                            is_coinbase,
                            output.value as u64,
                            output.script_pubkey.clone(),
                        )
                        .unwrap();
                        live_by_outpoint.insert((txid, vout), coin.clone());
                        created.push((local_idx, coin));
                    }
                    local_idx += 1;
                }
            }
            per_block_created.push(created);
            per_block_spent.push(spent);
        }
        let mut acc = crate::swiftsync::SwiftSyncAccumulator::new(
            crate::swiftsync::SwiftSyncSalt::from_bytes([0x42; 32]),
        );
        let mut hinted_live = std::collections::BTreeMap::new();
        for height_index in (0..all_main_blocks.len()).rev() {
            let hinted: std::collections::BTreeSet<u64> = main_hints
                .block_hints(nz((height_index + 1) as u32))
                .unwrap()
                .iter()
                .collect();
            for (local_idx, coin) in &per_block_created[height_index] {
                if hinted.contains(&(*local_idx as u64)) {
                    hinted_live.insert((coin.txid(), coin.vout()), coin.clone());
                } else {
                    acc.add_coin(coin);
                }
            }
            for coin in &per_block_spent[height_index] {
                acc.sub_coin(coin);
            }
        }
        assert!(acc.is_zero());
        assert_eq!(hinted_live, live_by_outpoint);

        let good_105 = make_block(
            105,
            main_tail[2].header,
            105,
            vec![op_true(5_000_000_000)],
            Vec::new(),
        );
        let bad_106 = make_block(
            106,
            good_105.header,
            106,
            vec![op_true(5_000_000_000)],
            vec![spend_tx(vec![(cb1_txid, 0)], vec![op_true(1_000)])],
        );
        let bitset_before_bad_batch = mem_chain.with_spent_bitset(Clone::clone).unwrap();
        let mut rollback_chain = sync_fresh(&main_tail);
        rollback_chain
            .extend(
                crate::fixtures::headers_batch(&[good_105.header, bad_106.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let c_good_105 = decode_checked(&rollback_chain, 105, &good_105);
        let c_bad_106 = decode_checked(&rollback_chain, 106, &bad_106);
        assert_eq!(
            rollback_chain.connect_blocks(&c_good_105, &[&c_bad_106]),
            Err(crate::utxo::ConnectError::MissingInputs)
        );
        assert_eq!(
            rollback_chain.with_spent_bitset(Clone::clone).unwrap(),
            bitset_before_bad_batch
        );

        let fresh_fork = sync_fresh(&fork_tail);
        let expected_fork_hints = fresh_fork.produce_hintsfile(105).unwrap();
        let mut expected_fork_bytes = Vec::new();
        fresh_fork
            .write_hintsfile(105, &mut expected_fork_bytes)
            .unwrap();
        let expected_fork_bitset = fresh_fork.with_spent_bitset(Clone::clone).unwrap();
        assert_eq!(
            crate::swiftsync::Hintsfile::decode(&expected_fork_bytes),
            Ok(expected_fork_hints.clone())
        );

        let fork_headers: Vec<_> = fork_tail.iter().map(|block| block.header).collect();
        let reorged = mem_chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            reorged,
            Some(super::Extended::Reorged {
                full: false,
                fork_height: 101,
            })
        );
        let checked_fork: Vec<_> = fork_tail
            .iter()
            .enumerate()
            .map(|(offset, block)| decode_checked(&mem_chain, 102 + offset, block))
            .collect();
        let rest_fork: Vec<_> = checked_fork[1..].iter().collect();
        mem_chain
            .connect_blocks(&checked_fork[0], &rest_fork)
            .unwrap();
        let mut mem_reorg_bytes = Vec::new();
        mem_chain
            .write_hintsfile(105, &mut mem_reorg_bytes)
            .unwrap();
        assert_eq!(
            mem_chain.produce_hintsfile(105),
            Ok(expected_fork_hints.clone())
        );
        assert_eq!(mem_reorg_bytes, expected_fork_bytes);
        assert_eq!(
            mem_chain.with_spent_bitset(Clone::clone).unwrap(),
            expected_fork_bitset
        );

        for flush_height in [100usize, 101, 103] {
            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let mut disk_chain = super::Chain::open_with_storage(
                network,
                Box::new(shared.clone()),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let empty_hints = disk_chain.produce_hintsfile(0).unwrap();
            assert_eq!(empty_hints.stop_height(), 0);
            let all_main_headers: Vec<_> = base_blocks
                .iter()
                .chain(&main_tail)
                .map(|block| block.header)
                .collect();
            disk_chain
                .extend(
                    crate::fixtures::headers_batch(&all_main_headers),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let checked_main: Vec<_> = base_blocks
                .iter()
                .chain(&main_tail)
                .enumerate()
                .map(|(index, block)| decode_checked(&disk_chain, index + 1, block))
                .collect();
            let first_batch_rest: Vec<_> = checked_main[1..flush_height].iter().collect();
            disk_chain
                .connect_blocks(&checked_main[0], &first_batch_rest)
                .unwrap();
            disk_chain.flush().unwrap();
            let second_batch_rest: Vec<_> = checked_main[flush_height + 1..].iter().collect();
            disk_chain
                .connect_blocks(&checked_main[flush_height], &second_batch_rest)
                .unwrap();
            assert_eq!(disk_chain.produce_hintsfile(104), Ok(main_hints.clone()));

            let disk_reorg = disk_chain
                .extend_on_locator(
                    crate::fixtures::headers_batch(&fork_headers),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .unwrap();
            assert_eq!(
                disk_reorg,
                Some(super::Extended::Reorged {
                    full: false,
                    fork_height: 101,
                })
            );
            let disk_fork_checked: Vec<_> = fork_tail
                .iter()
                .enumerate()
                .map(|(offset, block)| decode_checked(&disk_chain, 102 + offset, block))
                .collect();
            let disk_fork_rest: Vec<_> = disk_fork_checked[1..].iter().collect();
            disk_chain
                .connect_blocks(&disk_fork_checked[0], &disk_fork_rest)
                .unwrap();
            let mut disk_reorg_bytes = Vec::new();
            disk_chain
                .write_hintsfile(105, &mut disk_reorg_bytes)
                .unwrap();
            assert_eq!(disk_reorg_bytes, expected_fork_bytes);
            assert_eq!(
                disk_chain.with_spent_bitset(Clone::clone).unwrap(),
                expected_fork_bitset
            );

            if flush_height == 103 {
                disk_chain.flush().unwrap();
                let reopened_disk = shared.disk().reboot();
                let mut reopened = super::Chain::open_with_storage(
                    network,
                    Box::new(crate::storage::test_support::SharedSimStorage::new(
                        reopened_disk.clone(),
                    )),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
                assert_eq!(reopened.with_spent_bitset(|b| b.len()), None);
                assert_eq!(
                    reopened.produce_hintsfile(105),
                    Ok(expected_fork_hints.clone())
                );
                let extra_106 = make_block(
                    106,
                    fork_tail[3].header,
                    306,
                    vec![op_true(5_000_000_000)],
                    Vec::new(),
                );
                reopened
                    .extend(
                        crate::fixtures::headers_batch(&[extra_106.header]),
                        crate::fixtures::CLOCK,
                    )
                    .unwrap();
                let c_extra_106 = decode_checked(&reopened, 106, &extra_106);
                reopened.connect_blocks(&c_extra_106, &[]).unwrap();
                let reopened_106 = reopened.produce_hintsfile(106).unwrap();
                assert_eq!(reopened_106.stop_height(), 106);
                assert_eq!(collect(&reopened_106, 106), vec![0]);

                let alt_106 = make_block(
                    106,
                    fork_tail[3].header,
                    406,
                    vec![op_true(5_000_000_000)],
                    Vec::new(),
                );
                let alt_107 = make_block(
                    107,
                    alt_106.header,
                    407,
                    vec![op_true(5_000_000_000)],
                    Vec::new(),
                );
                let to_committed = reopened
                    .extend_on_locator(
                        crate::fixtures::headers_batch(&[alt_106.header, alt_107.header]),
                        crate::fixtures::CLOCK,
                        crate::pow::Work::ZERO,
                    )
                    .unwrap();
                assert_eq!(
                    to_committed,
                    Some(super::Extended::Reorged {
                        full: false,
                        fork_height: 105,
                    })
                );
                assert_eq!(
                    reopened.produce_hintsfile(105),
                    Ok(expected_fork_hints.clone())
                );

                let bad_reopened_107 = make_block(
                    107,
                    alt_106.header,
                    408,
                    vec![op_true(5_000_000_000)],
                    vec![spend_tx(vec![(cb1_txid, 0)], vec![op_true(1_000)])],
                );
                let mut reopened_for_rollback = super::Chain::open_with_storage(
                    network,
                    Box::new(crate::storage::test_support::SharedSimStorage::new(
                        reopened_disk.clone(),
                    )),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
                reopened_for_rollback
                    .extend(
                        crate::fixtures::headers_batch(&[alt_106.header, bad_reopened_107.header]),
                        crate::fixtures::CLOCK,
                    )
                    .unwrap();
                let c_alt_106 = decode_checked(&reopened_for_rollback, 106, &alt_106);
                let c_bad_107 = decode_checked(&reopened_for_rollback, 107, &bad_reopened_107);
                assert_eq!(
                    reopened_for_rollback.connect_blocks(&c_alt_106, &[&c_bad_107]),
                    Err(crate::utxo::ConnectError::MissingInputs)
                );
                assert_eq!(reopened_for_rollback.connected_height(), 105);
                assert_eq!(
                    reopened_for_rollback.produce_hintsfile(105),
                    Ok(expected_fork_hints.clone())
                );

                let below_105 = make_block(
                    105,
                    fork_tail[2].header,
                    505,
                    vec![op_true(5_000_000_000)],
                    Vec::new(),
                );
                let below_106 = make_block(
                    106,
                    below_105.header,
                    506,
                    vec![op_true(5_000_000_000)],
                    Vec::new(),
                );
                let below_107 = make_block(
                    107,
                    below_106.header,
                    507,
                    vec![op_true(5_000_000_000)],
                    Vec::new(),
                );
                let below_108 = make_block(
                    108,
                    below_107.header,
                    508,
                    vec![op_true(5_000_000_000)],
                    Vec::new(),
                );
                let below_committed = reopened
                    .extend_on_locator(
                        crate::fixtures::headers_batch(&[
                            below_105.header,
                            below_106.header,
                            below_107.header,
                            below_108.header,
                        ]),
                        crate::fixtures::CLOCK,
                        crate::pow::Work::ZERO,
                    )
                    .unwrap();
                assert_eq!(
                    below_committed,
                    Some(super::Extended::Reorged {
                        full: false,
                        fork_height: 104,
                    })
                );
                assert_eq!(reopened.connected_height(), 104);
                assert_eq!(reopened.with_spent_bitset(|b| b.len()), None);
                let fresh_fork_104 = sync_fresh(&fork_tail[..3]);
                assert_eq!(
                    reopened.produce_hintsfile(104),
                    fresh_fork_104.produce_hintsfile(104)
                );

                let mut corrupt_meta_disk = reopened_disk.clone();
                corrupt_meta_disk.corrupt_bit(crate::storage::FileId::BlockMeta, 10, 0);
                let corrupt_meta_chain = super::Chain::open_with_storage(
                    network,
                    Box::new(crate::storage::test_support::SharedSimStorage::new(
                        corrupt_meta_disk,
                    )),
                    crate::fixtures::CLOCK,
                );
                assert!(corrupt_meta_chain.is_err());

                let bitrot_meta_chain = super::Chain::open_with_storage(
                    network,
                    Box::new(shared.clone()),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
                shared
                    .disk()
                    .corrupt_bit(crate::storage::FileId::BlockMeta, 10, 0);
                assert_eq!(
                    bitrot_meta_chain.produce_hintsfile(105),
                    Err(super::ProduceHintsError::CorruptBlockMeta)
                );

                let mut grid_bitrot_disk = reopened_disk.clone();
                grid_bitrot_disk.corrupt_bit(
                    crate::storage::FileId::UtxoGrid,
                    crate::grid::BLOCK_SIZE + 10,
                    0,
                );
                let grid_bitrot_chain = super::Chain::open_with_storage(
                    network,
                    Box::new(crate::storage::test_support::SharedSimStorage::new(
                        grid_bitrot_disk,
                    )),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
                assert!(matches!(
                    grid_bitrot_chain.produce_hintsfile(105),
                    Err(super::ProduceHintsError::Storage(_))
                ));

                let fail_read = std::sync::Arc::new(std::sync::Mutex::new(None));
                let fault_chain = super::Chain::open_with_storage(
                    network,
                    Box::new(ToggleFailStorage::new(
                        crate::storage::test_support::SharedSimStorage::new(reopened_disk),
                        std::sync::Arc::clone(&fail_read),
                    )),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
                *fail_read.lock().unwrap() = Some((
                    crate::storage::FileId::BlockMeta,
                    crate::storage::Operation::Read,
                ));
                assert!(matches!(
                    fault_chain.produce_hintsfile(105),
                    Err(super::ProduceHintsError::Storage(_))
                ));
            }
        }

        for flush_before_reset in [false, true] {
            let reset_shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let mut reset_chain = super::Chain::open_with_storage(
                network,
                Box::new(reset_shared),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let r1 = make_block(1, genesis, 501, vec![op_true(5_000_000_000)], Vec::new());
            reset_chain
                .extend(
                    crate::fixtures::headers_batch(&[r1.header]),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let c_r1 = decode_checked(&reset_chain, 1, &r1);
            reset_chain.connect_blocks(&c_r1, &[]).unwrap();
            if flush_before_reset {
                reset_chain.flush().unwrap();
            }
            let alt1 = make_block(1, genesis, 601, vec![op_true(5_000_000_000)], Vec::new());
            let alt2 = make_block(
                2,
                alt1.header,
                602,
                vec![op_true(5_000_000_000)],
                Vec::new(),
            );
            reset_chain
                .extend_on_locator(
                    crate::fixtures::headers_batch(&[alt1.header, alt2.header]),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .unwrap();
            assert_eq!(reset_chain.connected_height(), 0);
            assert_eq!(reset_chain.with_spent_bitset(|b| b.len()), Some(0));
            assert_eq!(reset_chain.produce_hintsfile(0).unwrap().stop_height(), 0);
        }

        {
            let mut untracked_mem = super::Chain::new_with_spent_bitset_tracking(network, false);
            assert_eq!(untracked_mem.with_spent_bitset(|b| b.len()), None);

            let fail_undo = std::sync::Arc::new(std::sync::Mutex::new(None));
            let untracked_shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let mut untracked_disk = super::Chain::open_with_storage_and_spent_bitset_tracking(
                network,
                Box::new(ToggleFailStorage::new(
                    untracked_shared,
                    std::sync::Arc::clone(&fail_undo),
                )),
                crate::fixtures::CLOCK,
                false,
            )
            .unwrap();
            assert_eq!(untracked_disk.with_spent_bitset(|b| b.len()), None);

            let mut tracked_disk = super::Chain::open_with_storage_and_spent_bitset_tracking(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    crate::storage::test_support::SimDisk::new(),
                )),
                crate::fixtures::CLOCK,
                true,
            )
            .unwrap();
            assert_eq!(tracked_disk.with_spent_bitset(|b| b.len()), Some(0));

            let b1 = make_block(1, genesis, 701, vec![op_true(5_000_000_000)], Vec::new());
            let b2 = make_block(2, b1.header, 702, vec![op_true(5_000_000_000)], Vec::new());
            let b3 = make_block(3, b2.header, 703, vec![op_true(5_000_000_000)], Vec::new());
            for chain in [&mut untracked_mem, &mut untracked_disk, &mut tracked_disk] {
                chain
                    .extend(
                        crate::fixtures::headers_batch(&[b1.header, b2.header, b3.header]),
                        crate::fixtures::CLOCK,
                    )
                    .unwrap();
                let c1 = decode_checked(chain, 1, &b1);
                let c2 = decode_checked(chain, 2, &b2);
                let c3 = decode_checked(chain, 3, &b3);
                chain.connect_blocks(&c1, &[&c2, &c3]).unwrap();
            }
            assert_eq!(untracked_mem.with_spent_bitset(|b| b.len()), None);
            assert_eq!(untracked_disk.with_spent_bitset(|b| b.len()), None);
            assert_eq!(tracked_disk.with_spent_bitset(|b| b.len()), Some(3));

            let expected_hints = tracked_disk.produce_hintsfile(3).unwrap();
            assert_eq!(untracked_mem.produce_hintsfile(3).unwrap(), expected_hints);
            assert_eq!(untracked_disk.produce_hintsfile(3).unwrap(), expected_hints);

            let alt1 = make_block(1, genesis, 801, vec![op_true(5_000_000_000)], Vec::new());
            let alt2 = make_block(
                2,
                alt1.header,
                802,
                vec![op_true(5_000_000_000)],
                Vec::new(),
            );
            let alt3 = make_block(
                3,
                alt2.header,
                803,
                vec![op_true(5_000_000_000)],
                Vec::new(),
            );
            let alt4 = make_block(
                4,
                alt3.header,
                804,
                vec![op_true(5_000_000_000)],
                Vec::new(),
            );

            *fail_undo.lock().unwrap() = Some((
                crate::storage::FileId::UndoSegment(0),
                crate::storage::Operation::Read,
            ));
            let reorg_to_genesis = untracked_disk
                .extend_on_locator(
                    crate::fixtures::headers_batch(&[
                        alt1.header,
                        alt2.header,
                        alt3.header,
                        alt4.header,
                    ]),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .unwrap();
            assert_eq!(
                reorg_to_genesis,
                Some(super::Extended::Reorged {
                    full: false,
                    fork_height: 0,
                })
            );
            assert_eq!(untracked_disk.connected_height(), 0);
            assert_eq!(untracked_disk.with_spent_bitset(|b| b.len()), None);

            *fail_undo.lock().unwrap() = None;
            let ca1 = decode_checked(&untracked_disk, 1, &alt1);
            let ca2 = decode_checked(&untracked_disk, 2, &alt2);
            untracked_disk.connect_blocks(&ca1, &[&ca2]).unwrap();
            untracked_disk.flush().unwrap();
            let ca3 = decode_checked(&untracked_disk, 3, &alt3);
            let ca4 = decode_checked(&untracked_disk, 4, &alt4);
            untracked_disk.connect_blocks(&ca3, &[&ca4]).unwrap();
            assert_eq!(untracked_disk.connected_height(), 4);
            assert_eq!(untracked_disk.with_spent_bitset(|b| b.len()), None);

            let fork3 = make_block(
                3,
                alt2.header,
                903,
                vec![op_true(5_000_000_000)],
                Vec::new(),
            );
            let fork4 = make_block(
                4,
                fork3.header,
                904,
                vec![op_true(5_000_000_000)],
                Vec::new(),
            );
            let fork5 = make_block(
                5,
                fork4.header,
                905,
                vec![op_true(5_000_000_000)],
                Vec::new(),
            );

            *fail_undo.lock().unwrap() = Some((
                crate::storage::FileId::UndoSegment(0),
                crate::storage::Operation::Read,
            ));
            let reorg_to_committed = untracked_disk
                .extend_on_locator(
                    crate::fixtures::headers_batch(&[fork3.header, fork4.header, fork5.header]),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .unwrap();
            assert_eq!(
                reorg_to_committed,
                Some(super::Extended::Reorged {
                    full: false,
                    fork_height: 2,
                })
            );
            assert_eq!(untracked_disk.connected_height(), 2);
            assert_eq!(untracked_disk.with_spent_bitset(|b| b.len()), None);

            *fail_undo.lock().unwrap() = None;
            let mut untracked_disk_reset =
                super::Chain::open_with_storage_and_spent_bitset_tracking(
                    network,
                    Box::new(crate::storage::test_support::SharedSimStorage::new(
                        crate::storage::test_support::SimDisk::new(),
                    )),
                    crate::fixtures::CLOCK,
                    false,
                )
                .unwrap();
            untracked_disk_reset
                .extend(
                    crate::fixtures::headers_batch(&[b1.header]),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let cr1 = decode_checked(&untracked_disk_reset, 1, &b1);
            untracked_disk_reset.connect_blocks(&cr1, &[]).unwrap();
            untracked_disk_reset.flush().unwrap();
            untracked_disk_reset
                .extend_on_locator(
                    crate::fixtures::headers_batch(&[alt1.header, alt2.header]),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .unwrap();
            assert_eq!(untracked_disk_reset.connected_height(), 0);
            assert_eq!(untracked_disk_reset.with_spent_bitset(|b| b.len()), None);
        }

        {
            let dummy_key = |byte: u8| {
                crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([byte; 32]),
                    vout: 0,
                })
                .unwrap()
            };
            let dummy_coin = |out_num: u64| {
                crate::utxo_forest::ForestCoin::new(
                    crate::transaction::Amount::from_satoshis(1).unwrap(),
                    crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
                    std::num::NonZeroU32::MIN,
                    false,
                    crate::utxo_forest::OutNum::new(out_num).unwrap(),
                )
            };
            let step = super::DisconnectStep {
                decoded: crate::utxo::DecodedBlockDisconnect {
                    block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
                    created: vec![dummy_key(1), dummy_key(2)],
                    spent: vec![(dummy_key(3), dummy_coin(4))],
                    overwritten: vec![(dummy_key(5), dummy_coin(6))],
                },
                prev_hash: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
                out_range: crate::swiftsync::BlockOutRange::new(
                    10,
                    std::num::NonZeroU32::new(3).unwrap(),
                )
                .unwrap(),
                block_work: crate::pow::Work::ZERO,
                tx_count: 1,
            };
            let disconnect = step.to_bitset_disconnect();
            assert_eq!(disconnect.out_range, step.out_range);
            assert_eq!(disconnect.expected_removed_unspent, 3);
            assert_eq!(
                disconnect.restored_out_nums,
                vec![
                    crate::utxo_forest::OutNum::new(4).unwrap(),
                    crate::utxo_forest::OutNum::new(6).unwrap(),
                ]
            );
        }

        let io = std::io::Error::other("read failed");
        let errors = [
            super::ProduceHintsError::HeightMismatch {
                requested: 1,
                connected: 2,
            },
            super::ProduceHintsError::Hintsfile(crate::swiftsync::HintsfileError::HeightTooLarge(
                99,
            )),
            super::ProduceHintsError::Storage(crate::storage::StorageError::from_io(
                crate::storage::FileId::BlockMeta,
                crate::storage::Operation::Read,
                &io,
            )),
            super::ProduceHintsError::CorruptBlockMeta,
        ];
        let strings: std::collections::BTreeSet<String> =
            errors.iter().map(ToString::to_string).collect();
        assert_eq!(strings.len(), errors.len());
        assert!(strings.iter().all(|s| !s.is_empty()));
    }

    #[test]
    fn migrate_v3_chain_replays_utxos_survives_every_crash_and_continues_syncing() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let op_true = |value: i64| crate::transaction::TxOut {
            value,
            script_pubkey: vec![0x51],
        };
        let op_return = || crate::transaction::TxOut {
            value: 0,
            script_pubkey: vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef],
        };
        let make_block =
            |height: usize,
             prev: crate::block::BlockHeader,
             nonce_tag: u32,
             coinbase_outputs: Vec<crate::transaction::TxOut>,
             extra_txs: Vec<crate::transaction::Transaction>| {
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
                let mut txids = Vec::with_capacity(1 + extra_txs.len());
                txids.push(coinbase.txid().to_byte_array());
                for tx in &extra_txs {
                    txids.push(tx.txid().to_byte_array());
                }
                let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                    version: crate::fixtures::HEADER_VERSION,
                    prev: prev.hash(),
                    merkle_root: crate::merkle::root(txids).hash,
                    time: prev.time + 1,
                    bits: genesis.bits,
                    nonce: 0,
                });
                crate::block::Block {
                    header,
                    transactions: Some(crate::block::Transactions {
                        first: coinbase,
                        rest: extra_txs,
                    }),
                }
            };
        let spend_tx = |inputs: Vec<(bitcoin_hashes::sha256d::Hash, u32)>,
                        outputs: Vec<crate::transaction::TxOut>| {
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
        };
        let decode_checked = |chain: &super::Chain, height: usize, block: &crate::block::Block| {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let pos = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(pos, &raw).unwrap()
        };
        let key = |txid: bitcoin_hashes::sha256d::Hash, vout: u32| {
            crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint { txid, vout })
                .unwrap()
        };

        let mut blocks = Vec::new();
        let mut prev = genesis;
        for height in 1..=101usize {
            let block = make_block(
                height,
                prev,
                height as u32,
                vec![op_true(5_000_000_000)],
                Vec::new(),
            );
            prev = block.header;
            blocks.push(block);
        }
        let cb1_txid = blocks[0].transactions.as_ref().unwrap().first.txid();
        let cb2_txid = blocks[1].transactions.as_ref().unwrap().first.txid();
        let cb3_txid = blocks[2].transactions.as_ref().unwrap().first.txid();
        let spend_102 = spend_tx(
            vec![(cb1_txid, 0)],
            vec![op_true(2_000_000_000), op_true(2_999_000_000)],
        );
        let spend_102_txid = spend_102.txid();
        let b102 = make_block(
            102,
            prev,
            102,
            vec![op_true(5_000_000_000)],
            vec![spend_102],
        );
        prev = b102.header;
        blocks.push(b102);

        let b103 = make_block(103, prev, 103, vec![op_return()], Vec::new());
        prev = b103.header;
        blocks.push(b103);

        let spend_104 = spend_tx(
            vec![(cb2_txid, 0), (spend_102_txid, 0)],
            vec![op_true(6_998_000_000)],
        );
        let spend_104_txid = spend_104.txid();
        let b104 = make_block(
            104,
            prev,
            104,
            vec![op_true(5_000_000_000)],
            vec![spend_104],
        );
        prev = b104.header;
        blocks.push(b104);

        let b105 = make_block(105, prev, 105, vec![op_true(5_000_000_000)], Vec::new());
        prev = b105.header;
        blocks.push(b105);

        let seed_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut seed_chain = super::Chain::open_with_storage(
            network,
            Box::new(seed_shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let headers: Vec<crate::block::BlockHeader> = blocks.iter().map(|b| b.header).collect();
        seed_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let mut reference_chain = super::Chain::new(network);
        reference_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        for (idx, block) in blocks.iter().enumerate() {
            let h = idx + 1;
            let checked = decode_checked(&seed_chain, h, block);
            seed_chain.connect_blocks(&checked, &[]).unwrap();
            let ref_checked = decode_checked(&reference_chain, h, block);
            reference_chain.connect_blocks(&ref_checked, &[]).unwrap();
        }
        seed_chain.flush().unwrap();
        let expected_tip = seed_chain.tip().hash();
        let expected_next_out_num = seed_chain.next_out_num();
        let expected_utxo_stats = reference_chain.utxo_stats().unwrap();
        assert_eq!(seed_chain.utxo_stats().unwrap(), expected_utxo_stats);
        drop(seed_chain);

        let mut v3_disk = seed_shared.disk().reboot();
        crate::storage::test_support::rewrite_sim_disk_undo_to_v2(&mut v3_disk, network);
        crate::storage::test_support::downgrade_sim_disk_to_v3(&mut v3_disk, network);

        let small_budget = std::num::NonZeroUsize::new(2048).unwrap();
        let migrate_shared = crate::storage::test_support::SharedSimStorage::new(v3_disk.clone());
        migrate_shared.disk().clear_trace();
        let mut events = Vec::new();
        let mut migrated = super::Chain::open_with_storage_work_min_nursery_and_progress(
            network,
            Box::new(migrate_shared.clone()),
            crate::fixtures::CLOCK,
            crate::pow::chain_work_min(network),
            small_budget,
            crate::script_pool::ScriptPool::single_thread(),
            &mut |event| {
                events.push(event);
                Ok::<(), std::convert::Infallible>(())
            },
        )
        .unwrap();
        assert_eq!(
            events.first(),
            Some(&crate::storage::MigrationEvent::Start {
                from: crate::storage::LEGACY_V3_FORMAT_VERSION,
                to: crate::storage::FORMAT_VERSION,
                headers: 105,
                blocks: 105,
            })
        );
        assert!(events.iter().any(|e| matches!(
            e,
            crate::storage::MigrationEvent::Replay {
                from: crate::storage::LEGACY_V3_FORMAT_VERSION,
                to: crate::storage::FORMAT_VERSION,
                blocks: 105,
                ..
            }
        )));
        assert_eq!(
            events.last(),
            Some(&crate::storage::MigrationEvent::Done {
                from: crate::storage::LEGACY_V3_FORMAT_VERSION,
                to: crate::storage::FORMAT_VERSION,
                headers: 105,
                blocks: 105,
            })
        );
        assert_eq!(migrated.connected_height(), 105);
        assert_eq!(migrated.tip().hash(), expected_tip);
        assert_eq!(migrated.next_out_num(), expected_next_out_num);
        assert_eq!(migrated.utxo_stats().unwrap(), expected_utxo_stats);
        assert_eq!(migrated.coin_out_num(key(cb1_txid, 0)), None);
        assert_eq!(migrated.coin_out_num(key(cb2_txid, 0)), None);
        assert_eq!(migrated.coin_out_num(key(spend_102_txid, 0)), None);
        assert!(migrated.coin_out_num(key(spend_102_txid, 1)).is_some());
        assert!(migrated.coin_out_num(key(spend_104_txid, 0)).is_some());
        assert!(migrated.coin_out_num(key(cb3_txid, 0)).is_some());

        let migrate_ops = migrate_shared.disk().ops().to_vec();
        assert!(!migrate_ops.is_empty());

        let spend_106 = spend_tx(
            vec![(cb3_txid, 0), (spend_104_txid, 0)],
            vec![op_true(11_997_000_000)],
        );
        let spend_106_txid = spend_106.txid();
        let b106 = make_block(
            106,
            prev,
            106,
            vec![op_true(5_000_000_000)],
            vec![spend_106],
        );
        migrated
            .extend(
                crate::fixtures::headers_batch(&[b106.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let checked_106 = decode_checked(&migrated, 106, &b106);
        migrated.connect_blocks(&checked_106, &[]).unwrap();
        migrated.flush().unwrap();
        assert_eq!(migrated.connected_height(), 106);
        assert_eq!(migrated.coin_out_num(key(cb3_txid, 0)), None);
        assert!(migrated.coin_out_num(key(spend_106_txid, 0)).is_some());

        let alt_104 = make_block(
            104,
            blocks[102].header,
            204,
            vec![op_true(5_000_000_000)],
            Vec::new(),
        );
        let alt_105 = make_block(
            105,
            alt_104.header,
            205,
            vec![op_true(5_000_000_000)],
            Vec::new(),
        );
        let alt_106 = make_block(
            106,
            alt_105.header,
            206,
            vec![op_true(5_000_000_000)],
            Vec::new(),
        );
        let alt_107 = make_block(
            107,
            alt_106.header,
            207,
            vec![op_true(5_000_000_000)],
            Vec::new(),
        );
        let reorged = migrated
            .extend_on_locator(
                crate::fixtures::headers_batch(&[
                    alt_104.header,
                    alt_105.header,
                    alt_106.header,
                    alt_107.header,
                ]),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            reorged,
            Some(super::Extended::Reorged {
                full: false,
                fork_height: 103,
            })
        );
        assert_eq!(migrated.connected_height(), 103);
        assert!(migrated.coin_out_num(key(cb2_txid, 0)).is_some());
        assert!(migrated.coin_out_num(key(spend_102_txid, 0)).is_some());
        assert_eq!(migrated.coin_out_num(key(spend_104_txid, 0)), None);
        drop(migrated);

        let reopened_post_migrate = migrate_shared.disk().reboot();
        let mut reopen_events = Vec::new();
        let reopened = super::Chain::open_with_storage_work_min_nursery_and_progress(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                reopened_post_migrate,
            )),
            crate::fixtures::CLOCK,
            crate::pow::chain_work_min(network),
            small_budget,
            crate::script_pool::ScriptPool::single_thread(),
            &mut |event| {
                reopen_events.push(event);
                Ok::<(), std::convert::Infallible>(())
            },
        )
        .unwrap();
        assert!(reopen_events.is_empty());
        assert_eq!(reopened.connected_height(), 103);

        let mut saw_recover = false;
        let mut recover_prefix: Option<usize> = None;
        let stride = (migrate_ops.len() / 25).max(1);
        let mut crash_indices: Vec<usize> = (0..=migrate_ops.len()).step_by(stride).collect();
        let tail_start = migrate_ops.len().saturating_sub(24);
        for idx in tail_start..=migrate_ops.len() {
            if !crash_indices.contains(&idx) {
                crash_indices.push(idx);
            }
        }
        for prefix_len in crash_indices {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                &v3_disk,
                &migrate_ops,
                prefix_len,
                None,
            );
            let mut crash_events = Vec::new();
            let recovered_shared = crate::storage::test_support::SharedSimStorage::new(crashed);
            let recovered = super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(recovered_shared.clone()),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| {
                    crash_events.push(event);
                    Ok::<(), std::convert::Infallible>(())
                },
            )
            .unwrap();
            if crash_events
                .iter()
                .any(|e| matches!(e, crate::storage::MigrationEvent::Recover { .. }))
            {
                saw_recover = true;
                recover_prefix.get_or_insert(prefix_len);
            }
            assert_eq!(recovered.connected_height(), 105);
            assert_eq!(recovered.tip().hash(), expected_tip);
            assert_eq!(recovered.next_out_num(), expected_next_out_num);
            assert_eq!(recovered.utxo_stats().unwrap(), expected_utxo_stats);
            assert!(recovered.coin_out_num(key(spend_104_txid, 0)).is_some());
            drop(recovered);

            let mut again_events = Vec::new();
            let again = super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    recovered_shared.disk().reboot(),
                )),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| {
                    again_events.push(event);
                    Ok::<(), std::convert::Infallible>(())
                },
            )
            .unwrap();
            assert!(again_events.is_empty());
            assert_eq!(again.connected_height(), 105);
        }
        assert!(saw_recover);

        assert_eq!(
            super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    v3_disk.clone(),
                )),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| match event {
                    crate::storage::MigrationEvent::Start { .. } => Err(1u8),
                    _ => Ok(()),
                },
            )
            .unwrap_err(),
            super::OpenProgressError::Progress(1u8)
        );
        assert_eq!(
            super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    v3_disk.clone(),
                )),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| match event {
                    crate::storage::MigrationEvent::Replay { .. } => Err(2u8),
                    _ => Ok(()),
                },
            )
            .unwrap_err(),
            super::OpenProgressError::Progress(2u8)
        );
        assert_eq!(
            super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    v3_disk.clone(),
                )),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| match event {
                    crate::storage::MigrationEvent::Done { .. } => Err(3u8),
                    _ => Ok(()),
                },
            )
            .unwrap_err(),
            super::OpenProgressError::Progress(3u8)
        );
        let recover_err_disk = crate::storage::test_support::SimDisk::apply_recorded_prefix(
            &v3_disk,
            &migrate_ops,
            recover_prefix.expect("recorded pending migration prefix"),
            None,
        );
        assert_eq!(
            super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    recover_err_disk,
                )),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| match event {
                    crate::storage::MigrationEvent::Recover { .. } => Err(4u8),
                    _ => Ok(()),
                },
            )
            .unwrap_err(),
            super::OpenProgressError::Progress(4u8)
        );

        let mut work_min_events = Vec::new();
        let high_work_min = crate::pow::Work::from_be_bytes([0xff; 32]);
        assert_eq!(
            super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    v3_disk.clone(),
                )),
                crate::fixtures::CLOCK,
                high_work_min,
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| match event {
                    crate::storage::MigrationEvent::Done { .. } => Err(5u8),
                    _ => Ok(()),
                },
            )
            .unwrap_err(),
            super::OpenProgressError::Progress(5u8)
        );
        let reset_shared = crate::storage::test_support::SharedSimStorage::new(v3_disk.clone());
        let reset_chain = super::Chain::open_with_storage_work_min_nursery_and_progress(
            network,
            Box::new(reset_shared.clone()),
            crate::fixtures::CLOCK,
            high_work_min,
            small_budget,
            crate::script_pool::ScriptPool::single_thread(),
            &mut |event| {
                work_min_events.push(event);
                Ok::<(), std::convert::Infallible>(())
            },
        )
        .unwrap();
        assert_eq!(reset_chain.connected_height(), 0);
        assert_eq!(reset_chain.tip().hash(), expected_tip);
        assert_eq!(
            work_min_events,
            vec![
                crate::storage::MigrationEvent::Start {
                    from: crate::storage::LEGACY_V3_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: 105,
                    blocks: 105,
                },
                crate::storage::MigrationEvent::Done {
                    from: crate::storage::LEGACY_V3_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: 105,
                    blocks: 0,
                },
            ]
        );
        drop(reset_chain);
        let reset_reopen = super::Chain::open_with_storage_work_min_and_nursery(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                reset_shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
            high_work_min,
            small_budget,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(reset_reopen.connected_height(), 0);

        let mut corrupt_block_v3 = v3_disk.clone();
        corrupt_block_v3.corrupt_bit(crate::storage::FileId::BlockSegment(0), 20, 0);
        let corrupt_err = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                corrupt_block_v3.clone(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap_err();
        assert_eq!(
            corrupt_err,
            crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::BlockData)
        );
        let mut corrupt_undo_v3 = v3_disk.clone();
        corrupt_undo_v3.corrupt_bit(crate::storage::FileId::UndoSegment(0), 10, 0);
        assert_eq!(
            super::Chain::open_with_storage(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    corrupt_undo_v3,
                )),
                crate::fixtures::CLOCK,
            )
            .unwrap_err(),
            crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::BlockData)
        );

        let op_return_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut op_return_chain = super::Chain::open_with_storage(
            network,
            Box::new(op_return_shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let op_ret_b1 = make_block(1, genesis, 1, vec![op_return()], Vec::new());
        let mut op_ret_headers = vec![op_ret_b1.header];
        for _ in 0..2_017 {
            let prev = *op_ret_headers.last().unwrap();
            op_ret_headers.push(crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: [0x21; 32],
                time: prev.time + 1,
                ..genesis
            }));
        }
        extend_all(&mut op_return_chain, &op_ret_headers);
        let op_ret_work = op_return_chain.tip().work();
        let checked_op_ret = decode_checked(&op_return_chain, 1, &op_ret_b1);
        op_return_chain
            .connect_blocks(&checked_op_ret, &[])
            .unwrap();
        op_return_chain.flush().unwrap();
        drop(op_return_chain);
        let mut op_ret_v3 = op_return_shared.disk().reboot();
        crate::storage::test_support::downgrade_sim_disk_to_v3(&mut op_ret_v3, network);
        for (tx_count_delta, out_count_delta) in [(1u32, 0u32), (0u32, 1u32)] {
            let mut bad_meta_v3 = op_ret_v3.clone();
            crate::storage::test_support::tamper_v3_block_meta_tail_counts(
                &mut bad_meta_v3,
                network,
                tx_count_delta,
                out_count_delta,
            );
            assert_eq!(
                super::Chain::open_with_storage(
                    network,
                    Box::new(crate::storage::test_support::SharedSimStorage::new(
                        bad_meta_v3,
                    )),
                    crate::fixtures::CLOCK,
                )
                .unwrap_err(),
                crate::storage::OpenError::Corrupt(crate::storage::CorruptReason::BlockData)
            );
        }
        let op_ret_migrated_shared = crate::storage::test_support::SharedSimStorage::new(op_ret_v3);
        let op_ret_migrated = super::Chain::open_with_storage_work_min_and_nursery(
            network,
            Box::new(op_ret_migrated_shared.clone()),
            crate::fixtures::CLOCK,
            op_ret_work,
            small_budget,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(op_ret_migrated.connected_height(), 1);
        assert_eq!(op_ret_migrated.utxo_stats().unwrap().txouts(), 0);
        drop(op_ret_migrated);
        let op_ret_reopened = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                op_ret_migrated_shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(op_ret_reopened.connected_height(), 1);
        assert_eq!(op_ret_reopened.utxo_stats().unwrap().txouts(), 0);
    }

    #[test]
    fn chain_snapshot_fields_and_ibd_tip_age_boundary() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let mut inner = super::ChainInner::new_with_config(
            network,
            crate::script_pool::ScriptPool::single_thread(),
        );
        let snap0 = inner.snapshot();
        assert_eq!(snap0.block_count(), 0);
        assert_eq!(snap0.best_block_hash(), genesis.hash());

        let mine_cb = |height: usize, prev: crate::block::BlockHeader| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0x51);
            let tx = crate::transaction::Transaction::new(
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
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x6a],
                }],
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: *tx.txid().as_byte_array(),
                time: prev.time + 1,
                ..genesis
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: tx,
                    rest: Vec::new(),
                }),
            }
        };
        let b1 = mine_cb(1, genesis);
        let b2 = mine_cb(2, b1.header);
        let b3 = mine_cb(3, b2.header);
        let step1 = super::ChainAccess::prepare_extend(
            &mut inner,
            crate::fixtures::headers_batch(&[b1.header, b2.header]),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert!(matches!(step1, super::ChainStep::Done(())));
        inner.work_min = super::ChainAccess::tip(&inner).work();

        let pos1 =
            super::ChainAccess::block_position(&inner, std::num::NonZeroUsize::new(1).unwrap())
                .unwrap();
        let positioned1 =
            crate::block::PositionedBlock::new(b1.clone(), super::Position::Block(pos1)).unwrap();
        let checked1 =
            crate::block::CheckedBlock::from_checked(pos1, positioned1.check().unwrap()).unwrap();
        inner.connect_blocks(&checked1, &[]).unwrap();

        let snap1 = inner.snapshot();
        assert_eq!(snap1.block_count(), 1);
        assert_eq!(snap1.best_block_hash(), b1.header.hash());
        let t1 = u64::from(b1.header.time);
        assert!(snap1.blockchain_info(t1).initial_block_download);

        let pos2 =
            super::ChainAccess::block_position(&inner, std::num::NonZeroUsize::new(2).unwrap())
                .unwrap();
        let positioned2 =
            crate::block::PositionedBlock::new(b2.clone(), super::Position::Block(pos2)).unwrap();
        let checked2 =
            crate::block::CheckedBlock::from_checked(pos2, positioned2.check().unwrap()).unwrap();
        inner.connect_blocks(&checked2, &[]).unwrap();
        let snap2 = inner.snapshot();
        assert_eq!(snap2.block_count(), 2);
        let t2 = u64::from(b2.header.time);
        assert!(
            !snap2
                .blockchain_info(t2 + super::IBD_TIP_AGE_SECONDS_MAX - 1)
                .initial_block_download
        );
        assert!(
            !snap2
                .blockchain_info(t2 + super::IBD_TIP_AGE_SECONDS_MAX)
                .initial_block_download
        );
        assert!(
            snap2
                .blockchain_info(t2 + super::IBD_TIP_AGE_SECONDS_MAX + 1)
                .initial_block_download
        );

        let step3 = super::ChainAccess::prepare_extend(
            &mut inner,
            crate::fixtures::headers_batch(&[b3.header]),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert!(matches!(step3, super::ChainStep::Done(())));
        let snap3 = inner.snapshot();
        let tips = snap3.chain_tips();
        let headers_only = tips.headers_only.unwrap();
        assert_eq!(headers_only.height, 3);
        assert_eq!(headers_only.branch_len.get(), 1);
        assert_eq!(headers_only.hash, b3.header.hash());
    }

    #[test]
    #[should_panic(expected = "unexpected header hash length")]
    fn header_hash_hasher_rejects_wrong_length_prefix() {
        use std::hash::{BuildHasher, Hasher};

        super::HeaderHashBuildHasher.build_hasher().write_usize(31);
    }

    #[test]
    fn migrate_v5_chain_keeps_blocks_and_reports_one_start_and_one_done() {
        let network = crate::chainparams::Network::Regtest;
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = super::Chain::open_with_storage(
            network,
            Box::new(storage.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let block_1 = make_regtest_block(1, network.genesis(), 1, vec![0x51], Vec::new());
        let block_2 = make_regtest_block(2, block_1.header, 2, vec![0x51], Vec::new());
        chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header, block_2.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let mut raw_block = Vec::new();
        crate::serialize::Encode::encode(&block_1, &mut raw_block);
        let position = chain.block_position(std::num::NonZeroUsize::MIN).unwrap();
        let checked = crate::block::CheckedBlock::decode_raw(position, &raw_block).unwrap();
        chain.connect_blocks(&checked, &[]).unwrap();
        chain.flush().unwrap();
        let expected_utxo_stats = chain.utxo_stats().unwrap();
        drop(chain);

        let mut v5_disk = storage.disk().reboot();
        crate::storage::test_support::rewrite_sim_disk_undo_to_v2(&mut v5_disk, network);
        crate::storage::test_support::downgrade_sim_disk_to_v5(&mut v5_disk, network);
        let open = |storage: &crate::storage::test_support::SharedSimStorage,
                    refused: Option<&crate::storage::MigrationEvent>| {
            let mut events = Vec::new();
            let opened = super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(storage.clone()),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                std::num::NonZeroUsize::new(2048).unwrap(),
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| {
                    let result = if refused == Some(&event) {
                        Err(())
                    } else {
                        Ok(())
                    };
                    events.push(event);
                    result
                },
            );
            (opened, events)
        };
        let start = crate::storage::MigrationEvent::Start {
            from: crate::storage::LEGACY_V5_FORMAT_VERSION,
            to: crate::storage::FORMAT_VERSION,
            headers: 2,
            blocks: 1,
        };
        let done = crate::storage::MigrationEvent::Done {
            from: crate::storage::LEGACY_V5_FORMAT_VERSION,
            to: crate::storage::FORMAT_VERSION,
            headers: 2,
            blocks: 1,
        };

        let storage = crate::storage::test_support::SharedSimStorage::new(v5_disk.clone());
        let (stopped, _) = open(&storage, Some(&start));
        assert_eq!(stopped.unwrap_err(), super::OpenProgressError::Progress(()));
        let superblock = crate::storage::FileId::Superblock;
        assert_eq!(
            storage.disk().reboot().durable_bytes(superblock),
            v5_disk.durable_bytes(superblock)
        );

        let (migrated, events) = open(&storage, None);
        let migrated = migrated.unwrap();
        assert_eq!(events, [start, done]);
        assert_eq!(migrated.connected_height(), 1);
        assert_eq!(migrated.tip().hash(), block_2.header.hash());
        assert_eq!(migrated.utxo_stats().unwrap(), expected_utxo_stats);
        drop(migrated);

        let reopened = crate::storage::test_support::SharedSimStorage::new(storage.disk().reboot());
        let (chain, events) = open(&reopened, None);
        assert_eq!(chain.unwrap().connected_height(), 1);
        assert!(events.is_empty());
    }

    #[test]
    fn migrate_v4_chain_keeps_utxos_survives_every_crash_and_continues_syncing() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let op_true = |value: i64| crate::transaction::TxOut {
            value,
            script_pubkey: vec![0x51],
        };
        let make_block =
            |height: usize,
             prev: crate::block::BlockHeader,
             nonce_tag: u32,
             coinbase_outputs: Vec<crate::transaction::TxOut>,
             extra_txs: Vec<crate::transaction::Transaction>| {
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
                let mut txids = Vec::with_capacity(1 + extra_txs.len());
                txids.push(coinbase.txid().to_byte_array());
                for tx in &extra_txs {
                    txids.push(tx.txid().to_byte_array());
                }
                let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                    version: crate::fixtures::HEADER_VERSION,
                    prev: prev.hash(),
                    merkle_root: crate::merkle::root(txids).hash,
                    time: prev.time + 1,
                    bits: genesis.bits,
                    nonce: 0,
                });
                crate::block::Block {
                    header,
                    transactions: Some(crate::block::Transactions {
                        first: coinbase,
                        rest: extra_txs,
                    }),
                }
            };
        let spend_tx = |inputs: Vec<(bitcoin_hashes::sha256d::Hash, u32)>,
                        outputs: Vec<crate::transaction::TxOut>| {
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
        };
        let decode_checked = |chain: &super::Chain, height: usize, block: &crate::block::Block| {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let pos = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(pos, &raw).unwrap()
        };
        let key = |txid: bitcoin_hashes::sha256d::Hash, vout: u32| {
            crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint { txid, vout })
                .unwrap()
        };

        let mut blocks = Vec::new();
        let mut prev = genesis;
        for height in 1..=101usize {
            let block = make_block(
                height,
                prev,
                height as u32,
                vec![op_true(5_000_000_000)],
                Vec::new(),
            );
            prev = block.header;
            blocks.push(block);
        }
        let cb1_txid = blocks[0].transactions.as_ref().unwrap().first.txid();
        let cb2_txid = blocks[1].transactions.as_ref().unwrap().first.txid();
        let spend_102 = spend_tx(
            vec![(cb1_txid, 0)],
            vec![op_true(2_000_000_000), op_true(2_999_000_000)],
        );
        let spend_102_txid = spend_102.txid();
        let b102 = make_block(
            102,
            prev,
            102,
            vec![op_true(5_000_000_000)],
            vec![spend_102],
        );
        prev = b102.header;
        blocks.push(b102);

        let b103 = make_block(103, prev, 103, vec![op_true(5_000_000_000)], Vec::new());
        prev = b103.header;
        blocks.push(b103);

        let spend_104 = spend_tx(
            vec![(cb2_txid, 0), (spend_102_txid, 0)],
            vec![op_true(6_998_000_000)],
        );
        let spend_104_txid = spend_104.txid();
        let b104 = make_block(
            104,
            prev,
            104,
            vec![op_true(5_000_000_000)],
            vec![spend_104],
        );
        prev = b104.header;
        blocks.push(b104);

        let b105 = make_block(105, prev, 105, vec![op_true(5_000_000_000)], Vec::new());
        prev = b105.header;
        blocks.push(b105);

        let seed_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let small_budget = std::num::NonZeroUsize::new(2048).unwrap();
        let mut seed_chain = super::Chain::open_with_storage_work_min_and_nursery(
            network,
            Box::new(seed_shared.clone()),
            crate::fixtures::CLOCK,
            crate::pow::chain_work_min(network),
            small_budget,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let headers: Vec<crate::block::BlockHeader> = blocks.iter().map(|b| b.header).collect();
        seed_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        for (idx, block) in blocks.iter().enumerate() {
            let h = idx + 1;
            let checked = decode_checked(&seed_chain, h, block);
            seed_chain.connect_blocks(&checked, &[]).unwrap();
        }
        seed_chain.flush().unwrap();
        let expected_tip = seed_chain.tip().hash();
        let expected_next_out_num = seed_chain.next_out_num();
        let expected_utxo_stats = seed_chain.utxo_stats().unwrap();
        drop(seed_chain);

        let mut v4_disk = seed_shared.disk().reboot();
        crate::storage::test_support::rewrite_sim_disk_undo_to_v2(&mut v4_disk, network);
        crate::storage::test_support::downgrade_sim_disk_to_v4(&mut v4_disk, network);
        let v4_sb_before = v4_disk
            .durable_bytes(crate::storage::FileId::Superblock)
            .to_vec();

        let migrate_shared = crate::storage::test_support::SharedSimStorage::new(v4_disk.clone());
        migrate_shared.disk().clear_trace();
        let mut events = Vec::new();
        let mut migrated = super::Chain::open_with_storage_work_min_nursery_and_progress(
            network,
            Box::new(migrate_shared.clone()),
            crate::fixtures::CLOCK,
            crate::pow::chain_work_min(network),
            small_budget,
            crate::script_pool::ScriptPool::single_thread(),
            &mut |event| {
                events.push(event);
                Ok::<(), std::convert::Infallible>(())
            },
        )
        .unwrap();
        assert_eq!(
            events,
            vec![
                crate::storage::MigrationEvent::Start {
                    from: crate::storage::LEGACY_V4_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: 105,
                    blocks: 105,
                },
                crate::storage::MigrationEvent::Done {
                    from: crate::storage::LEGACY_V4_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: 105,
                    blocks: 105,
                },
            ]
        );
        assert_eq!(migrated.connected_height(), 105);
        assert_eq!(migrated.tip().hash(), expected_tip);
        assert_eq!(migrated.next_out_num(), expected_next_out_num);
        assert_eq!(migrated.utxo_stats().unwrap(), expected_utxo_stats);
        assert!(migrated.coin_out_num(key(spend_104_txid, 0)).is_some());
        let migrate_ops = migrate_shared.disk().ops().to_vec();
        assert!(!migrate_ops.is_empty());

        let spend_106 = spend_tx(vec![(spend_104_txid, 0)], vec![op_true(6_997_000_000)]);
        let spend_106_txid = spend_106.txid();
        let b106 = make_block(
            106,
            prev,
            106,
            vec![op_true(5_000_000_000)],
            vec![spend_106],
        );
        migrated
            .extend(
                crate::fixtures::headers_batch(&[b106.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let checked_106 = decode_checked(&migrated, 106, &b106);
        migrated.connect_blocks(&checked_106, &[]).unwrap();
        migrated.flush().unwrap();
        assert_eq!(migrated.connected_height(), 106);
        assert!(migrated.coin_out_num(key(spend_104_txid, 0)).is_none());
        assert!(migrated.coin_out_num(key(spend_106_txid, 0)).is_some());
        drop(migrated);

        let mut reopen_events = Vec::new();
        let reopened = super::Chain::open_with_storage_work_min_nursery_and_progress(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                migrate_shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
            crate::pow::chain_work_min(network),
            small_budget,
            crate::script_pool::ScriptPool::single_thread(),
            &mut |event| {
                reopen_events.push(event);
                Ok::<(), std::convert::Infallible>(())
            },
        )
        .unwrap();
        assert!(reopen_events.is_empty());
        assert_eq!(reopened.connected_height(), 106);
        assert!(reopened.coin_out_num(key(spend_106_txid, 0)).is_some());
        drop(reopened);

        let mut saw_recover_v4 = false;
        let mut recover_prefix: Option<usize> = None;
        for prefix_len in 0..=migrate_ops.len() {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                &v4_disk,
                &migrate_ops,
                prefix_len,
                None,
            );
            let mut crash_events = Vec::new();
            let recovered_shared = crate::storage::test_support::SharedSimStorage::new(crashed);
            let recovered = super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(recovered_shared.clone()),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| {
                    crash_events.push(event);
                    Ok::<(), std::convert::Infallible>(())
                },
            )
            .unwrap();
            if crash_events.iter().any(|e| {
                *e == crate::storage::MigrationEvent::Recover {
                    from: crate::storage::LEGACY_V4_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: 105,
                    blocks: 105,
                }
            }) {
                saw_recover_v4 = true;
                recover_prefix.get_or_insert(prefix_len);
            }
            assert_eq!(recovered.connected_height(), 105);
            assert_eq!(recovered.tip().hash(), expected_tip);
            assert_eq!(recovered.next_out_num(), expected_next_out_num);
            assert_eq!(recovered.utxo_stats().unwrap(), expected_utxo_stats);
            assert!(recovered.coin_out_num(key(spend_104_txid, 0)).is_some());
            drop(recovered);

            let mut again_events = Vec::new();
            let again = super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    recovered_shared.disk().reboot(),
                )),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| {
                    again_events.push(event);
                    Ok::<(), std::convert::Infallible>(())
                },
            )
            .unwrap();
            assert!(again_events.is_empty());
            assert_eq!(again.connected_height(), 105);
        }
        assert!(saw_recover_v4);

        let start_err_shared = crate::storage::test_support::SharedSimStorage::new(v4_disk.clone());
        assert_eq!(
            super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(start_err_shared.clone()),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| match event {
                    crate::storage::MigrationEvent::Start { .. } => Err(1u8),
                    _ => Ok(()),
                },
            )
            .unwrap_err(),
            super::OpenProgressError::Progress(1u8)
        );
        assert_eq!(
            start_err_shared
                .disk()
                .reboot()
                .durable_bytes(crate::storage::FileId::Superblock),
            v4_sb_before.as_slice()
        );

        assert_eq!(
            super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    v4_disk.clone(),
                )),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| match event {
                    crate::storage::MigrationEvent::Done { .. } => Err(2u8),
                    _ => Ok(()),
                },
            )
            .unwrap_err(),
            super::OpenProgressError::Progress(2u8)
        );

        let recover_err_disk = crate::storage::test_support::SimDisk::apply_recorded_prefix(
            &v4_disk,
            &migrate_ops,
            recover_prefix.expect("recorded v4 pending migration prefix"),
            None,
        );
        assert_eq!(
            super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    recover_err_disk,
                )),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| match event {
                    crate::storage::MigrationEvent::Recover { .. } => Err(3u8),
                    _ => Ok(()),
                },
            )
            .unwrap_err(),
            super::OpenProgressError::Progress(3u8)
        );

        let mut corrupt_grid_v4 = v4_disk.clone();
        let grid_len = corrupt_grid_v4
            .durable_bytes(crate::storage::FileId::UtxoGrid)
            .len();
        assert!(grid_len > 100);
        corrupt_grid_v4.corrupt_bit(crate::storage::FileId::UtxoGrid, grid_len - 100, 0);
        let corrupt_grid_shared =
            crate::storage::test_support::SharedSimStorage::new(corrupt_grid_v4);
        let mut corrupt_events = Vec::new();
        assert_eq!(
            super::Chain::open_with_storage_work_min_nursery_and_progress(
                network,
                Box::new(corrupt_grid_shared.clone()),
                crate::fixtures::CLOCK,
                crate::pow::chain_work_min(network),
                small_budget,
                crate::script_pool::ScriptPool::single_thread(),
                &mut |event| {
                    corrupt_events.push(event);
                    Ok::<(), std::convert::Infallible>(())
                },
            )
            .unwrap_err(),
            super::OpenProgressError::Open(crate::storage::OpenError::Corrupt(
                crate::storage::CorruptReason::UtxoGrid
            ))
        );
        assert!(corrupt_events.is_empty());
        assert_eq!(
            corrupt_grid_shared
                .disk()
                .reboot()
                .durable_bytes(crate::storage::FileId::Superblock),
            v4_sb_before.as_slice()
        );

        let high_work_min = crate::pow::Work::from_be_bytes([0xff; 32]);
        let reset_shared = crate::storage::test_support::SharedSimStorage::new(v4_disk);
        let mut reset_events = Vec::new();
        let reset_chain = super::Chain::open_with_storage_work_min_nursery_and_progress(
            network,
            Box::new(reset_shared.clone()),
            crate::fixtures::CLOCK,
            high_work_min,
            small_budget,
            crate::script_pool::ScriptPool::single_thread(),
            &mut |event| {
                reset_events.push(event);
                Ok::<(), std::convert::Infallible>(())
            },
        )
        .unwrap();
        assert_eq!(reset_chain.connected_height(), 0);
        assert_eq!(reset_chain.tip().hash(), expected_tip);
        assert_eq!(
            reset_events,
            vec![
                crate::storage::MigrationEvent::Start {
                    from: crate::storage::LEGACY_V4_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: 105,
                    blocks: 105,
                },
                crate::storage::MigrationEvent::Done {
                    from: crate::storage::LEGACY_V4_FORMAT_VERSION,
                    to: crate::storage::FORMAT_VERSION,
                    headers: 105,
                    blocks: 105,
                },
            ]
        );
        drop(reset_chain);
        let reset_reopen = super::Chain::open_with_storage_work_min_and_nursery(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                reset_shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
            high_work_min,
            small_budget,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(reset_reopen.connected_height(), 0);
    }

    #[test]
    fn block_read_plan_checks_chain_state_and_verifies_stored_bytes() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let block_1 = make_regtest_block(1, genesis, 1, vec![0x51], Vec::new());
        let header_2 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: block_1.header.hash(),
            merkle_root: [0x22; 32],
            time: block_1.header.time + 1,
            ..genesis
        });
        let header_3 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: header_2.hash(),
            merkle_root: [0x33; 32],
            time: header_2.time + 1,
            ..genesis
        });
        let unknown = bitcoin_hashes::sha256d::Hash::from_byte_array([0xee; 32]);

        let mut mem_chain = super::Chain::new(regtest);
        mem_chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let mem_checked_1 = checked_block_in(&mem_chain, 1, &block_1);
        mem_chain.connect_blocks(&mem_checked_1, &[]).unwrap();
        let mem_genesis = mem_chain.block_read_plan(genesis.hash()).unwrap();
        assert_eq!(mem_genesis.info().height, 0);
        assert_eq!(
            mem_genesis.read_raw().unwrap(),
            regtest.genesis_block_bytes()
        );
        assert_eq!(
            mem_chain
                .block_read_plan(block_1.header.hash())
                .unwrap_err(),
            super::ReadStoredBlockError::NoDatadir
        );
        assert_eq!(
            mem_chain.block_read_plan(unknown).unwrap_err(),
            super::ReadStoredBlockError::NotFound
        );

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = super::Chain::open_with_storage(
            regtest,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header, header_2]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let checked_1 = checked_block_in(&chain, 1, &block_1);
        chain.connect_blocks(&checked_1, &[]).unwrap();

        let plan_1 = chain.block_read_plan(block_1.header.hash()).unwrap();
        let mut expected_raw = Vec::new();
        crate::serialize::Encode::encode(&block_1, &mut expected_raw);
        assert_eq!(
            plan_1.info(),
            chain.header_info(block_1.header.hash()).unwrap()
        );
        assert_eq!(plan_1.read_raw(), Ok(expected_raw));
        assert_eq!(
            chain.block_read_plan(header_2.hash()).unwrap_err(),
            super::ReadStoredBlockError::NotStored
        );
        assert_eq!(
            chain.block_read_plan(unknown).unwrap_err(),
            super::ReadStoredBlockError::NotFound
        );

        let step = chain
            .prepare_extend(
                crate::fixtures::headers_batch(&[header_3]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let super::ChainStep::Pending(token, commit) = step else {
            panic!("expected pending commit for persistent chain");
        };
        assert_eq!(
            chain
                .block_read_plan(genesis.hash())
                .unwrap()
                .read_raw()
                .unwrap(),
            regtest.genesis_block_bytes()
        );
        assert_eq!(
            chain.block_read_plan(block_1.header.hash()).unwrap_err(),
            super::ReadStoredBlockError::ReadFailed
        );
        assert_eq!(
            chain.block_read_plan(header_2.hash()).unwrap_err(),
            super::ReadStoredBlockError::NotStored
        );
        let completed = commit.run();
        chain.finish_header_commit(token, completed).unwrap();
        chain.flush().unwrap();

        let plan_before_corrupt = chain.block_read_plan(block_1.header.hash()).unwrap();
        {
            let mut disk = shared.disk();
            disk.durable_bytes_mut(crate::storage::FileId::BlockSegment(0))[0] ^= 0xff;
        }
        assert_eq!(
            plan_before_corrupt.read_raw(),
            Err(super::ReadStoredBlockError::ReadFailed)
        );
        assert_eq!(
            chain.read_raw_block(block_1.header.hash()),
            Err(super::ReadStoredBlockError::ReadFailed)
        );

        shared
            .disk()
            .durable_bytes_mut(crate::storage::FileId::BlockSegment(0))[0] ^= 0xff;
        assert!(plan_before_corrupt.read_raw().is_ok());
        let undo_len = 38;
        assert!(
            plan_before_corrupt
                .read_raw_and_spent(undo_len - 1)
                .unwrap()
                .is_none()
        );
        let (raw, spent) = plan_before_corrupt
            .read_raw_and_spent(undo_len)
            .unwrap()
            .unwrap();
        assert_eq!(Ok(raw), plan_before_corrupt.read_raw());
        assert!(spent.is_empty());
        for file in [
            crate::storage::FileId::BlockSegment(0),
            crate::storage::FileId::UndoSegment(0),
        ] {
            shared.disk().durable_bytes_mut(file)[0] ^= 0xff;
            assert_eq!(
                plan_before_corrupt
                    .read_raw_and_spent(undo_len)
                    .unwrap_err(),
                super::ReadStoredBlockError::ReadFailed
            );
            shared.disk().durable_bytes_mut(file)[0] ^= 0xff;
        }
        let mismatched_header_plan = super::BlockReadPlan {
            info: chain.header_info(genesis.hash()).unwrap(),
            source: plan_before_corrupt.source,
        };
        assert_eq!(
            mismatched_header_plan.read_raw(),
            Err(super::ReadStoredBlockError::ReadFailed)
        );
        assert_eq!(
            mismatched_header_plan
                .read_raw_and_spent(undo_len)
                .unwrap_err(),
            super::ReadStoredBlockError::ReadFailed
        );
    }

    #[test]
    fn work_at_tracks_cumulative_work_across_extensions_reorgs_and_restart() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let genesis_work = crate::pow::work(genesis.bits, network).unwrap();

        let mut chain = super::Chain::new(network);
        assert_eq!(chain.inner.borrow().work_at(0), genesis_work);
        assert_eq!(
            chain.header_info(genesis.hash()).unwrap().chain_work,
            genesis_work
        );

        let main_headers = crate::fixtures::headers_on_genesis(6);
        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&main_headers[..3]),
                crate::fixtures::CLOCK
            ),
            Ok(())
        );
        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&main_headers[3..]),
                crate::fixtures::CLOCK
            ),
            Ok(())
        );

        let expected_works = |headers: &[crate::block::BlockHeader]| {
            let mut works = Vec::with_capacity(headers.len() + 1);
            let mut cumulative = genesis_work;
            works.push(cumulative);
            for header in headers {
                cumulative =
                    cumulative.saturating_add(crate::pow::work(header.bits, network).unwrap());
                works.push(cumulative);
            }
            works
        };

        let main_expected = expected_works(&main_headers);
        assert_eq!(
            chain.inner.borrow().below_tip_work.len(),
            main_headers.len()
        );
        for (height, &expected) in main_expected.iter().enumerate() {
            let hash = {
                let inner = chain.inner.borrow();
                assert_eq!(inner.work_at(height), expected);
                inner.header_at(height).hash()
            };
            assert_eq!(chain.header_info(hash).unwrap().chain_work, expected);
        }

        let fork_height = 2;
        let fork_tail = crate::fixtures::branch_on(&main_headers[fork_height - 1], 6);
        let full_fork: Vec<_> = main_headers[..fork_height]
            .iter()
            .chain(fork_tail.iter())
            .copied()
            .collect();
        assert_eq!(
            on_locator(&mut chain, &fork_tail),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height,
            })
        );
        let fork_expected = expected_works(&full_fork);
        assert_eq!(chain.inner.borrow().below_tip_work.len(), full_fork.len());
        for (height, &expected) in fork_expected.iter().enumerate() {
            let hash = {
                let inner = chain.inner.borrow();
                assert_eq!(inner.work_at(height), expected);
                inner.header_at(height).hash()
            };
            assert_eq!(chain.header_info(hash).unwrap().chain_work, expected);
        }

        let genesis_fork = crate::fixtures::branch_on(&genesis, full_fork.len() + 2);
        assert_eq!(
            on_locator(&mut chain, &genesis_fork),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height: 0,
            })
        );
        let genesis_fork_expected = expected_works(&genesis_fork);
        assert_eq!(
            chain.inner.borrow().below_tip_work.len(),
            genesis_fork.len()
        );
        for (height, &expected) in genesis_fork_expected.iter().enumerate() {
            let hash = {
                let inner = chain.inner.borrow();
                assert_eq!(inner.work_at(height), expected);
                inner.header_at(height).hash()
            };
            assert_eq!(chain.header_info(hash).unwrap().chain_work, expected);
        }

        let above_tip_work = chain.tip().work().saturating_add(genesis_work);
        assert_eq!(chain.restart_if_below(above_tip_work), Ok(()));
        assert!(chain.inner.borrow().below_tip_work.is_empty());
        assert_eq!(chain.inner.borrow().work_at(0), genesis_work);
        assert_eq!(
            chain.header_info(genesis.hash()).unwrap().chain_work,
            genesis_work
        );

        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&main_headers[..4]),
                crate::fixtures::CLOCK
            ),
            Ok(())
        );
        let restarted_expected = expected_works(&main_headers[..4]);
        assert_eq!(chain.inner.borrow().below_tip_work.len(), 4);
        for (height, &expected) in restarted_expected.iter().enumerate() {
            let hash = {
                let inner = chain.inner.borrow();
                assert_eq!(inner.work_at(height), expected);
                inner.header_at(height).hash()
            };
            assert_eq!(chain.header_info(hash).unwrap().chain_work, expected);
        }

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut persisted = super::Chain::open_with_storage(
            network,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(
            persisted.extend(
                crate::fixtures::headers_batch(&main_headers[..4]),
                crate::fixtures::CLOCK
            ),
            Ok(())
        );
        let reopened = super::Chain::open_with_storage(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        assert_eq!(reopened.inner.borrow().below_tip_work.len(), 4);
        for (height, &expected) in restarted_expected.iter().enumerate() {
            let hash = {
                let inner = reopened.inner.borrow();
                assert_eq!(inner.work_at(height), expected);
                inner.header_at(height).hash()
            };
            assert_eq!(reopened.header_info(hash).unwrap().chain_work, expected);
        }

        let above_persisted_work = persisted.tip().work().saturating_add(genesis_work);
        assert_eq!(persisted.restart_if_below(above_persisted_work), Ok(()));
        assert!(persisted.inner.borrow().below_tip_work.is_empty());
        assert_eq!(persisted.inner.borrow().work_at(0), genesis_work);
        assert_eq!(
            persisted.header_info(genesis.hash()).unwrap().chain_work,
            genesis_work
        );
    }

    #[test]
    fn header_hash_hasher_reads_first_eight_bytes_little_endian() {
        use std::hash::{BuildHasher, Hasher};

        let builder = super::HeaderHashBuildHasher;
        let mut hasher = builder.build_hasher();
        assert_eq!(hasher.finish(), 0);
        hasher.write_usize(32);
        assert_eq!(hasher.finish(), 0);

        let mut bytes_a = [0u8; 32];
        bytes_a[..8].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        let hash_a = bitcoin_hashes::sha256d::Hash::from_byte_array(bytes_a);
        let expected_a = u64::from_le_bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        assert_eq!(builder.hash_one(hash_a), expected_a);
        bytes_a[31] = 1;
        let collision = bitcoin_hashes::sha256d::Hash::from_byte_array(bytes_a);
        assert_eq!(builder.hash_one(collision), expected_a);

        let mut bytes_b = [0u8; 32];
        bytes_b[..8].copy_from_slice(&[0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01]);
        let hash_b = bitcoin_hashes::sha256d::Hash::from_byte_array(bytes_b);
        let expected_b = u64::from_le_bytes([0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01]);
        assert_eq!(builder.hash_one(hash_b), expected_b);
        assert_ne!(expected_a, expected_b);

        let mut map = std::collections::HashMap::with_hasher(builder);
        assert_eq!(map.insert(hash_a, 10), None);
        assert_eq!(map.insert(hash_b, 20), None);
        assert_eq!(map.get(&collision), None);
        assert_eq!(map.insert(collision, 30), None);
        assert_eq!(map.get(&hash_a), Some(&10));
        assert_eq!(map.get(&collision), Some(&30));
        assert_eq!(map.get(&hash_b), Some(&20));
        let absent = bitcoin_hashes::sha256d::Hash::from_byte_array([0x5a; 32]);
        assert_eq!(map.get(&absent), None);
    }

    #[test]
    fn extend_store_reuses_hashes_across_tip_reorg_and_reload() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let genesis_hash = genesis.hash();
        let headers = crate::fixtures::headers_on_genesis(6);

        let mut chain = super::Chain::with_work_min(regtest, crate::pow::Work::ZERO);
        chain
            .extend(
                crate::fixtures::headers_batch(&headers[..1]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        assert_eq!(chain.inner.borrow().header_height(genesis_hash), Some(0));
        assert_eq!(
            chain.inner.borrow().header_height(headers[0].hash()),
            Some(1)
        );

        chain
            .extend(
                crate::fixtures::headers_batch(&headers[1..]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        for (index, header) in headers.iter().enumerate() {
            assert_eq!(
                chain.inner.borrow().header_height(header.hash()),
                Some(index + 1)
            );
        }

        let main_headers = crate::fixtures::headers_on_genesis(2_005);
        let branch = crate::fixtures::branch_on(&main_headers[1], 2_006);
        let mut alt_chain = Vec::with_capacity(2 + branch.len());
        alt_chain.extend_from_slice(&main_headers[..2]);
        alt_chain.extend_from_slice(&branch);
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut stored = super::Chain::open_with_storage_work_min(
            regtest,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
            crate::pow::Work::ZERO,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        extend_all(&mut stored, &main_headers);

        let first_branch_step = stored
            .extend_on_locator(
                crate::fixtures::headers_batch(&alt_chain[..2_000]),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        let Some(super::Extended::Branch(pending_branch)) = first_branch_step else {
            panic!("expected branch state, got {first_branch_step:?}");
        };
        let reorg_step = stored
            .extend_branch(
                pending_branch,
                crate::fixtures::headers_batch(&alt_chain[2_000..]),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorg_step,
            super::Extended::Reorged { fork_height: 2, .. }
        ));
        assert_eq!(stored.tip().height(), 2_008);
        assert_eq!(stored.tip().hash(), branch.last().unwrap().hash());
        assert_eq!(stored.inner.borrow().header_height(genesis_hash), Some(0));
        assert_eq!(
            stored.inner.borrow().header_height(main_headers[0].hash()),
            Some(1)
        );
        assert_eq!(
            stored.inner.borrow().header_height(main_headers[1].hash()),
            Some(2)
        );
        assert_eq!(
            stored.inner.borrow().header_height(main_headers[2].hash()),
            None
        );
        assert_eq!(
            stored
                .inner
                .borrow()
                .header_height(main_headers.last().unwrap().hash()),
            None
        );
        for check_index in [0, 1, 1_999, 2_000, 2_001, 2_005] {
            assert_eq!(
                stored
                    .inner
                    .borrow()
                    .header_height(branch[check_index].hash()),
                Some(check_index + 3)
            );
        }
        stored.flush().unwrap();
        drop(stored);

        let reopened = super::Chain::open_with_storage_work_min(
            regtest,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
            crate::pow::Work::ZERO,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(reopened.tip().height(), 2_008);
        assert_eq!(reopened.tip().hash(), branch.last().unwrap().hash());
        assert_eq!(reopened.inner.borrow().header_height(genesis_hash), Some(0));
        assert_eq!(
            reopened
                .inner
                .borrow()
                .header_height(main_headers[1].hash()),
            Some(2)
        );
        for check_index in [0, 1, 1_999, 2_000, 2_001, 2_005] {
            assert_eq!(
                reopened
                    .inner
                    .borrow()
                    .header_height(branch[check_index].hash()),
                Some(check_index + 3)
            );
        }
        assert_eq!(
            reopened
                .inner
                .borrow()
                .bip30_check(std::num::NonZeroUsize::new(1).unwrap()),
            crate::utxo::Bip30Check::SkipPostBip34
        );

        let mainnet = crate::chainparams::Network::Mainnet;
        let mainnet_block_1_hex = concat!(
            "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000",
            "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e",
            "61bc6649ffff001d01e36299",
            "01",
            "01000000010000000000000000000000000000000000000000000000000000000000000000",
            "ffffffff0704ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a",
            "2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781",
            "e62294721166bf621e73a82cbf2342c858eeac00000000",
        );
        let mainnet_block_1 = crate::fixtures::block(mainnet_block_1_hex);
        let mut mainnet_chain = super::Chain::new(mainnet);
        mainnet_chain
            .extend(
                crate::fixtures::headers_batch(&[mainnet_block_1.header]),
                u64::from(mainnet_block_1.header.time),
            )
            .unwrap();
        assert_eq!(
            mainnet_chain
                .inner
                .borrow()
                .bip30_check(std::num::NonZeroUsize::new(1).unwrap()),
            crate::utxo::Bip30Check::Enforce
        );
    }

    #[test]
    fn maybe_compact_batches_fsyncs_off_header_store_lock_and_recovers_on_error() {
        #[derive(Debug, PartialEq, Eq)]
        enum Phase {
            Waiting,
            Arrived,
            Released,
        }

        #[derive(Debug)]
        struct PauseGate {
            state: std::sync::Mutex<Phase>,
            cond: std::sync::Condvar,
        }

        impl PauseGate {
            fn new() -> PauseGate {
                PauseGate {
                    state: std::sync::Mutex::new(Phase::Waiting),
                    cond: std::sync::Condvar::new(),
                }
            }

            fn wait_for(&self, phase: Phase) {
                let (state, _) = self
                    .cond
                    .wait_timeout_while(
                        self.state.lock().unwrap(),
                        std::time::Duration::from_secs(30),
                        |state| *state != phase,
                    )
                    .unwrap();
                assert_eq!(*state, phase, "compaction gate timed out");
            }

            fn transition(&self, from: Phase, to: Phase) {
                let mut state = self.state.lock().unwrap();
                assert_eq!(*state, from);
                *state = to;
                self.cond.notify_all();
            }

            fn arrive_and_wait(&self) {
                self.transition(Phase::Waiting, Phase::Arrived);
                self.wait_for(Phase::Released);
            }
        }

        #[derive(Clone, Debug)]
        struct GatedUtxoGridStorage {
            inner: Box<crate::storage::test_support::SharedSimStorage>,
            write_gate: std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<PauseGate>>>>,
            sync_gate: std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<PauseGate>>>>,
        }

        impl crate::storage::Storage for GatedUtxoGridStorage {
            fn read_sectors(
                &self,
                file: crate::storage::FileId,
                start_sector: u64,
                out: &mut [crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                assert_eq!(file, crate::storage::FileId::UtxoGrid);
                self.inner.read_sectors(file, start_sector, out)
            }

            fn write_sectors(
                &mut self,
                file: crate::storage::FileId,
                start_sector: u64,
                data: &[crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                assert_eq!(file, crate::storage::FileId::UtxoGrid);
                let gate = self.write_gate.lock().unwrap().take();
                if let Some(gate) = gate {
                    gate.arrive_and_wait();
                }
                self.inner.write_sectors(file, start_sector, data)
            }

            fn sync(
                &mut self,
                file: crate::storage::FileId,
            ) -> Result<(), crate::storage::StorageError> {
                assert_eq!(file, crate::storage::FileId::UtxoGrid);
                let gate = self.sync_gate.lock().unwrap().take();
                if let Some(gate) = gate {
                    gate.arrive_and_wait();
                }
                self.inner.sync(file)
            }

            fn truncate_sectors(
                &mut self,
                file: crate::storage::FileId,
                sector_count: u64,
            ) -> Result<(), crate::storage::StorageError> {
                assert_eq!(file, crate::storage::FileId::UtxoGrid);
                self.inner.truncate_sectors(file, sector_count)
            }

            fn file_bytes(
                &self,
                file: crate::storage::FileId,
            ) -> Result<u64, crate::storage::StorageError> {
                assert_eq!(file, crate::storage::FileId::UtxoGrid);
                self.inner.file_bytes(file)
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
                self.inner.block_sector_reader()
            }

            fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
                self.inner.index_sector_reader()
            }
        }

        #[derive(Clone, Debug)]
        struct GatedCompactionStorage {
            inner: crate::storage::test_support::SharedSimStorage,
            write_gate: std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<PauseGate>>>>,
            sync_gate: std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<PauseGate>>>>,
            fail_superblock_write: std::sync::Arc<std::sync::atomic::AtomicBool>,
        }

        impl GatedCompactionStorage {
            fn new(
                inner: crate::storage::test_support::SharedSimStorage,
            ) -> GatedCompactionStorage {
                GatedCompactionStorage {
                    inner,
                    write_gate: std::sync::Arc::new(std::sync::Mutex::new(None)),
                    sync_gate: std::sync::Arc::new(std::sync::Mutex::new(None)),
                    fail_superblock_write: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
                        false,
                    )),
                }
            }
        }

        impl crate::storage::Storage for GatedCompactionStorage {
            fn sector_reader(
                &self,
                file: crate::storage::FileId,
            ) -> Option<std::sync::Arc<dyn crate::storage::SectorReader>> {
                self.inner.sector_reader(file)
            }

            fn segment_reader(&self) -> Option<Box<dyn crate::storage::SegmentReader>> {
                self.inner.segment_reader()
            }

            fn index_storage(
                &self,
                name: crate::index::IndexName,
            ) -> Option<Box<dyn crate::storage::Storage>> {
                self.inner.index_storage(name)
            }

            fn utxo_grid_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
                Some(Box::new(GatedUtxoGridStorage {
                    inner: Box::new(self.inner.clone()),
                    write_gate: std::sync::Arc::clone(&self.write_gate),
                    sync_gate: std::sync::Arc::clone(&self.sync_gate),
                }))
            }

            fn read_sectors(
                &self,
                file: crate::storage::FileId,
                start_sector: u64,
                out: &mut [crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                self.inner.read_sectors(file, start_sector, out)
            }

            fn write_sectors(
                &mut self,
                file: crate::storage::FileId,
                start_sector: u64,
                data: &[crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                if file == crate::storage::FileId::Superblock
                    && self
                        .fail_superblock_write
                        .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return Err(crate::storage::StorageError::from_io(
                        file,
                        crate::storage::Operation::Write,
                        &std::io::Error::other("injected superblock write error"),
                    ));
                }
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

        let network = crate::chainparams::Network::Regtest;
        let make_block = |height: usize, prev: crate::block::BlockHeader, tag: u32| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&tag.to_le_bytes());
            let mut outputs = Vec::new();
            for index in 0..4u32 {
                outputs.push(crate::transaction::TxOut {
                    value: 1_000 + i64::from(index),
                    script_pubkey: vec![0x51; 40],
                });
            }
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
                outputs,
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash,
                time: prev.time + 1,
                ..network.genesis()
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            }
        };

        let mut blocks = Vec::new();
        let mut prev = network.genesis();
        for height in 1..=8usize {
            let block = make_block(height, prev, height as u32);
            prev = block.header;
            blocks.push(block);
        }
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let gated = GatedCompactionStorage::new(shared.clone());
        let mut chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(gated.clone()),
            crate::fixtures::CLOCK,
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                u64::from(headers.last().unwrap().time),
            )
            .unwrap();
        for (index, block) in blocks.iter().enumerate() {
            let height = index + 1;
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            let checked = crate::block::CheckedBlock::decode_raw(position, &raw).unwrap();
            let _ = chain
                .inner
                .borrow_mut()
                .connect_blocks(&checked, &[])
                .unwrap();
            chain.inner.borrow_mut().checkpoint_utxo().unwrap();
        }
        let mut inner = std::rc::Rc::into_inner(chain.inner).unwrap().into_inner();
        assert_eq!(inner.utxo.height(), 8);
        assert_eq!(inner.utxo.coins_count(), 32);

        let cascade_cfg = crate::utxo_forest::ForestConfig {
            nursery_bytes_budget: 1024 * 1024,
            flush_bytes_max: 32 * 1024 * 1024,
            compaction_bytes_max: 128 * 1024 * 1024,
            target_table_bytes: 1024,
            l0_tables_max: 2,
            l1_bytes_max: 512,
            level_size_multiplier: 2,
        };
        inner
            .utxo
            .forest_mut()
            .unwrap()
            .set_config_for_test(cascade_cfg);
        assert_eq!(inner.utxo.forest().unwrap().needs_compaction(), Some(0));

        let pre_compact_disk = shared.disk().reboot();

        let write_gate = std::sync::Arc::new(PauseGate::new());
        let sync_gate = std::sync::Arc::new(PauseGate::new());
        *gated.write_gate.lock().unwrap() = Some(std::sync::Arc::clone(&write_gate));
        *gated.sync_gate.lock().unwrap() = Some(std::sync::Arc::clone(&sync_gate));
        let store_arc = match &inner.store {
            super::StoreState::Persistent(store) => std::sync::Arc::clone(store),
            super::StoreState::Memory | super::StoreState::CommitInFlight => {
                panic!("expected persistent store")
            }
        };

        shared.disk().clear_trace();
        let compact_handle = std::thread::spawn(move || {
            let result = inner.maybe_compact();
            (inner, result)
        });

        write_gate.wait_for(Phase::Arrived);
        assert!(
            store_arc.store.try_lock().is_ok(),
            "HeaderStore mutex must not be held during UtxoGrid compaction writes"
        );
        write_gate.transition(Phase::Arrived, Phase::Released);

        sync_gate.wait_for(Phase::Arrived);
        assert!(
            store_arc.store.try_lock().is_ok(),
            "HeaderStore mutex must not be held during UtxoGrid compaction sync"
        );
        sync_gate.transition(Phase::Arrived, Phase::Released);

        let (inner, compact_result) = compact_handle.join().unwrap();
        compact_result.unwrap();
        assert_eq!(inner.utxo.forest().unwrap().needs_compaction(), None);

        let ops = shared.disk().ops().to_vec();
        let utxo_grid_syncs = ops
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
        let superblock_syncs = ops
            .iter()
            .filter(|op| {
                matches!(
                    op,
                    crate::storage::test_support::RecordedOp::Sync {
                        file: crate::storage::FileId::Superblock
                    }
                )
            })
            .count();
        let total_syncs = ops
            .iter()
            .filter(|op| matches!(op, crate::storage::test_support::RecordedOp::Sync { .. }))
            .count();
        assert_eq!(utxo_grid_syncs, 1);
        assert_eq!(superblock_syncs, 1);
        assert_eq!(total_syncs, 2);
        drop(inner);

        let reopened_ok = super::Chain::open_with_storage_work_min(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
            crate::pow::Work::ZERO,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(reopened_ok.tip().height(), 8);
        assert_eq!(reopened_ok.inner.borrow().utxo.coins_count(), 32);

        let crash_shared = crate::storage::test_support::SharedSimStorage::new(pre_compact_disk);
        let mut crash_inner = super::ChainInner::open_with_storage_work_min_and_nursery(
            network,
            Box::new(crash_shared.clone()),
            crate::fixtures::CLOCK,
            crate::pow::Work::ZERO,
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
            crate::script_pool::ScriptPool::single_thread(),
            &mut |_| Ok::<(), ()>(()),
        )
        .unwrap();
        crash_inner
            .utxo
            .forest_mut()
            .unwrap()
            .set_config_for_test(cascade_cfg);
        let utxo_sync_op_index = ops
            .iter()
            .position(|op| {
                matches!(
                    op,
                    crate::storage::test_support::RecordedOp::Sync {
                        file: crate::storage::FileId::UtxoGrid
                    }
                )
            })
            .unwrap();
        crash_shared.disk().clear_trace();
        crash_shared
            .disk()
            .set_fail_at(utxo_sync_op_index, std::io::ErrorKind::Other);
        assert!(crash_inner.maybe_compact().is_err());
        crash_shared.disk().clear_fail();
        drop(crash_inner);

        let recovered = super::Chain::open_with_storage_work_min(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                crash_shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
            crate::pow::Work::ZERO,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(recovered.tip().height(), 8);
        assert_eq!(recovered.inner.borrow().utxo.coins_count(), 32);

        let sb_crash_shared =
            crate::storage::test_support::SharedSimStorage::new(crash_shared.disk().reboot());
        let sb_crash_gated = GatedCompactionStorage::new(sb_crash_shared.clone());
        let mut sb_crash_inner = super::ChainInner::open_with_storage_work_min_and_nursery(
            network,
            Box::new(sb_crash_gated.clone()),
            crate::fixtures::CLOCK,
            crate::pow::Work::ZERO,
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
            crate::script_pool::ScriptPool::single_thread(),
            &mut |_| Ok::<(), ()>(()),
        )
        .unwrap();
        sb_crash_inner
            .utxo
            .forest_mut()
            .unwrap()
            .set_config_for_test(cascade_cfg);
        sb_crash_gated
            .fail_superblock_write
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(sb_crash_inner.maybe_compact().is_err());
        assert!(sb_crash_inner.utxo.forest_mut().unwrap().needs_recovery());
        sb_crash_gated
            .fail_superblock_write
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(sb_crash_inner.maybe_compact().is_err());
        drop(sb_crash_inner);

        let sb_recovered = super::Chain::open_with_storage_work_min(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                sb_crash_shared.disk().reboot(),
            )),
            crate::fixtures::CLOCK,
            crate::pow::Work::ZERO,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(sb_recovered.tip().height(), 8);
        assert_eq!(sb_recovered.inner.borrow().utxo.coins_count(), 32);
    }

    type ReleaseUtxoRead = std::sync::mpsc::SyncSender<()>;
    const UTXO_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    const UTXO_READ_ERROR: crate::storage::StorageError = crate::storage::StorageError::Io {
        file: crate::storage::FileId::UtxoGrid,
        operation: crate::storage::Operation::Read,
        kind: std::io::ErrorKind::InvalidData,
        os_code: None,
    };

    #[derive(Debug, Default)]
    struct BlockingUtxoGate {
        pending: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<ReleaseUtxoRead>>>,
        reader_requests: std::sync::atomic::AtomicUsize,
        reads: std::sync::atomic::AtomicUsize,
        fails_next: std::sync::atomic::AtomicBool,
    }

    impl BlockingUtxoGate {
        fn arm(&self) -> std::sync::mpsc::Receiver<ReleaseUtxoRead> {
            let (entered, wait) = std::sync::mpsc::sync_channel(1);
            assert!(self.pending.lock().unwrap().replace(entered).is_none());
            wait
        }

        fn on_read(&self) {
            let entered = self.pending.lock().unwrap().take();
            if let Some(entered) = entered {
                let (release, wait) = std::sync::mpsc::sync_channel(1);
                entered.send(release).unwrap();
                wait.recv_timeout(UTXO_READ_TIMEOUT)
                    .expect("UTXO read was never released");
            }
        }
    }

    #[derive(Clone, Debug)]
    struct BlockingUtxoSectorReader {
        inner: crate::storage::test_support::SharedSimStorage,
        gate: std::sync::Arc<BlockingUtxoGate>,
    }

    impl crate::storage::SectorReader for BlockingUtxoSectorReader {
        fn read_sectors(
            &self,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.gate.on_read();
            self.gate
                .reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self
                .gate
                .fails_next
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(UTXO_READ_ERROR);
            }
            crate::storage::Storage::read_sectors(
                &self.inner,
                crate::storage::FileId::UtxoGrid,
                start_sector,
                out,
            )
        }
    }

    #[derive(Clone, Debug)]
    struct BlockingUtxoSectorStorage {
        inner: crate::storage::test_support::SharedSimStorage,
        gate: std::sync::Arc<BlockingUtxoGate>,
        provide_sector_reader: bool,
    }

    impl crate::storage::Storage for BlockingUtxoSectorStorage {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            crate::storage::Storage::read_sectors(&self.inner, file, start_sector, out)
        }

        fn sector_reader(
            &self,
            file: crate::storage::FileId,
        ) -> Option<std::sync::Arc<dyn crate::storage::SectorReader>> {
            if !self.provide_sector_reader {
                return None;
            }
            match file {
                crate::storage::FileId::UtxoGrid => {
                    self.gate
                        .reader_requests
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Some(std::sync::Arc::new(BlockingUtxoSectorReader {
                        inner: self.inner.clone(),
                        gate: std::sync::Arc::clone(&self.gate),
                    }))
                }
                _ => None,
            }
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            crate::storage::Storage::write_sectors(&mut self.inner, file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            crate::storage::Storage::sync(&mut self.inner, file)
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            crate::storage::Storage::truncate_sectors(&mut self.inner, file, sector_count)
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            crate::storage::Storage::file_bytes(&self.inner, file)
        }

        fn remove_segments_above(
            &mut self,
            kind: crate::storage::SegmentKind,
            max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            crate::storage::Storage::remove_segments_above(&mut self.inner, kind, max_segment)
        }

        fn remove_segments_below(
            &mut self,
            kind: crate::storage::SegmentKind,
            min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            crate::storage::Storage::remove_segments_below(&mut self.inner, kind, min_segment)
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            crate::storage::Storage::block_sector_reader(&self.inner)
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            crate::storage::Storage::index_sector_reader(&self.inner)
        }
    }

    #[test]
    fn connect_blocks_prefetches_utxo_grid_off_lock_and_falls_back_without_sector_reader() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let make_coinbase_block = |height: usize,
                                   prev: crate::block::BlockHeader,
                                   outputs: usize|
         -> crate::block::Block {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&(height as u32).to_le_bytes());
            let per_output = 5_000_000_000i64 / (outputs as i64);
            let tx_outs = (0..outputs)
                .map(|_| crate::transaction::TxOut {
                    value: per_output,
                    script_pubkey: vec![0x51],
                })
                .collect();
            let coinbase = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                tx_outs,
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash,
                time: prev.time + 1,
                ..genesis
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            }
        };
        let make_spend_block = |height: usize,
                                prev: crate::block::BlockHeader,
                                spend_txid: bitcoin_hashes::sha256d::Hash,
                                vouts: &[u32]|
         -> crate::block::Block {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&(height as u32).to_le_bytes());
            let coinbase = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let spend = crate::transaction::Transaction::new(
                2,
                vouts
                    .iter()
                    .map(|&vout| crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: spend_txid,
                            vout,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    })
                    .collect(),
                vec![crate::transaction::TxOut {
                    value: (vouts.len() as i64) * 1_000_000_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let txids = vec![
                coinbase.txid().to_byte_array(),
                spend.txid().to_byte_array(),
            ];
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..genesis
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: vec![spend],
                }),
            }
        };
        let decode_checked = |chain: &super::Chain, height: usize, block: &crate::block::Block| {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
        };

        let mut blocks = Vec::with_capacity(103);
        let mut prev = genesis;
        let block1 = make_coinbase_block(1, prev, 4);
        let block1_coinbase_txid = block1.transactions.as_ref().unwrap().first.txid();
        prev = block1.header;
        blocks.push(block1);
        for height in 2..=101 {
            let block = make_coinbase_block(height, prev, 1);
            prev = block.header;
            blocks.push(block);
        }
        let single_spend_block = make_spend_block(102, prev, block1_coinbase_txid, &[0]);
        prev = single_spend_block.header;
        blocks.push(single_spend_block);
        let multi_spend_block = make_spend_block(103, prev, block1_coinbase_txid, &[1, 2, 3]);
        blocks.push(multi_spend_block);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();

        let gate = std::sync::Arc::new(BlockingUtxoGate::default());
        let blocking_storage = BlockingUtxoSectorStorage {
            inner: crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            ),
            gate: std::sync::Arc::clone(&gate),
            provide_sector_reader: true,
        };
        let mut chain = super::Chain::open_with_storage_work_min(
            network,
            Box::new(blocking_storage),
            u64::from(headers.last().unwrap().time),
            crate::pow::Work::ZERO,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let shared_store = chain.shared_store().unwrap();
        {
            let _held = super::lock_header_store(&shared_store);
            let store = std::sync::Arc::clone(&shared_store);
            let (send, receive) = std::sync::mpsc::sync_channel(1);
            let lookup = std::thread::spawn(move || send.send(store.utxo_grid_reader()).unwrap());
            assert!(receive.recv_timeout(UTXO_READ_TIMEOUT).unwrap().is_some());
            lookup.join().unwrap();
        }

        extend_all(&mut chain, &headers);
        for (index, block) in blocks[..101].iter().enumerate() {
            let checked = decode_checked(&chain, index + 1, block);
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        chain.flush().unwrap();

        for (height, block) in [(102usize, &blocks[101]), (103usize, &blocks[102])] {
            let checked = decode_checked(&chain, height, block);
            let entered = gate.arm();
            let store = std::sync::Arc::clone(&shared_store);
            let observer = std::thread::spawn(move || {
                let release = entered
                    .recv_timeout(UTXO_READ_TIMEOUT)
                    .expect("expected a UTXO grid read");
                let height = store.store.try_lock().map(|guard| guard.blocks_height());
                release.send(()).unwrap();
                height.expect("HeaderStore locked during UTXO prefetch")
            });
            chain.connect_blocks(&checked, &[]).unwrap();
            assert_eq!(observer.join().unwrap(), 101);
            assert_eq!(
                gate.reader_requests
                    .load(std::sync::atomic::Ordering::Relaxed),
                1
            );
        }
        let reader_snapshot = chain.inner.borrow().snapshot();

        let fallback_storage = BlockingUtxoSectorStorage {
            inner: crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            ),
            gate: std::sync::Arc::new(BlockingUtxoGate::default()),
            provide_sector_reader: false,
        };
        let mut fallback_chain = super::Chain::open_with_storage_work_min(
            network,
            Box::new(fallback_storage),
            u64::from(headers.last().unwrap().time),
            crate::pow::Work::ZERO,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert!(
            fallback_chain
                .shared_store()
                .unwrap()
                .utxo_grid_reader()
                .is_none()
        );
        extend_all(&mut fallback_chain, &headers);
        for (index, block) in blocks[..101].iter().enumerate() {
            let checked = decode_checked(&fallback_chain, index + 1, block);
            fallback_chain.connect_blocks(&checked, &[]).unwrap();
        }
        fallback_chain.flush().unwrap();
        for (height, block) in [(102usize, &blocks[101]), (103usize, &blocks[102])] {
            let checked = decode_checked(&fallback_chain, height, block);
            fallback_chain.connect_blocks(&checked, &[]).unwrap();
        }
        let fallback_snapshot = fallback_chain.inner.borrow().snapshot();
        assert_eq!(
            reader_snapshot.best_block_hash(),
            fallback_snapshot.best_block_hash()
        );
        assert_eq!(
            reader_snapshot.blocks_connected(),
            fallback_snapshot.blocks_connected()
        );
        assert_eq!(
            reader_snapshot.utxo().coins_count(),
            fallback_snapshot.utxo().coins_count()
        );

        let posix_dir =
            std::env::temp_dir().join(format!("elo-utxo-prefetch-off-lock-{}", std::process::id()));
        std::fs::create_dir(&posix_dir).unwrap();
        let posix_storage = crate::storage::PosixStorage::open(&posix_dir).unwrap();
        let mut posix_chain = super::Chain::open_with_storage_work_min(
            network,
            Box::new(posix_storage),
            u64::from(headers.last().unwrap().time),
            crate::pow::Work::ZERO,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert!(
            posix_chain
                .shared_store()
                .unwrap()
                .utxo_grid_reader()
                .is_some()
        );
        extend_all(&mut posix_chain, &headers);
        for (index, block) in blocks[..101].iter().enumerate() {
            let checked = decode_checked(&posix_chain, index + 1, block);
            posix_chain.connect_blocks(&checked, &[]).unwrap();
        }
        posix_chain.flush().unwrap();
        for (height, block) in [(102usize, &blocks[101]), (103usize, &blocks[102])] {
            let checked = decode_checked(&posix_chain, height, block);
            posix_chain.connect_blocks(&checked, &[]).unwrap();
        }
        let posix_snapshot = posix_chain.inner.borrow().snapshot();
        assert_eq!(
            reader_snapshot.best_block_hash(),
            posix_snapshot.best_block_hash()
        );
        assert_eq!(
            reader_snapshot.blocks_connected(),
            posix_snapshot.blocks_connected()
        );
        assert_eq!(
            reader_snapshot.utxo().coins_count(),
            posix_snapshot.utxo().coins_count()
        );
        drop(posix_chain);
        std::fs::remove_dir_all(&posix_dir).unwrap();
    }

    const SCANNED_SCRIPT_BYTES: usize = 9_000;

    fn scanned_blocks() -> Vec<crate::block::Block> {
        let mut blocks = Vec::<crate::block::Block>::new();
        let mut prev = crate::chainparams::Network::Regtest.genesis();
        for height in 1..=106 {
            let rest = if height <= 100 {
                Vec::new()
            } else {
                let coinbase = &blocks[height - 101].transactions.as_ref().unwrap().first;
                let previous_output = crate::transaction::OutPoint {
                    txid: coinbase.txid(),
                    vout: 0,
                };
                let input = crate::transaction::TxIn {
                    previous_output,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                };
                let output = |value, script_pubkey| crate::transaction::TxOut {
                    value,
                    script_pubkey,
                };
                let outputs = vec![output(700, vec![0x51]), output(5, vec![0x51, 0x52])];
                vec![crate::transaction::Transaction::new(2, vec![input], outputs, 0).unwrap()]
            };
            let script_bytes = if height <= 6 { 1 } else { SCANNED_SCRIPT_BYTES };
            let block = make_regtest_block(height, prev, 0, vec![0x51; script_bytes], rest);
            prev = block.header;
            blocks.push(block);
        }
        blocks
    }

    fn connect_scanned(
        chain: &mut super::Chain,
        blocks: &[crate::block::Block],
        heights: std::ops::RangeInclusive<usize>,
    ) {
        for height in heights {
            let checked = checked_block_in(chain, height, &blocks[height - 1]);
            chain.connect_blocks(&checked, &[]).unwrap();
        }
    }

    fn open_scanned_chain(
        blocks: &[crate::block::Block],
        provide_sector_reader: bool,
    ) -> (super::Chain, std::sync::Arc<BlockingUtxoGate>) {
        let gate = std::sync::Arc::new(BlockingUtxoGate::default());
        let storage = BlockingUtxoSectorStorage {
            inner: crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            ),
            gate: std::sync::Arc::clone(&gate),
            provide_sector_reader,
        };
        let mut chain = super::Chain::open_with_storage_work_min(
            crate::chainparams::Network::Regtest,
            Box::new(storage),
            crate::fixtures::CLOCK,
            crate::pow::Work::ZERO,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        extend_all(&mut chain, &headers);
        (chain, gate)
    }

    fn scan_now(
        chain: &super::Chain,
        hash: crate::utxo::UtxoSetHash,
    ) -> Result<crate::utxo::UtxoSetStats, super::ReadUtxoError> {
        let scan = chain.inner.borrow().utxo_scan(&Default::default())?;
        Ok(scan.run(hash)?)
    }

    #[test]
    fn utxo_scan_equals_the_stats_with_coins_and_tombstones_in_memory_and_on_disk() {
        let blocks = scanned_blocks();
        let (mut chain, _) = open_scanned_chain(&blocks, true);
        let assert_scan = |chain: &super::Chain| {
            let expected = chain.utxo_stats().unwrap();
            let serialized = scan_now(chain, crate::utxo::UtxoSetHash::Serialized3).unwrap();
            assert_eq!(serialized, expected);
            let unhashed = scan_now(chain, crate::utxo::UtxoSetHash::None).unwrap();
            assert_eq!(unhashed.hash_serialized_3(), None);
            assert_eq!(
                (unhashed.height(), unhashed.best_block()),
                (expected.height(), expected.best_block())
            );
            assert_eq!(
                (unhashed.txouts(), unhashed.transactions()),
                (expected.txouts(), expected.transactions())
            );
            assert_eq!(
                (unhashed.bogosize(), unhashed.total_amount()),
                (expected.bogosize(), expected.total_amount())
            );
        };
        assert_scan(&chain);
        connect_scanned(&mut chain, &blocks, 1..=40);
        assert_scan(&chain);
        chain.flush().unwrap();
        assert_scan(&chain);
        connect_scanned(&mut chain, &blocks, 41..=101);
        assert_scan(&chain);
        chain.flush().unwrap();
        assert_scan(&chain);
        connect_scanned(&mut chain, &blocks, 102..=106);
        assert_scan(&chain);
        chain.flush().unwrap();
        assert_scan(&chain);
        let stats = scan_now(&chain, crate::utxo::UtxoSetHash::Serialized3).unwrap();
        assert_eq!(stats.height(), 106);
        assert_eq!(stats.best_block(), blocks[105].header.hash());
        assert_eq!((stats.transactions(), stats.txouts()), (106, 112));
        assert_eq!(stats.total_amount(), 100 * 5_000_000_000 + 6 * 705);
        let script_bytes = 100 * SCANNED_SCRIPT_BYTES + 6 * (1 + 2);
        assert_eq!(stats.bogosize(), 112 * 50 + script_bytes as u64);
    }

    #[test]
    fn utxo_reads_fail_without_a_usable_store_and_a_stopped_scan_ends() {
        let blocks = scanned_blocks();
        let (mut chain, _) = open_scanned_chain(&blocks, false);
        connect_scanned(&mut chain, &blocks, 1..=2);
        let hash = crate::utxo::UtxoSetHash::Serialized3;
        assert_eq!(scan_now(&chain, hash).unwrap().txouts(), 2);
        chain.flush().unwrap();
        let error_kind = |result| match result {
            Err(super::ReadUtxoError::Storage(error)) => {
                Some(crate::storage::StorageError::kind(error))
            }
            _ => None,
        };
        assert_eq!(
            error_kind(scan_now(&chain, hash)),
            Some(std::io::ErrorKind::Unsupported)
        );

        let (mut chain, gate) = open_scanned_chain(&blocks, true);
        connect_scanned(&mut chain, &blocks, 1..=2);
        chain.flush().unwrap();
        let reads = || gate.reads.load(std::sync::atomic::Ordering::SeqCst);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let scan = chain.inner.borrow().utxo_scan(&stop).unwrap();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let before = reads();
        assert_eq!(
            error_kind(scan.run(hash).map_err(super::ReadUtxoError::from)),
            Some(std::io::ErrorKind::Interrupted)
        );
        assert_eq!(reads(), before);

        let coinbase = &blocks[0].transactions.as_ref().unwrap().first;
        let outpoint = |vout| {
            let txid = coinbase.txid();
            crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint { txid, vout })
                .unwrap()
        };
        let mut inner = chain.into_inner();
        let coin = inner.unspent_coin(outpoint(0)).unwrap().unwrap();
        assert_eq!(coin.value().satoshis(), 5_000_000_000);
        assert_eq!(inner.unspent_coin(outpoint(1)), Ok(None));

        let store = std::mem::replace(&mut inner.store, super::StoreState::CommitInFlight);
        assert_eq!(
            inner.unspent_coin(outpoint(0)),
            Err(super::ReadUtxoError::CommitInFlight)
        );
        assert_eq!(
            inner.utxo_scan(&stop).err(),
            Some(super::ReadUtxoError::CommitInFlight)
        );
        inner.store = store;

        inner.utxo.forest_mut().unwrap().mark_needs_recovery();
        assert!(matches!(
            inner.utxo_scan(&stop),
            Err(super::ReadUtxoError::Storage(_))
        ));
    }

    #[test]
    fn hints_scan_handles_nursery_only_staleness_interruption_and_store_needs_recovery() {
        let blocks = scanned_blocks();
        let network = crate::chainparams::Network::Regtest;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(headers.last().unwrap().time);
        let mut chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(shared.clone()),
            clock,
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        connect_scanned(&mut chain, &blocks, 1..=2);

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let nursery_scan = chain.inner.borrow().hints_scan(&stop).unwrap();
        let nursery_version = nursery_scan.version();
        let current_version = chain.inner.borrow().hints_scan_version();
        assert!(nursery_version.forest.is_none());
        assert!(current_version.forest.is_some());
        assert!(!nursery_version.is_stale(&current_version));

        chain.flush().unwrap();
        let flushed_scan = chain.inner.borrow().hints_scan(&stop).unwrap();
        let flushed_version = flushed_scan.version();
        let after_flush_version = chain.inner.borrow().hints_scan_version();
        assert!(flushed_version.forest.is_some());
        assert!(!flushed_version.is_stale(&after_flush_version));

        let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let dir = std::env::temp_dir().join(format!(
            "elo-hints-scan-stop-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let stopped_path = dir.join("stopped.hints");
        let stopped_scan = chain.inner.borrow().hints_scan(&stopped).unwrap();
        assert!(matches!(
            stopped_scan.dump_to_file(&stopped_path, &stopped),
            Err(crate::utxo::DumpHintsError::Interrupted)
        ));
        assert!(!stopped_path.exists());
        let _ = std::fs::remove_dir_all(&dir);

        connect_scanned(&mut chain, &blocks, 3..=4);
        chain.flush().unwrap();
        let newer_version = chain.inner.borrow().hints_scan_version();
        assert!(flushed_version.is_stale(&newer_version));

        let store = chain.shared_store().unwrap();
        {
            let mut guard = super::lock_header_store(&store);
            let filter = crate::blockfilter::BasicFilter::from_elements(
                network.genesis().hash(),
                std::iter::empty::<&[u8]>(),
            );
            let (pending, _) = crate::storage::PendingFilter::new(
                filter,
                bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
            );
            guard.append_filters(&[pending.record()]).unwrap();
            let snapshot = guard.begin_flush_filters().unwrap().unwrap();
            let prepared = crate::storage::HeaderStore::prepare_filter_flush(snapshot).unwrap();
            shared.disk().set_fail_once_at(0, std::io::ErrorKind::Other);
            assert!(guard.commit_prepared_filters(prepared).is_err());
            assert!(guard.needs_recovery());
        }
        assert!(!chain.inner.borrow().utxo.forest().unwrap().needs_recovery());
        assert!(matches!(
            chain.inner.borrow().hints_scan(&stop),
            Err(super::HintsScanError::ReadUtxo(super::ReadUtxoError::Storage(error)))
                if error == crate::storage::StorageError::needs_recovery()
        ));
    }

    async fn utxo_read_entered(
        entered: &std::sync::mpsc::Receiver<ReleaseUtxoRead>,
    ) -> ReleaseUtxoRead {
        let started = std::time::Instant::now();
        loop {
            if let Ok(release) = entered.try_recv() {
                return release;
            }
            assert!(
                started.elapsed() < UTXO_READ_TIMEOUT,
                "no UTXO read started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }

    #[test]
    fn utxo_stats_scan_off_the_chain_thread_and_retry_when_the_disk_changed() {
        let blocks = scanned_blocks();
        let (mut chain, gate) = open_scanned_chain(&blocks, true);
        connect_scanned(&mut chain, &blocks, 1..=100);
        chain.flush().unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let start = || {
            let handle = chain.handle.clone();
            tokio::spawn(async move {
                handle
                    .utxo_stats(crate::utxo::UtxoSetHash::Serialized3)
                    .await
                    .unwrap()
            })
        };
        let advance = async |height: usize| {
            let block = std::slice::from_ref(&blocks[height - 1]);
            chain.handle.connect_range(height, block).await;
            chain.handle.flush().await.unwrap().unwrap();
        };
        let fail_next = || {
            gate.fails_next
                .store(true, std::sync::atomic::Ordering::SeqCst);
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let entered = gate.arm();
            let scan = start();
            let release = utxo_read_entered(&entered).await;
            let block = std::slice::from_ref(&blocks[100]);
            chain.handle.connect_range(101, block).await;
            release.send(()).unwrap();
            assert_eq!(scan.await.unwrap().unwrap().height(), 100);

            fail_next();
            assert_eq!(
                start().await.unwrap(),
                Err(super::ReadUtxoError::Storage(UTXO_READ_ERROR))
            );

            let entered = gate.arm();
            let scan = start();
            let release = utxo_read_entered(&entered).await;
            advance(102).await;
            fail_next();
            release.send(()).unwrap();
            let stats = scan.await.unwrap().unwrap();
            assert_eq!((stats.height(), stats.txouts()), (102, 104));

            let entered = gate.arm();
            let scan = start();
            let first = utxo_read_entered(&entered).await;
            advance(103).await;
            let entered = gate.arm();
            fail_next();
            first.send(()).unwrap();
            let second = utxo_read_entered(&entered).await;
            advance(104).await;
            fail_next();
            second.send(()).unwrap();
            assert_eq!(
                scan.await.unwrap(),
                Err(super::ReadUtxoError::ChangedDuringScan)
            );
        });
    }

    #[test]
    fn swiftsync_hints_retry_only_stale_reads_and_never_publish_a_failed_dump() {
        use crate::chain_owner::DumpSwiftSyncHintsCallError;

        let blocks = scanned_blocks();
        let (mut chain, gate) = open_scanned_chain(&blocks, true);
        connect_scanned(&mut chain, &blocks, 1..=2);
        chain.flush().unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let dir = std::env::temp_dir().join(format!("elo-hints-retry-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("dump.hints");
        let start = || {
            let handle = chain.handle.clone();
            let path = path.clone();
            tokio::spawn(async move { handle.dump_swiftsync_hints(path).await.unwrap() })
        };
        let fail_next = || {
            gate.fails_next
                .store(true, std::sync::atomic::Ordering::SeqCst);
        };
        let advance_and_fail = async |height: usize, release: ReleaseUtxoRead| {
            let block = std::slice::from_ref(&blocks[height - 1]);
            chain.handle.connect_range(height, block).await;
            chain.handle.flush().await.unwrap().unwrap();
            fail_next();
            release.send(()).unwrap();
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            fail_next();
            assert!(matches!(
                start().await.unwrap(),
                Err(DumpSwiftSyncHintsCallError::Dump(
                    crate::utxo::DumpHintsError::UtxoStorage(UTXO_READ_ERROR)
                ))
            ));
            assert!(!path.exists());

            let entered = gate.arm();
            let dump = start();
            let first = utxo_read_entered(&entered).await;
            let entered = gate.arm();
            advance_and_fail(3, first).await;
            advance_and_fail(4, utxo_read_entered(&entered).await).await;
            assert!(matches!(
                dump.await.unwrap(),
                Err(DumpSwiftSyncHintsCallError::Scan(
                    super::HintsScanError::ReadUtxo(super::ReadUtxoError::ChangedDuringScan)
                ))
            ));
            assert!(!path.exists());

            let entered = gate.arm();
            let dump = start();
            advance_and_fail(5, utxo_read_entered(&entered).await).await;
            let info = dump.await.unwrap().unwrap();
            assert_eq!(info.height, 5);
            assert_eq!(info.block_hash, blocks[4].header.hash());
            assert_eq!(std::fs::metadata(&path).unwrap().len(), info.bytes_written);
        });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn utxo_stats_run_one_at_a_time_and_stop_when_the_caller_leaves() {
        let blocks = scanned_blocks();
        let (mut chain, gate) = open_scanned_chain(&blocks, true);
        connect_scanned(&mut chain, &blocks, 1..=50);
        chain.flush().unwrap();
        connect_scanned(&mut chain, &blocks, 51..=100);
        chain.flush().unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let start = || {
            let handle = chain.handle.clone();
            tokio::spawn(async move {
                handle
                    .utxo_stats(crate::utxo::UtxoSetHash::None)
                    .await
                    .unwrap()
            })
        };
        let reads = || gate.reads.load(std::sync::atomic::Ordering::SeqCst);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let before = reads();
            assert_eq!(start().await.unwrap().unwrap().txouts(), 100);
            let full_scan_reads = reads() - before;
            assert!(full_scan_reads > 1);

            let entered = gate.arm();
            let left = start();
            let first = utxo_read_entered(&entered).await;
            let entered = gate.arm();
            let next = start();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            assert!(entered.try_recv().is_err());
            left.abort();
            assert!(left.await.unwrap_err().is_cancelled());
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            assert!(entered.try_recv().is_err());

            let before = reads();
            first.send(()).unwrap();
            let second = utxo_read_entered(&entered).await;
            assert_eq!(reads() - before, 1);
            second.send(()).unwrap();
            assert_eq!(next.await.unwrap().unwrap().height(), 100);
            assert_eq!(reads() - before, 1 + full_scan_reads);
        });
    }

    #[test]
    fn connect_blocks_batches_prefetch_skips_same_batch_spends_respects_flush_and_error_precedence()
    {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let make_coinbase_block = |height: usize,
                                   prev: crate::block::BlockHeader,
                                   outputs: usize,
                                   value_override: Option<i64>|
         -> crate::block::Block {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&(height as u32).to_le_bytes());
            let per_output = value_override.unwrap_or(5_000_000_000i64 / (outputs as i64));
            let tx_outs = (0..outputs)
                .map(|_| crate::transaction::TxOut {
                    value: per_output,
                    script_pubkey: vec![0x51; 32],
                })
                .collect();
            let coinbase = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                tx_outs,
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash,
                time: prev.time + 1,
                ..genesis
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            }
        };
        let make_spend_block = |height: usize,
                                prev: crate::block::BlockHeader,
                                inputs: &[(bitcoin_hashes::sha256d::Hash, u32)],
                                output_value: i64|
         -> (crate::block::Block, bitcoin_hashes::sha256d::Hash) {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&(height as u32).to_le_bytes());
            let coinbase = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51; 32],
                }],
                0,
            )
            .unwrap();
            let spend = crate::transaction::Transaction::new(
                2,
                inputs
                    .iter()
                    .map(|&(txid, vout)| crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint { txid, vout },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    })
                    .collect(),
                vec![crate::transaction::TxOut {
                    value: output_value,
                    script_pubkey: vec![0x51; 32],
                }],
                0,
            )
            .unwrap();
            let spend_txid = spend.txid();
            let txids = vec![coinbase.txid().to_byte_array(), spend_txid.to_byte_array()];
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..genesis
            });
            (
                crate::block::Block {
                    header,
                    transactions: Some(crate::block::Transactions {
                        first: coinbase,
                        rest: vec![spend],
                    }),
                },
                spend_txid,
            )
        };
        let decode_checked = |chain: &super::Chain, height: usize, block: &crate::block::Block| {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
        };

        let mut base_blocks = Vec::with_capacity(108);
        let mut prev = genesis;
        let mut mature_coinbase_txids = Vec::new();
        for height in 1..=101usize {
            let block = make_coinbase_block(height, prev, 1, None);
            if height <= 8 {
                mature_coinbase_txids.push(block.transactions.as_ref().unwrap().first.txid());
            }
            prev = block.header;
            base_blocks.push(block);
        }

        let mut batch_blocks = Vec::new();
        let (b102, tx102) =
            make_spend_block(102, prev, &[(mature_coinbase_txids[0], 0)], 4_000_000_000);
        prev = b102.header;
        batch_blocks.push(b102);
        let (b103, tx103) = make_spend_block(
            103,
            prev,
            &[(tx102, 0), (mature_coinbase_txids[1], 0)],
            8_000_000_000,
        );
        prev = b103.header;
        batch_blocks.push(b103);
        let (b104, tx104) = make_spend_block(
            104,
            prev,
            &[(tx103, 0), (mature_coinbase_txids[2], 0)],
            12_000_000_000,
        );
        prev = b104.header;
        batch_blocks.push(b104);
        let (b105, _) = make_spend_block(105, prev, &[(tx104, 0)], 11_000_000_000);
        prev = b105.header;
        batch_blocks.push(b105);
        let (b106, _) =
            make_spend_block(106, prev, &[(mature_coinbase_txids[3], 0)], 4_000_000_000);
        prev = b106.header;
        batch_blocks.push(b106);
        let (b107, _) =
            make_spend_block(107, prev, &[(mature_coinbase_txids[4], 0)], 4_000_000_000);
        batch_blocks.push(b107);

        let all_headers: Vec<_> = base_blocks
            .iter()
            .chain(batch_blocks.iter())
            .map(|b| b.header)
            .collect();

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(shared.clone()),
            u64::from(all_headers.last().unwrap().time),
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        extend_all(&mut chain, &all_headers);
        for (index, block) in base_blocks.iter().enumerate() {
            let checked = decode_checked(&chain, index + 1, block);
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        chain.flush().unwrap();

        let checked_batch: Vec<_> = batch_blocks
            .iter()
            .enumerate()
            .map(|(i, b)| decode_checked(&chain, 102 + i, b))
            .collect();
        let rest_refs: Vec<_> = checked_batch[1..].iter().collect();
        let prefetches_before = chain.inner.borrow().forest_prefetch_calls();
        let (first_conn, rest_conn) = chain.connect_blocks(&checked_batch[0], &rest_refs).unwrap();
        let prefetches_used = chain.inner.borrow().forest_prefetch_calls() - prefetches_before;
        assert_eq!(first_conn.height().get(), 102);
        assert_eq!(rest_conn.len(), 5);
        assert_eq!(prefetches_used, 1);
        assert!(prefetches_used < u64::try_from(checked_batch.len()).unwrap());

        let flush_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut flush_chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(flush_shared.clone()),
            u64::from(all_headers.last().unwrap().time),
            std::num::NonZeroUsize::new(512).unwrap(),
        )
        .unwrap();
        extend_all(&mut flush_chain, &all_headers);
        for (index, block) in base_blocks.iter().enumerate() {
            let checked = decode_checked(&flush_chain, index + 1, block);
            flush_chain.connect_blocks(&checked, &[]).unwrap();
        }
        flush_chain.flush().unwrap();

        let checked_flush_batch: Vec<_> = batch_blocks
            .iter()
            .enumerate()
            .map(|(i, b)| decode_checked(&flush_chain, 102 + i, b))
            .collect();
        let flush_rest_refs: Vec<_> = checked_flush_batch[1..].iter().collect();
        let flushes_before = flush_chain
            .inner
            .borrow()
            .utxo
            .forest_metrics()
            .counters
            .flushes_total;
        let (_, connected_rest) = flush_chain
            .inner
            .borrow_mut()
            .connect_blocks_indexed_up_to_flush(&checked_flush_batch[0], &flush_rest_refs)
            .unwrap();
        flush_chain.inner.borrow_mut().run_utxo_jobs().unwrap();
        let flushes_after = flush_chain
            .inner
            .borrow()
            .utxo
            .forest_metrics()
            .counters
            .flushes_total;
        let connected_first_wave = 1 + connected_rest.len();
        assert!(connected_first_wave < checked_flush_batch.len());
        assert_eq!(flushes_after - flushes_before, 1);

        let err_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut err_chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(err_shared.clone()),
            u64::from(all_headers.last().unwrap().time) + 10,
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        let bad_block_102 = make_coinbase_block(
            102,
            base_blocks.last().unwrap().header,
            1,
            Some(9_000_000_000),
        );
        let (corrupt_spend_103, _) = make_spend_block(
            103,
            bad_block_102.header,
            &[(mature_coinbase_txids[0], 0)],
            4_000_000_000,
        );
        let err_headers: Vec<_> = base_blocks
            .iter()
            .map(|b| b.header)
            .chain([bad_block_102.header, corrupt_spend_103.header])
            .collect();
        extend_all(&mut err_chain, &err_headers);
        for (index, block) in base_blocks.iter().enumerate() {
            let checked = decode_checked(&err_chain, index + 1, block);
            err_chain.connect_blocks(&checked, &[]).unwrap();
        }
        err_chain.flush().unwrap();

        let utxo_grid_bytes =
            crate::storage::Storage::file_bytes(&err_shared, crate::storage::FileId::UtxoGrid)
                .unwrap();
        assert!(utxo_grid_bytes >= u64::try_from(crate::storage::SECTOR_SIZE).unwrap());
        {
            let mut disk = err_shared.disk();
            for offset in
                (0..usize::try_from(utxo_grid_bytes).unwrap()).step_by(crate::storage::SECTOR_SIZE)
            {
                disk.corrupt_bit(crate::storage::FileId::UtxoGrid, offset, 0);
            }
        }

        let checked_bad_102 = decode_checked(&err_chain, 102, &bad_block_102);
        let checked_corrupt_103 = decode_checked(&err_chain, 103, &corrupt_spend_103);
        let err = err_chain
            .inner
            .borrow_mut()
            .connect_blocks_indexed(&checked_bad_102, &[&checked_corrupt_103])
            .unwrap_err();
        assert!(matches!(
            err,
            super::ConnectBlocksError::Block {
                index: 0,
                error: crate::utxo::ConnectError::CoinbaseAmount,
            }
        ));

        let retry_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut retry_chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(retry_shared.clone()),
            u64::from(all_headers.last().unwrap().time) + 10,
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        let good_102 = make_coinbase_block(102, base_blocks.last().unwrap().header, 1, None);
        let (spend_103, _) = make_spend_block(
            103,
            good_102.header,
            &[(mature_coinbase_txids[0], 0)],
            4_000_000_000,
        );
        let retry_headers: Vec<_> = base_blocks
            .iter()
            .map(|b| b.header)
            .chain([good_102.header, spend_103.header])
            .collect();
        extend_all(&mut retry_chain, &retry_headers);
        for (index, block) in base_blocks.iter().enumerate() {
            let checked = decode_checked(&retry_chain, index + 1, block);
            retry_chain.connect_blocks(&checked, &[]).unwrap();
        }
        retry_chain.flush().unwrap();
        let flip_grid_bits = || {
            let grid_bytes = crate::storage::Storage::file_bytes(
                &retry_shared,
                crate::storage::FileId::UtxoGrid,
            )
            .unwrap();
            let mut disk = retry_shared.disk();
            for offset in
                (0..usize::try_from(grid_bytes).unwrap()).step_by(crate::storage::SECTOR_SIZE)
            {
                disk.corrupt_bit(crate::storage::FileId::UtxoGrid, offset, 0);
            }
        };
        let checked_102 = decode_checked(&retry_chain, 102, &good_102);
        let checked_103 = decode_checked(&retry_chain, 103, &spend_103);

        flip_grid_bits();
        let err = retry_chain
            .inner
            .borrow_mut()
            .connect_blocks_indexed(&checked_102, &[&checked_103])
            .unwrap_err();
        assert!(matches!(err, super::ConnectBlocksError::Storage(_)));
        assert_eq!(retry_chain.inner.borrow().connected_height(), 101);

        flip_grid_bits();
        let (first_connected, rest_connected) = retry_chain
            .connect_blocks(&checked_102, &[&checked_103])
            .unwrap();
        assert_eq!(first_connected.height().get(), 102);
        assert_eq!(rest_connected.len(), 1);
    }

    const BLOCK_STORAGE_GATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    type GateSender = std::sync::mpsc::SyncSender<std::sync::mpsc::SyncSender<()>>;

    #[derive(Debug, Default)]
    struct OpGate {
        pending: std::sync::Mutex<Option<GateSender>>,
    }

    impl OpGate {
        fn arm(&self) -> std::sync::mpsc::Receiver<std::sync::mpsc::SyncSender<()>> {
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let mut guard = self.pending.lock().unwrap();
            assert!(guard.is_none());
            *guard = Some(entered_tx);
            entered_rx
        }

        fn hit(&self) {
            let sender = self.pending.lock().unwrap().take();
            if let Some(entered_tx) = sender {
                let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
                entered_tx.send(release_tx).unwrap();
                release_rx.recv_timeout(BLOCK_STORAGE_GATE_TIMEOUT).unwrap();
            }
        }
    }

    #[derive(Debug)]
    struct GatedDetachedBlockStorage {
        inner: Box<dyn crate::storage::Storage>,
        blk_write_gate: std::sync::Arc<OpGate>,
        block_meta_sync_gate: std::sync::Arc<OpGate>,
        utxo_grid_sync_gate: std::sync::Arc<OpGate>,
    }

    impl crate::storage::Storage for GatedDetachedBlockStorage {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.read_sectors(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            if matches!(file, crate::storage::FileId::BlockSegment(_)) {
                self.blk_write_gate.hit();
            }
            self.inner.write_sectors(file, start_sector, data)
        }

        fn write_padded_bytes(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[u8],
        ) -> Result<(), crate::storage::StorageError> {
            if matches!(file, crate::storage::FileId::BlockSegment(_)) {
                self.blk_write_gate.hit();
            }
            self.inner.write_padded_bytes(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            match file {
                crate::storage::FileId::BlockMeta => self.block_meta_sync_gate.hit(),
                crate::storage::FileId::UtxoGrid => self.utxo_grid_sync_gate.hit(),
                _ => {}
            }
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

    #[derive(Clone, Debug)]
    struct GatedBlockStorage {
        inner: crate::storage::test_support::SharedSimStorage,
        blk_write_gate: std::sync::Arc<OpGate>,
        block_meta_sync_gate: std::sync::Arc<OpGate>,
        utxo_grid_sync_gate: std::sync::Arc<OpGate>,
        provide_block_storage: bool,
    }

    impl crate::storage::Storage for GatedBlockStorage {
        fn sector_reader(
            &self,
            file: crate::storage::FileId,
        ) -> Option<std::sync::Arc<dyn crate::storage::SectorReader>> {
            self.inner.sector_reader(file)
        }

        fn segment_reader(&self) -> Option<Box<dyn crate::storage::SegmentReader>> {
            self.inner.segment_reader()
        }

        fn index_storage(
            &self,
            name: crate::index::IndexName,
        ) -> Option<Box<dyn crate::storage::Storage>> {
            self.inner.index_storage(name)
        }

        fn utxo_grid_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
            self.inner.utxo_grid_storage()
        }

        fn block_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
            if !self.provide_block_storage {
                return None;
            }
            Some(Box::new(GatedDetachedBlockStorage {
                inner: self.inner.block_storage().unwrap(),
                blk_write_gate: std::sync::Arc::clone(&self.blk_write_gate),
                block_meta_sync_gate: std::sync::Arc::clone(&self.block_meta_sync_gate),
                utxo_grid_sync_gate: std::sync::Arc::clone(&self.utxo_grid_sync_gate),
            }))
        }

        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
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

    fn coinbase_blocks(
        network: crate::chainparams::Network,
        count: usize,
    ) -> Vec<crate::block::Block> {
        coinbase_branch(network, count, 0)
    }

    fn coinbase_branch(
        network: crate::chainparams::Network,
        count: usize,
        salt: u32,
    ) -> Vec<crate::block::Block> {
        coinbase_branch_from(network, network.genesis(), 1, count, salt)
    }

    fn coinbase_branch_from(
        network: crate::chainparams::Network,
        mut prev: crate::block::BlockHeader,
        start_height: usize,
        count: usize,
        salt: u32,
    ) -> Vec<crate::block::Block> {
        let mut blocks = Vec::with_capacity(count);
        for offset in 0..count {
            let height = start_height + offset;
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&(salt + height as u32).to_le_bytes());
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
                vec![crate::transaction::TxOut {
                    value: 50_0000_0000,
                    script_pubkey: vec![0x51; 32],
                }],
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash,
                time: prev.time + 1,
                ..network.genesis()
            });
            prev = header;
            blocks.push(crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            });
        }
        blocks
    }

    fn decode_checked(
        chain: &super::Chain,
        height: usize,
        block: &crate::block::Block,
    ) -> crate::block::CheckedBlock {
        let mut raw = Vec::new();
        crate::serialize::Encode::encode(block, &mut raw);
        let position = chain
            .block_position(std::num::NonZeroUsize::new(height).unwrap())
            .unwrap();
        crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
    }

    #[test]
    fn off_lock_staging_and_checkpoint_allow_concurrent_reads_and_index_commits() {
        let network = crate::chainparams::Network::Regtest;
        let blocks = coinbase_blocks(network, 45);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();

        let shared_disk = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let blk_write_gate = std::sync::Arc::new(OpGate::default());
        let block_meta_sync_gate = std::sync::Arc::new(OpGate::default());
        let utxo_grid_sync_gate = std::sync::Arc::new(OpGate::default());
        let gated = GatedBlockStorage {
            inner: shared_disk.clone(),
            blk_write_gate: std::sync::Arc::clone(&blk_write_gate),
            block_meta_sync_gate: std::sync::Arc::clone(&block_meta_sync_gate),
            utxo_grid_sync_gate: std::sync::Arc::clone(&utxo_grid_sync_gate),
            provide_block_storage: true,
        };
        let mut chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(gated.clone()),
            u64::from(headers.last().unwrap().time),
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                u64::from(headers.last().unwrap().time),
            )
            .unwrap();

        let first_checked = decode_checked(&chain, 1, &blocks[0]);
        chain.connect_blocks(&first_checked, &[]).unwrap();
        chain.flush().unwrap();

        let shared_store = chain.shared_store().unwrap();
        let filter1_header = {
            let mut guard = super::lock_header_store(&shared_store);
            let f0 = crate::blockfilter::BasicFilter::from_elements(
                network.genesis().hash(),
                std::iter::empty::<&[u8]>(),
            );
            let (p0, h0) = crate::storage::PendingFilter::new(
                f0,
                bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
            );
            let f1 = crate::blockfilter::BasicFilter::from_elements(
                headers[0].hash(),
                [b"script1".as_slice()],
            );
            let (p1, h1) = crate::storage::PendingFilter::new(f1, h0);
            guard.append_filters(&[p0.record(), p1.record()]).unwrap();
            guard.flush_filters().unwrap();
            h1
        };

        let second_checked = decode_checked(&chain, 2, &blocks[1]);
        let stage_entered = blk_write_gate.arm();
        let store_for_stage = std::sync::Arc::clone(&shared_store);
        let block1_hash = headers[0].hash().to_byte_array();
        let stage_observer = std::thread::spawn(move || {
            let release = stage_entered
                .recv_timeout(BLOCK_STORAGE_GATE_TIMEOUT)
                .expect("expected off-lock BlockSegment write");
            let guard = store_for_stage
                .store
                .try_lock()
                .expect("HeaderStore locked during off-lock stage_blocks");
            let block_plan = guard.block_read_plan(std::num::NonZeroUsize::new(1).unwrap());
            let _ = block_plan.read().unwrap();
            let filter_plan = guard.filter_read_plan(1);
            let _ = filter_plan.read(block1_hash).unwrap();
            assert_eq!(guard.staged_blocks_height(), 1);
            drop(guard);
            release.send(()).unwrap();
        });
        chain.connect_blocks(&second_checked, &[]).unwrap();
        stage_observer.join().unwrap();

        for height in 3..=45usize {
            let checked = decode_checked(&chain, height, &blocks[height - 1]);
            chain.connect_blocks(&checked, &[]).unwrap();
        }

        let seq_before_checkpoint = super::lock_header_store(&shared_store).sequence_value();
        let meta_sync_entered = block_meta_sync_gate.arm();
        let store_for_meta = std::sync::Arc::clone(&shared_store);
        let block2_hash = headers[1].hash();
        let meta_observer = std::thread::spawn(move || {
            let release = meta_sync_entered
                .recv_timeout(BLOCK_STORAGE_GATE_TIMEOUT)
                .expect("expected off-lock BlockMeta sync");
            let mut guard = store_for_meta
                .store
                .try_lock()
                .expect("HeaderStore locked during off-lock BlockMeta sync");
            let _ = guard
                .block_read_plan(std::num::NonZeroUsize::new(1).unwrap())
                .read()
                .unwrap();
            let _ = guard.tx_index_lookup_plan([0u8; 8]).unwrap();
            let f2 = crate::blockfilter::BasicFilter::from_elements(
                block2_hash,
                [b"script2".as_slice()],
            );
            let (p2, _) = crate::storage::PendingFilter::new(f2, filter1_header);
            guard.append_filters(&[p2.record()]).unwrap();
            guard.flush_filters().unwrap();
            let seq_after_index = guard.sequence_value();
            assert!(seq_after_index > seq_before_checkpoint);
            drop(guard);
            release.send(()).unwrap();
            seq_after_index
        });

        let grid_sync_entered = utxo_grid_sync_gate.arm();
        let store_for_grid = std::sync::Arc::clone(&shared_store);
        let grid_observer = std::thread::spawn(move || {
            let release = grid_sync_entered
                .recv_timeout(BLOCK_STORAGE_GATE_TIMEOUT)
                .expect("expected off-lock UtxoGrid sync");
            let guard = store_for_grid
                .store
                .try_lock()
                .expect("HeaderStore locked during off-lock UtxoGrid sync");
            let _ = guard
                .block_read_plan(std::num::NonZeroUsize::new(1).unwrap())
                .read()
                .unwrap();
            drop(guard);
            release.send(()).unwrap();
        });

        chain.inner.borrow_mut().checkpoint_utxo().unwrap();
        let seq_after_index = meta_observer.join().unwrap();
        grid_observer.join().unwrap();

        let seq_after_checkpoint = super::lock_header_store(&shared_store).sequence_value();
        assert_eq!(seq_after_checkpoint, seq_after_index + 1);
        assert_eq!(super::lock_header_store(&shared_store).blocks_height(), 45);
        assert_eq!(super::lock_header_store(&shared_store).filter_count(), 3);
        drop(chain);

        let reopened = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(shared_disk.clone()),
            u64::from(headers.last().unwrap().time),
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        let reopened_store = reopened.shared_store().unwrap();
        assert_eq!(
            super::lock_header_store(&reopened_store).blocks_height(),
            45
        );
        assert_eq!(super::lock_header_store(&reopened_store).filter_count(), 3);
        assert_eq!(reopened.blocks_connected(), 45);

        let fallback_disk = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let fallback_storage = GatedBlockStorage {
            inner: fallback_disk.clone(),
            blk_write_gate: std::sync::Arc::new(OpGate::default()),
            block_meta_sync_gate: std::sync::Arc::new(OpGate::default()),
            utxo_grid_sync_gate: std::sync::Arc::new(OpGate::default()),
            provide_block_storage: false,
        };
        let mut fallback_chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(fallback_storage),
            u64::from(headers.last().unwrap().time),
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        fallback_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                u64::from(headers.last().unwrap().time),
            )
            .unwrap();
        for height in 1..=5usize {
            let checked = decode_checked(&fallback_chain, height, &blocks[height - 1]);
            fallback_chain.connect_blocks(&checked, &[]).unwrap();
        }
        fallback_chain.flush().unwrap();
        assert_eq!(fallback_chain.blocks_connected(), 5);
        drop(fallback_chain);
        let reopened_fallback = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(fallback_disk),
            u64::from(headers.last().unwrap().time),
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        assert_eq!(reopened_fallback.blocks_connected(), 5);
    }

    #[test]
    fn off_lock_staging_and_checkpoint_error_injection_preserves_rollback_and_recovery() {
        #[derive(Debug, Default)]
        struct FailNext {
            target: std::sync::Mutex<Option<(crate::storage::FileId, crate::storage::Operation)>>,
        }

        impl FailNext {
            fn arm(&self, file: crate::storage::FileId, op: crate::storage::Operation) {
                *self.target.lock().unwrap() = Some((file, op));
            }

            fn maybe_fail(
                &self,
                file: crate::storage::FileId,
                op: crate::storage::Operation,
            ) -> Result<(), crate::storage::StorageError> {
                let mut guard = self.target.lock().unwrap();
                if *guard == Some((file, op)) {
                    *guard = None;
                    return Err(crate::storage::StorageError::from_io(
                        file,
                        op,
                        &std::io::Error::other("injected failure"),
                    ));
                }
                Ok(())
            }
        }

        #[derive(Debug)]
        struct FaultDetachedStorage {
            inner: Box<dyn crate::storage::Storage>,
            fail: std::sync::Arc<FailNext>,
        }

        impl crate::storage::Storage for FaultDetachedStorage {
            fn read_sectors(
                &self,
                file: crate::storage::FileId,
                start_sector: u64,
                out: &mut [crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                self.inner.read_sectors(file, start_sector, out)
            }

            fn write_sectors(
                &mut self,
                file: crate::storage::FileId,
                start_sector: u64,
                data: &[crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                self.fail
                    .maybe_fail(file, crate::storage::Operation::Write)?;
                self.inner.write_sectors(file, start_sector, data)
            }

            fn write_padded_bytes(
                &mut self,
                file: crate::storage::FileId,
                start_sector: u64,
                data: &[u8],
            ) -> Result<(), crate::storage::StorageError> {
                self.fail
                    .maybe_fail(file, crate::storage::Operation::Write)?;
                self.inner.write_padded_bytes(file, start_sector, data)
            }

            fn sync(
                &mut self,
                file: crate::storage::FileId,
            ) -> Result<(), crate::storage::StorageError> {
                self.fail
                    .maybe_fail(file, crate::storage::Operation::Sync)?;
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

        #[derive(Clone, Debug)]
        struct FaultStorage {
            inner: crate::storage::test_support::SharedSimStorage,
            fail: std::sync::Arc<FailNext>,
        }

        impl crate::storage::Storage for FaultStorage {
            fn sector_reader(
                &self,
                file: crate::storage::FileId,
            ) -> Option<std::sync::Arc<dyn crate::storage::SectorReader>> {
                self.inner.sector_reader(file)
            }

            fn segment_reader(&self) -> Option<Box<dyn crate::storage::SegmentReader>> {
                self.inner.segment_reader()
            }

            fn index_storage(
                &self,
                name: crate::index::IndexName,
            ) -> Option<Box<dyn crate::storage::Storage>> {
                self.inner.index_storage(name)
            }

            fn utxo_grid_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
                self.inner.utxo_grid_storage()
            }

            fn block_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
                Some(Box::new(FaultDetachedStorage {
                    inner: self.inner.block_storage().unwrap(),
                    fail: std::sync::Arc::clone(&self.fail),
                }))
            }

            fn read_sectors(
                &self,
                file: crate::storage::FileId,
                start_sector: u64,
                out: &mut [crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                self.inner.read_sectors(file, start_sector, out)
            }

            fn write_sectors(
                &mut self,
                file: crate::storage::FileId,
                start_sector: u64,
                data: &[crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                self.fail
                    .maybe_fail(file, crate::storage::Operation::Write)?;
                self.inner.write_sectors(file, start_sector, data)
            }

            fn sync(
                &mut self,
                file: crate::storage::FileId,
            ) -> Result<(), crate::storage::StorageError> {
                self.fail
                    .maybe_fail(file, crate::storage::Operation::Sync)?;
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

        let network = crate::chainparams::Network::Regtest;
        let blocks = coinbase_blocks(network, 45);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let fail = std::sync::Arc::new(FailNext::default());
        let fault_storage = FaultStorage {
            inner: shared.clone(),
            fail: std::sync::Arc::clone(&fail),
        };
        let mut chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(fault_storage),
            u64::from(headers.last().unwrap().time),
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                u64::from(headers.last().unwrap().time),
            )
            .unwrap();

        fail.arm(
            crate::storage::FileId::BlockSegment(0),
            crate::storage::Operation::Write,
        );
        let checked1 = decode_checked(&chain, 1, &blocks[0]);
        assert!(matches!(
            chain.connect_blocks_indexed(&checked1, &[]),
            Err(super::ConnectBlocksError::Storage(_))
        ));
        assert!(!chain.inner.borrow().needs_recovery());
        assert_eq!(chain.blocks_connected(), 0);

        for height in 1..=44usize {
            let checked = decode_checked(&chain, height, &blocks[height - 1]);
            chain.connect_blocks_indexed(&checked, &[]).unwrap();
        }
        assert_eq!(chain.blocks_connected(), 44);

        fail.arm(
            crate::storage::FileId::BlockMeta,
            crate::storage::Operation::Sync,
        );
        assert!(chain.inner.borrow_mut().checkpoint_utxo().is_err());
        assert!(!chain.inner.borrow().needs_recovery());
        assert_eq!(
            super::lock_header_store(&chain.shared_store().unwrap()).blocks_height(),
            0
        );

        fail.arm(
            crate::storage::FileId::UtxoGrid,
            crate::storage::Operation::Sync,
        );
        assert!(chain.inner.borrow_mut().checkpoint_utxo().is_err());
        assert!(!chain.inner.borrow().needs_recovery());
        assert_eq!(
            super::lock_header_store(&chain.shared_store().unwrap()).blocks_height(),
            0
        );

        chain.inner.borrow_mut().checkpoint_utxo().unwrap();
        assert_eq!(
            super::lock_header_store(&chain.shared_store().unwrap()).blocks_height(),
            44
        );

        let checked45 = decode_checked(&chain, 45, &blocks[44]);
        chain.connect_blocks_indexed(&checked45, &[]).unwrap();
        fail.arm(
            crate::storage::FileId::Superblock,
            crate::storage::Operation::Write,
        );
        assert!(chain.inner.borrow_mut().checkpoint_utxo().is_err());
        assert!(chain.inner.borrow().needs_recovery());
        assert_eq!(
            chain.inner.borrow_mut().checkpoint_utxo(),
            Err(crate::storage::StorageError::needs_recovery())
        );
        drop(chain);

        let recovered = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(shared),
            u64::from(headers.last().unwrap().time),
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        assert_eq!(recovered.blocks_connected(), 44);
    }

    #[test]
    fn index_commit_failure_during_off_lock_block_storage_work_stops_the_chain_commit() {
        let network = crate::chainparams::Network::Regtest;
        let blocks = coinbase_blocks(network, 2);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        let clock = u64::from(headers.last().unwrap().time);

        for fail_during_checkpoint in [false, true] {
            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let blk_write_gate = std::sync::Arc::new(OpGate::default());
            let utxo_grid_sync_gate = std::sync::Arc::new(OpGate::default());
            let mut chain = super::Chain::open_with_storage_and_nursery_bytes(
                network,
                Box::new(GatedBlockStorage {
                    inner: shared.clone(),
                    blk_write_gate: std::sync::Arc::clone(&blk_write_gate),
                    block_meta_sync_gate: std::sync::Arc::new(OpGate::default()),
                    utxo_grid_sync_gate: std::sync::Arc::clone(&utxo_grid_sync_gate),
                    provide_block_storage: true,
                }),
                clock,
                std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
            )
            .unwrap();
            chain
                .extend(crate::fixtures::headers_batch(&headers), clock)
                .unwrap();
            let first = decode_checked(&chain, 1, &blocks[0]);
            chain.connect_blocks(&first, &[]).unwrap();
            chain.flush().unwrap();
            let second = decode_checked(&chain, 2, &blocks[1]);
            if fail_during_checkpoint {
                chain.connect_blocks(&second, &[]).unwrap();
            }

            let entered = if fail_during_checkpoint {
                utxo_grid_sync_gate.arm()
            } else {
                blk_write_gate.arm()
            };
            let store = chain.shared_store().unwrap();
            let disk = shared.clone();
            let index_worker = std::thread::spawn(move || {
                let release = entered.recv_timeout(BLOCK_STORAGE_GATE_TIMEOUT).unwrap();
                let mut guard = store.store.try_lock().unwrap();
                let filter = crate::blockfilter::BasicFilter::from_elements(
                    network.genesis().hash(),
                    std::iter::empty::<&[u8]>(),
                );
                let (pending, _) = crate::storage::PendingFilter::new(
                    filter,
                    bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                );
                guard.append_filters(&[pending.record()]).unwrap();
                let snapshot = guard.begin_flush_filters().unwrap().unwrap();
                let prepared = crate::storage::HeaderStore::prepare_filter_flush(snapshot).unwrap();
                disk.disk().set_fail_once_at(0, std::io::ErrorKind::Other);
                assert!(guard.commit_prepared_filters(prepared).is_err());
                assert!(guard.needs_recovery());
                drop(guard);
                release.send(()).unwrap();
            });

            if fail_during_checkpoint {
                assert!(chain.inner.borrow_mut().checkpoint_utxo().is_err());
                assert_eq!(chain.blocks_connected(), 2);
            } else {
                assert!(matches!(
                    chain.connect_blocks_indexed(&second, &[]),
                    Err(super::ConnectBlocksError::Storage(_))
                ));
                assert_eq!(chain.blocks_connected(), 1);
            }
            index_worker.join().unwrap();
            assert!(chain.inner.borrow().needs_recovery());
            assert_eq!(
                super::lock_header_store(&chain.shared_store().unwrap()).blocks_height(),
                1
            );
            drop(chain);

            let recovered = super::Chain::open_with_storage_and_nursery_bytes(
                network,
                Box::new(shared),
                clock,
                std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
            )
            .unwrap();
            assert_eq!(recovered.blocks_connected(), 1);
        }
    }

    #[test]
    fn resolve_and_verify_tx_candidates_matches_lookup_transaction_on_trailing_bytes_and_corrupt_meta()
     {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let genesis_hash = genesis.hash();
        let genesis_bytes = network.genesis_block_bytes();
        let genesis_tx_pos = crate::txindex::TxPos {
            block_height: 0,
            offset: u32::try_from(crate::block::BLOCK_HEADER_SIZE + 1).unwrap(),
            len: u32::try_from(genesis_bytes.len() - crate::block::BLOCK_HEADER_SIZE - 1).unwrap(),
        };
        let mut genesis_slice = &genesis_bytes[crate::block::BLOCK_HEADER_SIZE + 1..];
        let genesis_tx = <crate::transaction::Transaction as crate::serialize::Decode>::decode(
            &mut genesis_slice,
        )
        .unwrap();
        let genesis_txid = genesis_tx.txid();

        let embedded_tx = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
                    vout: 0,
                },
                script_sig: vec![0x51],
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let embedded_txid = embedded_tx.txid();
        let mut embedded_bytes = Vec::new();
        crate::serialize::Encode::encode(&embedded_tx, &mut embedded_bytes);

        let mut blocks = coinbase_blocks(network, 105);
        let coinbase1_txid = blocks[0].transactions.as_ref().unwrap().first.txid();
        let prev_block = blocks.last().unwrap();
        let prev_hash = prev_block.header.hash();

        let trailing_height = blocks.len() + 1;
        let mut script_sig = crate::block::encode_bip34_height(
            std::num::NonZeroUsize::new(trailing_height).unwrap(),
        )
        .as_slice()
        .to_vec();
        script_sig.extend_from_slice(&(trailing_height as u32).to_le_bytes());
        let mut payload = embedded_bytes.clone();
        payload.push(0x00);
        let trailing_coinbase = crate::transaction::Transaction::new(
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
            vec![crate::transaction::TxOut {
                value: 50_0000_0000,
                script_pubkey: payload,
            }],
            0,
        )
        .unwrap();
        let trailing_block = crate::block::Block {
            header: crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev_hash,
                merkle_root: crate::merkle::root(vec![trailing_coinbase.txid().to_byte_array()])
                    .hash,
                time: prev_block.header.time + 1,
                ..genesis
            }),
            transactions: Some(crate::block::Transactions {
                first: trailing_coinbase,
                rest: Vec::new(),
            }),
        };
        let mut raw_trailing_block = Vec::new();
        crate::serialize::Encode::encode(&trailing_block, &mut raw_trailing_block);
        let embedded_offset = raw_trailing_block
            .windows(embedded_bytes.len())
            .position(|window| window == embedded_bytes.as_slice())
            .unwrap();
        let trailing_pos = crate::txindex::TxPos {
            block_height: u32::try_from(trailing_height).unwrap(),
            offset: u32::try_from(embedded_offset).unwrap(),
            len: u32::try_from(embedded_bytes.len() + 1).unwrap(),
        };
        blocks.push(trailing_block);

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(headers.last().unwrap().time);
        let mut chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(shared.clone()),
            clock,
            std::num::NonZeroUsize::new(1024 * 1024).unwrap(),
        )
        .unwrap();
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        let checked: Vec<_> = blocks
            .iter()
            .enumerate()
            .map(|(index, block)| decode_checked(&chain, index + 1, block))
            .collect();
        let checked_rest: Vec<_> = checked[1..].iter().collect();
        chain.connect_blocks(&checked[0], &checked_rest).unwrap();
        chain.flush().unwrap();

        let txid_key = |txid: bitcoin_hashes::sha256d::Hash, tx_num: u64| {
            let mut prefix = [0u8; crate::txindex::TXID_PREFIX_BYTES];
            prefix.copy_from_slice(&txid.as_byte_array()[..crate::txindex::TXID_PREFIX_BYTES]);
            crate::txindex::TxidKey::new(prefix, crate::txindex::TxNum::new(tx_num).unwrap())
        };
        {
            let store = chain.shared_store().unwrap();
            let mut guard = super::lock_header_store(&store);
            let mut txpos_records = vec![(*genesis_hash.as_byte_array(), vec![genesis_tx_pos])];
            let mut txid_records = vec![(
                *genesis_hash.as_byte_array(),
                vec![txid_key(genesis_txid, 0)],
            )];
            for (index, block) in blocks.iter().enumerate() {
                let height = index + 1;
                let block_hash = *block.header.hash().as_byte_array();
                let tx_num = u64::try_from(height).unwrap();
                if height == trailing_height {
                    txpos_records.push((block_hash, vec![trailing_pos]));
                    txid_records.push((block_hash, vec![txid_key(embedded_txid, tx_num)]));
                } else {
                    let mut raw_block = Vec::new();
                    crate::serialize::Encode::encode(block, &mut raw_block);
                    let pos = crate::txindex::TxPos {
                        block_height: u32::try_from(height).unwrap(),
                        offset: u32::try_from(crate::block::BLOCK_HEADER_SIZE + 1).unwrap(),
                        len: u32::try_from(raw_block.len() - crate::block::BLOCK_HEADER_SIZE - 1)
                            .unwrap(),
                    };
                    let txid = block.transactions.as_ref().unwrap().first.txid();
                    txpos_records.push((block_hash, vec![pos]));
                    txid_records.push((block_hash, vec![txid_key(txid, tx_num)]));
                }
            }
            let borrowed_txpos: Vec<_> = txpos_records
                .iter()
                .map(|(block_hash, positions)| crate::storage::TxposBlockRecord {
                    block_hash: *block_hash,
                    positions: positions.as_slice(),
                })
                .collect();
            guard.append_txpos(&borrowed_txpos).unwrap();
            guard.flush_txpos().unwrap();
            let borrowed_txid: Vec<_> = txid_records
                .iter()
                .map(|(block_hash, keys)| crate::storage::TxidBlockRecord {
                    block_hash: *block_hash,
                    keys: keys.as_slice(),
                })
                .collect();
            guard.append_txid(&borrowed_txid).unwrap();
            guard.flush_txid().unwrap();
        }

        let resolve = |chain: &super::Chain, txid: bitcoin_hashes::sha256d::Hash| {
            let inner = chain.inner.borrow();
            let plan = inner.tx_index_lookup_plan(txid).unwrap();
            let epoch = plan.epoch();
            let candidates = plan.find_candidates().unwrap();
            let super::TxCandidatesResolution::Ready(resolved) =
                inner.resolve_tx_candidates(epoch, &candidates).unwrap()
            else {
                panic!("expected ready candidates");
            };
            super::resolve_and_verify_tx_candidates(txid, &resolved)
        };

        for txid in [genesis_txid, coinbase1_txid] {
            let lookup_stored = chain
                .inner
                .borrow()
                .lookup_transaction(txid)
                .unwrap()
                .unwrap();
            let resolved_tx = resolve(&chain, txid).unwrap().unwrap();
            assert_eq!(resolved_tx.stored, lookup_stored);
            assert_eq!(resolved_tx.transaction.txid(), txid);
        }

        let lookup_trailing = chain
            .inner
            .borrow()
            .lookup_transaction(embedded_txid)
            .unwrap_err()
            .kind();
        let resolve_trailing = resolve(&chain, embedded_txid).unwrap_err().kind();
        assert_eq!(
            lookup_trailing,
            crate::index::IndexErrorKind::CorruptBlock {
                height: trailing_height,
            }
        );
        assert_eq!(resolve_trailing, lookup_trailing);

        shared
            .disk()
            .corrupt_bit(crate::storage::FileId::TxposMeta, 10, 0);
        let lookup_corrupt_meta = chain
            .inner
            .borrow()
            .lookup_transaction(coinbase1_txid)
            .unwrap_err()
            .kind();
        let resolve_corrupt_meta = resolve(&chain, coinbase1_txid).unwrap_err().kind();
        assert_eq!(
            lookup_corrupt_meta,
            crate::index::IndexErrorKind::CorruptTxposMeta { height: 1 }
        );
        assert_eq!(resolve_corrupt_meta, lookup_corrupt_meta);
    }

    #[test]
    fn verify_tx_candidate_checks_all_error_and_mismatch_paths() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let genesis_hash = genesis.hash();
        let genesis_bytes = network.genesis_block_bytes();
        let mut genesis_slice = &genesis_bytes[crate::block::BLOCK_HEADER_SIZE + 1..];
        let genesis_tx = <crate::transaction::Transaction as crate::serialize::Decode>::decode(
            &mut genesis_slice,
        )
        .unwrap();
        let genesis_txid = genesis_tx.txid();
        let other_txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0xAA; 32]);
        let valid_meta = crate::storage::TxIndexHeightMeta {
            block_hash: *genesis_hash.as_byte_array(),
            end_tx_num: 1,
        };
        let genesis_loc = |offset: u32, len: u32, tx_num: u64| super::TxCandidateLocation {
            tx_num,
            pos: crate::txindex::TxPos {
                block_height: 0,
                offset,
                len,
            },
            expected_hash: genesis_hash,
        };
        let genesis_source = || {
            super::TxBlockBytesSource::<
                fn(u32, u32) -> Result<Vec<u8>, crate::storage::ReadBlockError>,
            >::Genesis(network)
        };

        let meta_io = super::verify_tx_candidate(
            genesis_txid,
            genesis_loc(0, 1, 0),
            || {
                Err(crate::storage::ReadBlockError::Io(
                    crate::storage::StorageError::from_io(
                        crate::storage::FileId::TxposMeta,
                        crate::storage::Operation::Read,
                        &std::io::Error::from(std::io::ErrorKind::Other),
                    ),
                ))
            },
            genesis_source(),
        )
        .unwrap_err();
        assert!(meta_io.is_storage());

        let meta_corrupt = super::verify_tx_candidate(
            genesis_txid,
            genesis_loc(0, 1, 0),
            || Err(crate::storage::ReadBlockError::Corrupt),
            genesis_source(),
        )
        .unwrap_err()
        .kind();
        assert_eq!(
            meta_corrupt,
            crate::index::IndexErrorKind::CorruptTxposMeta { height: 0 }
        );

        let end_tx_num_boundary = super::verify_tx_candidate(
            genesis_txid,
            genesis_loc(0, 1, 1),
            || Ok(valid_meta),
            genesis_source(),
        )
        .unwrap_err()
        .kind();
        assert_eq!(
            end_tx_num_boundary,
            crate::index::IndexErrorKind::CorruptTxpos { tx_num: 1 }
        );

        let hash_mismatch = super::verify_tx_candidate(
            genesis_txid,
            genesis_loc(0, 1, 0),
            || {
                Ok(crate::storage::TxIndexHeightMeta {
                    block_hash: [0xFF; 32],
                    end_tx_num: 1,
                })
            },
            genesis_source(),
        )
        .unwrap();
        assert!(hash_mismatch.is_none());

        for (offset, len) in [
            (u32::MAX, 1),
            (0, u32::try_from(genesis_bytes.len() + 1).unwrap()),
        ] {
            let oob = super::verify_tx_candidate(
                genesis_txid,
                genesis_loc(offset, len, 0),
                || Ok(valid_meta),
                genesis_source(),
            )
            .unwrap_err()
            .kind();
            assert_eq!(
                oob,
                crate::index::IndexErrorKind::CorruptTxpos { tx_num: 0 }
            );
        }

        let stored_loc = |len: u32| super::TxCandidateLocation {
            tx_num: 0,
            pos: crate::txindex::TxPos {
                block_height: 1,
                offset: 81,
                len,
            },
            expected_hash: genesis_hash,
        };
        let stored_io = super::verify_tx_candidate(
            genesis_txid,
            stored_loc(10),
            || Ok(valid_meta),
            super::TxBlockBytesSource::Stored(|_, _| {
                Err(crate::storage::ReadBlockError::Io(
                    crate::storage::StorageError::from_io(
                        crate::storage::FileId::BlockSegment(0),
                        crate::storage::Operation::Read,
                        &std::io::Error::from(std::io::ErrorKind::Other),
                    ),
                ))
            }),
        )
        .unwrap_err();
        assert!(stored_io.is_storage());

        let stored_corrupt = super::verify_tx_candidate(
            genesis_txid,
            stored_loc(10),
            || Ok(valid_meta),
            super::TxBlockBytesSource::Stored(|_, _| Err(crate::storage::ReadBlockError::Corrupt)),
        )
        .unwrap_err()
        .kind();
        assert_eq!(
            stored_corrupt,
            crate::index::IndexErrorKind::CorruptBlock { height: 1 }
        );

        let decode_corrupt = super::verify_tx_candidate(
            genesis_txid,
            stored_loc(2),
            || Ok(valid_meta),
            super::TxBlockBytesSource::Stored(|_, _| Ok(vec![0x01, 0x02])),
        )
        .unwrap_err()
        .kind();
        assert_eq!(
            decode_corrupt,
            crate::index::IndexErrorKind::CorruptBlock { height: 1 }
        );

        let mut raw_genesis_tx = genesis_bytes[crate::block::BLOCK_HEADER_SIZE + 1..].to_vec();
        let txid_mismatch = super::verify_tx_candidate(
            other_txid,
            genesis_loc(
                u32::try_from(crate::block::BLOCK_HEADER_SIZE + 1).unwrap(),
                u32::try_from(raw_genesis_tx.len()).unwrap(),
                0,
            ),
            || Ok(valid_meta),
            genesis_source(),
        )
        .unwrap();
        assert!(txid_mismatch.is_none());

        raw_genesis_tx.push(0x00);
        let trailing_err = super::verify_tx_candidate(
            genesis_txid,
            stored_loc(u32::try_from(raw_genesis_tx.len()).unwrap()),
            || Ok(valid_meta),
            super::TxBlockBytesSource::Stored(|_, _| Ok(raw_genesis_tx)),
        )
        .unwrap_err()
        .kind();
        assert_eq!(
            trailing_err,
            crate::index::IndexErrorKind::CorruptBlock { height: 1 }
        );
    }

    #[test]
    fn zmq_gets_each_connected_block_in_order_after_the_initial_download() {
        use crate::serialize::Encode;

        fn clock_with_block_2_at_the_tip_age_limit() -> u64 {
            let genesis = crate::chainparams::Network::Regtest.genesis();
            u64::from(genesis.time) + 2 + super::IBD_TIP_AGE_SECONDS_MAX
        }

        fn raw(block: &crate::block::Block) -> Vec<u8> {
            let mut raw = Vec::new();
            block.encode(&mut raw);
            raw
        }

        let network = crate::chainparams::Network::Regtest;
        let stale = coinbase_branch(network, 2, 0);
        let best = coinbase_branch(network, 3, 1_000);
        let headers = |blocks: &[crate::block::Block]| -> Vec<crate::block::BlockHeader> {
            blocks.iter().map(|block| block.header).collect()
        };
        let (sender, mut published) =
            crate::zmq::test_support::channel(clock_with_block_2_at_the_tip_age_limit);
        let mut chain = regtest_with(&headers(&stale));
        chain.inner.borrow_mut().attach_zmq(sender);

        let first = decode_checked(&chain, 1, &stale[0]);
        chain.connect_blocks(&first, &[]).unwrap();
        assert_eq!(published.take(), None);
        let second = decode_checked(&chain, 2, &stale[1]);
        chain.connect_blocks(&second, &[]).unwrap();

        assert_eq!(
            on_locator(&mut chain, &headers(&best)),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height: 0,
            })
        );
        let first = decode_checked(&chain, 1, &best[0]);
        chain.connect_blocks(&first, &[]).unwrap();
        let second = decode_checked(&chain, 2, &best[1]);
        let third = decode_checked(&chain, 3, &best[2]);
        chain.connect_blocks(&second, &[&third]).unwrap();

        for (sequence, block) in [&stale[1], &best[0], &best[1], &best[2]]
            .into_iter()
            .enumerate()
        {
            let sequence = u32::try_from(sequence).unwrap();
            let mut hash = block.header.hash().to_byte_array();
            hash.reverse();
            for (topic, body) in [
                (crate::zmq::Topic::RawBlock, raw(block)),
                (crate::zmq::Topic::HashBlock, hash.to_vec()),
            ] {
                assert_eq!(published.take(), Some((topic, body, sequence)));
            }
        }
        assert_eq!(published.take(), None);
    }

    #[test]
    fn zmq_gets_each_connected_block_transaction_in_order_after_the_initial_download() {
        use crate::serialize::Encode;

        fn clock_with_block_2_at_the_tip_age_limit() -> u64 {
            let genesis = crate::chainparams::Network::Regtest.genesis();
            u64::from(genesis.time) + 2 + super::IBD_TIP_AGE_SECONDS_MAX
        }

        fn raw_tx(transaction: &crate::transaction::Transaction) -> Vec<u8> {
            let mut raw = Vec::new();
            transaction.encode(&mut raw);
            raw
        }

        fn reversed(hash: bitcoin_hashes::sha256d::Hash) -> Vec<u8> {
            let mut bytes = hash.to_byte_array();
            bytes.reverse();
            bytes.to_vec()
        }

        let network = crate::chainparams::Network::Regtest;
        let blocks = coinbase_branch(network, 3, 2_000);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();

        let (sender, mut published) = crate::zmq::test_support::channel_with_topics(
            &crate::zmq::Topic::ALL,
            clock_with_block_2_at_the_tip_age_limit,
        );
        let mut chain = regtest_with(&headers);
        chain.inner.borrow_mut().attach_zmq(sender);

        let first = decode_checked(&chain, 1, &blocks[0]);
        chain.connect_blocks(&first, &[]).unwrap();
        assert_eq!(published.take(), None);

        let second = decode_checked(&chain, 2, &blocks[1]);
        let third = decode_checked(&chain, 3, &blocks[2]);
        chain.connect_blocks(&second, &[&third]).unwrap();

        for (sequence, block) in [&blocks[1], &blocks[2]].into_iter().enumerate() {
            let sequence = u32::try_from(sequence).unwrap();
            let mut raw_block = Vec::new();
            block.encode(&mut raw_block);
            let coinbase = &block.transactions.as_ref().unwrap().first;
            let mut sequence_connect = reversed(block.header.hash());
            sequence_connect.push(b'C');
            for (topic, body) in [
                (crate::zmq::Topic::RawBlock, raw_block),
                (crate::zmq::Topic::HashBlock, reversed(block.header.hash())),
                (crate::zmq::Topic::RawTx, raw_tx(coinbase)),
                (crate::zmq::Topic::HashTx, reversed(coinbase.txid())),
                (crate::zmq::Topic::Sequence, sequence_connect),
            ] {
                assert_eq!(published.take(), Some((topic, body, sequence)));
            }
        }
        assert_eq!(published.take(), None);

        let (hashtx_sender, mut hashtx_published) = crate::zmq::test_support::channel_with_topics(
            &[crate::zmq::Topic::HashTx],
            clock_with_block_2_at_the_tip_age_limit,
        );
        let mut chain = regtest_with(&headers);
        chain.inner.borrow_mut().attach_zmq(hashtx_sender);
        let first = decode_checked(&chain, 1, &blocks[0]);
        let second = decode_checked(&chain, 2, &blocks[1]);
        chain.connect_blocks(&first, &[&second]).unwrap();
        for (sequence, block) in [&blocks[0], &blocks[1]].into_iter().enumerate() {
            let sequence = u32::try_from(sequence).unwrap();
            let coinbase = &block.transactions.as_ref().unwrap().first;
            assert_eq!(
                hashtx_published.take(),
                Some((
                    crate::zmq::Topic::HashTx,
                    reversed(coinbase.txid()),
                    sequence
                ))
            );
        }
        assert_eq!(hashtx_published.take(), None);
    }

    #[test]
    fn zmq_sequence_emits_disconnects_before_connects_on_shallow_and_deep_reorgs_and_ignores_trials()
     {
        fn sequence_body(hash: bitcoin_hashes::sha256d::Hash, label: u8) -> Vec<u8> {
            let mut body = hash.to_byte_array().to_vec();
            body.reverse();
            body.push(label);
            body
        }

        fn branch_from(
            network: crate::chainparams::Network,
            mut prev: crate::block::BlockHeader,
            start_height: usize,
            count: usize,
            salt: u32,
        ) -> Vec<crate::block::Block> {
            let mut blocks = Vec::with_capacity(count);
            for offset in 0..count {
                let height = start_height + offset;
                let mut script_sig =
                    crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                        .as_slice()
                        .to_vec();
                script_sig.extend_from_slice(&(salt + height as u32).to_le_bytes());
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
                    vec![crate::transaction::TxOut {
                        value: 50_0000_0000 >> (height / 150),
                        script_pubkey: vec![0x51; 32],
                    }],
                    0,
                )
                .unwrap();
                let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                    version: crate::fixtures::HEADER_VERSION,
                    prev: prev.hash(),
                    merkle_root: crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash,
                    time: prev.time + 1,
                    ..network.genesis()
                });
                prev = header;
                blocks.push(crate::block::Block {
                    header,
                    transactions: Some(crate::block::Transactions {
                        first: coinbase,
                        rest: Vec::new(),
                    }),
                });
            }
            blocks
        }

        let network = crate::chainparams::Network::Regtest;
        let old_branch = branch_from(network, network.genesis(), 1, 150, 2_000);
        let old_headers: Vec<_> = old_branch.iter().map(|block| block.header).collect();
        let clock = || u64::from(crate::chainparams::Network::Regtest.genesis().time) + 2_000;

        let (sender, mut published) =
            crate::zmq::test_support::channel_with_topics(&[crate::zmq::Topic::Sequence], clock);
        let mut chain = regtest_with(&old_headers);
        chain.inner.borrow_mut().attach_zmq(sender);

        for (index, block) in old_branch.iter().enumerate() {
            let checked = decode_checked(&chain, index + 1, block);
            chain.connect_blocks(&checked, &[]).unwrap();
            assert_eq!(
                published.take(),
                Some((
                    crate::zmq::Topic::Sequence,
                    sequence_body(block.header.hash(), b'C'),
                    u32::try_from(index).unwrap(),
                ))
            );
        }
        assert_eq!(published.take(), None);

        let mut next_seq = 150u32;

        let shallow_alt = branch_from(network, old_headers[148], 150, 2, 10_000);
        let shallow_headers: Vec<_> = shallow_alt.iter().map(|block| block.header).collect();
        let mut trial_raw = Vec::new();
        crate::serialize::Encode::encode(&shallow_alt[0], &mut trial_raw);
        let mut trial_position = chain
            .block_position(std::num::NonZeroUsize::new(150).unwrap())
            .unwrap();
        trial_position.hash = shallow_alt[0].header.hash();
        let trial_checked =
            crate::block::CheckedBlock::decode_raw(trial_position, &trial_raw).unwrap();
        chain
            .inner
            .borrow_mut()
            .trial_connect(149, &shallow_headers[..1], &[&trial_checked])
            .unwrap();
        assert_eq!(published.take(), None);

        assert_eq!(
            on_locator(&mut chain, &shallow_headers),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height: 149,
            })
        );
        assert_eq!(
            published.take(),
            Some((
                crate::zmq::Topic::Sequence,
                sequence_body(old_headers[149].hash(), b'D'),
                next_seq,
            ))
        );
        next_seq += 1;
        assert_eq!(published.take(), None);

        for (offset, block) in shallow_alt.iter().enumerate() {
            let checked = decode_checked(&chain, 150 + offset, block);
            chain.connect_blocks(&checked, &[]).unwrap();
            assert_eq!(
                published.take(),
                Some((
                    crate::zmq::Topic::Sequence,
                    sequence_body(block.header.hash(), b'C'),
                    next_seq,
                ))
            );
            next_seq += 1;
        }
        assert_eq!(published.take(), None);

        let deep_alt = branch_from(network, network.genesis(), 1, 152, 20_000);
        let deep_headers: Vec<_> = deep_alt.iter().map(|block| block.header).collect();
        assert_eq!(
            on_locator(&mut chain, &deep_headers),
            Ok(super::Extended::Reorged {
                full: false,
                fork_height: 0,
            })
        );

        let expected_disconnected: Vec<_> = old_headers[..149]
            .iter()
            .chain(shallow_headers.iter())
            .rev()
            .map(crate::block::BlockHeader::hash)
            .collect();
        assert_eq!(expected_disconnected.len(), 151);
        for hash in expected_disconnected {
            assert_eq!(
                published.take(),
                Some((
                    crate::zmq::Topic::Sequence,
                    sequence_body(hash, b'D'),
                    next_seq,
                ))
            );
            next_seq += 1;
        }
        assert_eq!(published.take(), None);

        let first_deep = decode_checked(&chain, 1, &deep_alt[0]);
        chain.connect_blocks(&first_deep, &[]).unwrap();
        assert_eq!(
            published.take(),
            Some((
                crate::zmq::Topic::Sequence,
                sequence_body(deep_headers[0].hash(), b'C'),
                next_seq,
            ))
        );
        assert_eq!(published.take(), None);
    }

    #[test]
    fn mining_base_advance_regtest_matches_chain_mining_base_across_median_window() {
        let network = crate::chainparams::Network::Regtest;
        let mut chain = super::ChainInner::new_with_config(
            network,
            crate::script_pool::ScriptPool::single_thread(),
        );
        let mut pool = crate::submission::BlockPool::default();
        let clock = u64::from(network.genesis().time) + 1_000_000;
        let mut base = chain.mining_base(clock);
        for step in 0..25 {
            assert_eq!(base, chain.mining_base(clock), "step {step}");
            let mut tries = 10_000;
            let block = crate::mining::Template::new(base, vec![0x51], Vec::new())
                .mine(crate::transaction::Amount::ZERO, &mut tries)
                .unwrap();
            let raw = crate::mining::encode_block(&block);
            crate::submission::submit(&mut chain, &mut pool, &raw, clock).unwrap();
            base = base.advance_regtest(&block.header, clock);
        }
        assert_eq!(base, chain.mining_base(clock));
        assert_eq!(chain.connected_height(), 25);
    }

    #[test]
    fn a_checkpoint_syncs_its_files_together_and_writes_the_superblock_only_after_that() {
        let network = crate::chainparams::Network::Regtest;
        let blocks = coinbase_blocks(network, 40);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(headers.last().unwrap().time);
        let budget = std::num::NonZeroUsize::new(1024 * 1024).unwrap();
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(shared.clone()),
            clock,
            budget,
        )
        .unwrap();
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        for (height, block) in (1..).zip(&blocks) {
            let checked = decode_checked(&chain, height, block);
            chain.connect_blocks(&checked, &[]).unwrap();
        }

        let barrier = [
            crate::storage::FileId::BlockSegment(0),
            crate::storage::FileId::UndoSegment(0),
            crate::storage::FileId::BlockMeta,
            crate::storage::FileId::UtxoGrid,
        ];
        let checkpoint_ops = |chain: &super::Chain| {
            shared.disk().clear_trace();
            let result = chain.inner.borrow_mut().checkpoint_utxo();
            let ops: Vec<(crate::storage::FileId, bool)> = shared
                .disk()
                .ops()
                .iter()
                .filter_map(|op| match op {
                    crate::storage::test_support::RecordedOp::Write { file, .. } => {
                        Some((*file, false))
                    }
                    crate::storage::test_support::RecordedOp::Sync { file } => Some((*file, true)),
                    _ => None,
                })
                .collect();
            (result, ops)
        };

        for failed in barrier {
            shared.fail_next(failed, crate::storage::Operation::Sync);
            let (result, ops) = checkpoint_ops(&chain);
            assert!(matches!(
                result,
                Err(crate::storage::StorageError::Io {
                    file,
                    operation: crate::storage::Operation::Sync,
                    ..
                }) if file == failed
            ));
            assert!(
                ops.iter()
                    .all(|&(file, _)| file != crate::storage::FileId::Superblock)
            );
            assert!(!chain.inner.borrow().needs_recovery());
            let crashed = super::Chain::open_with_storage_and_nursery_bytes(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    shared.disk().reboot(),
                )),
                clock,
                budget,
            )
            .unwrap();
            assert_eq!(crashed.blocks_connected(), 0);
        }

        let (result, ops) = checkpoint_ops(&chain);
        result.unwrap();
        let first_sync = ops.iter().position(|&(_, synced)| synced).unwrap();
        let (writes, synced) = ops.split_at(first_sync);
        assert!(writes.contains(&(crate::storage::FileId::BlockMeta, false)));
        assert!(writes.contains(&(crate::storage::FileId::UtxoGrid, false)));
        let (data_syncs, commit) = synced.split_at(barrier.len());
        assert_eq!(data_syncs, barrier.map(|file| (file, true)));
        assert_eq!(shared.disk().sync_batches(), [barrier]);
        assert!(!commit.is_empty());
        assert!(
            commit
                .iter()
                .all(|&(file, _)| file == crate::storage::FileId::Superblock)
        );
        drop(chain);

        let committed = super::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                shared.disk().reboot(),
            )),
            clock,
            budget,
        )
        .unwrap();
        assert_eq!(committed.blocks_connected(), 40);
    }

    #[test]
    fn chain_prune_blockchain_enforces_modes_index_floor_and_pruned_reads() {
        let network = crate::chainparams::Network::Regtest;
        let total_blocks = 20;
        let blocks = coinbase_blocks(network, total_blocks);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(headers.last().unwrap().time);
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain =
            super::Chain::open_with_storage(network, Box::new(shared.clone()), clock).unwrap();
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        for (height, block) in (1..).zip(&blocks) {
            let checked = decode_checked(&chain, height, block);
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        chain.inner.borrow_mut().checkpoint_utxo().unwrap();

        assert_eq!(
            chain.inner.borrow_mut().prune_blockchain(10),
            Err(super::PruneBlockchainError::NotPruneMode)
        );
        chain
            .inner
            .borrow_mut()
            .set_prune_mode(crate::storage::PruneMode::from_mib(550).unwrap());
        assert_eq!(
            chain.inner.borrow_mut().prune_blockchain(10),
            Err(super::PruneBlockchainError::AutomaticMode)
        );
        chain
            .inner
            .borrow_mut()
            .set_prune_mode(crate::storage::PruneMode::Manual);
        assert_eq!(chain.inner.borrow_mut().prune_blockchain(10).unwrap(), 0);

        let ts_target = u64::from(blocks[total_blocks - 1].header.time) + 10_000;
        assert!(ts_target > 1_000_000_000);
        assert_eq!(
            chain
                .inner
                .borrow_mut()
                .prune_blockchain(ts_target)
                .unwrap(),
            0
        );

        let floor_without_indexes = {
            let inner = chain.inner.borrow();
            let super::StoreState::Persistent(store) = &inner.store else {
                panic!("expected persistent store");
            };
            let guard = super::lock_header_store(store);
            inner.prune_index_floor(&guard)
        };
        assert_eq!(floor_without_indexes, total_blocks);

        chain
            .inner
            .borrow_mut()
            .set_index_config(crate::index::IndexConfig {
                blockfilterindex: true,
                txindex: false,
                electrumindex: false,
            });
        let floor_with_blockfilter = {
            let inner = chain.inner.borrow();
            let super::StoreState::Persistent(store) = &inner.store else {
                panic!("expected persistent store");
            };
            let guard = super::lock_header_store(store);
            inner.prune_index_floor(&guard)
        };
        assert_eq!(floor_with_blockfilter, 0);
    }

    #[test]
    fn prune_index_floor_ignores_unflushed_filter_buffer_and_blocks_pruned_reopen_or_reorg() {
        let network = crate::chainparams::Network::Regtest;
        let total_blocks = crate::storage::PRUNE_KEEP_BLOCKS + 10;
        let mut blocks = Vec::with_capacity(total_blocks);
        let mut prev = network.genesis();
        let base_time = prev.time + 10_000;
        for height in 1..=total_blocks {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&(height as u32).to_le_bytes());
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
                vec![crate::transaction::TxOut {
                    value: 50_0000_0000_i64 >> (height / 150),
                    script_pubkey: vec![0x51; 32],
                }],
                0,
            )
            .unwrap();
            let block_time = if height == 5 {
                base_time + 5_000
            } else {
                base_time + (height as u32)
            };
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash,
                time: block_time,
                bits: network.genesis().bits,
                nonce: 0,
            });
            prev = header;
            blocks.push(crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            });
        }
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(base_time) + 20_000;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain =
            super::Chain::open_with_storage(network, Box::new(shared.clone()), clock).unwrap();
        {
            let inner = chain.inner.borrow();
            let super::StoreState::Persistent(store) = &inner.store else {
                panic!("expected persistent store");
            };
            let mut guard = super::lock_header_store(store);
            guard.set_segment_sectors_max(1);
            guard.set_filter_buffer_budget(64 * 1024 * 1024, 1024);
        }
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        for (height, block) in (1..).zip(&blocks) {
            let checked = decode_checked(&chain, height, block);
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        chain.inner.borrow_mut().checkpoint_utxo().unwrap();

        chain
            .inner
            .borrow_mut()
            .set_index_config(crate::index::IndexConfig {
                blockfilterindex: true,
                txindex: false,
                electrumindex: false,
            });
        let (mut consumers, _) = chain
            .inner
            .borrow()
            .with_store(|store| {
                crate::index::open_consumers_with_heights(
                    store,
                    crate::index::IndexConfig {
                        blockfilterindex: true,
                        txindex: false,
                        electrumindex: false,
                    },
                )
            })
            .unwrap();
        let _ =
            crate::index::step_consumers_on_inner(&mut chain.inner.borrow_mut(), &mut consumers, 4)
                .unwrap();
        let (buffered_count, floor_before_flush) = {
            let inner = chain.inner.borrow();
            let super::StoreState::Persistent(store) = &inner.store else {
                panic!("expected persistent store");
            };
            let guard = super::lock_header_store(store);
            (guard.filter_count(), inner.prune_index_floor(&guard))
        };
        assert!(buffered_count > 1);
        assert_eq!(floor_before_flush, 0);

        chain.inner.borrow_mut().flush_indexes().unwrap();
        let floor_after_flush = {
            let inner = chain.inner.borrow();
            let super::StoreState::Persistent(store) = &inner.store else {
                panic!("expected persistent store");
            };
            let guard = super::lock_header_store(store);
            inner.prune_index_floor(&guard)
        };
        assert_eq!(floor_after_flush, buffered_count - 1);

        chain
            .inner
            .borrow_mut()
            .set_index_config(crate::index::IndexConfig::default());
        chain
            .inner
            .borrow_mut()
            .configure_prune_mode(crate::storage::PruneMode::Manual)
            .unwrap();

        let cutoff_after_4 = u64::from(base_time) + 100 + 2 * 60 * 60;
        assert_eq!(
            chain
                .inner
                .borrow_mut()
                .prune_blockchain(cutoff_after_4)
                .unwrap(),
            4
        );
        assert_eq!(chain.inner.borrow_mut().prune_blockchain(6).unwrap(), 6);
        assert_eq!(
            chain
                .inner
                .borrow_mut()
                .configure_prune_mode(crate::storage::PruneMode::Disabled),
            Err(crate::storage::OpenError::PrunedRequiresPruneMode)
        );
        chain
            .inner
            .borrow()
            .with_store(|store| {
                let (filter_consumers, _) = crate::index::open_consumers_with_heights(
                    store,
                    crate::index::IndexConfig {
                        blockfilterindex: true,
                        txindex: false,
                        electrumindex: false,
                    },
                );
                assert!(matches!(
                    crate::index::check_consumers_against_prune(store, &filter_consumers)
                        .unwrap_err()
                        .kind(),
                    crate::index::IndexErrorKind::PrunedBlocks {
                        index: crate::index::IndexName::BlockFilter,
                        tip_height,
                        prune_height: 6,
                    } if tip_height < 6
                ));
            })
            .unwrap();

        let mut alt_headers = headers[..6].to_vec();
        let mut alt_prev = headers[5];
        for step in 0..(total_blocks - 6 + 2) {
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: alt_prev.hash(),
                merkle_root: [0x77_u8; 32],
                time: alt_prev.time.max(base_time + 5_000) + 1 + (step as u32),
                bits: network.genesis().bits,
                nonce: 0,
            });
            alt_prev = header;
            alt_headers.push(header);
        }
        let reorg_clock = u64::from(alt_prev.time) + 100;
        let reorg_err = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&alt_headers),
                reorg_clock,
                crate::pow::chain_work_min(network),
            )
            .unwrap_err();
        assert!(matches!(reorg_err, super::ExtendError::Storage(_)));
    }

    #[test]
    fn assumeutxo_snapshot_load_background_validation_and_restart() {
        let network = crate::chainparams::Network::Regtest;
        let blocks = coinbase_branch(network, 10, 0);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(blocks.last().unwrap().header.time) + 1_000;

        let source_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut source =
            super::Chain::open_with_storage(network, Box::new(source_shared), clock).unwrap();
        source
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        for (height, block) in (1..).zip(&blocks) {
            let checked = decode_checked(&source, height, block);
            source.connect_blocks(&checked, &[]).unwrap();
        }
        source.inner.borrow_mut().checkpoint_utxo().unwrap();

        let dir = std::env::temp_dir().join(format!(
            "elo-assumeutxo-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let snapshot_path = dir.join("utxo.dat");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dump_info = {
            let inner = source.inner.borrow();
            let scan = inner.utxo_scan(&stop).unwrap();
            scan.dump_snapshot(network, 11, &snapshot_path, &stop)
                .unwrap()
        };
        assert_eq!(dump_info.coins_written, 10);
        assert_eq!(dump_info.base_height, 10);
        assert_eq!(dump_info.nchaintx, 11);

        let target_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut target =
            super::Chain::open_with_storage(network, Box::new(target_shared.clone()), clock)
                .unwrap();

        assert!(matches!(
            target.inner.borrow_mut().load_utxo_snapshot(&snapshot_path),
            Err(super::LoadSnapshotError::BlockNotInHeaderChain(_))
        ));

        target
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();

        let bad_magic_path = dir.join("bad_magic.dat");
        let mut bad_bytes = std::fs::read(&snapshot_path).unwrap();
        bad_bytes[0] ^= 0xff;
        std::fs::write(&bad_magic_path, &bad_bytes).unwrap();
        assert!(matches!(
            target
                .inner
                .borrow_mut()
                .load_utxo_snapshot(&bad_magic_path),
            Err(super::LoadSnapshotError::Snapshot(_))
        ));

        let bad_hash_path = dir.join("bad_hash.dat");
        let mut tampered = std::fs::read(&snapshot_path).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        std::fs::write(&bad_hash_path, &tampered).unwrap();
        assert!(matches!(
            target.inner.borrow_mut().load_utxo_snapshot(&bad_hash_path),
            Err(super::LoadSnapshotError::UtxoHashMismatch { .. }
                | super::LoadSnapshotError::Snapshot(_))
        ));

        let before = target.inner.borrow().chain_states(clock);
        assert_eq!(before.headers, 10);
        assert_eq!(before.chainstates.len(), 1);
        assert!(before.chainstates[0].validated);
        assert_eq!(before.chainstates[0].blocks, 0);
        assert_eq!(before.chainstates[0].coins_tip_cache_bytes, 0);

        let load_info = target
            .inner
            .borrow_mut()
            .load_utxo_snapshot(&snapshot_path)
            .unwrap();
        assert_eq!(load_info.coins_loaded, 10);
        assert_eq!(load_info.base_height, 10);
        assert_eq!(load_info.tip_hash, blocks[9].header.hash());

        let loaded = target.inner.borrow().chain_states(clock);
        assert_eq!(loaded.chainstates.len(), 2);
        assert!(loaded.chainstates[0].validated);
        assert_eq!(loaded.chainstates[0].blocks, 0);
        assert_eq!(loaded.chainstates[0].coins_tip_cache_bytes, 0);
        assert!(!loaded.chainstates[1].validated);
        assert_eq!(loaded.chainstates[1].blocks, 10);
        assert_eq!(loaded.chainstates[1].coins_tip_cache_bytes, 0);
        assert_eq!(
            loaded.chainstates[1].snapshot_blockhash,
            Some(blocks[9].header.hash())
        );

        assert!(matches!(
            target.inner.borrow_mut().load_utxo_snapshot(&snapshot_path),
            Err(super::LoadSnapshotError::SnapshotAlreadyActive)
        ));

        let tip_info = target.header_info(blocks[9].header.hash()).unwrap();
        assert_eq!(
            tip_info.status,
            super::HeaderStatus::Connected {
                confirmations: std::num::NonZeroU64::MIN,
                tx_count: None,
                next_hash: None,
            }
        );
        let genesis_info = target.header_info(network.genesis().hash()).unwrap();
        assert_eq!(
            genesis_info.status,
            super::HeaderStatus::Connected {
                confirmations: std::num::NonZeroU64::new(11).unwrap(),
                tx_count: Some(std::num::NonZeroU32::MIN),
                next_hash: Some(blocks[0].header.hash()),
            }
        );
        assert!(matches!(
            target.block_read_plan(blocks[9].header.hash()),
            Err(super::ReadStoredBlockError::NotStored)
        ));

        let alt_branch_11 = {
            let mut next_header = blocks[9].header;
            let mut out = Vec::new();
            for offset in 0..2_u8 {
                let mined = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                    version: 0x2000_0000,
                    prev: next_header.hash(),
                    merkle_root: [0x40 + offset; 32],
                    time: next_header.time + 1,
                    bits: next_header.bits,
                    nonce: 0,
                });
                next_header = mined;
                out.push(mined);
            }
            out
        };
        let alt_branch_11_longer = {
            let mut next_header = blocks[9].header;
            let mut out = Vec::new();
            for offset in 0..3_u8 {
                let mined = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                    version: 0x2000_0000,
                    prev: next_header.hash(),
                    merkle_root: [0x50 + offset; 32],
                    time: next_header.time + 2,
                    bits: next_header.bits,
                    nonce: 0,
                });
                next_header = mined;
                out.push(mined);
            }
            out
        };
        let reorg_clock = u64::from(alt_branch_11_longer.last().unwrap().time) + 1_000;
        target
            .extend(crate::fixtures::headers_batch(&alt_branch_11), reorg_clock)
            .unwrap();
        let reorged = target
            .extend_on_locator(
                crate::fixtures::headers_batch(&alt_branch_11_longer),
                reorg_clock,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorged,
            Some(super::Extended::Reorged {
                fork_height: 10,
                ..
            })
        ));

        let deep_fork = coinbase_branch(network, 15, 9_000);
        let deep_headers: Vec<_> = deep_fork.iter().map(|block| block.header).collect();
        let deep_clock = u64::from(deep_headers.last().unwrap().time) + 1_000;
        assert!(matches!(
            target.extend_on_locator(
                crate::fixtures::headers_batch(&deep_headers),
                deep_clock,
                crate::pow::Work::ZERO,
            ),
            Err(super::ExtendError::Storage(_))
        ));

        for (height, block) in (1..=5).zip(&blocks[..5]) {
            let checked = decode_checked(&target, height, block);
            let step = target
                .inner
                .borrow_mut()
                .connect_background_block(&checked)
                .unwrap();
            assert!(matches!(
                step,
                super::BackgroundValidationStep::Progress { .. }
            ));
        }
        let mid_unflushed = target.inner.borrow().chain_states(clock);
        assert_eq!(mid_unflushed.chainstates.len(), 2);
        assert!(mid_unflushed.chainstates[0].coins_tip_cache_bytes > 0);
        assert_eq!(mid_unflushed.chainstates[1].coins_tip_cache_bytes, 0);
        target.inner.borrow_mut().flush_background().unwrap();
        let mid = target.inner.borrow().chain_states(clock);
        assert_eq!(mid.chainstates.len(), 2);
        assert_eq!(mid.chainstates[0].blocks, 5);
        assert_eq!(mid.chainstates[0].coins_tip_cache_bytes, 0);
        assert_eq!(mid.chainstates[1].blocks, 10);
        drop(target);

        let rebooted =
            crate::storage::test_support::SharedSimStorage::new(target_shared.disk().reboot());
        let reopened = super::Chain::open_with_storage(network, Box::new(rebooted), clock).unwrap();
        let after_restart = reopened.inner.borrow().chain_states(clock);
        assert_eq!(after_restart.chainstates.len(), 2);
        assert_eq!(after_restart.chainstates[0].blocks, 5);
        assert!(!after_restart.chainstates[1].validated);
        assert_eq!(after_restart.chainstates[1].blocks, 10);

        for (idx, block) in blocks[5..].iter().enumerate() {
            let checked = decode_checked(&reopened, idx + 6, block);
            let step = reopened
                .inner
                .borrow_mut()
                .connect_background_block(&checked)
                .unwrap();
            if idx + 1 == 5 {
                assert!(matches!(
                    step,
                    super::BackgroundValidationStep::Completed { .. }
                ));
            } else {
                assert!(matches!(
                    step,
                    super::BackgroundValidationStep::Progress { .. }
                ));
            }
        }

        let completed = reopened.inner.borrow().chain_states(clock);
        assert_eq!(completed.chainstates.len(), 1);
        assert!(completed.chainstates[0].validated);
        assert_eq!(completed.chainstates[0].blocks, 10);
        assert_eq!(completed.chainstates[0].snapshot_blockhash, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn assumeutxo_load_via_chain_owner_resets_mempool_follower_and_serves_queries() {
        let network = crate::chainparams::Network::Regtest;
        let blocks = coinbase_branch(network, 10, 0);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(blocks.last().unwrap().header.time) + 1_000;

        let source_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut source =
            super::Chain::open_with_storage(network, Box::new(source_shared), clock).unwrap();
        source
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        for (height, block) in (1..).zip(&blocks) {
            let checked = decode_checked(&source, height, block);
            source.connect_blocks(&checked, &[]).unwrap();
        }
        source.inner.borrow_mut().checkpoint_utxo().unwrap();

        let dir = std::env::temp_dir().join(format!(
            "elo-assumeutxo-owner-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let snapshot_path = dir.join("utxo.dat");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let inner = source.inner.borrow();
            let scan = inner.utxo_scan(&stop).unwrap();
            scan.dump_snapshot(network, 11, &snapshot_path, &stop)
                .unwrap();
        }

        let target_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut target =
            super::Chain::open_with_storage(network, Box::new(target_shared), clock).unwrap();
        target
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        let owner = crate::chain_owner::test_support::TestChain::from_chain(target);

        let load_info = owner
            .block_on(owner.handle.load_tx_out_set(snapshot_path))
            .unwrap()
            .unwrap();
        assert_eq!(load_info.coins_loaded, 10);
        assert_eq!(load_info.base_height, 10);

        let states = owner.block_on(owner.handle.chain_states(clock)).unwrap();
        assert_eq!(states.chainstates.len(), 2);
        assert_eq!(states.chainstates[0].blocks, 0);
        assert_eq!(states.chainstates[1].blocks, 10);
        assert!(!states.chainstates[1].validated);

        let tip_hash = blocks[9].header.hash();
        let tip_info = owner
            .block_on(owner.handle.header_info(tip_hash))
            .unwrap()
            .unwrap();
        assert_eq!(tip_info.height, 10);
        assert!(matches!(
            tip_info.status,
            super::HeaderStatus::Connected { tx_count: None, .. }
        ));
        assert!(matches!(
            owner
                .block_on(owner.handle.block_read_plan(tip_hash))
                .unwrap(),
            Err(super::ReadStoredBlockError::NotStored)
        ));

        let coinbase_txid = blocks[0].transactions.as_ref().unwrap().first.txid();
        let outpoint = crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint {
            txid: coinbase_txid,
            vout: 0,
        })
        .unwrap();
        let unspent = owner
            .block_on(
                owner
                    .handle
                    .unspent_output(outpoint, crate::mempool_desk::CoinView::ChainAndMempool),
            )
            .unwrap()
            .unwrap();
        assert!(unspent.is_some());

        for (height, block) in (1..=10).zip(&blocks) {
            let pos = owner
                .block_on(
                    owner
                        .handle
                        .block_position(std::num::NonZeroUsize::new(height).unwrap()),
                )
                .unwrap()
                .unwrap();
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let checked = crate::block::CheckedBlock::decode_raw(pos, &raw).unwrap();
            let step = owner
                .block_on(owner.handle.connect_background_block(checked))
                .unwrap()
                .unwrap();
            if height == 10 {
                assert!(matches!(
                    step,
                    super::BackgroundValidationStep::Completed {
                        snapshot_height: 10
                    }
                ));
            } else {
                assert!(matches!(
                    step,
                    super::BackgroundValidationStep::Progress { .. }
                ));
            }
        }
        owner.flush();
        let done = owner.block_on(owner.handle.chain_states(clock)).unwrap();
        assert_eq!(done.chainstates.len(), 1);
        assert!(done.chainstates[0].validated);
        assert_eq!(done.chainstates[0].blocks, 10);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn assumeutxo_background_hash_mismatch_stops_polling_and_keeps_unvalidated() {
        let network = crate::chainparams::Network::Regtest;
        let blocks = coinbase_branch(network, 10, 0);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(blocks.last().unwrap().header.time) + 1_000;

        let source_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut source =
            super::Chain::open_with_storage(network, Box::new(source_shared), clock).unwrap();
        source
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        for (height, block) in (1..).zip(&blocks) {
            let checked = decode_checked(&source, height, block);
            source.connect_blocks(&checked, &[]).unwrap();
        }
        source.inner.borrow_mut().checkpoint_utxo().unwrap();

        let dir = std::env::temp_dir().join(format!(
            "elo-assumeutxo-mismatch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let snapshot_path = dir.join("utxo.dat");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let inner = source.inner.borrow();
            let scan = inner.utxo_scan(&stop).unwrap();
            scan.dump_snapshot(network, 11, &snapshot_path, &stop)
                .unwrap();
        }

        let target_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut target =
            super::Chain::open_with_storage(network, Box::new(target_shared), clock).unwrap();
        target
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        target
            .inner
            .borrow_mut()
            .load_utxo_snapshot(&snapshot_path)
            .unwrap();

        let forged_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0xff; 32]);
        {
            let mut inner = target.inner.borrow_mut();
            let bg = inner.mode.background_mut().unwrap();
            bg.snapshot_utxo_hash = forged_hash;
        }

        for (height, block) in (1..=10).zip(&blocks) {
            let checked = decode_checked(&target, height, block);
            let step = target
                .inner
                .borrow_mut()
                .connect_background_block(&checked)
                .unwrap();
            if height == 10 {
                assert!(matches!(
                    step,
                    super::BackgroundValidationStep::HashMismatch { expected, actual }
                        if expected == forged_hash && actual != forged_hash
                ));
            } else {
                assert!(matches!(
                    step,
                    super::BackgroundValidationStep::Progress { .. }
                ));
            }
        }

        assert_eq!(
            target.inner.borrow().snapshot().background_validation(),
            None
        );
        let states = target.inner.borrow().chain_states(clock);
        assert_eq!(states.chainstates.len(), 2);
        assert!(!states.chainstates[1].validated);
        let last_checked = decode_checked(&target, 10, &blocks[9]);
        assert!(matches!(
            target
                .inner
                .borrow_mut()
                .connect_background_block(&last_checked)
                .unwrap(),
            super::BackgroundValidationStep::HashMismatch { expected, .. }
                if expected == forged_hash
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn headers_for_locator_caps_only_at_a_connected_matching_commitment() {
        let network = crate::chainparams::Network::Regtest;
        let mut chain = super::Chain::new(network);
        let blocks = coinbase_blocks(network, 4);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        extend_all(&mut chain, &headers);
        for (index, block) in blocks[..3].iter().enumerate() {
            let checked = decode_checked(&chain, index + 1, block);
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        let inner = chain.inner.borrow();
        let genesis = network.genesis().hash();
        let zero = bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]);
        let tip = Some((2, headers[1].hash()));
        let lookup = |locator: &[_], stop, count, cap| {
            inner.headers_for_locator_capped(locator, stop, count, cap)
        };
        assert_eq!(lookup(&[genesis], zero, 4, None), headers);
        assert_eq!(lookup(&[genesis], zero, 4, tip), headers[..2]);
        assert_eq!(lookup(&[headers[0].hash()], zero, 4, tip), headers[1..2]);
        assert_eq!(
            lookup(&[genesis], zero, 4, Some((3, headers[2].hash()))),
            headers[..3]
        );
        assert_eq!(lookup(&[], genesis, 4, None), vec![network.genesis()]);
        assert_eq!(lookup(&[genesis], zero, 1, tip), headers[..1]);
        assert_eq!(lookup(&[genesis], headers[0].hash(), 4, tip), headers[..1]);
        assert_eq!(lookup(&[], headers[1].hash(), 4, tip), headers[1..2]);
        assert!(lookup(&[], headers[2].hash(), 4, tip).is_empty());
        assert!(lookup(&[], genesis, 4, tip).is_empty());
        assert!(lookup(&[headers[1].hash()], zero, 4, tip).is_empty());
        assert!(lookup(&[headers[2].hash(), genesis], zero, 4, tip).is_empty());
        for invalid in [
            (0, genesis),
            (2, headers[2].hash()),
            (4, headers[3].hash()),
            (3, zero),
        ] {
            assert!(lookup(&[genesis], zero, 1, Some(invalid)).is_empty());
        }
    }

    #[test]
    fn headers_for_locator_handles_empty_locator_with_and_without_hash_stop() {
        let network = crate::chainparams::Network::Regtest;
        let mut chain = super::Chain::new(network);
        let headers = crate::fixtures::headers_on_genesis(3);
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let inner = chain.inner.borrow();
        let zero = bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]);
        let unknown = bitcoin_hashes::sha256d::Hash::from_byte_array([0xab; 32]);

        assert!(inner.headers_for_locator(&[], zero, 2000).is_empty());
        assert!(inner.headers_for_locator(&[], unknown, 2000).is_empty());
        assert_eq!(
            inner.headers_for_locator(&[], headers[1].hash(), 2000),
            vec![headers[1]]
        );
        assert_eq!(
            inner.headers_for_locator(&[headers[0].hash()], headers[1].hash(), 2000),
            vec![headers[1]]
        );
    }

    #[test]
    fn open_snapshot_file_rejects_fifo_symlink_and_directory() {
        let dir = std::env::temp_dir().join(format!(
            "elo-open-snapshot-file-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let regular = dir.join("regular.dat");
        std::fs::write(&regular, b"snapshot").unwrap();
        assert!(super::SnapshotFile::open(&regular).is_ok());

        let symlink = dir.join("link.dat");
        std::os::unix::fs::symlink(&regular, &symlink).unwrap();
        assert!(super::SnapshotFile::open(&symlink).is_err());

        let subdir = dir.join("subdir");
        std::fs::create_dir_all(&subdir).unwrap();
        let dir_err = super::SnapshotFile::open(&subdir).unwrap_err();
        assert_eq!(dir_err.kind(), std::io::ErrorKind::InvalidInput);

        let fifo = dir.join("test.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let fifo_err = super::SnapshotFile::open(&fifo).unwrap_err();
        assert_eq!(fifo_err.kind(), std::io::ErrorKind::InvalidInput);

        let chain = super::Chain::new(crate::chainparams::Network::Regtest);
        assert!(matches!(
            chain.inner.borrow_mut().load_utxo_snapshot(&fifo),
            Err(super::LoadSnapshotError::Io(error))
                if error.kind() == std::io::ErrorKind::InvalidInput
        ));

        let dangling = dir.join("dangling.dat");
        std::os::unix::fs::symlink(dir.join("missing.dat"), &dangling).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let scan = chain.inner.borrow().utxo_scan(&stop).unwrap();
        assert!(matches!(
            scan.dump_snapshot(crate::chainparams::Network::Regtest, 1, &dangling, &stop),
            Err(crate::utxo::DumpSnapshotError::FileExists)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_events_emit_only_when_prune_height_advances() {
        let network = crate::chainparams::Network::Regtest;
        let total_blocks = crate::storage::PRUNE_KEEP_BLOCKS + 10;
        let mut blocks = Vec::with_capacity(total_blocks);
        let mut prev = network.genesis();
        for height in 1..=total_blocks {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0x00);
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
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000_i64 >> (height / 150),
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: *coinbase.txid().as_byte_array(),
                time: prev.time + 1,
                bits: network.genesis().bits,
                nonce: 0,
            });
            prev = header;
            blocks.push(crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            });
        }
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(headers.last().unwrap().time);

        let build_chain = || {
            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let mut chain =
                super::Chain::open_with_storage(network, Box::new(shared), clock).unwrap();
            chain.set_segment_sectors_max_for_test(1);
            chain
                .extend(crate::fixtures::headers_batch(&headers), clock)
                .unwrap();
            for (height, block) in (1..).zip(&blocks) {
                let checked = decode_checked(&chain, height, block);
                chain.connect_blocks(&checked, &[]).unwrap();
            }
            chain.inner.borrow_mut().checkpoint_utxo().unwrap();
            chain
        };

        let manual = build_chain();
        manual
            .inner
            .borrow_mut()
            .set_prune_mode(crate::storage::PruneMode::Manual);
        let size_before = manual.inner.borrow().snapshot().size_on_disk();
        assert!(size_before > 0);
        assert_eq!(
            manual.inner.borrow_mut().prune_blockchain_with_event(0),
            Ok((0, None))
        );
        let (pruned_height, event) = manual
            .inner
            .borrow_mut()
            .prune_blockchain_with_event(6)
            .unwrap();
        assert!(pruned_height > 0);
        let snapshot_after = manual.inner.borrow().snapshot();
        assert_eq!(snapshot_after.prune_state().prune_height(), pruned_height);
        assert!(snapshot_after.size_on_disk() < size_before);
        assert_eq!(
            event,
            Some(super::PruneEvent {
                mode: super::PruneTrigger::Manual,
                prune_height: std::num::NonZeroU64::new(pruned_height).unwrap(),
                size_on_disk_bytes: snapshot_after.size_on_disk(),
            })
        );
        assert_eq!(
            manual
                .inner
                .borrow_mut()
                .prune_blockchain_with_event(pruned_height),
            Ok((pruned_height, None))
        );

        let auto = build_chain();
        auto.inner
            .borrow_mut()
            .set_prune_mode(crate::storage::PruneMode::from_mib(550).unwrap());
        assert_eq!(auto.inner.borrow_mut().maybe_auto_prune(), Ok(None));
        let auto_size_before = auto.inner.borrow().snapshot().size_on_disk();
        let target_one = std::num::NonZeroU64::new(1).unwrap();
        let auto_outcome = auto
            .inner
            .borrow_mut()
            .auto_prune_to_target_without_publish(target_one)
            .unwrap();
        let auto_snapshot = auto.inner.borrow().snapshot();
        let auto_height = auto_snapshot.prune_state().prune_height();
        assert!(auto_height > 0);
        assert!(auto_snapshot.size_on_disk() < auto_size_before);
        assert_eq!(
            auto_outcome,
            super::AutoPruneOutcome::Pruned(super::PruneEvent {
                mode: super::PruneTrigger::Auto,
                prune_height: std::num::NonZeroU64::new(auto_height).unwrap(),
                size_on_disk_bytes: auto_snapshot.size_on_disk(),
            })
        );
        assert_eq!(
            auto.inner
                .borrow_mut()
                .auto_prune_to_target_without_publish(target_one),
            Ok(super::AutoPruneOutcome::Unchanged)
        );

        let undo_only_blocks = crate::storage::PRUNE_KEEP_BLOCKS + 1;
        let undo_only_headers: Vec<_> = blocks[..undo_only_blocks]
            .iter()
            .map(|block| block.header)
            .collect();
        let undo_only_clock = u64::from(undo_only_headers.last().unwrap().time);
        let undo_only_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut undo_only =
            super::Chain::open_with_storage(network, Box::new(undo_only_shared), undo_only_clock)
                .unwrap();
        undo_only.set_segment_sectors_max_for_test(1);
        undo_only
            .extend(
                crate::fixtures::headers_batch(&undo_only_headers),
                undo_only_clock,
            )
            .unwrap();
        for (height, block) in (1..).zip(&blocks[..undo_only_blocks]) {
            let checked = decode_checked(&undo_only, height, block);
            undo_only.connect_blocks(&checked, &[]).unwrap();
        }
        undo_only.inner.borrow_mut().checkpoint_utxo().unwrap();
        undo_only
            .inner
            .borrow_mut()
            .set_prune_mode(crate::storage::PruneMode::from_mib(550).unwrap());
        let initial_snapshot = undo_only.inner.borrow().snapshot();
        let (snapshot_tx, snapshot_rx) = tokio::sync::watch::channel(initial_snapshot);
        undo_only
            .inner
            .borrow_mut()
            .attach_snapshot_sender(snapshot_tx);

        let size_initial = initial_snapshot.size_on_disk();
        let target_blk0_only = std::num::NonZeroU64::new(size_initial - 1).unwrap();
        let first_event = undo_only
            .inner
            .borrow_mut()
            .auto_prune_to_target(target_blk0_only)
            .unwrap();
        let after_first = *snapshot_rx.borrow();
        assert_eq!(after_first.prune_state().prune_height(), 1);
        assert_eq!(after_first.prune_state().blk_min_segment(), 1);
        assert_eq!(after_first.prune_state().undo_min_segment(), 0);
        assert!(after_first.size_on_disk() < size_initial);
        assert_eq!(
            first_event,
            Some(super::PruneEvent {
                mode: super::PruneTrigger::Auto,
                prune_height: std::num::NonZeroU64::new(1).unwrap(),
                size_on_disk_bytes: after_first.size_on_disk(),
            })
        );

        let second_event = undo_only
            .inner
            .borrow_mut()
            .auto_prune_to_target(target_one)
            .unwrap();
        assert_eq!(second_event, None);
        let after_second = *snapshot_rx.borrow();
        assert_eq!(after_second.prune_state().prune_height(), 1);
        assert_eq!(after_second.prune_state().blk_min_segment(), 1);
        assert_eq!(after_second.prune_state().undo_min_segment(), 1);
        assert!(after_second.size_on_disk() < after_first.size_on_disk());
    }

    #[test]
    fn electrum_repeated_txid_does_not_inherit_a_spend_before_its_funding() {
        let hash = |byte| bitcoin_hashes::sha256d::Hash::from_byte_array([byte; 32]);
        let outpoint = crate::transaction::OutPoint {
            txid: hash(1),
            vout: 0,
        };
        let mut state = super::ConfirmedScriptHashState::default();
        for (index, txid) in [outpoint.txid, hash(2), outpoint.txid]
            .into_iter()
            .enumerate()
        {
            state.history.push(super::ConfirmedHistoryTx {
                block_hash: hash(10 + index as u8),
                txid,
                height: 100 + index * 100,
                tx_num: index as u64,
            });
        }
        state.spent_outpoints.insert(outpoint, 1);
        let output = |funding_index| super::ConfirmedScriptOutput {
            outpoint,
            funding_index,
            value_sats: 50,
        };
        assert_eq!(state.funder(&output(0)).height, 100);
        assert_eq!(state.spender(&output(0)), Some(&state.history[1]));
        assert_eq!(state.funder(&output(2)).height, 300);
        assert_eq!(state.spender(&output(2)), None);
    }

    #[test]
    fn candidate_lookup_error_mapping_covers_txid_and_electrum_modes() {
        let storage_error = crate::storage::StorageError::needs_recovery();
        let txid_mode = super::CandidateLookupErrorMode::Txid;
        let electrum_mode = super::CandidateLookupErrorMode::Electrum {
            candidates_max: super::ElectrumCandidatesMax::new(42),
        };
        let min_electrum_mode = super::CandidateLookupErrorMode::Electrum {
            candidates_max: super::ElectrumCandidatesMax::new(1),
        };
        let max_electrum_mode = super::CandidateLookupErrorMode::Electrum {
            candidates_max: super::ElectrumCandidatesMax::new(
                crate::txindex::ELECTRUM_PREFIX_CANDIDATES_MAX,
            ),
        };

        assert_eq!(
            super::map_candidate_lookup_error(
                crate::storage::CandidateLookupError::Io(storage_error),
                txid_mode,
            ),
            crate::index::IndexError::new(crate::index::IndexErrorKind::Storage(storage_error)),
        );
        assert_eq!(
            super::map_candidate_lookup_error(
                crate::storage::CandidateLookupError::Corrupt,
                txid_mode,
            ),
            crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptTxid),
        );
        assert_eq!(
            super::map_candidate_lookup_error(
                crate::storage::CandidateLookupError::TooMany,
                txid_mode,
            ),
            crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptTxid),
        );

        assert_eq!(
            super::map_candidate_lookup_error(
                crate::storage::CandidateLookupError::Io(storage_error),
                electrum_mode,
            ),
            crate::index::IndexError::new(crate::index::IndexErrorKind::Storage(storage_error)),
        );
        assert_eq!(
            super::map_candidate_lookup_error(
                crate::storage::CandidateLookupError::Corrupt,
                electrum_mode,
            ),
            crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptElectrum),
        );
        assert_eq!(
            super::map_candidate_lookup_error(
                crate::storage::CandidateLookupError::TooMany,
                electrum_mode,
            ),
            crate::index::IndexError::new(crate::index::IndexErrorKind::ScriptHistoryTooLong {
                candidates_max: 42,
            }),
        );
        assert_eq!(
            super::map_candidate_lookup_error(
                crate::storage::CandidateLookupError::TooMany,
                min_electrum_mode,
            ),
            crate::index::IndexError::new(crate::index::IndexErrorKind::ScriptHistoryTooLong {
                candidates_max: 1,
            }),
        );
        assert_eq!(
            super::map_candidate_lookup_error(
                crate::storage::CandidateLookupError::TooMany,
                max_electrum_mode,
            ),
            crate::index::IndexError::new(crate::index::IndexErrorKind::ScriptHistoryTooLong {
                candidates_max: crate::txindex::ELECTRUM_PREFIX_CANDIDATES_MAX,
            }),
        );

        for (mode, expected_corrupt, expected_too_many) in [
            (
                txid_mode,
                crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptTxid),
                crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptTxid),
            ),
            (
                electrum_mode,
                crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptElectrum),
                crate::index::IndexError::new(crate::index::IndexErrorKind::ScriptHistoryTooLong {
                    candidates_max: 42,
                }),
            ),
        ] {
            assert_eq!(
                super::map_tx_candidate_lookup_error(
                    crate::storage::TxCandidateLookupError::Candidates(
                        crate::storage::CandidateLookupError::Io(storage_error),
                    ),
                    mode,
                ),
                crate::index::IndexError::new(crate::index::IndexErrorKind::Storage(storage_error)),
            );
            assert_eq!(
                super::map_tx_candidate_lookup_error(
                    crate::storage::TxCandidateLookupError::Candidates(
                        crate::storage::CandidateLookupError::Corrupt,
                    ),
                    mode,
                ),
                expected_corrupt,
            );
            assert_eq!(
                super::map_tx_candidate_lookup_error(
                    crate::storage::TxCandidateLookupError::Candidates(
                        crate::storage::CandidateLookupError::TooMany,
                    ),
                    mode,
                ),
                expected_too_many,
            );
            assert_eq!(
                super::map_tx_candidate_lookup_error(
                    crate::storage::TxCandidateLookupError::Txpos {
                        tx_num: 17,
                        error: crate::storage::ReadBlockError::Io(storage_error),
                    },
                    mode,
                ),
                crate::index::IndexError::new(crate::index::IndexErrorKind::Storage(storage_error)),
            );
            assert_eq!(
                super::map_tx_candidate_lookup_error(
                    crate::storage::TxCandidateLookupError::Txpos {
                        tx_num: 17,
                        error: crate::storage::ReadBlockError::Corrupt,
                    },
                    mode,
                ),
                crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptTxpos {
                    tx_num: 17,
                }),
            );
        }
    }

    #[test]
    #[should_panic(expected = "electrum candidates_max must be at least 1")]
    fn electrum_candidates_max_rejects_zero() {
        let _ = super::ElectrumCandidatesMax::new(0);
    }

    #[test]
    #[should_panic]
    fn electrum_candidates_max_rejects_above_prefix_limit() {
        let _ =
            super::ElectrumCandidatesMax::new(crate::txindex::ELECTRUM_PREFIX_CANDIDATES_MAX + 1);
    }

    fn persistent_snapshot() -> (
        super::Chain,
        crate::storage::test_support::SharedSimStorage,
        Vec<crate::block::Block>,
        u64,
    ) {
        let network = crate::chainparams::Network::Regtest;
        let base_blocks = coinbase_branch(network, 10, 0);
        let base_headers: Vec<_> = base_blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(base_blocks.last().unwrap().header.time) + 10_000;

        let source_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut source =
            super::Chain::open_with_storage(network, Box::new(source_shared), clock).unwrap();
        source
            .extend(crate::fixtures::headers_batch(&base_headers), clock)
            .unwrap();
        for (height, block) in (1..).zip(&base_blocks) {
            let checked = decode_checked(&source, height, block);
            source.connect_blocks(&checked, &[]).unwrap();
        }
        source.inner.borrow_mut().checkpoint_utxo().unwrap();

        let dir = std::env::temp_dir().join(format!(
            "elo-assumeutxo-reorg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let snapshot_path = dir.join("utxo.dat");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let inner = source.inner.borrow();
            let scan = inner.utxo_scan(&stop).unwrap();
            scan.dump_snapshot(network, 11, &snapshot_path, &stop)
                .unwrap();
        }

        let target_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut target =
            super::Chain::open_with_storage(network, Box::new(target_shared.clone()), clock)
                .unwrap();
        target
            .extend(crate::fixtures::headers_batch(&base_headers), clock)
            .unwrap();
        target
            .inner
            .borrow_mut()
            .load_utxo_snapshot(&snapshot_path)
            .unwrap();

        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(target.connected_height(), 10);
        assert_eq!(target.inner.borrow().connected_tx_total(), 11);
        (target, target_shared, base_blocks, clock)
    }

    fn snapshot_spend_branch(
        base: &[crate::block::Block],
    ) -> (
        Vec<crate::block::Block>,
        crate::transaction::NonNullOutPoint,
    ) {
        let network = crate::chainparams::Network::Regtest;
        let txid = base[0].transactions.as_ref().unwrap().first.txid();
        let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, 0);
        let mut branch = coinbase_branch_from(network, base[9].header, 11, 91, 100);
        let spend = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint { txid, vout: 0 },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let block = branch.last_mut().unwrap();
        let transactions = block.transactions.as_mut().unwrap();
        block.header.merkle_root = crate::merkle::root(vec![
            transactions.first.txid().to_byte_array(),
            spend.txid().to_byte_array(),
        ])
        .hash;
        transactions.rest.push(spend);
        block.header = crate::pow::mined_for_regtest(block.header);
        (branch, outpoint)
    }

    #[test]
    fn snapshot_spend_survives_restart_and_a_submitted_fork_restores_the_coin() {
        let network = crate::chainparams::Network::Regtest;
        let (mut target, shared, base, clock) = persistent_snapshot();
        let (branch, outpoint) = snapshot_spend_branch(&base);
        let original = target.inner.borrow().coin(outpoint).unwrap().unwrap();
        let headers: Vec<_> = branch.iter().map(|block| block.header).collect();
        target
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        let first = decode_checked(&target, 11, &branch[0]);
        shared.fail_next(
            crate::storage::FileId::SnapshotUndoSegment(0),
            crate::storage::Operation::Write,
        );
        assert!(matches!(
            target
                .inner
                .borrow_mut()
                .connect_blocks_indexed(&first, &[]),
            Err(super::ConnectBlocksError::Storage(_))
        ));
        assert_eq!(target.connected_height(), 10);
        assert_eq!(target.inner.borrow().connected_tx_total(), 11);
        assert_eq!(target.inner.borrow().utxo.next_out_num(), 10);
        for (height, block) in (11..).zip(&branch) {
            let checked = decode_checked(&target, height, block);
            target.connect_blocks(&checked, &[]).unwrap();
        }
        target.inner.borrow_mut().checkpoint_utxo().unwrap();
        drop(target);

        let rebooted = crate::storage::test_support::SharedSimStorage::new(shared.disk().reboot());
        let reopened =
            super::Chain::open_with_storage(network, Box::new(rebooted.clone()), clock).unwrap();
        let replacement = coinbase_branch_from(network, headers[89], 101, 2, 500);
        let mut pool = crate::submission::BlockPool::default();
        {
            let mut chain = reopened.inner.borrow_mut();
            assert_eq!(chain.utxo.coins_count(), 101);
            assert_eq!(chain.utxo.next_out_num(), 102);
            assert_eq!(chain.connected_tx_total(), 103);
            assert!(chain.coin(outpoint).unwrap().is_none());
            let raw = crate::mining::encode_block(&replacement[0]);
            assert!(matches!(
                crate::submission::submit(&mut chain, &mut pool, &raw, clock),
                Err(crate::submission::SubmitError::Reject(
                    crate::submission::Reject::Inconclusive
                ))
            ));
            assert_eq!(chain.connected_height(), 101);
            let raw = crate::mining::encode_block(&replacement[1]);
            let accepted = crate::submission::submit(&mut chain, &mut pool, &raw, clock).unwrap();
            assert_eq!(accepted.fork_height, Some(100));
            assert_eq!(chain.connected_height(), 102);
            assert_eq!(chain.utxo.next_out_num(), 102);
            assert_eq!(chain.connected_tx_total(), 103);
            chain.checkpoint_utxo().unwrap();
        }
        drop(reopened);
        let rebooted =
            crate::storage::test_support::SharedSimStorage::new(rebooted.disk().reboot());
        let final_chain =
            super::Chain::open_with_storage(network, Box::new(rebooted), clock).unwrap();
        assert_eq!(
            final_chain.block_hash(102),
            Some(replacement[1].header.hash())
        );
        assert_eq!(
            final_chain.inner.borrow().coin(outpoint).unwrap(),
            Some(original)
        );
        assert_eq!(final_chain.inner.borrow().utxo.coins_count(), 102);
    }

    #[test]
    fn assumeutxo_persistent_reorgs_above_snapshot_staged_committed_and_after_restart() {
        let network = crate::chainparams::Network::Regtest;
        let (mut target, target_shared, base_blocks, clock) = persistent_snapshot();

        let branch_a = coinbase_branch_from(network, base_blocks[9].header, 11, 3, 100);
        let headers_a: Vec<_> = branch_a.iter().map(|b| b.header).collect();
        target
            .extend(crate::fixtures::headers_batch(&headers_a), clock)
            .unwrap();
        for (height, block) in (11..=13).zip(&branch_a) {
            let checked = decode_checked(&target, height, block);
            target.connect_blocks(&checked, &[]).unwrap();
        }
        assert_eq!(target.connected_height(), 13);
        assert_eq!(target.inner.borrow().connected_tx_total(), 14);

        let branch_b = coinbase_branch_from(network, branch_a[1].header, 13, 2, 200);
        let headers_b: Vec<_> = branch_b.iter().map(|b| b.header).collect();
        let reorg1 = target
            .extend_on_locator(
                crate::fixtures::headers_batch(&headers_b),
                clock,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorg1,
            Some(super::Extended::Reorged {
                fork_height: 12,
                ..
            })
        ));
        assert_eq!(target.connected_height(), 12);
        assert_eq!(target.inner.borrow().connected_tx_total(), 13);
        for (height, block) in (13..=14).zip(&branch_b) {
            let checked = decode_checked(&target, height, block);
            target.connect_blocks(&checked, &[]).unwrap();
        }
        assert_eq!(target.connected_height(), 14);
        assert_eq!(target.inner.borrow().connected_tx_total(), 15);

        let branch_c = coinbase_branch_from(network, base_blocks[9].header, 11, 5, 300);
        let headers_c: Vec<_> = branch_c.iter().map(|b| b.header).collect();
        let reorg2 = target
            .extend_on_locator(
                crate::fixtures::headers_batch(&headers_c),
                clock,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorg2,
            Some(super::Extended::Reorged {
                fork_height: 10,
                ..
            })
        ));
        assert_eq!(target.connected_height(), 10);
        assert_eq!(target.inner.borrow().connected_tx_total(), 11);
        for (height, block) in (11..=13).zip(&branch_c[..3]) {
            let checked = decode_checked(&target, height, block);
            target.connect_blocks(&checked, &[]).unwrap();
        }
        target.inner.borrow_mut().checkpoint_utxo().unwrap();
        assert_eq!(target.connected_height(), 13);
        assert_eq!(target.inner.borrow().connected_tx_total(), 14);
        drop(target);

        let rebooted =
            crate::storage::test_support::SharedSimStorage::new(target_shared.disk().reboot());
        let mut reopened =
            super::Chain::open_with_storage(network, Box::new(rebooted.clone()), clock).unwrap();
        assert_eq!(reopened.connected_height(), 13);
        assert_eq!(reopened.inner.borrow().connected_tx_total(), 14);

        let checked14 = decode_checked(&reopened, 14, &branch_c[3]);
        reopened.connect_blocks(&checked14, &[]).unwrap();
        assert_eq!(reopened.connected_height(), 14);

        let branch_d = coinbase_branch_from(network, branch_c[0].header, 12, 5, 400);
        let headers_d: Vec<_> = branch_d.iter().map(|b| b.header).collect();
        let undo_file = crate::storage::FileId::SnapshotUndoSegment(0);
        rebooted.disk().corrupt_bit(undo_file, 0, 0);
        assert!(matches!(
            reopened.extend_on_locator(
                crate::fixtures::headers_batch(&headers_d),
                clock,
                crate::pow::Work::ZERO,
            ),
            Err(super::ExtendError::Storage(crate::storage::StorageError::Io {
                file, operation: crate::storage::Operation::Read, ..
            })) if file == undo_file
        ));
        assert_eq!(reopened.connected_height(), 14);
        assert_eq!(reopened.inner.borrow().connected_tx_total(), 15);
        assert_eq!(reopened.block_hash(14), Some(branch_c[3].header.hash()));
        rebooted.disk().corrupt_bit(undo_file, 0, 0);
        let reorg3 = reopened
            .extend_on_locator(
                crate::fixtures::headers_batch(&headers_d),
                clock,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorg3,
            Some(super::Extended::Reorged {
                fork_height: 11,
                ..
            })
        ));
        assert_eq!(reopened.connected_height(), 11);
        assert_eq!(reopened.inner.borrow().connected_tx_total(), 12);
        for (height, block) in (12..=16).zip(&branch_d) {
            let checked = decode_checked(&reopened, height, block);
            reopened.connect_blocks(&checked, &[]).unwrap();
        }
        reopened.inner.borrow_mut().checkpoint_utxo().unwrap();
        assert_eq!(reopened.connected_height(), 16);
        assert_eq!(reopened.inner.borrow().connected_tx_total(), 17);

        let deep_fork = coinbase_branch(network, 18, 9_000);
        let deep_headers: Vec<_> = deep_fork.iter().map(|b| b.header).collect();
        assert!(matches!(
            reopened.extend_on_locator(
                crate::fixtures::headers_batch(&deep_headers),
                clock,
                crate::pow::Work::ZERO,
            ),
            Err(super::ExtendError::Storage(_))
        ));
        assert_eq!(reopened.connected_height(), 16);
        drop(reopened);

        let rebooted2 =
            crate::storage::test_support::SharedSimStorage::new(rebooted.disk().reboot());
        let reopened2 =
            super::Chain::open_with_storage(network, Box::new(rebooted2), clock).unwrap();
        assert_eq!(reopened2.connected_height(), 16);
        assert_eq!(
            reopened2.block_hash(16),
            Some(branch_d.last().unwrap().header.hash())
        );
    }

    #[test]
    fn assumeutxo_persistent_reorg_after_background_validation_completes_and_restart() {
        let network = crate::chainparams::Network::Regtest;
        let (mut target, target_shared, base_blocks, clock) = persistent_snapshot();

        let branch_a = coinbase_branch_from(network, base_blocks[9].header, 11, 3, 500);
        let headers_a: Vec<_> = branch_a.iter().map(|b| b.header).collect();
        target
            .extend(crate::fixtures::headers_batch(&headers_a), clock)
            .unwrap();
        for (height, block) in (11..=13).zip(&branch_a) {
            let checked = decode_checked(&target, height, block);
            target.connect_blocks(&checked, &[]).unwrap();
        }
        target.inner.borrow_mut().checkpoint_utxo().unwrap();

        for (height, block) in (1..=10).zip(&base_blocks) {
            let checked = decode_checked(&target, height, block);
            let step = target
                .inner
                .borrow_mut()
                .connect_background_block(&checked)
                .unwrap();
            if height < 10 {
                assert!(matches!(
                    step,
                    super::BackgroundValidationStep::Progress { .. }
                ));
            } else {
                assert!(matches!(
                    step,
                    super::BackgroundValidationStep::Completed {
                        snapshot_height: 10
                    }
                ));
            }
        }
        let states = target.inner.borrow().chain_states(clock);
        assert_eq!(states.chainstates.len(), 1);
        assert!(states.chainstates[0].validated);
        assert_eq!(states.chainstates[0].blocks, 13);
        drop(target);

        let rebooted =
            crate::storage::test_support::SharedSimStorage::new(target_shared.disk().reboot());
        let mut reopened =
            super::Chain::open_with_storage(network, Box::new(rebooted.clone()), clock).unwrap();
        assert_eq!(reopened.connected_height(), 13);

        let branch_b = coinbase_branch_from(network, branch_a[0].header, 12, 4, 600);
        let headers_b: Vec<_> = branch_b.iter().map(|b| b.header).collect();
        let reorg = reopened
            .extend_on_locator(
                crate::fixtures::headers_batch(&headers_b),
                clock,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorg,
            Some(super::Extended::Reorged {
                fork_height: 11,
                ..
            })
        ));
        assert_eq!(reopened.connected_height(), 11);
        assert_eq!(reopened.inner.borrow().connected_tx_total(), 12);
        for (height, block) in (12..=15).zip(&branch_b) {
            let checked = decode_checked(&reopened, height, block);
            reopened.connect_blocks(&checked, &[]).unwrap();
        }
        reopened.inner.borrow_mut().checkpoint_utxo().unwrap();
        assert_eq!(reopened.connected_height(), 15);
        assert_eq!(reopened.inner.borrow().connected_tx_total(), 16);

        let deep_fork = coinbase_branch(network, 17, 9_500);
        let deep_headers: Vec<_> = deep_fork.iter().map(|b| b.header).collect();
        assert!(matches!(
            reopened.extend_on_locator(
                crate::fixtures::headers_batch(&deep_headers),
                clock,
                crate::pow::Work::ZERO,
            ),
            Err(super::ExtendError::Storage(_))
        ));
        drop(reopened);

        let rebooted2 =
            crate::storage::test_support::SharedSimStorage::new(rebooted.disk().reboot());
        let reopened2 =
            super::Chain::open_with_storage(network, Box::new(rebooted2), clock).unwrap();
        assert_eq!(reopened2.connected_height(), 15);
        assert_eq!(
            reopened2.block_hash(15),
            Some(branch_b.last().unwrap().header.hash())
        );
    }

    #[test]
    fn assumeutxo_invalidation_requires_readable_retained_undo() {
        let network = crate::chainparams::Network::Regtest;
        for committed in [false, true] {
            let (mut target, mut shared, base, clock) = persistent_snapshot();
            let (branch, outpoint) = snapshot_spend_branch(&base);
            let original = target.inner.borrow().coin(outpoint).unwrap().unwrap();
            let spend_header = branch.last().unwrap().header;
            let next = mined_coinbase_block(network, 102, spend_header, spend_header.time + 1);
            let mut headers: Vec<_> = branch.iter().map(|block| block.header).collect();
            headers.push(next.header);
            target
                .extend(crate::fixtures::headers_batch(&headers), clock)
                .unwrap();
            for (height, block) in (11..=101).zip(&branch) {
                let checked = decode_checked(&target, height, block);
                target.connect_blocks(&checked, &[]).unwrap();
            }
            let retained = target
                .with_store(|store| store.staged_snapshot_undo().unwrap())
                .unwrap();
            assert_eq!(retained.height.get(), 101);
            let undo_file = crate::storage::FileId::SnapshotUndoSegment(retained.tip_segment);
            let offset = retained.tip_sector as usize * crate::storage::SECTOR_SIZE;
            if committed {
                target.inner.borrow_mut().checkpoint_utxo().unwrap();
            } else {
                crate::storage::Storage::sync(&mut shared, undo_file).unwrap();
            }
            let checked = decode_checked(&target, 102, &next);
            target.connect_blocks(&checked, &[]).unwrap();

            shared.disk().corrupt_bit(undo_file, offset, 0);
            shared.disk().clear_trace();
            let mut inner = target.inner.borrow_mut();
            assert!(matches!(
                inner.invalidate_block(next.header.hash()),
                Err(super::InvalidateBlockError::Storage(crate::storage::StorageError::Io {
                    file,
                    operation: crate::storage::Operation::Read,
                    kind: std::io::ErrorKind::InvalidData,
                    ..
                })) if file == undo_file
            ));
            assert!(shared.disk().ops().is_empty());
            assert_eq!(inner.tip().hash(), next.header.hash());
            assert_eq!(inner.connected_height(), 102);
            assert_eq!(inner.connected_tx_total(), 104);
            assert_eq!(inner.invalidation_epoch(), 0);

            shared.disk().corrupt_bit(undo_file, offset, 0);
            assert_eq!(
                inner.invalidate_block(next.header.hash()).unwrap(),
                Some(101)
            );
            assert_eq!(inner.utxo.coins_count(), 101);
            assert_eq!(inner.utxo.next_out_num(), 102);
            assert_eq!(inner.connected_tx_total(), 103);
            assert!(inner.coin(outpoint).unwrap().is_none());
            inner.checkpoint_utxo().unwrap();
            assert_eq!(
                inner.invalidate_block(spend_header.hash()).unwrap(),
                Some(100)
            );
            assert_eq!(inner.connected_tx_total(), 101);
            assert_eq!(inner.coin(outpoint).unwrap(), Some(original));
        }
    }

    #[test]
    fn assumeutxo_persistent_invalidate_block_staged_committed_below_committed_and_restart() {
        let network = crate::chainparams::Network::Regtest;
        let (mut target, target_shared, base_blocks, clock) = persistent_snapshot();

        let branch_a = coinbase_branch_from(network, base_blocks[9].header, 11, 3, 1_100);
        let headers_a: Vec<_> = branch_a.iter().map(|b| b.header).collect();
        target
            .extend(crate::fixtures::headers_batch(&headers_a), clock)
            .unwrap();
        for (height, block) in (11..=13).zip(&branch_a) {
            let checked = decode_checked(&target, height, block);
            target.connect_blocks(&checked, &[]).unwrap();
        }
        assert_eq!(target.connected_height(), 13);
        assert_eq!(target.inner.borrow().connected_tx_total(), 14);

        assert_eq!(
            target
                .inner
                .borrow_mut()
                .invalidate_block(branch_a[2].header.hash())
                .unwrap(),
            Some(12)
        );
        assert_eq!(target.tip().height(), 12);
        assert_eq!(target.connected_height(), 12);
        assert_eq!(target.inner.borrow().connected_tx_total(), 13);
        assert_eq!(target.inner.borrow().connected_work, target.tip().work());

        let branch_b = coinbase_branch_from(network, branch_a[1].header, 13, 2, 1_200);
        let headers_b: Vec<_> = branch_b.iter().map(|b| b.header).collect();
        target
            .extend(crate::fixtures::headers_batch(&headers_b), clock)
            .unwrap();
        for (height, block) in (13..=14).zip(&branch_b) {
            let checked = decode_checked(&target, height, block);
            target.connect_blocks(&checked, &[]).unwrap();
        }
        assert_eq!(target.connected_height(), 14);
        assert_eq!(target.inner.borrow().connected_tx_total(), 15);

        assert_eq!(
            target
                .inner
                .borrow_mut()
                .invalidate_block(branch_a[0].header.hash())
                .unwrap(),
            Some(10)
        );
        assert_eq!(target.tip().height(), 10);
        assert_eq!(target.connected_height(), 10);
        assert_eq!(target.inner.borrow().connected_tx_total(), 11);
        assert_eq!(target.inner.borrow().connected_work, target.tip().work());

        let branch_c = coinbase_branch_from(network, base_blocks[9].header, 11, 4, 1_300);
        let headers_c: Vec<_> = branch_c.iter().map(|b| b.header).collect();
        target
            .extend(crate::fixtures::headers_batch(&headers_c), clock)
            .unwrap();
        for (height, block) in (11..=13).zip(&branch_c[..3]) {
            let checked = decode_checked(&target, height, block);
            target.connect_blocks(&checked, &[]).unwrap();
        }
        target.inner.borrow_mut().checkpoint_utxo().unwrap();
        let checked14 = decode_checked(&target, 14, &branch_c[3]);
        target.connect_blocks(&checked14, &[]).unwrap();
        assert_eq!(target.connected_height(), 14);
        assert_eq!(target.inner.borrow().connected_tx_total(), 15);

        assert!(matches!(
            target
                .inner
                .borrow_mut()
                .invalidate_block(base_blocks[9].header.hash()),
            Err(super::InvalidateBlockError::SnapshotBacked)
        ));
        assert!(matches!(
            target
                .inner
                .borrow_mut()
                .invalidate_block(base_blocks[4].header.hash()),
            Err(super::InvalidateBlockError::SnapshotBacked)
        ));
        assert_eq!(target.tip().height(), 14);
        assert_eq!(target.connected_height(), 14);
        assert_eq!(target.inner.borrow().connected_tx_total(), 15);
        assert_eq!(target.block_hash(14), Some(branch_c[3].header.hash()));

        let undo_file = crate::storage::FileId::SnapshotUndoSegment(0);
        target_shared.disk().corrupt_bit(undo_file, 0, 0);
        assert!(matches!(
            target
                .inner
                .borrow_mut()
                .invalidate_block(branch_c[1].header.hash()),
            Err(super::InvalidateBlockError::Storage(
                crate::storage::StorageError::Io {
                    file,
                    operation: crate::storage::Operation::Read,
                    ..
                }
            )) if file == undo_file
        ));
        assert_eq!(target.tip().height(), 14);
        assert_eq!(target.connected_height(), 14);
        assert_eq!(target.inner.borrow().connected_tx_total(), 15);
        assert_eq!(target.block_hash(14), Some(branch_c[3].header.hash()));
        target_shared.disk().corrupt_bit(undo_file, 0, 0);

        assert_eq!(
            target
                .inner
                .borrow_mut()
                .invalidate_block(branch_c[1].header.hash())
                .unwrap(),
            Some(11)
        );
        assert_eq!(target.tip().height(), 11);
        assert_eq!(target.connected_height(), 11);
        assert_eq!(target.inner.borrow().connected_tx_total(), 12);
        assert_eq!(target.inner.borrow().connected_work, target.tip().work());
        drop(target);

        let rebooted =
            crate::storage::test_support::SharedSimStorage::new(target_shared.disk().reboot());
        let mut reopened =
            super::Chain::open_with_storage(network, Box::new(rebooted.clone()), clock).unwrap();
        assert_eq!(reopened.tip().height(), 11);
        assert_eq!(reopened.connected_height(), 11);
        assert_eq!(reopened.inner.borrow().connected_tx_total(), 12);
        assert_eq!(reopened.block_hash(11), Some(branch_c[0].header.hash()));

        let branch_d = coinbase_branch_from(network, branch_c[0].header, 12, 2, 1_400);
        let headers_d: Vec<_> = branch_d.iter().map(|b| b.header).collect();
        reopened
            .extend(crate::fixtures::headers_batch(&headers_d), clock)
            .unwrap();
        for (height, block) in (12..=13).zip(&branch_d) {
            let checked = decode_checked(&reopened, height, block);
            reopened.connect_blocks(&checked, &[]).unwrap();
        }
        reopened.inner.borrow_mut().checkpoint_utxo().unwrap();
        assert_eq!(reopened.connected_height(), 13);
        assert_eq!(reopened.inner.borrow().connected_tx_total(), 14);

        assert_eq!(
            reopened
                .inner
                .borrow_mut()
                .invalidate_block(branch_c[0].header.hash())
                .unwrap(),
            Some(10)
        );
        assert_eq!(reopened.tip().height(), 10);
        assert_eq!(reopened.connected_height(), 10);
        assert_eq!(reopened.inner.borrow().connected_tx_total(), 11);
        drop(reopened);

        let rebooted2 =
            crate::storage::test_support::SharedSimStorage::new(rebooted.disk().reboot());
        let reopened2 =
            super::Chain::open_with_storage(network, Box::new(rebooted2), clock).unwrap();
        assert_eq!(reopened2.tip().height(), 10);
        assert_eq!(reopened2.connected_height(), 10);
        assert_eq!(reopened2.inner.borrow().connected_tx_total(), 11);
        assert_eq!(reopened2.block_hash(10), Some(base_blocks[9].header.hash()));
    }

    #[test]
    fn assumeutxo_persistent_invalidate_block_after_background_validation_completes_and_restart() {
        let network = crate::chainparams::Network::Regtest;
        let (mut target, target_shared, base_blocks, clock) = persistent_snapshot();

        let branch_a = coinbase_branch_from(network, base_blocks[9].header, 11, 3, 1_500);
        let headers_a: Vec<_> = branch_a.iter().map(|b| b.header).collect();
        target
            .extend(crate::fixtures::headers_batch(&headers_a), clock)
            .unwrap();
        for (height, block) in (11..=13).zip(&branch_a) {
            let checked = decode_checked(&target, height, block);
            target.connect_blocks(&checked, &[]).unwrap();
        }
        target.inner.borrow_mut().checkpoint_utxo().unwrap();

        for (height, block) in (1..=10).zip(&base_blocks) {
            let checked = decode_checked(&target, height, block);
            let step = target
                .inner
                .borrow_mut()
                .connect_background_block(&checked)
                .unwrap();
            if height < 10 {
                assert!(matches!(
                    step,
                    super::BackgroundValidationStep::Progress { .. }
                ));
            } else {
                assert!(matches!(
                    step,
                    super::BackgroundValidationStep::Completed {
                        snapshot_height: 10
                    }
                ));
            }
        }
        let states = target.inner.borrow().chain_states(clock);
        assert_eq!(states.chainstates.len(), 1);
        assert!(states.chainstates[0].validated);
        assert_eq!(states.chainstates[0].blocks, 13);

        assert!(matches!(
            target
                .inner
                .borrow_mut()
                .invalidate_block(base_blocks[9].header.hash()),
            Err(super::InvalidateBlockError::SnapshotBacked)
        ));
        assert_eq!(target.connected_height(), 13);

        assert_eq!(
            target
                .inner
                .borrow_mut()
                .invalidate_block(branch_a[2].header.hash())
                .unwrap(),
            Some(12)
        );
        assert_eq!(target.tip().height(), 12);
        assert_eq!(target.connected_height(), 12);
        assert_eq!(target.inner.borrow().connected_tx_total(), 13);
        drop(target);

        let rebooted =
            crate::storage::test_support::SharedSimStorage::new(target_shared.disk().reboot());
        let reopened =
            super::Chain::open_with_storage(network, Box::new(rebooted.clone()), clock).unwrap();
        assert_eq!(reopened.tip().height(), 12);
        assert_eq!(reopened.connected_height(), 12);
        assert_eq!(reopened.inner.borrow().connected_tx_total(), 13);
        assert_eq!(reopened.block_hash(12), Some(branch_a[1].header.hash()));

        assert_eq!(
            reopened
                .inner
                .borrow_mut()
                .invalidate_block(branch_a[1].header.hash())
                .unwrap(),
            Some(11)
        );
        assert_eq!(reopened.tip().height(), 11);
        assert_eq!(reopened.connected_height(), 11);
        assert_eq!(reopened.inner.borrow().connected_tx_total(), 12);
        drop(reopened);

        let rebooted2 =
            crate::storage::test_support::SharedSimStorage::new(rebooted.disk().reboot());
        let reopened2 =
            super::Chain::open_with_storage(network, Box::new(rebooted2), clock).unwrap();
        assert_eq!(reopened2.tip().height(), 11);
        assert_eq!(reopened2.connected_height(), 11);
        assert_eq!(reopened2.inner.borrow().connected_tx_total(), 12);
        assert_eq!(reopened2.block_hash(11), Some(branch_a[0].header.hash()));
    }

    fn mined_coinbase_block_with_tag(
        network: crate::chainparams::Network,
        height: usize,
        prev: crate::block::BlockHeader,
        time: u32,
        tag: u8,
    ) -> crate::block::Block {
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.push(tag);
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
            vec![crate::transaction::TxOut {
                value: 5_000_000_000_i64 >> (height / 150),
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev.hash(),
            merkle_root: *coinbase.txid().as_byte_array(),
            time,
            bits: network.genesis().bits,
            nonce: 0,
        });
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: Vec::new(),
            }),
        }
    }

    fn mined_coinbase_block(
        network: crate::chainparams::Network,
        height: usize,
        prev: crate::block::BlockHeader,
        time: u32,
    ) -> crate::block::Block {
        mined_coinbase_block_with_tag(network, height, prev, time, 0x00)
    }

    fn mined_invalid_spend_block(
        network: crate::chainparams::Network,
        height: usize,
        prev: crate::block::BlockHeader,
        time: u32,
    ) -> crate::block::Block {
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.push(0xaa);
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
            vec![crate::transaction::TxOut {
                value: 5_000_000_000_i64 >> (height / 150),
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let missing_spend = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xde; 32]),
                    vout: 0,
                },
                script_sig: vec![0x51],
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let merkle_root = crate::merkle::root(vec![
            coinbase.txid().to_byte_array(),
            missing_spend.txid().to_byte_array(),
        ])
        .hash;
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev.hash(),
            merkle_root,
            time,
            bits: network.genesis().bits,
            nonce: 0,
        });
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: vec![missing_spend],
            }),
        }
    }

    #[test]
    fn oldest_invalid_persists_hash_rolls_back_headers_and_survives_restart() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let block_1 = mined_coinbase_block_with_tag(network, 1, genesis, genesis.time + 1, 1);
        let bad_2 = mined_invalid_spend_block(network, 2, block_1.header, block_1.header.time + 1);
        let desc_3 =
            mined_coinbase_block_with_tag(network, 3, bad_2.header, bad_2.header.time + 1, 3);
        let desc_4 =
            mined_coinbase_block_with_tag(network, 4, desc_3.header, desc_3.header.time + 1, 4);
        let honest_2 =
            mined_coinbase_block_with_tag(network, 2, block_1.header, block_1.header.time + 2, 20);
        let clock = u64::from(desc_4.header.time + 10);

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain =
            super::Chain::open_with_storage(network, Box::new(shared.clone()), clock).unwrap();
        chain
            .extend(crate::fixtures::headers_batch(&[block_1.header]), clock)
            .unwrap();
        let checked_1 = decode_checked(&chain, 1, &block_1);
        chain.connect_blocks(&checked_1, &[]).unwrap();
        assert_eq!(chain.connected_height(), 1);

        chain
            .extend(
                crate::fixtures::headers_batch(&[bad_2.header, desc_3.header, desc_4.header]),
                clock,
            )
            .unwrap();
        assert_eq!(chain.tip().height(), 4);

        let peer = crate::p2p_bounds::PeerId::new(7);
        let checked_bad_2 = decode_checked(&chain, 2, &bad_2);
        let checked_desc_3 = decode_checked(&chain, 3, &desc_3);
        let outcome = chain.connect_window_blocks(&checked_bad_2, vec![(checked_desc_3, peer)]);
        assert!(matches!(
            outcome,
            crate::chain_owner::NodeConnectBlocksOutcome::OldestInvalid {
                error: crate::utxo::ConnectError::MissingInputs,
                ..
            }
        ));
        assert_eq!(chain.connected_height(), 1);
        assert_eq!(chain.tip().height(), 1);
        assert_eq!(chain.tip().hash(), block_1.header.hash());
        assert_eq!(
            chain.extend(
                crate::fixtures::headers_batch(&[bad_2.header, desc_3.header, desc_4.header]),
                clock,
            ),
            Err(super::ExtendError::Invalidated)
        );
        assert_eq!(
            chain.extend(crate::fixtures::headers_batch(&[desc_3.header]), clock),
            Err(super::ExtendError::Invalidated)
        );
        chain.flush().unwrap();
        drop(chain);

        let mut restarted =
            super::Chain::open_with_storage(network, Box::new(shared), clock).unwrap();
        assert_eq!(restarted.connected_height(), 1);
        assert_eq!(restarted.tip().height(), 1);
        assert_eq!(restarted.tip().hash(), block_1.header.hash());
        assert_eq!(
            restarted.extend(
                crate::fixtures::headers_batch(&[bad_2.header, desc_3.header, desc_4.header]),
                clock,
            ),
            Err(super::ExtendError::Invalidated)
        );
        assert_eq!(
            restarted.extend(crate::fixtures::headers_batch(&[desc_3.header]), clock),
            Err(super::ExtendError::Invalidated)
        );
        restarted
            .extend(crate::fixtures::headers_batch(&[honest_2.header]), clock)
            .unwrap();
        assert_eq!(restarted.tip().height(), 2);
        assert_eq!(restarted.tip().hash(), honest_2.header.hash());
    }

    #[test]
    fn buffered_invalid_connects_valid_prefix_persists_hash_and_rolls_back_tail() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let good_1 = mined_coinbase_block_with_tag(network, 1, genesis, genesis.time + 1, 1);
        let bad_2 = mined_invalid_spend_block(network, 2, good_1.header, good_1.header.time + 1);
        let desc_3 =
            mined_coinbase_block_with_tag(network, 3, bad_2.header, bad_2.header.time + 1, 3);
        let honest_2 =
            mined_coinbase_block_with_tag(network, 2, good_1.header, good_1.header.time + 2, 22);
        let clock = u64::from(desc_3.header.time + 10);

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain =
            super::Chain::open_with_storage(network, Box::new(shared.clone()), clock).unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&[good_1.header, bad_2.header, desc_3.header]),
                clock,
            )
            .unwrap();

        let peer = crate::p2p_bounds::PeerId::new(9);
        let checked_1 = decode_checked(&chain, 1, &good_1);
        let checked_2 = decode_checked(&chain, 2, &bad_2);
        let checked_3 = decode_checked(&chain, 3, &desc_3);
        let crate::chain_owner::NodeConnectBlocksOutcome::BufferedInvalid {
            connected_height,
            tip_height,
            error,
            ..
        } = chain.connect_window_blocks(&checked_1, vec![(checked_2, peer), (checked_3, peer)])
        else {
            panic!("expected BufferedInvalid");
        };
        assert_eq!(error, crate::utxo::ConnectError::MissingInputs);
        assert_eq!(connected_height, 1);
        assert_eq!(tip_height, 1);
        assert_eq!(chain.connected_height(), 1);
        assert_eq!(chain.tip().height(), 1);
        assert_eq!(chain.tip().hash(), good_1.header.hash());
        chain.flush().unwrap();
        drop(chain);

        let mut restarted =
            super::Chain::open_with_storage(network, Box::new(shared), clock).unwrap();
        assert_eq!(restarted.connected_height(), 1);
        assert_eq!(restarted.tip().height(), 1);
        assert_eq!(
            restarted.extend(
                crate::fixtures::headers_batch(&[bad_2.header, desc_3.header]),
                clock,
            ),
            Err(super::ExtendError::Invalidated)
        );
        restarted
            .extend(crate::fixtures::headers_batch(&[honest_2.header]), clock)
            .unwrap();
        assert_eq!(restarted.tip().height(), 2);
        assert_eq!(restarted.tip().hash(), honest_2.header.hash());
    }

    #[test]
    fn storage_error_during_connect_does_not_mark_block_invalid_or_rollback() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let good_1 = mined_coinbase_block_with_tag(network, 1, genesis, genesis.time + 1, 1);
        let good_2 =
            mined_coinbase_block_with_tag(network, 2, good_1.header, good_1.header.time + 1, 2);
        let clock = u64::from(good_2.header.time + 10);

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain =
            super::Chain::open_with_storage(network, Box::new(shared.clone()), clock).unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&[good_1.header, good_2.header]),
                clock,
            )
            .unwrap();
        let checked_1 = decode_checked(&chain, 1, &good_1);
        let checked_2 = decode_checked(&chain, 2, &good_2);
        shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::StorageFull);

        let outcome = chain.connect_window_blocks(
            &checked_1,
            vec![(checked_2, crate::p2p_bounds::PeerId::new(1))],
        );
        assert!(matches!(
            outcome,
            crate::chain_owner::NodeConnectBlocksOutcome::Storage { .. }
        ));
        assert!(!chain.inner.borrow().is_block_invalid(good_1.header.hash()));
        assert!(!chain.inner.borrow().is_block_invalid(good_2.header.hash()));
        assert_eq!(chain.tip().height(), 2);
        assert_eq!(chain.tip().hash(), good_2.header.hash());
    }

    #[test]
    fn startup_rejects_invalid_hash_on_connected_chain() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let block = mined_coinbase_block(network, 1, genesis, genesis.time + 1);
        let clock = u64::from(block.header.time);
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain =
            super::Chain::open_with_storage(network, Box::new(shared.clone()), clock).unwrap();
        chain
            .extend(crate::fixtures::headers_batch(&[block.header]), clock)
            .unwrap();
        let checked = decode_checked(&chain, 1, &block);
        chain.connect_blocks(&checked, &[]).unwrap();
        chain.flush().unwrap();
        drop(chain);
        let (mut store, _) =
            crate::storage::HeaderStore::open(Box::new(shared.clone()), network).unwrap();
        store.write_invalid_blocks(&[block.header.hash()]).unwrap();
        drop(store);
        assert!(matches!(
            super::Chain::open_with_storage(network, Box::new(shared), clock),
            Err(crate::storage::OpenError::Corrupt(
                crate::storage::CorruptReason::InvalidBlocks
            ))
        ));
    }

    #[test]
    fn startup_rolls_back_unconnected_headers_matching_persisted_invalid_block() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let good_1 = mined_coinbase_block_with_tag(network, 1, genesis, genesis.time + 1, 1);
        let bad_2 = mined_invalid_spend_block(network, 2, good_1.header, good_1.header.time + 1);
        let desc_3 =
            mined_coinbase_block_with_tag(network, 3, bad_2.header, bad_2.header.time + 1, 3);
        let clock = u64::from(desc_3.header.time + 10);

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain =
            super::Chain::open_with_storage(network, Box::new(shared.clone()), clock).unwrap();
        chain
            .extend(
                crate::fixtures::headers_batch(&[good_1.header, bad_2.header, desc_3.header]),
                clock,
            )
            .unwrap();
        let checked_1 = decode_checked(&chain, 1, &good_1);
        chain.connect_blocks(&checked_1, &[]).unwrap();
        chain.flush().unwrap();
        shared
            .disk()
            .set_fail_once_at(2, std::io::ErrorKind::StorageFull);
        let checked_bad = decode_checked(&chain, 2, &bad_2);
        assert!(matches!(
            chain.connect_window_blocks(&checked_bad, Vec::new()),
            crate::chain_owner::NodeConnectBlocksOutcome::Storage {
                connected_height: 1,
                ..
            }
        ));
        assert!(
            !shared
                .disk()
                .durable_bytes(crate::storage::FileId::InvalidBlocks)
                .is_empty()
        );
        assert_eq!(chain.tip().height(), 3);
        drop(chain);

        let mut restarted =
            super::Chain::open_with_storage(network, Box::new(shared), clock).unwrap();
        assert_eq!(restarted.connected_height(), 1);
        assert_eq!(restarted.tip().height(), 1);
        assert_eq!(restarted.tip().hash(), good_1.header.hash());
        assert_eq!(
            restarted.extend(
                crate::fixtures::headers_batch(&[bad_2.header, desc_3.header]),
                clock,
            ),
            Err(super::ExtendError::Invalidated)
        );
    }

    #[test]
    fn invalidate_and_reconsider_block_rewind_chain_and_track_invalid_tips() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let mut blocks = Vec::new();
        let mut prev = genesis;
        for height in 1..=3usize {
            let block = mined_coinbase_block(network, height, prev, prev.time + 1);
            prev = block.header;
            blocks.push(block);
        }
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(headers.last().unwrap().time);

        let mut chain = super::Chain::new(network);
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        for (height, block) in (1..).zip(&blocks) {
            let checked = decode_checked(&chain, height, block);
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        assert_eq!(chain.tip().height(), 3);
        assert_eq!(chain.inner.borrow().connected_height(), 3);

        assert!(matches!(
            chain.inner.borrow_mut().invalidate_block(genesis.hash()),
            Err(super::InvalidateBlockError::Genesis)
        ));
        let unknown = bitcoin_hashes::Hash::from_byte_array([0xee; 32]);
        assert!(matches!(
            chain.inner.borrow_mut().invalidate_block(unknown),
            Err(super::InvalidateBlockError::NotFound)
        ));
        assert_eq!(
            chain.inner.borrow_mut().reconsider_block(unknown),
            Err(super::ReconsiderBlockError::NotFound)
        );

        let block_2_hash = headers[1].hash();
        let block_3_hash = headers[2].hash();
        assert_eq!(
            chain
                .inner
                .borrow_mut()
                .invalidate_block(block_2_hash)
                .unwrap(),
            Some(1)
        );
        assert_eq!(chain.tip().height(), 1);
        assert_eq!(chain.tip().hash(), headers[0].hash());
        assert_eq!(chain.inner.borrow().connected_height(), 1);

        let tips = chain.inner.borrow().snapshot().chain_tips();
        assert_eq!(tips.active.height, 1);
        assert_eq!(tips.active.hash, headers[0].hash());
        let invalid: Vec<_> = tips.invalid.iter().collect();
        assert_eq!(invalid.len(), 1);
        assert_eq!(invalid[0].height, 3);
        assert_eq!(invalid[0].hash, block_3_hash);
        assert_eq!(invalid[0].branch_len.get(), 2);

        assert_eq!(
            chain
                .inner
                .borrow_mut()
                .invalidate_block(block_2_hash)
                .unwrap(),
            None
        );
        assert_eq!(
            chain.extend(crate::fixtures::headers_batch(&headers[1..]), clock),
            Err(super::ExtendError::Invalidated)
        );

        chain
            .inner
            .borrow_mut()
            .reconsider_block(block_2_hash)
            .unwrap();
        assert_eq!(
            chain
                .inner
                .borrow()
                .snapshot()
                .chain_tips()
                .invalid
                .iter()
                .count(),
            0
        );

        chain
            .extend(crate::fixtures::headers_batch(&headers[1..]), clock)
            .unwrap();
        assert_eq!(chain.tip().height(), 3);
        assert_eq!(chain.tip().hash(), block_3_hash);
    }

    #[test]
    fn sequential_invalidations_coalesce_tips_and_reconsider_clears_ancestors_and_descendants() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let mut blocks = Vec::new();
        let mut prev = genesis;
        for height in 1..=3usize {
            let block = mined_coinbase_block(network, height, prev, prev.time + 1);
            prev = block.header;
            blocks.push(block);
        }
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(headers.last().unwrap().time);
        let block_1_hash = headers[0].hash();
        let block_2_hash = headers[1].hash();
        let block_3_hash = headers[2].hash();

        let mut chain = super::Chain::new(network);
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        assert_eq!(chain.inner.borrow().invalidation_epoch(), 0);

        assert_eq!(
            chain
                .inner
                .borrow_mut()
                .invalidate_block(block_3_hash)
                .unwrap(),
            Some(2)
        );
        assert_eq!(chain.inner.borrow().invalidation_epoch(), 1);
        assert_eq!(
            chain
                .inner
                .borrow_mut()
                .invalidate_block(block_2_hash)
                .unwrap(),
            Some(1)
        );
        assert_eq!(chain.inner.borrow().invalidation_epoch(), 2);

        let invalid_tips: Vec<_> = chain
            .inner
            .borrow()
            .snapshot()
            .chain_tips()
            .invalid
            .iter()
            .collect();
        assert_eq!(invalid_tips.len(), 1);
        assert_eq!(invalid_tips[0].hash, block_3_hash);
        assert_eq!(invalid_tips[0].height, 3);
        assert_eq!(invalid_tips[0].branch_len.get(), 2);

        chain
            .inner
            .borrow_mut()
            .reconsider_block(block_3_hash)
            .unwrap();
        assert_eq!(
            chain
                .inner
                .borrow()
                .snapshot()
                .chain_tips()
                .invalid
                .iter()
                .count(),
            0
        );
        chain
            .extend(crate::fixtures::headers_batch(&headers[1..]), clock)
            .unwrap();
        assert_eq!(chain.tip().hash(), block_3_hash);

        assert_eq!(
            chain
                .inner
                .borrow_mut()
                .invalidate_block(block_3_hash)
                .unwrap(),
            Some(2)
        );
        assert_eq!(
            chain
                .inner
                .borrow_mut()
                .invalidate_block(block_2_hash)
                .unwrap(),
            Some(1)
        );
        chain
            .inner
            .borrow_mut()
            .reconsider_block(block_1_hash)
            .unwrap();
        assert_eq!(
            chain
                .inner
                .borrow()
                .snapshot()
                .chain_tips()
                .invalid
                .iter()
                .count(),
            0
        );
        chain
            .extend(crate::fixtures::headers_batch(&headers[1..]), clock)
            .unwrap();
        assert_eq!(chain.tip().hash(), block_3_hash);

        let work_min = chain.tip().work();
        chain.inner.borrow_mut().work_min = work_min;
        assert!(matches!(
            chain.inner.borrow_mut().invalidate_block(block_3_hash),
            Err(super::InvalidateBlockError::BelowMinimumChainWork)
        ));
        assert_eq!(chain.tip().hash(), block_3_hash);
    }

    #[test]
    fn precious_block_breaks_equal_work_tie_in_prepare_extend_on_locator() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let block_a = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: [0x11; 32],
            time: genesis.time + 1,
            ..genesis
        });
        let block_b = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: [0x22; 32],
            time: genesis.time + 2,
            ..genesis
        });
        let clock = u64::from(block_b.time);

        let mut chain = super::Chain::new(network);
        chain
            .extend(crate::fixtures::headers_batch(&[block_a]), clock)
            .unwrap();
        assert_eq!(chain.tip().hash(), block_a.hash());

        let kept = chain
            .inner
            .borrow_mut()
            .prepare_extend_on_locator(
                crate::fixtures::headers_batch(&[block_b]),
                clock,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            kept,
            Some(super::ExtendStep::Done(super::Extended::KeptOver(_)))
        ));
        assert_eq!(chain.tip().hash(), block_a.hash());

        chain.inner.borrow_mut().precious_block(block_b.hash());
        let reorged = chain
            .inner
            .borrow_mut()
            .prepare_extend_on_locator(
                crate::fixtures::headers_batch(&[block_b]),
                clock,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorged,
            Some(super::ExtendStep::Done(super::Extended::Reorged {
                fork_height: 0,
                ..
            }))
        ));
        assert_eq!(chain.tip().hash(), block_b.hash());

        let keep_precious = chain
            .inner
            .borrow_mut()
            .prepare_extend_on_locator(
                crate::fixtures::headers_batch(&[block_a]),
                clock,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            keep_precious,
            Some(super::ExtendStep::Done(super::Extended::KeptOver(_)))
        ));
        assert_eq!(chain.tip().hash(), block_b.hash());
    }

    #[test]
    fn verify_chain_checks_valid_corrupt_and_pruned_blocks() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let block_count = crate::storage::PRUNE_KEEP_BLOCKS + 3;
        let mut blocks = Vec::with_capacity(block_count);
        let mut prev = genesis;
        for height in 1..=block_count {
            let block = mined_coinbase_block(network, height, prev, prev.time + 1);
            prev = block.header;
            blocks.push(block);
        }
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(headers.last().unwrap().time);
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let shared_handle = shared.clone();
        let mut chain = super::Chain::open_with_storage(network, Box::new(shared), clock).unwrap();
        chain.set_segment_sectors_max_for_test(1);
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        for (height, block) in (1..).zip(&blocks) {
            let checked = decode_checked(&chain, height, block);
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        chain.inner.borrow_mut().checkpoint_utxo().unwrap();

        for level in 0..=super::VERIFY_CHAIN_LEVEL_MAX {
            let level = super::VerifyChainLevel::new(level).unwrap();
            assert!(
                chain
                    .inner
                    .borrow()
                    .verify_chain(level, super::VerifyChainBlocks::All)
            );
            assert!(
                chain
                    .inner
                    .borrow()
                    .verify_chain(level, super::VerifyChainBlocks::from_count(2))
            );
        }

        chain
            .inner
            .borrow_mut()
            .set_prune_mode(crate::storage::PruneMode::Manual);
        let pruned_height = chain
            .inner
            .borrow_mut()
            .prune_blockchain_with_event(2)
            .unwrap()
            .0;
        assert!(pruned_height > 0);
        assert!(chain.inner.borrow().verify_chain(
            super::VerifyChainLevel::new(4).unwrap(),
            super::VerifyChainBlocks::All,
        ));

        let tip_segment = {
            let super::StoreState::Persistent(store) = &chain.inner.borrow().store else {
                panic!("expected persistent store");
            };
            let guard = super::lock_header_store(store);
            guard
                .block_meta(std::num::NonZeroUsize::new(block_count).unwrap())
                .unwrap()
                .blk_segment
        };
        shared_handle
            .disk()
            .corrupt_bit(crate::storage::FileId::BlockSegment(tip_segment), 0, 0);
        assert!(!chain.inner.borrow().verify_chain(
            super::VerifyChainLevel::new(1).unwrap(),
            super::VerifyChainBlocks::from_count(1),
        ));
    }

    #[test]
    fn checkpoint_headers_validate_bounds_before_fetching_hashes() {
        let network = crate::chainparams::Network::Regtest;
        let blocks = coinbase_blocks(network, 5);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let mut expected_hashes = vec![network.genesis().hash().to_byte_array()];
        for header in &headers {
            expected_hashes.push(header.hash().to_byte_array());
        }
        let clock = u64::from(headers.last().unwrap().time);
        let mut chain = super::Chain::new(network);
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        for (height, block) in (1..).zip(&blocks) {
            let checked = decode_checked(&chain, height, block);
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        let cp3 = std::num::NonZeroUsize::new(3).unwrap();
        let cp5 = std::num::NonZeroUsize::new(5).unwrap();
        let cp6 = std::num::NonZeroUsize::new(6).unwrap();

        let inner = chain.inner.borrow();

        let plain = inner.headers_range(0, 3);
        assert_eq!(plain.len(), 3);

        let empty_plain = inner.headers_range(10, 3);
        assert!(empty_plain.is_empty());

        assert_eq!(
            inner.checkpoint_headers_probe(0, 10, cp6).unwrap_err(),
            super::CheckpointHeadersError::ExceedsTip
        );
        assert_eq!(
            inner
                .checkpoint_headers_with_hashes(0, 10, cp6)
                .unwrap_err(),
            super::CheckpointHeadersError::ExceedsTip
        );

        assert_eq!(
            inner.checkpoint_headers_probe(0, 0, cp3).unwrap_err(),
            super::CheckpointHeadersError::RequiresHeaders
        );
        assert_eq!(
            inner.checkpoint_headers_with_hashes(0, 0, cp3).unwrap_err(),
            super::CheckpointHeadersError::RequiresHeaders
        );
        assert_eq!(
            inner.checkpoint_headers_probe(6, 1, cp3).unwrap_err(),
            super::CheckpointHeadersError::RequiresHeaders
        );
        assert_eq!(
            inner.checkpoint_headers_with_hashes(6, 1, cp3).unwrap_err(),
            super::CheckpointHeadersError::RequiresHeaders
        );
        assert_eq!(
            inner.checkpoint_headers_probe(0, 5, cp3).unwrap_err(),
            super::CheckpointHeadersError::BelowRange
        );
        assert_eq!(
            inner.checkpoint_headers_with_hashes(0, 5, cp3).unwrap_err(),
            super::CheckpointHeadersError::BelowRange
        );

        let probe = inner.checkpoint_headers_probe(4, 10, cp5).unwrap();
        assert_eq!(probe.headers.len(), 2);
        assert_eq!(probe.last_height, 5);
        assert_eq!(probe.checkpoint_hash, expected_hashes[5]);

        let full = inner.checkpoint_headers_with_hashes(4, 10, cp5).unwrap();
        assert_eq!(full.headers.len(), 2);
        assert_eq!(full.last_height, 5);
        assert_eq!(full.checkpoint_hash, expected_hashes[5]);
        assert_eq!(full.hashes, expected_hashes);
    }

    #[test]
    fn record_invalid_unconnected_block_and_rollback_persists_truncates_preserves_prefix_and_is_idempotent()
     {
        let network = crate::chainparams::Network::Regtest;
        let blocks = coinbase_blocks(network, 6);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(headers.last().unwrap().time);
        let dir = std::env::temp_dir().join(format!(
            "elo-record-invalid-unconnected-rollback-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut chain = super::Chain::open(
            network,
            &dir,
            clock,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        let checked1 = decode_checked(&chain, 1, &blocks[0]);
        chain.connect_blocks(&checked1, &[]).unwrap();

        let pos4 = chain
            .block_position(std::num::NonZeroUsize::new(4).unwrap())
            .unwrap();
        let pos5 = chain
            .block_position(std::num::NonZeroUsize::new(5).unwrap())
            .unwrap();

        let rolled_back = chain
            .inner
            .borrow_mut()
            .record_invalid_unconnected_block_and_rollback(pos4)
            .unwrap();
        assert_eq!(rolled_back, Some(3));
        assert_eq!(chain.tip().height(), 3);
        assert_eq!(chain.tip().hash(), headers[2].hash());
        assert_eq!(chain.connected_height(), 1);
        assert_eq!(
            chain
                .block_position(std::num::NonZeroUsize::new(2).unwrap())
                .unwrap()
                .hash(),
            headers[1].hash()
        );
        assert_eq!(
            chain
                .block_position(std::num::NonZeroUsize::new(3).unwrap())
                .unwrap()
                .hash(),
            headers[2].hash()
        );
        assert!(
            chain
                .inner
                .borrow()
                .invalidated_blocks
                .contains(&pos4.hash())
        );
        assert_eq!(
            chain.inner.borrow().invalidated_blocks.len(),
            chain.inner.borrow().invalidated_order.len()
        );

        let repeat = chain
            .inner
            .borrow_mut()
            .record_invalid_unconnected_block_and_rollback(pos4)
            .unwrap();
        assert_eq!(repeat, None);
        assert_eq!(chain.tip().height(), 3);
        assert_eq!(chain.inner.borrow().invalidated_blocks.len(), 1);

        let stale = chain
            .inner
            .borrow_mut()
            .record_invalid_unconnected_block_and_rollback(pos5)
            .unwrap();
        assert_eq!(stale, None);
        assert_eq!(chain.tip().height(), 3);
        assert!(
            chain
                .inner
                .borrow()
                .invalidated_blocks
                .contains(&pos5.hash())
        );
        assert_eq!(chain.inner.borrow().invalidated_blocks.len(), 2);

        assert_eq!(
            chain.extend(crate::fixtures::headers_batch(&headers[3..]), clock),
            Err(super::ExtendError::Invalidated)
        );
        chain.flush().unwrap();
        drop(chain);

        let mut reopened = super::Chain::open(
            network,
            &dir,
            clock,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        assert_eq!(reopened.tip().height(), 3);
        assert_eq!(reopened.tip().hash(), headers[2].hash());
        assert_eq!(reopened.connected_height(), 1);
        assert_eq!(
            reopened.extend(crate::fixtures::headers_batch(&headers[3..]), clock),
            Err(super::ExtendError::Invalidated)
        );
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
